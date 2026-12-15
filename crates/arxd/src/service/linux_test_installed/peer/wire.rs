//! Credential-aware stream spans for the three P2 lanes (ADR 0101 (c), A). Safe `rustix`
//! only. **Unverified on real hardware.**
//!
//! The receiver enables `SO_PASSCRED` before any byte can arrive: the actor on its socket
//! before `connect` ([`connect_armed`]), the service on its listener before `listen`, which
//! every accepted socket inherits. A lane whose socket was not armed before traffic refuses
//! ([`require_armed`]); arming late could leave already queued spans without credentials.
//! From then on the kernel
//! attaches the sender's credentials to every queued span and never merges spans of
//! different senders, so each `recvmsg` here must carry **exactly one** `SCM_CREDENTIALS`
//! set equal to the original live peer. The control buffer is sized for exactly that set
//! (plus the permitted rights on a frame's **first byte only**, received alone): an unknown
//! or extra control, an
//! extra credential set or surplus rights does not fit and sets `MSG_CTRUNC`, so the span
//! refuses even though rustix's typed drain would skip unknown types. Missing credentials,
//! received rights where none are permitted, a second rights vector, EOF inside a record and
//! a swapped endpoint all refuse; every received descriptor is owned and closed on refusal.
//!
//! An absolute deadline (`until`) bounds each operation as a whole: every span polls with
//! the time left and then reads or writes without blocking, so a peer that drips bytes cannot
//! extend it. Callers install one fresh deadline before each request's write and keep it
//! through its reply; a deadline is never inherited from an earlier call.
//!
//! A lane keeps the original peer pidfd its authority checked at connect or accept
//! ([`PeerStream::peer_pidfd`]); it is never dropped after the comparison.
#![forbid(unsafe_code)]

use super::Sender;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags,
        SocketType, recvmsg, sendmsg, sockopt,
    },
};
use std::{
    io::{self, IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
    time::Instant,
};

/// Most descriptors a lane frame may carry on its first byte (`lane.rs` `MAX_FDS`).
pub(crate) const MAX_FDS: usize = 2;

fn refused(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, what)
}

/// Waits until `fd` is ready for `flags`, or refuses at `until`. Without a deadline the
/// following operation blocks under the socket's own timeouts.
fn ready(fd: BorrowedFd<'_>, flags: PollFlags, until: Option<Instant>) -> io::Result<bool> {
    let Some(until) = until else {
        return Ok(false);
    };
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let slice = Timespec::try_from(left).map_err(|_| refused("deadline"))?;
        let mut fds = [PollFd::from_borrowed_fd(fd, flags)];
        match poll(&mut fds, Some(&slice)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return Ok(true),
            Err(error) => return Err(error.into()),
        }
    }
}

/// `SO_PEERCRED` of a connected Unix socket.
pub(crate) fn peer_credentials(socket: impl AsFd) -> io::Result<Sender> {
    let c = sockopt::socket_peercred(&socket)?;
    Ok(Sender {
        pid: c.pid.as_raw_nonzero().get().cast_unsigned(),
        uid: c.uid.as_raw(),
        gid: c.gid.as_raw(),
    })
}

/// Enables and reads back `SO_PASSCRED` on a receiving socket.
pub(crate) fn arm_credentials(socket: impl AsFd) -> io::Result<()> {
    sockopt::set_socket_passcred(&socket, true)?;
    if sockopt::socket_passcred(&socket)? {
        Ok(())
    } else {
        Err(refused("SO_PASSCRED"))
    }
}

/// `SO_PASSCRED` was armed before any byte could be queued (read back, never armed here).
///
/// # Errors
///
/// The option is off or unreadable.
pub(crate) fn require_armed(socket: impl AsFd) -> io::Result<()> {
    if sockopt::socket_passcred(&socket)? {
        Ok(())
    } else {
        Err(refused("SO_PASSCRED was not armed before traffic"))
    }
}

/// A Unix stream socket with `SO_PASSCRED` armed and read back **before** `connect`, so even
/// a preamble the peer writes the instant it accepts carries credentials.
///
/// # Errors
///
/// Socket creation, arming or the connect failed.
pub(crate) fn connect_armed(path: &Path) -> io::Result<UnixStream> {
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    arm_credentials(&socket)?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(UnixStream::from(socket))
}

/// Receives one span of at most `buf.len()` bytes and at most `rights` descriptors, which
/// must carry exactly one credential set equal to `sender`. `Ok((0, []))` is EOF: a clean
/// peer close, whose synthetic kernel credentials are never decoded.
///
/// # Errors
///
/// Any refusal described in the module documentation, the deadline or a kernel error.
pub(crate) fn recv_span(
    fd: BorrowedFd<'_>,
    buf: &mut [u8],
    sender: Sender,
    until: Option<Instant>,
    rights: usize,
) -> io::Result<(usize, Vec<OwnedFd>)> {
    if rights > MAX_FDS || buf.is_empty() {
        return Err(refused("span shape"));
    }
    let nonblocking = ready(fd, PollFlags::IN, until)?;
    let space = if rights == 0 {
        rustix::cmsg_space!(ScmCredentials(1))
    } else {
        rustix::cmsg_space!(ScmCredentials(1), ScmRights(MAX_FDS))
    };
    let mut storage =
        [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmCredentials(1), ScmRights(MAX_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut storage[..space]);
    let mut flags = RecvFlags::CMSG_CLOEXEC;
    if nonblocking {
        flags |= RecvFlags::DONTWAIT;
    }
    let received = loop {
        match recvmsg(fd, &mut [IoSliceMut::new(buf)], &mut control, flags) {
            Ok(received) => break received,
            Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    };
    if received.bytes == 0 {
        // Peer EOF. With `SO_PASSCRED` armed, Linux attaches a synthetic `SCM_CREDENTIALS`
        // (pid 0, and uid/gid 0 or the overflow IDs) to the 0-byte read of a closed
        // `SOCK_STREAM` (`unix_stream_read_generic` emits its zeroed `scm` after the loop).
        // That control is never decoded: rustix 1.1.6 reads it into `UCred`, whose `Pid` is a
        // `NonZeroI32`, in both `drain()` and `Drop` (`clear()`), so pid 0 there is undefined
        // behaviour. Forgetting the buffer skips that `Drop`; `storage` is a stack array the
        // buffer only borrows, so nothing is leaked. No descriptor can be skipped unowned
        // either: a stream `sendmsg` attaches `SCM_RIGHTS` only to an skb carrying at least
        // one byte, and a read that dequeues such an skb returns at least that byte, so a
        // 0-byte read carries no rights. Any truncation flag still refuses, fail closed.
        std::mem::forget(control);
        return if received
            .flags
            .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
        {
            Err(refused("span control truncated at EOF"))
        } else {
            Ok((0, Vec::new()))
        };
    }
    let (mut credentials, mut fds, mut vectors, mut unknown) = (Vec::new(), Vec::new(), 0, false);
    for message in control.drain() {
        match message {
            RecvAncillaryMessage::ScmCredentials(c) => credentials.push(c),
            RecvAncillaryMessage::ScmRights(iter) => {
                vectors += 1;
                fds.extend(iter);
            }
            _ => unknown = true,
        }
    }
    if unknown
        || received
            .flags
            .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
    {
        return Err(refused("span control truncated or unknown"));
    }
    let [c] = credentials[..] else {
        return Err(refused("span credentials"));
    };
    let seen = Sender {
        pid: c.pid.as_raw_nonzero().get().cast_unsigned(),
        uid: c.uid.as_raw(),
        gid: c.gid.as_raw(),
    };
    if seen != sender {
        return Err(refused("span sender"));
    }
    if vectors > 1 || fds.len() > rights {
        return Err(refused("span rights"));
    }
    Ok((received.bytes, fds))
}

/// Sends one span (with `fds` on its first byte) and returns how many bytes the kernel took.
///
/// # Errors
///
/// The deadline or a kernel error.
pub(crate) fn send_span(
    fd: BorrowedFd<'_>,
    bytes: &[u8],
    fds: &[BorrowedFd<'_>],
    until: Option<Instant>,
) -> io::Result<usize> {
    if fds.len() > MAX_FDS {
        return Err(refused("span rights"));
    }
    let nonblocking = ready(fd, PollFlags::OUT, until)?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(refused("span rights"));
    }
    let mut flags = SendFlags::NOSIGNAL;
    if nonblocking {
        flags |= SendFlags::DONTWAIT;
    }
    loop {
        match sendmsg(fd, &[IoSlice::new(bytes)], &mut control, flags) {
            Ok(0) if !bytes.is_empty() => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(sent) => return Ok(sent),
            Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// Credential-checked reads and writes over a borrowed socket under one absolute deadline.
pub(crate) struct SpanIo<'a> {
    fd: BorrowedFd<'a>,
    sender: Sender,
    until: Option<Instant>,
}

impl<'a> SpanIo<'a> {
    pub(crate) fn new(fd: BorrowedFd<'a>, sender: Sender, until: Option<Instant>) -> Self {
        Self { fd, sender, until }
    }
}

impl Read for SpanIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        recv_span(self.fd, buf, self.sender, self.until, 0).map(|(read, _)| read)
    }
}

impl Write for SpanIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        send_span(self.fd, buf, &[], self.until)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One authenticated lane stream: `SO_PASSCRED` armed before any byte, every received span
/// checked against the original peer's kernel identity, and the original peer pidfd its
/// authority checked retained for the lane's whole life.
pub(crate) struct PeerStream {
    stream: UnixStream,
    sender: Sender,
    until: Option<Instant>,
    peer: Option<OwnedFd>,
}

impl PeerStream {
    /// Adopts an authenticated lane whose `SO_PASSCRED` was armed before any traffic; every
    /// later span must come from `sender`, and `peer` (the original `SO_PEERPIDFD` the
    /// authority checked) is retained.
    ///
    /// # Errors
    ///
    /// `SO_PASSCRED` was not armed before traffic.
    pub(crate) fn adopt(stream: UnixStream, sender: Sender, peer: OwnedFd) -> io::Result<Self> {
        require_armed(&stream)?;
        Ok(Self {
            stream,
            sender,
            until: None,
            peer: Some(peer),
        })
    }

    /// A test stream whose sender is its own connected peer (`SO_PEERCRED`).
    ///
    /// # Errors
    ///
    /// The peer credentials or `SO_PASSCRED` failed.
    #[cfg(test)]
    pub(crate) fn local(stream: UnixStream) -> io::Result<Self> {
        let sender = peer_credentials(&stream)?;
        arm_credentials(&stream)?;
        Ok(Self {
            stream,
            sender,
            until: None,
            peer: None,
        })
    }

    /// The original peer pidfd retained at connect or accept.
    pub(crate) fn peer_pidfd(&self) -> Option<BorrowedFd<'_>> {
        self.peer.as_ref().map(AsFd::as_fd)
    }

    /// The absolute deadline of the next operations; `None` blocks under socket timeouts.
    pub(crate) fn set_until(&mut self, until: Option<Instant>) {
        self.until = until;
    }

    /// The current absolute deadline, to restore after a nested bound.
    pub(crate) fn until(&self) -> Option<Instant> {
        self.until
    }

    pub(crate) fn get_ref(&self) -> &UnixStream {
        &self.stream
    }

    /// A frame's first byte, alone, with up to [`MAX_FDS`] descriptors. Every later byte is
    /// read credential-only, so descriptors can ride on nothing but the first byte.
    ///
    /// # Errors
    ///
    /// As [`recv_span`].
    pub(crate) fn recv_head(&mut self, byte: &mut [u8; 1]) -> io::Result<(usize, Vec<OwnedFd>)> {
        recv_span(self.stream.as_fd(), byte, self.sender, self.until, MAX_FDS)
    }

    /// Writes `bytes` with `fds` riding on the first accepted byte.
    ///
    /// # Errors
    ///
    /// The deadline or a kernel error.
    pub(crate) fn send_with(&self, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        let mut sent = send_span(self.stream.as_fd(), bytes, fds, self.until)?;
        while sent < bytes.len() {
            sent += send_span(self.stream.as_fd(), &bytes[sent..], &[], self.until)?;
        }
        Ok(())
    }

    /// A second handle on the same authenticated stream and sender.
    ///
    /// # Errors
    ///
    /// The descriptor could not be duplicated.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            stream: self.stream.try_clone()?,
            sender: self.sender,
            until: self.until,
            peer: self
                .peer
                .as_ref()
                .map(|peer| peer.try_clone())
                .transpose()?,
        })
    }

    pub(crate) fn shutdown(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    fn io(&self) -> SpanIo<'_> {
        SpanIo::new(self.stream.as_fd(), self.sender, self.until)
    }
}

impl AsFd for PeerStream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

impl Read for PeerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io().read(buf)
    }
}

impl Write for PeerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
