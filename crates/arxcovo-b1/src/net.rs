//! Strict Unix-socket records with credentials and rights, shared by B1, the supervisor
//! and Role 4 (and usable on stream sockets by C3). Safe `rustix` throughout except the
//! one missing option, `SO_PEERPIDFD` (pinned rustix 1.1.6 lacks it), behind a single
//! audited raw call that tests also use to enable `SO_PASSPIDFD`. [`channel_state`] and
//! [`pending_connection`] observe a retained channel and its listener without consuming.
//!
//! [`receive`] sizes the control buffer for exactly one `SCM_CREDENTIALS` set and exactly
//! the expected `SCM_RIGHTS` count, with `MSG_CMSG_CLOEXEC`. rustix adds 8 bytes of
//! alignment slack per control (16 in all), less than any further control needs, so every
//! other control does not fit and sets `MSG_CTRUNC`, and the record refuses even though
//! rustix's typed drain skips unknown types. Surplus descriptors either fit in the slack and
//! refuse as a wrong rights count or overflow it and set `MSG_CTRUNC`. A missing or
//! duplicated credential set, any other rights count, data or control truncation, EOF and
//! an oversized record all refuse; every received descriptor is owned and closed on refusal.
//! The P1 account-exchange receiver, which rejects every right, is separate and unchanged.

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, FileType},
    io::Errno,
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, UCred, recvmsg, sendmsg,
    },
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
};

/// Linux UAPI `SO_PEERPIDFD`.
const SO_PEERPIDFD: libc::c_int = 77;
/// Linux UAPI `PID_FS_MAGIC`.
const PID_FS_MAGIC: u64 = 0x5049_4446;
/// The most descriptors any one record carries.
pub const RIGHTS_MAX: usize = 8;

/// One received record.
pub struct Message {
    pub bytes: Vec<u8>,
    pub credentials: UCred,
    pub fds: Vec<OwnedFd>,
}

/// Why a record refused. Every descriptor it carried is already closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecvError {
    Os(Errno),
    /// The peer closed the connection (zero-length read).
    Eof,
    /// Data truncation or a record longer than the caller's bound.
    Truncated,
    /// Control truncation: an extra or unknown control, or more surplus descriptors than
    /// the receive buffer's alignment slack holds (those that fit are [`Self::Rights`]).
    ControlTruncated,
    /// Not exactly one `SCM_CREDENTIALS` set.
    Credentials,
    /// Not exactly the expected descriptor count, or more than one rights message.
    Rights,
}

/// Exactly one record of at most `max_len` bytes with exactly `rights` descriptors and one
/// credential set. `flags` may add `DONTWAIT`; `CMSG_CLOEXEC` is always set.
///
/// # Errors
///
/// The first [`RecvError`].
pub fn receive(
    socket: impl AsFd,
    max_len: usize,
    rights: usize,
    flags: RecvFlags,
) -> Result<Message, RecvError> {
    if rights > RIGHTS_MAX {
        return Err(RecvError::Rights);
    }
    let space = if rights == 0 {
        rustix::cmsg_space!(ScmCredentials(1))
    } else {
        rustix::cmsg_space!(ScmCredentials(1), ScmRights(rights))
    };
    let mut control = vec![MaybeUninit::<u8>::uninit(); space];
    let mut control = RecvAncillaryBuffer::new(&mut control);
    let mut bytes = vec![0_u8; max_len + 1];
    let received = recvmsg(
        &socket,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut control,
        flags | RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(RecvError::Os)?;
    let mut credentials = Vec::new();
    let mut fds = Vec::new();
    let mut rights_messages = 0;
    for message in control.drain() {
        match message {
            RecvAncillaryMessage::ScmCredentials(c) => credentials.push(c),
            RecvAncillaryMessage::ScmRights(iter) => {
                rights_messages += 1;
                fds.extend(iter);
            }
            _ => return Err(RecvError::ControlTruncated),
        }
    }
    if received.flags.contains(ReturnFlags::CTRUNC) {
        return Err(RecvError::ControlTruncated);
    }
    if received.flags.contains(ReturnFlags::TRUNC) || received.bytes > max_len {
        return Err(RecvError::Truncated);
    }
    if received.bytes == 0 && credentials.is_empty() && fds.is_empty() {
        return Err(RecvError::Eof);
    }
    let [credentials] = credentials[..] else {
        return Err(RecvError::Credentials);
    };
    if fds.len() != rights || rights_messages > 1 {
        return Err(RecvError::Rights);
    }
    bytes.truncate(received.bytes);
    Ok(Message {
        bytes,
        credentials,
        fds,
    })
}

/// Sends one whole record with `fds` (none when empty).
///
/// # Errors
///
/// The kernel error, or `EMSGSIZE` for a short send.
pub fn send(socket: impl AsFd, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> rustix::io::Result<()> {
    let mut space = vec![MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(RIGHTS_MAX))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty()
        && (fds.len() > RIGHTS_MAX || !control.push(SendAncillaryMessage::ScmRights(fds)))
    {
        return Err(Errno::INVAL);
    }
    let sent = sendmsg(
        &socket,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if sent == bytes.len() {
        Ok(())
    } else {
        Err(Errno::MSGSIZE)
    }
}

/// The one raw `SOL_SOCKET` option this module needs beyond rustix.
#[derive(Clone, Copy)]
enum RawOption {
    /// `getsockopt(SO_PEERPIDFD)`: the kernel installs a new pidfd and answers its number.
    PeerPidfd,
    /// `setsockopt(SO_PASSPIDFD, 1)`, only so tests can make the kernel attach a control
    /// message the shared receiver does not know.
    #[cfg(test)]
    PassPidfd,
}

/// Linux UAPI `SO_PASSPIDFD`.
#[cfg(test)]
const SO_PASSPIDFD: libc::c_int = 76;

/// The single audited raw socket-option call: `Some(fd)` for an adopted [`RawOption::PeerPidfd`]
/// answer, `None` after a successful set.
fn raw_option(socket: BorrowedFd<'_>, option: RawOption) -> rustix::io::Result<Option<OwnedFd>> {
    let mut value: libc::c_int = -1;
    let size = libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(|_| Errno::INVAL)?;
    let mut len = size;
    // SAFETY: SOL_SOCKET/SO_PEERPIDFD writes at most `len` bytes into the live, exclusively
    // borrowed c_int and updates `len`. On success (status 0) with a nonnegative value the
    // kernel installed a new pidfd in this descriptor table whose sole ownership transfers to
    // this call; it is adopted exactly once, here, and never on failure. The test-only
    // SO_PASSPIDFD set reads exactly `size` bytes of the live `one` and retains nothing.
    let (status, adopted) = unsafe {
        match option {
            RawOption::PeerPidfd => {
                let status = libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    SO_PEERPIDFD,
                    (&raw mut value).cast(),
                    &raw mut len,
                );
                let adopted = (status == 0 && value >= 0).then(|| OwnedFd::from_raw_fd(value));
                (status, adopted)
            }
            #[cfg(test)]
            RawOption::PassPidfd => {
                let one: libc::c_int = 1;
                let status = libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    SO_PASSPIDFD,
                    (&raw const one).cast(),
                    size,
                );
                (status, None)
            }
        }
    };
    if status != 0 {
        return Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::INVAL));
    }
    match option {
        RawOption::PeerPidfd => {
            let fd = adopted.ok_or(Errno::INVAL)?;
            if len != size {
                return Err(Errno::INVAL);
            }
            Ok(Some(fd))
        }
        #[cfg(test)]
        RawOption::PassPidfd => Ok(None),
    }
}

/// The peer's pidfd from `SO_PEERPIDFD`: the task that connected (or listened), pinned by
/// the kernel at connect time.
///
/// # Errors
///
/// The `getsockopt` error, or `EINVAL` for a short or negative result.
pub fn peer_pidfd(socket: impl AsFd) -> rustix::io::Result<OwnedFd> {
    raw_option(socket.as_fd(), RawOption::PeerPidfd)?.ok_or(Errno::INVAL)
}

/// `(device, inode)` of a pidfd on pidfs: the same kernel task has the same identity in
/// every pidfd for it, and no other task does while it is pinned.
///
/// # Errors
///
/// `EINVAL` for a descriptor that is not a pidfs pidfd.
pub fn pidfd_identity(pidfd: impl AsFd) -> rustix::io::Result<(u64, u64)> {
    // `f_type` is a signed word on some targets; compare its bit pattern.
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let magic = fs::fstatfs(&pidfd)?.f_type as u64;
    if magic != PID_FS_MAGIC {
        return Err(Errno::INVAL);
    }
    let st = fs::fstat(&pidfd)?;
    Ok((st.st_dev, st.st_ino))
}

/// The pidfd's task has not exited (no `POLLIN`, `POLLHUP` or error now).
#[must_use]
pub fn pidfd_live(pidfd: impl AsFd) -> bool {
    let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
    matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0)) && fds[0].revents().is_empty()
}

/// The socket is a connected Unix `SOCK_SEQPACKET` socket.
#[must_use]
pub fn is_unix_seqpacket(socket: impl AsFd) -> bool {
    use rustix::net::{AddressFamily, SocketType, sockopt};
    matches!(sockopt::socket_domain(&socket), Ok(AddressFamily::UNIX))
        && matches!(sockopt::socket_type(&socket), Ok(SocketType::SEQPACKET))
        && matches!(fs::fstat(&socket), Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket)
}

/// What a retained registration channel shows right now, without consuming anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Channel {
    /// Connected, nothing pending.
    Quiet,
    /// Readable data no step asked for (an early Phase 2 record, a duplicate record).
    Unsolicited,
    /// The peer hung up, closed or errored.
    HungUp,
}

/// The live state of a connected stream or `SOCK_SEQPACKET` channel: `poll` without
/// waiting, then a non-consuming one-byte peek to tell pending data from EOF.
///
/// # Errors
///
/// The `poll` or `recv` error.
pub fn channel_state(socket: impl AsFd) -> rustix::io::Result<Channel> {
    let mut fds = [PollFd::new(
        &socket,
        PollFlags::IN | PollFlags::PRI | PollFlags::RDHUP,
    )];
    if poll(&mut fds, Some(&Timespec::default()))? == 0 {
        return Ok(Channel::Quiet);
    }
    let events = fds[0].revents();
    if events.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL | PollFlags::RDHUP) {
        return Ok(Channel::HungUp);
    }
    let mut byte = [0_u8; 1];
    match rustix::net::recv(
        &socket,
        &mut byte[..],
        RecvFlags::PEEK | RecvFlags::DONTWAIT,
    ) {
        Ok((0, 0)) => Ok(Channel::HungUp),
        Ok(_) => Ok(Channel::Unsolicited),
        Err(Errno::AGAIN) => Ok(Channel::Quiet),
        Err(error) => Err(error),
    }
}

/// A listening socket holds a pending connection in its backlog.
///
/// # Errors
///
/// The `poll` error.
pub fn pending_connection(listener: impl AsFd) -> rustix::io::Result<bool> {
    let mut fds = [PollFd::new(&listener, PollFlags::IN)];
    Ok(poll(&mut fds, Some(&Timespec::default()))? > 0 && !fds[0].revents().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt};

    fn pair() -> (OwnedFd, OwnedFd) {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&b, true).unwrap();
        (a, b)
    }

    #[test]
    fn exact_rights_and_one_credential_set_are_required() {
        let (a, b) = pair();
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        send(&a, b"one", &[file.as_fd(), file.as_fd()]).unwrap();
        let m = receive(&b, 16, 2, RecvFlags::DONTWAIT).unwrap();
        assert_eq!((m.bytes.as_slice(), m.fds.len()), (&b"one"[..], 2));
        assert_eq!(m.credentials.pid, rustix::process::getpid());
        for fd in &m.fds {
            assert!(
                rustix::io::fcntl_getfd(fd)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
        }
        send(&a, b"two", &[file.as_fd()]).unwrap();
        assert_eq!(
            receive(&b, 16, 2, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Rights)
        );
        // rustix's `cmsg_space!` adds `align_of::<cmsghdr>()` slack to each control, so the
        // one-right buffer (72 bytes) still holds 4 to 6 descriptors after the credentials:
        // surplus descriptors that fit are received, closed and refused as `Rights`; only
        // more than fit set `MSG_CTRUNC`.
        send(&a, b"three", &[file.as_fd(); 4]).unwrap();
        assert_eq!(
            receive(&b, 16, 1, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Rights)
        );
        send(&a, b"many", &[file.as_fd(); RIGHTS_MAX]).unwrap();
        assert_eq!(
            receive(&b, 16, 1, RecvFlags::DONTWAIT).err(),
            Some(RecvError::ControlTruncated)
        );
        send(&a, b"four", &[file.as_fd()]).unwrap();
        assert_eq!(
            receive(&b, 16, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::ControlTruncated)
        );
        send(&a, b"toolongrecord", &[]).unwrap();
        assert_eq!(
            receive(&b, 4, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Truncated)
        );
        drop(a);
        assert_eq!(
            receive(&b, 16, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Eof)
        );
    }

    #[test]
    fn credentials_are_required_on_every_record() {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        send(&a, b"x", &[]).unwrap();
        assert_eq!(
            receive(&b, 4, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Credentials)
        );
    }

    #[test]
    fn the_shared_receiver_refuses_an_unknown_kernel_control_on_seqpacket_and_stream() {
        for kind in [SocketType::SEQPACKET, SocketType::STREAM] {
            let (a, b) = socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap();
            sockopt::set_socket_passcred(&b, true).unwrap();
            // Plain records pass on both socket types.
            send(&a, b"one", &[]).unwrap();
            let m = receive(&b, 16, 0, RecvFlags::DONTWAIT).unwrap();
            assert_eq!(m.bytes, b"one");
            if peer_pidfd(&a).is_err() {
                // A pre-6.5 kernel has neither SO_PEERPIDFD nor SO_PASSPIDFD; the launch
                // refuses there.
                continue;
            }
            // SO_PASSPIDFD (Linux 6.5, as SO_PEERPIDFD) makes the kernel attach an
            // SCM_PIDFD control, a type the receiver does not know, to every record.
            raw_option(b.as_fd(), RawOption::PassPidfd).unwrap();
            send(&a, b"two", &[]).unwrap();
            assert_eq!(
                receive(&b, 16, 0, RecvFlags::DONTWAIT).err(),
                Some(RecvError::ControlTruncated),
                "{kind:?}"
            );
            let file = std::fs::File::open("/proc/self/exe").unwrap();
            send(&a, b"three", &[file.as_fd()]).unwrap();
            assert_eq!(
                receive(&b, 16, 1, RecvFlags::DONTWAIT).err(),
                Some(RecvError::ControlTruncated),
                "{kind:?} with rights"
            );
        }
    }

    #[test]
    fn a_retained_channel_reports_unsolicited_data_and_hangup_without_consuming() {
        for kind in [SocketType::SEQPACKET, SocketType::STREAM] {
            let (a, b) = socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap();
            sockopt::set_socket_passcred(&b, true).unwrap();
            assert_eq!(channel_state(&b), Ok(Channel::Quiet));
            // An unsolicited record (here a record 10 header) is seen and left in place.
            send(&a, b"ARXL\x01\x0a\0\0", &[]).unwrap();
            assert_eq!(channel_state(&b), Ok(Channel::Unsolicited));
            assert_eq!(channel_state(&b), Ok(Channel::Unsolicited));
            let m = receive(&b, 16, 0, RecvFlags::DONTWAIT).unwrap();
            assert_eq!(m.bytes[5], 10);
            assert_eq!(channel_state(&b), Ok(Channel::Quiet));
            drop(a);
            assert_eq!(channel_state(&b), Ok(Channel::HungUp), "{kind:?}");
        }
    }

    #[test]
    fn a_second_pending_connection_is_visible_on_the_listener() {
        use rustix::net::{SocketAddrUnix, bind, connect, listen, socket_with};
        let name = format!(
            "arxcovo-b1-net-test-{}",
            rustix::process::getpid().as_raw_nonzero()
        );
        let address = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
        let listener = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        bind(&listener, &address).unwrap();
        listen(&listener, 4).unwrap();
        assert_eq!(pending_connection(&listener), Ok(false));
        let first = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        connect(&first, &address).unwrap();
        let accepted = rustix::net::accept(&listener).unwrap();
        assert_eq!(pending_connection(&listener), Ok(false), "the one accepted");
        let duplicate = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        connect(&duplicate, &address).unwrap();
        assert_eq!(pending_connection(&listener), Ok(true), "a duplicate waits");
        drop((accepted, first, duplicate));
    }

    #[test]
    fn peer_pidfd_names_this_process_on_pidfs() {
        let (a, _b) = pair();
        let Ok(pidfd) = peer_pidfd(&a) else {
            // A pre-6.5 kernel has no SO_PEERPIDFD; the launch refuses there.
            return;
        };
        assert!(pidfd_live(&pidfd));
        let own = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        match (pidfd_identity(&pidfd), pidfd_identity(&own)) {
            (Ok(x), Ok(y)) => assert_eq!(x, y),
            // Pre-pidfs kernels: the launch refuses there.
            (Err(_), Err(_)) => {}
            other => panic!("{other:?}"),
        }
        assert!(is_unix_seqpacket(&a));
    }
}
