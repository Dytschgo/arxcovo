//! Single-use Linux channel for an authenticated bootstrap handshake.
#![forbid(unsafe_code)]

use super::{
    invalid,
    manifest::{Layout, MAX_RIGHTS},
    wire::{Binding, FRAME_SIZE, Record, Role, ready_policy},
};
use crate::vm::linux_cgroup_spawn::native::Child;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl},
    io::Errno,
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrAny, SocketAddrUnix,
        SocketFlags, SocketType, UCred, getpeername, getsockname, recvmsg, sendmsg, socketpair,
        sockopt,
    },
    process::{Gid, Pid, PidfdFlags, Uid, getppid, pidfd_open},
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    task::Poll,
    time::Instant,
};

const CONTROL_SIZE: usize = rustix::cmsg_space!(ScmCredentials(1), ScmRights(MAX_RIGHTS));

pub(in crate::vm) struct Wait<'a> {
    until: Instant,
    cancelled: &'a dyn Fn() -> bool,
    immediate: bool,
    #[cfg(test)]
    after_poll: Option<&'a dyn Fn()>,
}

impl<'a> Wait<'a> {
    pub(in crate::vm) fn new(until: Instant, cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            until,
            cancelled,
            immediate: false,
            #[cfg(test)]
            after_poll: None,
        }
    }

    /// Refuse backpressure instead of holding up the supervisor tick.
    pub(in crate::vm) fn immediate(mut self) -> Self {
        self.immediate = true;
        self
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if (self.cancelled)() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "bootstrap cancelled",
            ));
        }
        if Instant::now() >= self.until {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "bootstrap deadline",
            ));
        }
        Ok(())
    }

    fn retry(&self, fd: BorrowedFd<'_>, events: PollFlags) -> io::Result<()> {
        self.check()?;
        if self.immediate {
            return Err(Errno::AGAIN.into());
        }
        // Bound cancellation latency even when a silent peer leaves the
        // socket idle. All retries share the caller's absolute cutoff.
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: self
                .until
                .saturating_duration_since(Instant::now())
                .as_nanos()
                .min(10_000_000)
                .try_into()
                .map_err(io::Error::other)?,
        };
        let mut fds = [PollFd::from_borrowed_fd(fd, events)];
        let result = poll(&mut fds, Some(&timeout));
        #[cfg(test)]
        if result.is_ok()
            && let Some(after_poll) = self.after_poll
        {
            after_poll();
        }
        match result {
            Ok(_) | Err(Errno::INTR) => self.check(),
            Err(error) => Err(error.into()),
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::vm) struct OwnerIds {
    pub(in crate::vm) uid: Uid,
    pub(in crate::vm) gid: Gid,
}

impl OwnerIds {
    fn credentials(self, pid: Pid) -> UCred {
        UCred {
            pid,
            uid: self.uid,
            gid: self.gid,
        }
    }
}

struct Peer<Fd> {
    credentials: UCred,
    pidfd: Fd,
    direct_parent: bool,
}

impl<Fd: AsFd> Peer<Fd> {
    fn check(&self, wait: &Wait<'_>) -> io::Result<()> {
        loop {
            wait.check()?;
            if self.direct_parent && getppid() != Some(self.credentials.pid) {
                return Err(invalid("bootstrap parent changed"));
            }
            let mut watched = [PollFd::new(&self.pidfd, PollFlags::IN)];
            match poll(&mut watched, Some(&Timespec::default())) {
                Ok(0) => return Ok(()),
                Ok(_) => return Err(invalid("bootstrap peer is no longer live")),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::vm) struct Session {
    layout: Layout,
    binding: Binding,
}

impl Session {
    pub(in crate::vm) fn new(layout: Layout, binding: Binding) -> io::Result<Self> {
        binding.validate()?;
        if binding.role != layout.role() {
            return Err(invalid("bootstrap recipe role mismatch"));
        }
        Ok(Self { layout, binding })
    }
}

pub(in crate::vm) struct BootstrapChannel(OwnedFd);

impl BootstrapChannel {
    /// Returns the actor, the child fd for remap, and its kernel socket
    /// cookie for the same child's protected enrollment.
    pub(in crate::vm) fn pair() -> io::Result<(Self, OwnedFd, u64)> {
        let (actor, child) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        if !is_unnamed_pair(child.as_fd(), SocketType::SEQPACKET)? {
            return Err(invalid("bootstrap pair must start unnamed"));
        }
        let child_cookie = sockopt::socket_cookie(&child)?;
        sockopt::set_socket_passcred(&actor, true)?;
        sockopt::set_socket_passcred(&child, true)?;
        Ok((Self(actor), child, child_cookie))
    }

    /// Accepts the original child object from clone; borrowing it keeps its
    /// pidfd live and its single consuming wait unavailable during handshake.
    pub(in crate::vm) fn send_setup<'a>(
        self,
        session: Session,
        child: &'a Child,
        owner: OwnerIds,
        rights: &[BorrowedFd<'_>],
        wait: &Wait<'_>,
    ) -> io::Result<AwaitReady<BorrowedFd<'a>>> {
        if child.attempt() != session.binding.attempt {
            return Err(invalid("bootstrap child attempt mismatch"));
        }
        self.send_to(
            session,
            Peer {
                credentials: owner.credentials(child.pid()),
                pidfd: child.pidfd(),
                direct_parent: false,
            },
            rights,
            wait,
        )
    }

    /// Retain an observation-only duplicate of the original pidfd across
    /// ticks. The actor keeps the original Child and its sole consuming wait.
    pub(in crate::vm) fn send_setup_owned(
        self,
        session: Session,
        child: &Child,
        owner: OwnerIds,
        rights: &[BorrowedFd<'_>],
        wait: &Wait<'_>,
    ) -> io::Result<AwaitReady<OwnedFd>> {
        if child.attempt() != session.binding.attempt {
            return Err(invalid("bootstrap child attempt mismatch"));
        }
        self.send_to(
            session,
            Peer {
                credentials: owner.credentials(child.pid()),
                pidfd: child.pidfd().try_clone_to_owned()?,
                direct_parent: false,
            },
            rights,
            wait,
        )
    }

    fn send_to<P: AsFd>(
        self,
        session: Session,
        peer: Peer<P>,
        rights: &[BorrowedFd<'_>],
        wait: &Wait<'_>,
    ) -> io::Result<AwaitReady<P>> {
        if rights.len() != session.layout.count() {
            return Err(invalid("bootstrap setup descriptor count"));
        }
        let link = Link {
            fd: self.0,
            peer,
            session,
        };
        link.send(Record::Setup, rights, wait, || Ok(()))?;
        Ok(AwaitReady(link))
    }
}

pub(in crate::vm) struct AwaitReady<P>(Link<OwnedFd, P>);

impl<P: AsFd> AwaitReady<P> {
    pub(in crate::vm) fn receive_ready(self, wait: &Wait<'_>) -> io::Result<SendGo<P>> {
        let link = self.0;
        link.receive(
            Record::Ready(ready_policy(link.session.binding.role)),
            0,
            wait,
        )?;
        link.check_queue(false, wait)?;
        Ok(SendGo(link))
    }
}

pub(in crate::vm) enum ReadyPoll<P> {
    Pending(AwaitReady<P>),
    Ready(SendGo<P>),
}

impl<P: AsFd> AwaitReady<P> {
    pub(in crate::vm) fn poll_ready(self, wait: &Wait<'_>) -> io::Result<ReadyPoll<P>> {
        let link = self.0;
        match link.try_ready(wait)? {
            Poll::Pending => Ok(ReadyPoll::Pending(Self(link))),
            Poll::Ready(()) => Ok(ReadyPoll::Ready(SendGo(link))),
        }
    }
}

pub(in crate::vm) struct SendGo<P>(Link<OwnedFd, P>);

impl<P: AsFd> SendGo<P> {
    /// The actor supplies its journaled permit and rechecks it at each
    /// possible send. This endpoint is consumed even if delivery is uncertain.
    pub(in crate::vm) fn send_go(
        self,
        wait: &Wait<'_>,
        mut permit: impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        self.0.send(Record::Go, &[], wait, || {
            self.0.check_queue(false, wait)?;
            permit()
        })
    }
}

/// Pre-transfer refusal vs possible delivery for one guest Go record.
pub(in crate::vm) enum GuardedSend {
    Refused(io::Error),
    Delivered,
    Uncertain(io::Error),
}

impl<P: AsFd> SendGo<P> {
    /// Guest-only. `acquire` runs after the last queue, peer and wait checks,
    /// immediately before each possible nonblocking `sendmsg`; its guard is
    /// dropped after that syscall returns and before any wait.
    pub(in crate::vm) fn send_go_guarded<G>(
        self,
        wait: &Wait<'_>,
        acquire: impl FnMut() -> io::Result<G>,
    ) -> GuardedSend {
        if self.0.session.binding.role != Role::Guest {
            return GuardedSend::Refused(invalid("guarded go is guest-only"));
        }
        self.0.send_guarded(wait, acquire)
    }
}

pub(super) struct ChildChannel<'a>(Link<BorrowedFd<'a>, OwnedFd>);

impl<'a> ChildChannel<'a> {
    pub(super) fn inherit(
        fd: BorrowedFd<'a>,
        child_cookie: u64,
        session: Session,
        parent: Pid,
        owner: OwnerIds,
        wait: &Wait<'_>,
    ) -> io::Result<Self> {
        wait.check()?;
        if getppid() != Some(parent) {
            return Err(invalid("bootstrap parent mismatch"));
        }
        let peer = Peer {
            credentials: owner.credentials(parent),
            pidfd: pidfd_open(parent, PidfdFlags::empty())?,
            direct_parent: true,
        };
        peer.check(wait)?;
        verify_endpoint(fd, child_cookie)?;
        Ok(Self(Link { fd, peer, session }))
    }

    pub(super) fn receive_setup(
        self,
        wait: &Wait<'_>,
    ) -> io::Result<(SendReady<'a>, Vec<OwnedFd>)> {
        let link = self.0;
        let rights = link.receive(Record::Setup, link.session.layout.count(), wait)?;
        link.check_queue(false, wait)?;
        Ok((SendReady(link), rights))
    }
}

pub(super) struct SendReady<'a>(Link<BorrowedFd<'a>, OwnedFd>);

impl<'a> SendReady<'a> {
    pub(super) fn send_ready(self, policy: [u8; 32], wait: &Wait<'_>) -> io::Result<AwaitGo<'a>> {
        let link = self.0;
        link.send(Record::Ready(policy), &[], wait, || {
            link.check_queue(false, wait)
        })?;
        Ok(AwaitGo(link))
    }
}

pub(super) struct AwaitGo<'a>(Link<BorrowedFd<'a>, OwnedFd>);

impl AwaitGo<'_> {
    pub(super) fn receive_go(self, wait: &Wait<'_>) -> io::Result<()> {
        self.0.receive(Record::Go, 0, wait)?;
        self.0.check_queue(true, wait)
    }
}

fn is_unnamed_address(addr: &SocketAddrAny) -> bool {
    // Linux returns only sa_family_t for an unnamed AF_UNIX address. Rustix
    // 1.1.6's typed conversion can turn that into an empty abstract address.
    addr.address_family() == AddressFamily::UNIX
        && addr.addr_len() as usize == size_of::<libc::sa_family_t>()
}

pub(super) fn is_unnamed_pair(fd: BorrowedFd<'_>, kind: SocketType) -> rustix::io::Result<bool> {
    Ok(sockopt::socket_type(fd)? == kind
        && is_unnamed_address(&getsockname(fd)?)
        && getpeername(fd)?.as_ref().is_some_and(is_unnamed_address))
}

fn matches_autobind_name(addr: SocketAddrAny) -> bool {
    const NAME_LEN: usize = 5;
    // Linux can return a full-width pathname with an extra NUL beyond sun_path.
    // Reject that length before rustix 1.1.6 tries to decode the pathname.
    if addr.address_family() != AddressFamily::UNIX
        || addr.addr_len() as usize != size_of::<libc::sa_family_t>() + 1 + NAME_LEN
    {
        return false;
    }
    SocketAddrUnix::try_from(addr).is_ok_and(|addr| {
        addr.abstract_name().is_some_and(|name| {
            name.len() == NAME_LEN
                && name
                    .iter()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
    })
}

fn verify_endpoint(fd: BorrowedFd<'_>, child_cookie: u64) -> io::Result<()> {
    let flags = fcntl_getfl(fd)?;
    if flags & OFlags::ACCMODE != OFlags::RDWR
        || !flags.contains(OFlags::NONBLOCK)
        || sockopt::socket_type(fd)? != SocketType::SEQPACKET
        || !sockopt::socket_passcred(fd)?
        || sockopt::socket_cookie(fd)? != child_cookie
        || !is_unnamed_address(&getsockname(fd)?)
        || !getpeername(fd)?.is_some_and(|addr| {
            // The cookie identifies the child end of the fresh, connected
            // socketpair. Setup can autobind its actor peer before inheritance.
            is_unnamed_address(&addr) || matches_autobind_name(addr)
        })
    {
        return Err(invalid("unexpected bootstrap control socket"));
    }
    Ok(())
}

struct Link<Local, Remote> {
    fd: Local,
    peer: Peer<Remote>,
    session: Session,
}

impl<Local: AsFd, Remote: AsFd> Link<Local, Remote> {
    fn send(
        &self,
        record: Record,
        rights: &[BorrowedFd<'_>],
        wait: &Wait<'_>,
        mut permit: impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        let frame = record.encode(self.session.binding)?;
        let mut control = [MaybeUninit::uninit(); CONTROL_SIZE];
        let mut ancillary = SendAncillaryBuffer::new(&mut control);
        if !rights.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(rights)) {
            return Err(invalid("bootstrap descriptor control does not fit"));
        }
        loop {
            wait.check()?;
            permit()?;
            self.peer.check(wait)?;
            wait.check()?;
            // SO_PASSCRED on the receiver supplies the kernel credentials
            // independently of the creation-time peer of this socketpair.
            match sendmsg(
                &self.fd,
                &[IoSlice::new(&frame)],
                &mut ancillary,
                SendFlags::NOSIGNAL,
            ) {
                Ok(FRAME_SIZE) => return Ok(()),
                Ok(_) => return Err(invalid("partial bootstrap record")),
                Err(Errno::INTR) if !wait.immediate => {}
                Err(Errno::AGAIN) => wait.retry(self.fd.as_fd(), PollFlags::OUT)?,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Like `send` for a rights-free Go record, but every failure before the
    /// syscall is a refusal and every unexpected syscall result is uncertain.
    fn send_guarded<G>(
        &self,
        wait: &Wait<'_>,
        mut acquire: impl FnMut() -> io::Result<G>,
    ) -> GuardedSend {
        let frame = match Record::Go.encode(self.session.binding) {
            Ok(frame) => frame,
            Err(error) => return GuardedSend::Refused(error),
        };
        let mut control = [MaybeUninit::uninit(); CONTROL_SIZE];
        let mut ancillary = SendAncillaryBuffer::new(&mut control);
        loop {
            let guard = wait
                .check()
                .and_then(|()| self.check_queue(false, wait))
                .and_then(|()| self.peer.check(wait))
                .and_then(|()| wait.check())
                .and_then(|()| acquire());
            let guard = match guard {
                Ok(guard) => guard,
                Err(error) => return GuardedSend::Refused(error),
            };
            let iov = [IoSlice::new(&frame)];
            let sent = sendmsg(&self.fd, &iov, &mut ancillary, SendFlags::NOSIGNAL);
            drop(guard);
            match sent {
                Ok(FRAME_SIZE) => return GuardedSend::Delivered,
                Ok(_) => return GuardedSend::Uncertain(invalid("partial bootstrap record")),
                // SOCK_SEQPACKET queues nothing on EAGAIN.
                Err(Errno::AGAIN) => {
                    if let Err(error) = wait.retry(self.fd.as_fd(), PollFlags::OUT) {
                        return GuardedSend::Refused(error);
                    }
                }
                Err(Errno::INTR) if !wait.immediate => {}
                Err(Errno::INTR) => return GuardedSend::Refused(Errno::INTR.into()),
                Err(error) => return GuardedSend::Uncertain(error.into()),
            }
        }
    }

    fn try_ready(&self, wait: &Wait<'_>) -> io::Result<Poll<()>> {
        self.peer.check(wait)?;
        match packet(self.fd.as_fd()) {
            Ok(packet) => {
                self.peer.check(wait)?;
                packet.validate(
                    Record::Ready(ready_policy(self.session.binding.role)),
                    self.session.binding,
                    self.peer.credentials,
                    0,
                )?;
                self.check_queue(false, wait)?;
                Ok(Poll::Ready(()))
            }
            Err(Errno::AGAIN | Errno::INTR) => Ok(Poll::Pending),
            Err(error) => Err(error.into()),
        }
    }

    fn receive(&self, record: Record, count: usize, wait: &Wait<'_>) -> io::Result<Vec<OwnedFd>> {
        loop {
            self.peer.check(wait)?;
            match packet(self.fd.as_fd()) {
                Ok(packet) => {
                    self.peer.check(wait)?;
                    return packet.validate(
                        record,
                        self.session.binding,
                        self.peer.credentials,
                        count,
                    );
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => wait.retry(self.fd.as_fd(), PollFlags::IN)?,
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn check_queue(&self, allow_eof: bool, wait: &Wait<'_>) -> io::Result<()> {
        loop {
            self.peer.check(wait)?;
            match packet(self.fd.as_fd()) {
                Ok(packet) if allow_eof && packet.eof() => return self.peer.check(wait),
                Ok(_) => return Err(invalid("unexpected queued bootstrap record")),
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return self.peer.check(wait),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

struct Packet {
    frame: [u8; FRAME_SIZE],
    bytes: usize,
    truncated: bool,
    credentials: Option<UCred>,
    rights: Vec<OwnedFd>,
    rights_vectors: usize,
    unexpected: bool,
}

impl Packet {
    fn eof(&self) -> bool {
        self.bytes == 0
            && !self.truncated
            && self.credentials.is_none()
            && self.rights_vectors == 0
            && !self.unexpected
    }

    fn validate(
        self,
        record: Record,
        binding: Binding,
        peer: UCred,
        count: usize,
    ) -> io::Result<Vec<OwnedFd>> {
        if self.eof() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if self.truncated
            || self.unexpected
            || self.credentials != Some(peer)
            || self.rights_vectors != usize::from(count != 0)
            || self.rights.len() != count
        {
            return Err(invalid("invalid bootstrap ancillary data or sender"));
        }
        let frame = self
            .frame
            .get(..self.bytes)
            .ok_or_else(|| invalid("invalid bootstrap length"))?;
        record.verify(frame, binding)?;
        Ok(self.rights)
    }
}

fn packet(fd: BorrowedFd<'_>) -> rustix::io::Result<Packet> {
    let mut frame = [0; FRAME_SIZE];
    let mut storage = [MaybeUninit::uninit(); CONTROL_SIZE];
    let mut ancillary = RecvAncillaryBuffer::new(&mut storage);
    let message = recvmsg(
        fd,
        &mut [IoSliceMut::new(&mut frame)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut packet = Packet {
        frame,
        bytes: message.bytes,
        truncated: message
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
        credentials: None,
        rights: Vec::new(),
        rights_vectors: 0,
        unexpected: false,
    };
    // Drain on every successful recvmsg, even if the kernel truncated the
    // packet. Rustix yields owned FDs and skips unknown cmsg types. No optional
    // ancillary-producing socket options are enabled on the private pair.
    for control in ancillary.drain() {
        match control {
            RecvAncillaryMessage::ScmCredentials(credentials) => {
                packet.unexpected |= packet.credentials.replace(credentials).is_some();
            }
            RecvAncillaryMessage::ScmRights(rights) => {
                packet.rights_vectors += 1;
                packet.rights.extend(rights);
            }
            _ => packet.unexpected = true,
        }
    }
    Ok(packet)
}

#[cfg(test)]
pub(in crate::vm) mod guarded_tests;
#[cfg(test)]
mod tests;
