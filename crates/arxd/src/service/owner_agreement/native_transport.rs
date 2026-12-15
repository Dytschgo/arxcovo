//! ADR 0101 proof transport. Endpoint ancestry and the manager, namespace,
//! image and account-view evidence belong to the separately enrolled proof.
#![forbid(unsafe_code)]

use super::super::transport_uapi as uapi;

use super::{
    Clock, Connected, Credentials, Digest, FileId, Kernel, Message, Missing, Ns, Observation,
    ReadKind, Role, Socket, Task,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{fstat, fstatfs},
    io::{Errno, FdFlags, fcntl_getfd},
    net::{
        self, AddressFamily, SendFlags, Shutdown, SocketAddrUnix, SocketFlags, SocketType, sockopt,
    },
    process::{getegid, geteuid, getpid},
    rand::{GetRandomFlags, getrandom},
    time::{ClockId, clock_gettime},
};
use std::{
    cell::Cell,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::Arc,
    time::Duration,
};

const ENDPOINT: &std::ffi::CStr = c"/run/arxcovo-account-proof/exchange.sock";
const FLAGS: SocketFlags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);

pub(in super::super) struct Monotonic;

impl Clock for Monotonic {
    fn now(&mut self) -> Observation<Ns> {
        let now = clock_gettime(ClockId::Monotonic);
        let seconds = u64::try_from(now.tv_sec).map_err(|_| Missing)?;
        let nanos = u64::try_from(now.tv_nsec).map_err(|_| Missing)?;
        seconds
            .checked_mul(1_000_000_000)
            .and_then(|base| base.checked_add(nanos))
            .ok_or(Missing)
    }
}

impl From<Errno> for Missing {
    fn from(error: Errno) -> Self {
        #[cfg(test)]
        super::guest_manager::trace::errno(error.raw_os_error());
        #[cfg(not(test))]
        let _ = error;
        Self
    }
}

fn remaining(until: Ns) -> Observation<Timespec> {
    let nanos = until.checked_sub(Monotonic.now()?).filter(|n| *n > 0);
    Timespec::try_from(Duration::from_nanos(nanos.ok_or(Missing)?)).map_err(|_| Missing)
}

fn before(until: Ns) -> Observation<()> {
    remaining(until).map(|_| ())
}

fn retry<T>(until: Ns, mut operation: impl FnMut() -> rustix::io::Result<T>) -> Observation<T> {
    loop {
        before(until)?;
        match operation() {
            Err(Errno::INTR) => {}
            result => {
                let result = result?;
                before(until)?;
                return Ok(result);
            }
        }
    }
}

/// Poll with an absolute cutoff. Original peer exit also wakes a wait, even
/// if a different process retains a duplicate of the connected socket.
pub(super) fn ready(
    fd: &OwnedFd,
    events: PollFlags,
    original: Option<&Pidfd>,
    allow_hup: bool,
    until: Ns,
) -> Observation<()> {
    ready_or_refuse(fd, events, original, allow_hup, until)?.ok_or(Missing)
}

/// Only a caller that has not yet written its request can use `None`
/// (deadline or peer exit) to keep an otherwise intact stream.
pub(super) fn ready_or_refuse(
    fd: &OwnedFd,
    events: PollFlags,
    original: Option<&Pidfd>,
    allow_hup: bool,
    until: Ns,
) -> Observation<Option<()>> {
    let mut pollfds = [PollFd::new(fd, events), PollFd::new(fd, PollFlags::empty())];
    let count = if let Some(original) = original {
        pollfds[1] = PollFd::new(original, PollFlags::IN);
        2
    } else {
        1
    };
    loop {
        // Even at expiry take a zero-time sample. A broken stream wins
        // over a simultaneous peer exit or deadline.
        let nanos = until.saturating_sub(Monotonic.now()?);
        let timeout = Timespec::try_from(Duration::from_nanos(nanos)).map_err(|_| Missing)?;
        match poll(&mut pollfds[..count], Some(&timeout)) {
            Err(Errno::INTR) if nanos > 0 => continue,
            Ok(0) => return Ok(None),
            result => result?,
        };
        return readiness(
            pollfds[0].revents(),
            pollfds[1].revents(),
            events,
            allow_hup,
            until,
        );
    }
}

fn readiness(
    seen: PollFlags,
    peer: PollFlags,
    events: PollFlags,
    allow_hup: bool,
    until: Ns,
) -> Observation<Option<()>> {
    if (seen.contains(PollFlags::HUP) && !allow_hup)
        || seen.intersects(PollFlags::ERR | PollFlags::NVAL)
    {
        return Err(Missing);
    }
    if peer.contains(PollFlags::IN) || Monotonic.now()? >= until {
        return Ok(None);
    }
    if !peer.is_empty() || !seen.intersects(events) {
        return Err(Missing);
    }
    Ok(Some(()))
}

#[derive(Clone)]
pub(in super::super) struct Pidfd(Arc<OwnedFd>);

impl AsFd for Pidfd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Pidfd {
    pub(super) fn from_peer(fd: &OwnedFd, until: Ns) -> Observation<Self> {
        Ok(Self(Arc::new(retry(until, || uapi::peer_pidfd(fd))?)))
    }

    /// A close-on-exec duplicate of an original pidfd the caller already holds (C3's
    /// `GetUnitByPIDFD` handles). It never opens a PID.
    pub(super) fn duplicate(pidfd: BorrowedFd<'_>) -> Observation<Self> {
        Ok(Self(Arc::new(
            pidfd.try_clone_to_owned().map_err(|_| Missing)?,
        )))
    }

    pub(super) fn live(&self, until: Ns) -> Observation<Task> {
        self.check(until)?;
        let pidfs = self.id(until)?;
        // PIDFD_GET_INFO reads the task attached to this fd. It reports IDs in
        // the caller's namespaces. Qualification must establish shared namespaces.
        let info = retry(until, || uapi::task_info(self.as_fd()))?;
        self.check(until)?;
        Ok(Task {
            pidfs,
            pid: info.pid,
            tgid: info.tgid,
            uids: [info.ruid, info.euid, info.suid, info.fsuid],
            gids: [info.rgid, info.egid, info.sgid, info.fsgid],
            exited: false,
        })
    }

    fn check(&self, until: Ns) -> Observation<()> {
        let mut fds = [PollFd::new(self, PollFlags::IN)];
        if retry(until, || poll(&mut fds, Some(&Timespec::default())))? != 0 {
            return Err(Missing);
        }
        Ok(())
    }

    fn id(&self, until: Ns) -> Observation<FileId> {
        let stat = retry(until, || fstat(self))?;
        if !uapi::is_pidfs(retry(until, || fstatfs(self))?.f_type)
            || !retry(until, || fcntl_getfd(self))?.contains(FdFlags::CLOEXEC)
        {
            return Err(Missing);
        }
        let id = FileId {
            dev: stat.st_dev,
            ino: stat.st_ino,
        };
        id.valid().then_some(id).ok_or(Missing)
    }
}

pub(in super::super) struct Connection {
    fd: OwnedFd,
    original: Pidfd,
    // Once both writes are shut down, Linux reports POLLHUP whether or
    // not the peer still holds its socket. Continue checking its pidfd.
    write_shutdown: Cell<bool>,
}

impl Connection {
    fn flags(&self, until: Ns) -> Observation<PollFlags> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::RDHUP)];
        retry(until, || poll(&mut fds, Some(&Timespec::default())))?;
        let seen = fds[0].revents();
        if seen.intersects(PollFlags::ERR | PollFlags::NVAL)
            || (seen.contains(PollFlags::HUP) && !self.write_shutdown.get())
        {
            return Err(Missing);
        }
        self.original.check(until)?;
        Ok(seen)
    }
}

enum Endpoint {
    Candidate(SocketAddrUnix),
    Service(OwnedFd),
}

pub(in super::super) struct NativeKernel(Endpoint);

impl NativeKernel {
    pub(in super::super) fn candidate() -> Observation<Self> {
        Ok(Self::candidate_at(SocketAddrUnix::new(ENDPOINT)?))
    }

    /// The proof harness owns the fixed endpoint's protected parent, access
    /// and lifetime. Bind fails if the leaf already exists.
    pub(in super::super) fn service() -> Observation<Self> {
        Self::listen_at(&SocketAddrUnix::new(ENDPOINT)?).map_err(Into::into)
    }

    /// The static `arxd` client of the enrolled production lookup service.
    pub(in super::super) fn production_candidate() -> Observation<Self> {
        Ok(Self::candidate_at(SocketAddrUnix::new(
            super::production::ENDPOINT,
        )?))
    }

    /// `arx-lookup.service` owns the protected parent directory. Bind fails
    /// if the directory is missing or the leaf already exists.
    pub(in super::super) fn production_service() -> Observation<Self> {
        Self::listen_at(&SocketAddrUnix::new(super::production::ENDPOINT)?).map_err(Into::into)
    }

    fn candidate_at(address: SocketAddrUnix) -> Self {
        Self(Endpoint::Candidate(address))
    }

    /// A service listener at a test-chosen (abstract) address.
    #[cfg(test)]
    pub(in super::super) fn service_at(address: &SocketAddrUnix) -> Observation<Self> {
        Self::listen_at(address).map_err(Into::into)
    }

    /// Service only, without waiting: a connection is queued to accept.
    #[cfg(test)]
    pub(in super::super) fn pending(&self) -> bool {
        let Endpoint::Service(listener) = &self.0 else {
            return false;
        };
        let mut fds = [PollFd::new(listener, PollFlags::IN)];
        matches!(poll(&mut fds, Some(&Timespec::default())), Ok(1))
            && fds[0].revents().contains(PollFlags::IN)
    }

    /// Service only. Wait, without a deadline, until a connection is pending,
    /// so each accepted connection starts a full service window.
    pub(in super::super) fn await_connection(&self) -> Observation<()> {
        let Endpoint::Service(listener) = &self.0 else {
            return Err(Missing);
        };
        let mut fds = [PollFd::new(listener, PollFlags::IN)];
        loop {
            match poll(&mut fds, None) {
                Err(Errno::INTR) | Ok(0) => {}
                result => {
                    result?;
                    let seen = fds[0].revents();
                    if seen.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
                        || !seen.contains(PollFlags::IN)
                    {
                        return Err(Missing);
                    }
                    return Ok(());
                }
            }
        }
    }

    /// Service only. The listener still accepts, with no pending error and
    /// credential delivery still enabled. A failure here ends the service.
    pub(in super::super) fn listening(&self) -> bool {
        let Endpoint::Service(listener) = &self.0 else {
            return false;
        };
        let mut fds = [PollFd::new(listener, PollFlags::empty())];
        let polled = loop {
            match poll(&mut fds, Some(&Timespec::default())) {
                Err(Errno::INTR) => {}
                result => break result,
            }
        };
        polled.is_ok()
            && !fds[0]
                .revents()
                .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
            && matches!(sockopt::socket_acceptconn(listener), Ok(true))
            && matches!(sockopt::socket_error(listener), Ok(Ok(())))
            && matches!(sockopt::socket_passcred(listener), Ok(true))
            && matches!(uapi::passpidfd(listener), Ok(true))
    }

    fn listen_at(address: &SocketAddrUnix) -> rustix::io::Result<Self> {
        let listener = net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None)?;
        credential_delivery(&listener)?;
        net::bind(&listener, address)?;
        net::listen(&listener, 8)?;
        Ok(Self(Endpoint::Service(listener)))
    }
}

fn credential_delivery(fd: &OwnedFd) -> rustix::io::Result<()> {
    sockopt::set_socket_passcred(fd, true)?;
    uapi::enable_passpidfd(fd)
}

fn local_credentials() -> Credentials {
    Credentials {
        pid: getpid().as_raw_nonzero().get().cast_unsigned(),
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

impl Kernel for NativeKernel {
    type Socket = Connection;
    type Pidfd = Pidfd;

    fn open(&mut self, role: Role, until: Ns) -> Observation<Connected<Connection, Pidfd>> {
        let fd = match (&self.0, role) {
            (Endpoint::Candidate(address), Role::Candidate) => {
                let fd = retry(until, || {
                    net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None)
                })?;
                retry(until, || credential_delivery(&fd))?;
                // AF_UNIX nonblocking connect reports EAGAIN for a saturated
                // listener. Refuse that connection rather than retrying later.
                retry(until, || net::connect(&fd, address))?;
                fd
            }
            (Endpoint::Service(listener), Role::Service) => loop {
                ready(listener, PollFlags::IN, None, false, until)?;
                if let Some(fd) = retry(until, || match net::accept_with(listener, FLAGS) {
                    Err(Errno::AGAIN) => Ok(None),
                    result => result.map(Some),
                })? {
                    retry(until, || credential_delivery(&fd))?;
                    break fd;
                }
            },
            _ => return Err(Missing),
        };
        let original = Pidfd::from_peer(&fd, until)?;
        let socket = Connection {
            fd,
            original: Pidfd(Arc::clone(&original.0)),
            write_shutdown: Cell::new(false),
        };
        let observed = self.socket(&socket, until)?;
        if !observed.passcred
            || !observed.passpidfd
            || !self
                .live(&original, until)?
                .matches(observed.peer, observed.peer_pidfs)
        {
            return Err(Missing);
        }
        Ok(Connected { socket, original })
    }

    fn socket(&mut self, s: &Connection, until: Ns) -> Observation<Socket> {
        s.flags(until)?;
        let current = Pidfd::from_peer(&s.fd, until)?;
        let peer_pidfs = s.original.id(until)?;
        if current.id(until)? != peer_pidfs {
            return Err(Missing);
        }
        let observed = Socket {
            cookie: retry(until, || sockopt::socket_cookie(&s.fd))?,
            local: local_credentials(),
            peer: retry(until, || uapi::peer_credentials(&s.fd))?,
            peer_pidfs,
            passcred: retry(until, || sockopt::socket_passcred(&s.fd))?,
            passpidfd: retry(until, || uapi::passpidfd(&s.fd))?,
        };
        s.flags(until)?;
        Ok(observed)
    }

    fn live(&mut self, h: &Pidfd, until: Ns) -> Observation<Task> {
        h.live(until)
    }

    fn send_record(&mut self, s: &Connection, bytes: &[u8], until: Ns) -> Observation<usize> {
        loop {
            ready(&s.fd, PollFlags::OUT, Some(&s.original), false, until)?;
            if let Some(sent) = retry(until, || {
                match net::send(&s.fd, bytes, SendFlags::NOSIGNAL) {
                    Err(Errno::AGAIN) => Ok(None),
                    result => result.map(Some),
                }
            })? {
                return Ok(sent);
            }
        }
    }

    fn shutdown_write(&mut self, s: &Connection, until: Ns) -> Observation<()> {
        retry(until, || net::shutdown(&s.fd, Shutdown::Write))?;
        s.write_shutdown.set(true);
        s.flags(until)?;
        Ok(())
    }

    fn recv(&mut self, s: &Connection, out: &mut [u8], until: Ns) -> Observation<Message<Pidfd>> {
        let snapshot = self.socket(s, until)?;
        if out.is_empty() || !snapshot.passcred || !snapshot.passpidfd {
            return Err(Missing);
        }
        let message = loop {
            ready(
                &s.fd,
                PollFlags::IN,
                Some(&s.original),
                s.write_shutdown.get(),
                until,
            )?;
            if let Some(received) = retry(until, || match uapi::receive(&s.fd, out) {
                Err(Errno::AGAIN) => Ok(None),
                result => result.map(Some),
            })? {
                break received;
            }
        };
        let seen = s.flags(until)?;
        // A zero-length skb carries credentials (or reports control
        // truncation). A drained receive queue after peer shutdown does not.
        let kind = if message.bytes > 0 || message.controls > 0 {
            ReadKind::Packet
        } else if !message.truncated
            && !message.control_truncated
            && !message.unexpected
            && seen.contains(PollFlags::RDHUP)
        {
            ReadKind::VerifiedEnd
        } else {
            ReadKind::Ambiguous
        };
        Ok(Message {
            kind,
            bytes: message.bytes,
            truncated: message.truncated,
            control_truncated: message.control_truncated,
            controls: message.controls,
            unexpected: message.unexpected,
            credentials: message.credentials,
            sender: message.sender.map(|fd| Pidfd(Arc::new(fd))),
        })
    }

    fn challenge(&mut self, until: Ns) -> Observation<Digest> {
        let mut bytes = [0u8; 32];
        if retry(until, || {
            getrandom(&mut bytes[..], GetRandomFlags::NONBLOCK)
        })? != bytes.len()
        {
            return Err(Missing);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
#[path = "native_transport_tests.rs"]
mod tests;
