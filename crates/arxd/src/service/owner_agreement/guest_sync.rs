//! Paired proof guest only. The observer owns the protected directory for one
//! boot. Systemd and the host bound startup, gaps and the final hold.
#![forbid(unsafe_code)]

use super::super::super::transport_uapi as uapi;
use super::*;
use native_transport::{Monotonic, Pidfd, ready};
use roles::{Boot, provider::Scope};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{CWD, RenameFlags, renameat_with},
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags,
        SocketType,
    },
    process::{geteuid, getuid},
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    sync::{OnceLock, mpsc},
    thread,
    time::Duration,
};

/// Wait for this name, never probe it with a connection. Published last.
pub const READY_PATH: &str = "/run/arxcovo-observer/candidate-monitor.sock";
const OBSERVER: &str = "arx-observer.service";
const FLAGS: SocketFlags = SocketFlags::NONBLOCK.union(SocketFlags::CLOEXEC);

fn monitor_path(role: Role) -> &'static str {
    match role {
        Role::Candidate => READY_PATH,
        Role::Service => "/run/arxcovo-observer/service-monitor.sock",
    }
}

fn finish_path(role: Role) -> &'static str {
    match role {
        Role::Candidate => "/run/arxcovo-observer/candidate-finish.sock",
        Role::Service => "/run/arxcovo-observer/service-finish.sock",
    }
}

fn require(ok: bool) -> Observation<()> {
    ok.then_some(()).ok_or(Missing)
}

fn protected() -> Observation<()> {
    require(getuid() == geteuid() && !getuid().is_root())?;
    for (path, uid) in [("/", 0), ("/run", 0), ("/run/arxcovo-observer", 981)] {
        let m = std::fs::symlink_metadata(path).map_err(|_| Missing)?;
        require(m.is_dir() && m.uid() == uid && m.mode() & 0o022 == 0)?;
    }
    Ok(())
}

fn leaf(path: &str) -> Observation<FileId> {
    let m = std::fs::symlink_metadata(path).map_err(|_| Missing)?;
    require(m.file_type().is_socket() && m.uid() == 981 && m.nlink() == 1)?;
    Ok(FileId {
        dev: m.dev(),
        ino: m.ino(),
    })
}

fn socket() -> Observation<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        FLAGS,
        None,
    )?)
}

fn listen(path: &str) -> Observation<OwnedFd> {
    // Never expose a name before listen, nor replace any pre-existing leaf.
    const STAGE: &str = "/run/arxcovo-observer/sync.new";
    let fd = socket()?;
    net::bind(&fd, &SocketAddrUnix::new(STAGE)?)?;
    net::listen(&fd, 1)?;
    let id = leaf(STAGE)?;
    renameat_with(CWD, STAGE, CWD, path, RenameFlags::NOREPLACE)?;
    require(leaf(path)? == id)?;
    Ok(fd)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    task: Task,
    invocation: Id,
}

struct Link {
    fd: OwnedFd,
    original: Pidfd,
    identity: Identity,
}

impl Link {
    fn authenticate(fd: OwnedFd, unit: &str, uid: Option<u32>, until: Ns) -> Observation<Self> {
        let original = Pidfd::from_peer(&fd, until)?;
        let task = original.live(until)?;
        let peer = uapi::peer_credentials(&fd)?;
        require(
            peer.valid() && uid.is_none_or(|u| u == peer.uid) && task.matches(peer, task.pidfs),
        )?;
        let invocation = guest_manager::identify(&original, unit, until)?;
        require(invocation != [0; 16] && original.live(until)? == task)?;
        Ok(Self {
            fd,
            original,
            identity: Identity { task, invocation },
        })
    }

    fn accept(listener: &OwnedFd, role: Role, until: Ns) -> Observation<Self> {
        ready(listener, PollFlags::IN, None, false, until)?;
        let fd = net::accept_with(listener, FLAGS)?;
        match role {
            Role::Candidate => Self::authenticate(fd, "arx-candidate.service", Some(980), until),
            Role::Service => Self::authenticate(fd, "arx-lookup.service", Some(982), until),
        }
    }

    fn connect(path: &str, until: Ns) -> Observation<Self> {
        // Each sealed subject runs a single boot. Refuse observer replacement
        // even between calls, including the gap before the final rendezvous.
        static FIRST: OnceLock<Identity> = OnceLock::new();
        require(Monotonic.now()? < until)?;
        protected()?;
        let id = leaf(path)?;
        let fd = socket()?;
        net::connect(&fd, &SocketAddrUnix::new(path)?)?;
        let link = Self::authenticate(fd, OBSERVER, Some(981), until)?;
        require(leaf(path)? == id && *FIRST.get_or_init(|| link.identity) == link.identity)?;
        Ok(link)
    }

    fn live(&self, until: Ns) -> Observation<()> {
        require(self.original.live(until)? == self.identity.task)
    }

    fn readable(&self, until: Ns) -> Observation<()> {
        ready(&self.fd, PollFlags::IN, Some(&self.original), false, until)?;
        self.live(until)
    }

    fn quiet(&self, until: Ns) -> Observation<()> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN | PollFlags::RDHUP)];
        require(poll(&mut fds, Some(&Timespec::default()))? == 0)?;
        self.live(until)
    }
}

// The named connection is only for authenticated setup. Transfer exactly one
// end of a new unnamed pair. The worker drops its copy of the monitor end
// before arming so monitor loss reaches the existing local loss detector.
fn transfer(fd: &OwnedFd, monitor: OwnedFd, until: Ns) -> Observation<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut controls = SendAncillaryBuffer::new(&mut space);
    let rights = [monitor.as_fd()];
    require(controls.push(SendAncillaryMessage::ScmRights(&rights)))?;
    let bytes = until.to_be_bytes();
    let n = net::sendmsg(
        fd,
        &[IoSlice::new(&bytes)],
        &mut controls,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )?;
    require(n == bytes.len())
}

fn take_pair(fd: &OwnedFd, limit: Ns) -> Observation<(OwnedFd, Ns)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut controls = RecvAncillaryBuffer::new(&mut space);
    let mut bytes = [0; 8];
    let msg = net::recvmsg(
        fd,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut controls,
        RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
    )?;
    require(
        msg.bytes == bytes.len()
            && !msg
                .flags
                .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC),
    )?;
    let mut pair = None;
    for control in controls.drain() {
        let RecvAncillaryMessage::ScmRights(rights) = control else {
            return Err(Missing);
        };
        for right in rights {
            require(pair.replace(right).is_none())?;
        }
    }
    let horizon = Ns::from_be_bytes(bytes);
    require(Monotonic.now()? < horizon && horizon <= limit)?;
    Ok((pair.ok_or(Missing)?, horizon))
}

pub fn enforce(role: Role, until: Ns) -> Observation<deadline::Deadline> {
    let link = Link::connect(monitor_path(role), until)?;
    let (worker, monitor) =
        net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None)?;
    transfer(&link.fd, monitor, until)?;
    let guard = deadline::Deadline::enforce(worker, role, until)?;
    link.live(until)?;
    Ok(guard)
}

struct Receipts {
    identity: Identity,
    deadlines: Vec<Ns>,
}

fn watch(listener: OwnedFd, role: Role, calls: usize, until: Ns) -> Observation<Receipts> {
    let mut first = None;
    let mut deadlines = Vec::with_capacity(calls);
    for _ in 0..calls {
        let link = Link::accept(&listener, role, until)?;
        require(*first.get_or_insert(link.identity) == link.identity)?;
        link.readable(until)?;
        let (monitor, horizon) = take_pair(&link.fd, until)?;
        // SO_PEERPIDFD on the transferred pair must name its creator, the
        // same main task authenticated on the named setup socket.
        require(Pidfd::from_peer(&monitor, horizon)?.live(horizon)? == link.identity.task)?;
        link.quiet(horizon)?;
        let bound = deadline::monitor(monitor, role, horizon)?;
        link.live(bound)?;
        deadlines.push(bound);
    }
    Ok(Receipts {
        identity: first.ok_or(Missing)?,
        deadlines,
    })
}

type Worker = mpsc::Receiver<Observation<Receipts>>;

fn spawn(listener: OwnedFd, role: Role, calls: usize, until: Ns) -> Observation<Worker> {
    let (tx, rx) = mpsc::sync_channel(1);
    let refusal = diagnostic::monitor_slot();
    thread::Builder::new()
        .spawn(move || {
            let result = watch(listener, role, calls, until);
            if result.is_err()
                && let Some(slot) = refusal
            {
                let _ = slot.set(Stage::Monitor);
            }
            let _ = tx.send(result);
        })
        .map_err(|_| Missing)?;
    Ok(rx)
}

fn collect(worker: Worker, until: Ns) -> Observation<Receipts> {
    let left = until.checked_sub(Monotonic.now()?).ok_or(Missing)?;
    let result = worker
        .recv_timeout(Duration::from_nanos(left))
        .map_err(|_| Missing)??;
    require(Monotonic.now()? < until)?;
    Ok(result)
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Phase {
    Done = 1,
    Prepare,
    Ack,
    Release,
}

fn frame(last: Scope, phase: Phase) -> Observation<Vec<u8>> {
    require(
        last.call.operation == Operation::Preflight
            && last.policy != [0; 32]
            && last.image != [0; 32],
    )?;
    let mut bytes = b"ARXFIN\x01".to_vec();
    bytes.push(phase as u8);
    bytes.push(match last.role {
        Role::Candidate => 1,
        Role::Service => 2,
    });
    bytes.extend(last.policy);
    bytes.extend(last.image);
    bytes.extend(codec::encode_request(last.call, Monotonic.now()?).map_err(|_| Missing)?);
    Ok(bytes)
}

fn expect(fd: &OwnedFd, expected: &[u8]) -> Observation<()> {
    let mut bytes = vec![0; expected.len()];
    let record = uapi::receive(fd, &mut bytes)?;
    require(
        record.bytes == bytes.len()
            && bytes == expected
            && !record.truncated
            && !record.control_truncated
            && !record.unexpected
            && record.controls == 0,
    )
}

struct Final {
    link: Link,
    scope: Scope,
}

impl Final {
    fn receive(&self, phase: Phase) -> Observation<()> {
        let until = self.scope.call.deadline_ns;
        self.link.readable(until)?;
        expect(&self.link.fd, &frame(self.scope, phase)?)?;
        self.link.quiet(until)
    }

    fn send(&self, phase: Phase) -> Observation<()> {
        let until = self.scope.call.deadline_ns;
        self.link.quiet(until)?;
        let bytes = frame(self.scope, phase)?;
        let n = net::send(
            &self.link.fd,
            &bytes,
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        )?;
        require(n == bytes.len())?;
        self.link.live(until)
    }

    fn accept(listener: &OwnedFd, identity: Identity, scope: Scope) -> Observation<Self> {
        let link = Link::accept(listener, scope.role, scope.call.deadline_ns)?;
        require(link.identity == identity)?;
        let connection = Self { link, scope };
        connection.receive(Phase::Done)?;
        Ok(connection)
    }

    fn confirm(&self) -> Observation<()> {
        self.send(Phase::Prepare)?;
        self.receive(Phase::Ack)
    }
}

fn release(candidate: &Final, service: &Final) -> Observation<()> {
    candidate.confirm()?;
    service.confirm()?;
    service.link.quiet(service.scope.call.deadline_ns)?;
    candidate.send(Phase::Release)
}

// Keep the service's retained state and the observer's final links alive
// through candidate_on's host ACK. Only the candidate reports a result.
// The outer VM stop or unit RuntimeMaxSec ends these disposable processes.
fn hold() -> ! {
    loop {
        thread::park();
    }
}

pub fn finish(last: Scope) -> Observation<()> {
    let link = Link::connect(finish_path(last.role), last.call.deadline_ns)?;
    let connection = Final { link, scope: last };
    connection.send(Phase::Done)?;
    connection.receive(Phase::Prepare)?;
    connection.send(Phase::Ack)?;
    match last.role {
        Role::Candidate => connection.receive(Phase::Release),
        Role::Service => hold(),
    }
}

fn matched(calls: usize, candidate: &[Ns], service: &[Ns], last: Scope) -> Observation<()> {
    require(
        last.role == Role::Service
            && last.call.operation == Operation::Preflight
            && candidate.len() == calls
            && candidate == service
            && candidate.last() == Some(&last.call.deadline_ns),
    )
}

pub struct Monitors {
    calls: usize,
    until: Ns,
    candidate: Worker,
    service: Worker,
    candidate_finish: OwnedFd,
    service_finish: OwnedFd,
}

impl Monitors {
    /// The observer horizon must cover both subjects' initial cutoffs.
    pub fn start(boot: Boot, until: Ns) -> Observation<Self> {
        protected()?;
        require(getuid().as_raw() == 981 && Monotonic.now()? < until)?;
        let calls = match boot {
            Boot::Control => 3,
            Boot::Changed => 2,
        };
        let candidate_finish = listen(finish_path(Role::Candidate))?;
        let service_finish = listen(finish_path(Role::Service))?;
        let service = spawn(
            listen(monitor_path(Role::Service))?,
            Role::Service,
            calls,
            until,
        )?;
        let candidate = spawn(listen(READY_PATH)?, Role::Candidate, calls, until)?;
        require(Monotonic.now()? < until)?;
        Ok(Self {
            calls,
            until,
            candidate,
            service,
            candidate_finish,
            service_finish,
        })
    }

    /// Call only after observe_boot, with its independently observed final
    /// service scope. No subject supplies the observer's expected call.
    pub fn complete(self, last: Scope) -> Observation<()> {
        let until = last.call.deadline_ns;
        require(until <= self.until && last.role == Role::Service)?;
        let candidate = Stage::Monitor.check(collect(self.candidate, until))?;
        let service = Stage::Monitor.check(collect(self.service, until))?;
        Stage::Monitor.check(matched(
            self.calls,
            &candidate.deadlines,
            &service.deadlines,
            last,
        ))?;
        let service = Final::accept(&self.service_finish, service.identity, last)?;
        let candidate = Final::accept(
            &self.candidate_finish,
            candidate.identity,
            Scope {
                role: Role::Candidate,
                ..last
            },
        )?;
        release(&candidate, &service)?;
        hold()
    }
}

#[cfg(test)]
#[path = "guest_sync_tests.rs"]
mod tests;
