//! One private, pre-enrolled SOCK_SEQPACKET pair per call. The proof harness
//! supplies the two ends independently of account traffic and starts the
//! external monitor under the boot watchdog. Neither endpoint names a task.
//! The worker must be a disposable, nonroot role process, never the test host.
#![forbid(unsafe_code)]

use super::{Clock, Missing, Ns, Observation, Role, Watch, native_transport::Monotonic};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{self, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, sockopt},
    process::{self, Signal, getegid, geteuid, getgid, getuid},
};
use std::{os::fd::OwnedFd, thread, time::Duration};

const SHORTEN: u8 = 3;
const FINISH: u8 = 4;

fn arm(role: Role) -> u8 {
    match role {
        Role::Candidate => 1,
        Role::Service => 2,
    }
}

fn validate(fd: &OwnedFd) -> Observation<()> {
    let unnamed = |addr: &net::SocketAddrAny| {
        addr.address_family() == AddressFamily::UNIX
            && addr.addr_len() as usize == size_of::<libc::sa_family_t>()
    };
    if getuid().is_root()
        || geteuid() != getuid()
        || getgid().is_root()
        || getegid() != getgid()
        || sockopt::socket_type(fd)? != SocketType::SEQPACKET
        || !unnamed(&net::getsockname(fd)?)
        || !net::getpeername(fd)?.as_ref().is_some_and(unnamed)
    {
        return Err(Missing);
    }
    Ok(())
}

fn before(until: Ns) -> Observation<Ns> {
    let now = Monotonic.now()?;
    (now < until).then_some(now).ok_or(Missing)
}

type Record = [u8; 9];

fn record(tag: u8, until: Ns) -> Record {
    let mut bytes = [tag; 9];
    bytes[1..].copy_from_slice(&until.to_be_bytes());
    bytes
}

fn send(fd: &OwnedFd, bytes: Record, until: Ns) -> Observation<()> {
    before(until)?;
    let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
    (net::send(fd, &bytes, flags)? == bytes.len())
        .then_some(())
        .ok_or(Missing)
}

// Recompute the remaining time even after EINTR. While the worker is in
// arbitrary blocking code, also wake on any unsolicited supervisor event.
fn receive(fd: &OwnedFd, supervisor: Option<&OwnedFd>, until: Ns) -> Observation<Record> {
    let events = PollFlags::IN | PollFlags::RDHUP;
    let mut fds = [
        PollFd::new(fd, events),
        PollFd::new(supervisor.unwrap_or(fd), events),
    ];
    let count = if supervisor.is_some() { 2 } else { 1 };
    loop {
        let left = Duration::from_nanos(until - before(until)?);
        let timeout = Timespec::try_from(left).map_err(|_| Missing)?;
        match poll(&mut fds[..count], Some(&timeout)) {
            Err(Errno::INTR) => continue,
            Ok(1) if fds[0].revents().contains(PollFlags::IN) => break,
            _ => return Err(Missing),
        }
    }
    // The final acknowledgement may arrive together with orderly shutdown.
    // A short packet, EOF or even one extra byte can never be a record.
    let mut bytes = [0; 10];
    let (n, _) = net::recv(fd, &mut bytes[..], RecvFlags::DONTWAIT)?;
    before(until)?;
    bytes
        .get(..n)
        .ok_or(Missing)?
        .try_into()
        .map_err(|_| Missing)
}

fn exchange(fd: &OwnedFd, tag: u8, until: Ns) -> Observation<()> {
    let request = record(tag, until);
    send(fd, request, until)?;
    (receive(fd, None, until)? == request)
        .then_some(())
        .ok_or(Missing)
}

/// Run in the independent supervisor. Supply the same role and absolute
/// horizon as Supervisor::cutoff. A missing receipt invalidates the trial,
/// including when a role claims success. Return only the last enforced bound.
pub fn monitor(fd: OwnedFd, role: Role, horizon: Ns) -> Observation<Ns> {
    validate(&fd)?;
    supervise(&fd, None, role, horizon)
}

/// Direct-child harness only. The supervisor owns the disposable worker
/// throughout the call. Stop it on any lost receipt even if the entire
/// worker, including its loss detector, is stalled. The launcher reaps it.
/// Direct manager launches instead use monitor and the role's loss detector.
pub fn monitor_child(
    child: &mut std::process::Child,
    fd: OwnedFd,
    role: Role,
    horizon: Ns,
) -> Observation<Ns> {
    validate(&fd)?;
    let result = supervise(&fd, None, role, horizon);
    if result.is_err() {
        let _ = child.kill();
    }
    result
}

// The role's loss detector relays to the external monitor. Both enforce
// the same state machine. Never acknowledge a change locally first.
fn supervise(fd: &OwnedFd, upstream: Option<&OwnedFd>, role: Role, horizon: Ns) -> Observation<Ns> {
    let mut until = horizon;
    let mut armed = false;
    loop {
        let bytes = receive(fd, upstream, until)?;
        let tag = bytes[0];
        let requested = Ns::from_be_bytes(bytes[1..].try_into().map_err(|_| Missing)?);
        match tag {
            _ if !armed && tag == arm(role) && requested == horizon => armed = true,
            SHORTEN if armed && role == Role::Service && requested < until => until = requested,
            FINISH if armed && requested == until => (),
            _ => return Err(Missing),
        }
        if let Some(remote) = upstream {
            exchange(remote, tag, until)?;
        }
        send(fd, bytes, until)?;
        if tag == FINISH {
            before(until)?;
            return Ok(until);
        }
    }
}

fn stop_worker() -> ! {
    // Do not run libc exit handlers or wait for locks held by the stuck role.
    let _ = process::kill_process(process::getpid(), Signal::KILL);
    std::process::abort()
}

pub struct Deadline {
    fd: OwnedFd,
    until: Ns,
    role: Role,
    relay: Option<thread::JoinHandle<()>>,
}

impl Deadline {
    /// Evidence::enforce consumes a fresh trusted monitor endpoint here.
    /// No account or provider work may start without the external receipt.
    pub fn enforce(remote: OwnedFd, role: Role, until: Ns) -> Observation<Self> {
        validate(&remote)?;
        before(until)?;
        let (fd, worker) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let relay = thread::Builder::new()
            .spawn(move || {
                let supervised =
                    std::panic::catch_unwind(|| supervise(&worker, Some(&remote), role, until));
                if !matches!(supervised, Ok(Ok(_))) {
                    stop_worker();
                }
            })
            .map_err(|_| Missing)?;
        exchange(&fd, arm(role), until)?;
        Ok(Self {
            fd,
            until,
            role,
            relay: Some(relay),
        })
    }
}

impl Clock for Deadline {
    fn now(&mut self) -> Observation<Ns> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN | PollFlags::RDHUP)];
        if poll(&mut fds, Some(&Timespec::default()))? != 0 {
            return Err(Missing);
        }
        before(self.until)
    }
}

impl Watch for Deadline {
    fn tighten(&mut self, until: Ns) -> Observation<()> {
        if self.role != Role::Service || until >= self.until {
            return Err(Missing);
        }
        self.until = until;
        exchange(&self.fd, SHORTEN, until)?;
        self.now().map(drop)
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        // Watch has no fallible destructor. A lost final receipt cannot
        // permit Resolver::run to return even a provisional agreement.
        if thread::panicking()
            || exchange(&self.fd, FINISH, self.until).is_err()
            || self.relay.take().is_none_or(|relay| relay.join().is_err())
            || before(self.until).is_err()
        {
            stop_worker();
        }
    }
}

#[cfg(test)]
#[path = "guest_deadline_tests.rs"]
mod tests;
