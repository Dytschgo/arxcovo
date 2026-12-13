//! Test-linked guest only. PID 1 and the sealed image own launch, exec
//! exclusion and the three unshared process lifetimes. The subject watches
//! and the outer boot watchdog must already cover blocking work here.
#![forbid(unsafe_code)]

use super::super::super::transport_uapi as uapi;
use super::*;
use native_transport::{Monotonic, Pidfd, ready};
use roles::{
    Boot,
    provider::{
        Point, Scope,
        observer::{Attestation, End, Remote, observe_boot},
    },
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::{
        self, AddressFamily, SendFlags, Shutdown, SocketAddrUnix, SocketFlags, SocketType, sockopt,
    },
};
use std::{
    fs::{OpenOptions, symlink_metadata},
    io::{ErrorKind, Read},
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    sync::{Mutex, OnceLock},
};

const DIRECTORY: &str = "/run/arxcovo-observer";
const CONTROL: &str = "/run/arxcovo-observer/scope.sock";
const WITNESS: &str = "/run/arxcovo-observer/witness.sock";
const POLICY: &[u8] = b"passwd: systemd\ngroup: files\ninitgroups: files\nshadow: files\ngshadow: files\nhosts: files\n";

fn require(ok: bool) -> Observation<()> {
    ok.then_some(()).ok_or(Missing)
}

fn before(until: Ns) -> Observation<()> {
    require(Monotonic.now()? < until)
}

fn directory() -> Observation<()> {
    for (path, owner) in [("/", 0), ("/run", 0), (DIRECTORY, 981)] {
        let m = symlink_metadata(path).map_err(|_| Missing)?;
        require(m.is_dir() && m.uid() == owner && m.gid() == owner && m.mode() & 0o7777 == 0o755)?;
    }
    Ok(())
}

fn endpoint(path: &str) -> Observation<FileId> {
    directory()?;
    let m = symlink_metadata(path).map_err(|_| Missing)?;
    require(
        m.file_type().is_socket()
            && m.uid() == 981
            && m.gid() == 981
            && m.mode() & 0o7777 == 0o777
            && m.nlink() == 1,
    )?;
    Ok(FileId {
        dev: m.dev(),
        ino: m.ino(),
    })
}

struct Listener {
    fd: OwnedFd,
    path: &'static str,
    name: FileId,
}

impl Listener {
    fn bind(path: &'static str) -> Observation<Self> {
        directory()?;
        // No stale-name recovery. A second launch must fail.
        let socket = UnixListener::bind(path).map_err(|_| Missing)?;
        socket.set_nonblocking(true).map_err(|_| Missing)?;
        Ok(Self {
            fd: socket.into(),
            path,
            name: endpoint(path)?,
        })
    }

    fn accept(&self, until: Ns) -> Observation<OwnedFd> {
        ready(&self.fd, PollFlags::IN, None, false, until)?;
        let fd = net::accept_with(&self.fd, SocketFlags::CLOEXEC)?;
        require(endpoint(self.path)? == self.name)?;
        Ok(fd)
    }

    fn quiet(&self) -> Observation<()> {
        let mut events = [PollFd::new(&self.fd, PollFlags::IN)];
        require(poll(&mut events, Some(&Timespec::default()))? == 0)
    }
}

fn connect(path: &str, until: Ns) -> Observation<OwnedFd> {
    before(until)?;
    let name = endpoint(path)?;
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    require(endpoint(path)? == name)?;
    Ok(fd)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Main {
    Subject(Role),
    Observer,
}

impl Main {
    fn unit(self) -> &'static str {
        match self {
            Self::Subject(Role::Candidate) => "arx-candidate.service",
            Self::Subject(Role::Service) => "arx-lookup.service",
            Self::Observer => "arx-observer.service",
        }
    }

    fn accepts(self, credentials: Credentials, task: Task) -> bool {
        let uid = credentials.uid;
        credentials.valid()
            && credentials.gid == uid
            && task.matches(credentials, task.pidfs)
            && match self {
                Self::Subject(Role::Candidate) => uid == 980,
                // ADR 0101 option 1: the static lookup identity.
                Self::Subject(Role::Service) => uid == 982,
                Self::Observer => uid == 981,
            }
    }
}

// The first authentication opens the one identity session this original
// keeps for its lifetime. A poisoned lock or any refused identification
// closes it for good. Never reopen a bus for this original.
struct Original {
    pidfd: Pidfd,
    task: Task,
    main: Main,
    invocation: Id,
    backing: Backing,
    session: Mutex<guest_manager::Session>,
}

impl Original {
    fn live(&self, until: Ns) -> Observation<()> {
        require(self.pidfd.live(until)? == self.task)
    }

    fn observe(&self, pidfd: &Pidfd, until: Ns) -> Observation<Id> {
        let mut session = self.session.lock().map_err(|_| Missing)?;
        session.identify(pidfd, self.main.unit(), until)
    }

    fn identify(&self, until: Ns) -> Observation<()> {
        self.live(until)?;
        require(self.observe(&self.pidfd, until)? == self.invocation)?;
        self.live(until)
    }
}

// One process per role per boot. Retain the first handle across the gaps
// between operations, including the candidate's control-to-witness handoff.
static OBSERVER: OnceLock<Original> = OnceLock::new();

fn authenticate<'a>(
    slot: &'a OnceLock<Original>,
    fd: &OwnedFd,
    main: Main,
    backing: Backing,
    until: Ns,
) -> Observation<&'a Original> {
    let pidfd = Pidfd::from_peer(fd, until)?;
    let task = pidfd.live(until)?;
    require(main.accepts(uapi::peer_credentials(fd)?, task))?;
    // Reuse the retained original's session for every later connection.
    // Open a new one only before this slot first holds an original.
    let (first, invocation) = match slot.get() {
        Some(first) => {
            require(first.main == main)?;
            let invocation = first.observe(&pidfd, until)?;
            require(invocation != [0; 16] && pidfd.live(until)? == task)?;
            (first, invocation)
        }
        None => {
            let mut session = guest_manager::Session::open(until)?;
            let invocation = session.identify(&pidfd, main.unit(), until)?;
            require(invocation != [0; 16] && pidfd.live(until)? == task)?;
            let first = slot.get_or_init(|| Original {
                pidfd,
                task,
                main,
                invocation,
                backing,
                session: Mutex::new(session),
            });
            (first, invocation)
        }
    };
    require(
        first.task == task
            && first.main == main
            && first.invocation == invocation
            && first.backing == backing,
    )?;
    first.live(until)?;
    Ok(first)
}

// Only the setup records use this framing. Never read ahead into a witness
// payload. Reject ancillary data even on a fragment or a trailing byte.
fn receive(fd: &OwnedFd, mut out: &mut [u8], eof: bool, until: Ns) -> Observation<()> {
    let mut tail = [0];
    while !out.is_empty() || eof {
        ready(fd, PollFlags::IN, None, true, until)?;
        let end = out.is_empty();
        let r = uapi::receive(fd, if end { &mut tail } else { &mut *out })?;
        require(!r.truncated && !r.control_truncated && !r.unexpected && r.controls == 0)?;
        if end {
            require(r.bytes == 0)?;
            break;
        }
        require(r.bytes > 0 && r.bytes <= out.len())?;
        out = &mut out[r.bytes..];
    }
    before(until)
}

fn send(fd: &OwnedFd, bytes: &[u8], eof: bool, until: Ns) -> Observation<()> {
    before(until)?;
    let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
    require(net::send(fd, bytes, flags)? == bytes.len())?;
    if eof {
        net::shutdown(fd, Shutdown::Write)?;
    }
    before(until)
}

// The control socket carries only the candidate's fresh values and an
// operation discriminator. Neither witness request can supply these.
type Enrollment = [u8; 48];

fn enrollment(call: Call<'_>) -> Enrollment {
    let mut bytes = [0; 48];
    bytes[..7].copy_from_slice(b"ARXSCP\x01");
    bytes[7] = call.operation as u8;
    bytes[8..40].copy_from_slice(&call.challenge);
    bytes[40..].copy_from_slice(&call.deadline_ns.to_be_bytes());
    bytes
}

fn enroll(
    bytes: Enrollment,
    operation: Operation,
    backing: Backing,
    now: Ns,
    until: Ns,
) -> Observation<Scope> {
    let call = Call {
        operation,
        epoch: backing.epoch,
        challenge: bytes[8..40].try_into().map_err(|_| Missing)?,
        deadline_ns: Ns::from_be_bytes(bytes[40..].try_into().map_err(|_| Missing)?),
        login: "fixture",
        local_uid: 1061,
        local_gid: 1072,
    };
    require(
        enrollment(call) == bytes
            && now < call.deadline_ns
            && call.deadline_ns <= until
            && call.challenge != [0; 32],
    )?;
    Ok(Scope {
        role: Role::Candidate,
        call,
        policy: backing.policy,
        image: backing.image,
    })
}

// Send the independent enrollment to *each* subject before any local NSS
// calls. The observer protocol then separately authenticates the full request.
fn authorization(scope: Scope, now: Ns) -> Observation<Vec<u8>> {
    let mut bytes = b"ARXPIN\x01".to_vec();
    bytes.push(match scope.role {
        Role::Candidate => 1,
        Role::Service => 2,
    });
    bytes.extend(scope.policy);
    bytes.extend(scope.image);
    bytes.extend(codec::encode_request(scope.call, now).map_err(|_| Missing)?);
    Ok(bytes)
}

fn defaults() -> Observation<()> {
    let policy = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/etc/nsswitch.conf")
        .map_err(|_| Missing)?;
    let m = policy.metadata().map_err(|_| Missing)?;
    require(
        m.is_file() && m.nlink() == 1 && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o444,
    )?;
    let mut bytes = Vec::new();
    policy
        .take(POLICY.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Missing)?;
    require(bytes == POLICY)?;
    for path in [
        "/run/nscd",
        "/var/run/nscd",
        "/var/cache/nscd",
        "/etc/ld.so.preload",
    ] {
        require(symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound))?;
    }
    require(!std::env::vars_os().any(|(key, _)| {
        let key = key.as_encoded_bytes();
        [
            b"LD_".as_slice(),
            b"NSS_",
            b"SYSTEMD_NSS_",
            b"SYSTEMD_BYPASS_",
            b"SYSTEMD_ONLY_",
            b"SYSTEMD_EXCLUDE_",
        ]
        .iter()
        .any(|p| key.starts_with(p))
            || key == b"GLIBC_TUNABLES"
    }))
}

fn clean_negative(passwd: &[u8], group: &[u8]) -> Observation<()> {
    with_local_rows(passwd, group, |rows| {
        if rows.groups.iter().any(|row| row.group.name == b"wheel")
            || !rows.groups.last().is_some_and(|row| {
                row.group.name == b"extra" && row.group.gid == 1074 && row.members == ["fixture"]
            })
        {
            return Err(Refusal::Incomplete);
        }
        Request::Bind { login: "fixture" }.prepare(rows).map(drop)
    })
    .map_err(|_| Missing)
}

// Called only after the collector's zero-status, null-result wheel lookup.
// Independently reopen the protected files-only source through real EOF.
fn absence(backing: Backing, until: Ns) -> Observation<()> {
    let mut check = || before(until).map_err(|_| Error::Identity);
    let pair = Handles::open(FixedAccounts, &mut check).map_err(|_| Missing)?;
    require(pair.objects() == backing.objects)?;
    let bytes = read_pair(&pair, &mut check).map_err(|_| Missing)?;
    clean_negative(&bytes.passwd, &bytes.group)?;
    pair.reopen(&mut check).map_err(|_| Missing)?;
    before(until)
}

fn point(end: End, role: Role, index: usize) -> Observation<Point> {
    use Point::*;
    match index {
        0 => Ok(Forward),
        1 => Ok(Reverse),
        2 => Ok(Primary),
        3 => Ok(Membership),
        4 => Ok(Sudo),
        5 => Ok(Wheel),
        6 => Ok(Absence),
        7 => Ok(Complete),
        8 if end == End::Subject && role == Role::Candidate => Ok(Reply),
        _ => Err(Missing),
    }
}

pub struct Guard<'a> {
    view: &'a view::Enrollment,
    original: &'a Original,
    name: FileId,
    descriptor: RawFd,
    cookie: u64,
    scope: Scope,
    end: End,
    index: usize,
}

impl<'a> Guard<'a> {
    fn open(
        view: &'a view::Enrollment,
        original: &'a Original,
        fd: OwnedFd,
        scope: Scope,
        end: End,
    ) -> Observation<(UnixStream, Self)> {
        let until = scope.call.deadline_ns;
        let descriptor = fd.as_raw_fd();
        let cookie = sockopt::socket_cookie(&fd)?;
        let name = endpoint(WITNESS)?;
        let backing = view.backing();
        require(
            cookie != 0
                && scope.image == backing.image
                && scope.policy == backing.policy
                && scope.call.epoch == backing.epoch
                && backing == original.backing,
        )?;
        view.recheck(until)?;
        let permit = authorization(scope, Monotonic.now()?)?;
        match end {
            End::Subject => {
                let mut received = vec![0; permit.len()];
                receive(&fd, &mut received, false, until)?;
                require(received == permit)?;
            }
            End::Observer => send(&fd, &permit, false, until)?,
        }
        original.live(until)?;
        let stream = UnixStream::from(fd);
        stream.set_nonblocking(false).map_err(|_| Missing)?;
        Ok((
            stream,
            Self {
                view,
                original,
                name,
                descriptor,
                cookie,
                scope,
                end,
                index: 0,
            },
        ))
    }
}

impl Attestation for Guard<'_> {
    fn authenticate(&mut self, stream: &UnixStream, end: End) -> Observation<Scope> {
        let until = self.scope.call.deadline_ns;
        require(
            self.end == end
                && stream.as_raw_fd() == self.descriptor
                && self.name == endpoint(WITNESS)?
                && sockopt::socket_cookie(stream)? == self.cookie,
        )?;
        self.original.live(until)?;
        Ok(self.scope)
    }

    fn checkpoint(&mut self) -> Observation<(Scope, Point)> {
        // Live and Measurement advance only at the real collector boundaries.
        // Link::event compares their actual event with this independent cursor.
        let event = point(self.end, self.scope.role, self.index)?;
        let until = self.scope.call.deadline_ns;
        self.view.recheck(until)?;
        defaults()?;
        if event == Point::Absence {
            absence(self.original.backing, until)?;
        }
        self.original.identify(until)?;
        self.index += 1;
        Ok((self.scope, event))
    }
}

pub fn remote(view: &view::Enrollment, scope: Scope) -> Observation<Remote<Guard<'_>>> {
    let until = scope.call.deadline_ns;
    view.recheck(until)?;
    let backing = view.backing();
    if scope.role == Role::Candidate {
        let fd = connect(CONTROL, until)?;
        let observer = authenticate(&OBSERVER, &fd, Main::Observer, backing, until)?;
        send(&fd, &enrollment(scope.call), true, until)?;
        let mut ack = [0];
        receive(&fd, &mut ack, true, until)?;
        require(ack == [1])?;
        observer.live(until)?;
    }
    let fd = connect(WITNESS, until)?;
    let observer = authenticate(&OBSERVER, &fd, Main::Observer, backing, until)?;
    let (stream, guard) = Guard::open(view, observer, fd, scope, End::Subject)?;
    Remote::open(scope, stream, guard)
}

struct Schedule {
    remaining: &'static [Operation],
    seen: BTreeSet<Digest>,
}

impl Schedule {
    fn new(boot: Boot) -> Self {
        use Operation::*;
        Self {
            remaining: match boot {
                Boot::Control => &[Bind, Revalidate, Preflight],
                Boot::Changed => &[Bind, Preflight],
            },
            seen: BTreeSet::new(),
        }
    }

    fn authorize(
        &mut self,
        bytes: Enrollment,
        backing: Backing,
        now: Ns,
        until: Ns,
    ) -> Observation<Scope> {
        let (&operation, rest) = self.remaining.split_first().ok_or(Missing)?;
        let scope = enroll(bytes, operation, backing, now, until)?;
        require(self.seen.insert(scope.call.challenge))?;
        self.remaining = rest;
        Ok(scope)
    }
}

pub fn serve(view: &view::Enrollment, pins: &Pins<'_>, until: Ns) -> Checked<Scope> {
    let backing = view.backing();
    backing.validate(pins)?;
    view.recheck(until)?;
    let witness = Listener::bind(WITNESS)?;
    let control = Listener::bind(CONTROL)?;
    let candidate = OnceLock::new();
    let service = OnceLock::new();
    let mut schedule = Schedule::new(view.boot());
    let mut pending = None;
    let mut last = None;
    Stage::ObserverWitness.enter();
    observe_boot(view.boot(), pins, backing, || {
        let (slot, scope) = if let Some(scope) = pending.take() {
            last = Some(scope);
            (&service, scope)
        } else {
            Stage::ObserverControl.enter();
            let fd = control.accept(until)?;
            let owner = Stage::ObserverPeer.check(authenticate(
                &candidate,
                &fd,
                Main::Subject(Role::Candidate),
                backing,
                until,
            ))?;
            let mut bytes = [0; 48];
            receive(&fd, &mut bytes, true, until)?;
            let scope = schedule.authorize(bytes, backing, Monotonic.now()?, until)?;
            let deadline = scope.call.deadline_ns;
            view.recheck(deadline)?;
            Stage::ObserverPeer.check(owner.live(deadline))?;
            // The candidate cannot open its witness stream until the ACK.
            // The service cannot start before that candidate has finished.
            witness.quiet()?;
            control.quiet()?;
            send(&fd, &[1], true, deadline)?;
            pending = Some(Scope {
                role: Role::Service,
                ..scope
            });
            (&candidate, scope)
        };
        let deadline = scope.call.deadline_ns;
        Stage::ObserverWitness.enter();
        let fd = witness.accept(deadline)?;
        let original = Stage::ObserverPeer.check(authenticate(
            slot,
            &fd,
            Main::Subject(scope.role),
            backing,
            deadline,
        ))?;
        Guard::open(view, original, fd, scope, End::Observer)
    })
    .inspect_err(|_| {
        let _ = diagnostic::refusal();
    })?;
    Stage::ObserverFinish.enter();
    require(schedule.remaining.is_empty() && pending.is_none())?;
    let last = last.ok_or(Missing)?;
    let deadline = last.call.deadline_ns;
    witness.quiet()?;
    control.quiet()?;
    candidate.get().ok_or(Missing)?.identify(deadline)?;
    service.get().ok_or(Missing)?.identify(deadline)?;
    view.recheck(deadline)?;
    Ok(last)
}

#[cfg(test)]
#[path = "guest_witness_tests.rs"]
mod tests;
