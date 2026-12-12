//! Synthetic proof 2 exchange. All identity, lifetime, time and custody
//! observations are scripted. No live dispatch, transport or authority.
#![forbid(unsafe_code)]

use super::super::super::super::account_codec::{self as codec, Call, Epoch, Operation};
use super::super::super::super::owner_compare::{Agreement, Answers, Lookups, Refusal, Request};
use super::super::super::super::owner_local::{self, with_local_rows};
use super::super::super::super::owner_lookup::{self as lookup, Qualification};
use super::super::super::collect;
use super::{Fixture, provider};
#[path = "exchange_custody.rs"]
mod custody;
use custody::{Sample, Snapshot, Step};
use std::collections::BTreeSet;
use std::ffi::CStr;

type Digest = [u8; 32];
type Id = [u8; 16];
type Ns = u64;
struct Missing;
type Observation<T> = Result<T, Missing>;

#[derive(Debug, PartialEq, Eq)]
enum Stop {
    Missing,
    Clock,
    Enrollment,
    Peer,
    Manager,
    Custody,
    Replay,
    Capacity,
    Frame,
    Local(Refusal),
    Codec(codec::Error),
    Lookup(lookup::Error),
    Compare(Refusal),
}
type Checked<T> = Result<T, Stop>;
impl From<Missing> for Stop {
    fn from(_: Missing) -> Self {
        Self::Missing
    }
}
impl From<codec::Error> for Stop {
    fn from(e: codec::Error) -> Self {
        Self::Codec(e)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Candidate,
    Service,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Credentials {
    pid: u32,
    uid: u32,
    gid: u32,
}
impl Credentials {
    fn valid(self) -> bool {
        (2..=i32::MAX as u32).contains(&self.pid)
            && !matches!(self.uid, 0 | u32::MAX)
            && !matches!(self.gid, 0 | u32::MAX)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}
impl FileId {
    fn valid(self) -> bool {
        self.dev != 0 && self.ino != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Task {
    pidfs: FileId,
    pid: u32,
    tgid: u32,
    // Real, effective, saved, filesystem. Require all four, shared namespaces.
    uids: [u32; 4],
    gids: [u32; 4],
    exited: bool,
}
impl Task {
    fn matches(self, peer: Credentials, pidfs: FileId) -> bool {
        !self.exited
            && self.pidfs == pidfs
            && self.pid == peer.pid
            && self.tgid == peer.pid
            && self.uids == [peer.uid; 4]
            && self.gids == [peer.gid; 4]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Socket {
    cookie: u64,
    local: Credentials,
    peer: Credentials,
    peer_pidfs: FileId,
    passcred: bool,
    passpidfd: bool,
}

/// Distinguish original handles from per-message handles, including on refusal.
struct Connected<S, H> {
    socket: S,
    original: H,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadKind {
    Packet,
    VerifiedEnd,
    Ambiguous,
}

/// Keep multiplicity, truncation and unexpected controls separate.
struct Message<H> {
    kind: ReadKind,
    bytes: usize,
    truncated: bool,
    control_truncated: bool,
    controls: usize,
    unexpected: bool,
    credentials: Option<Credentials>,
    sender: Option<H>,
}
impl<H> Message<H> {
    fn clean(&self) -> bool {
        !self.truncated && !self.control_truncated && !self.unexpected
    }
    fn end(&self) -> bool {
        self.clean()
            && self.kind == ReadKind::VerifiedEnd
            && self.bytes == 0
            && self.controls == 0
            && self.credentials.is_none()
            && self.sender.is_none()
    }
}

trait Kernel {
    type Socket;
    type Pidfd;
    /// Script a new endpoint with its original peer handle.
    fn open(&mut self, role: Role, until: Ns) -> Observation<Connected<Self::Socket, Self::Pidfd>>;
    /// Re-observe own credentials, socket cookie, both options and original
    /// socket peer binding. Reject disconnection or inconsistent metadata.
    fn socket(&mut self, s: &Self::Socket, until: Ns) -> Observation<Socket>;
    /// Check liveness and identity without replacing the original handle.
    fn live(&mut self, h: &Self::Pidfd, until: Ns) -> Observation<Task>;
    fn send_record(&mut self, s: &Self::Socket, bytes: &[u8], until: Ns) -> Observation<usize>;
    fn shutdown_write(&mut self, s: &Self::Socket, until: Ns) -> Observation<()>;
    /// A zero length alone cannot establish the end of the exchange.
    fn recv(
        &mut self,
        s: &Self::Socket,
        out: &mut [u8],
        until: Ns,
    ) -> Observation<Message<Self::Pidfd>>;
    /// Script a per-call challenge. Only reuse detection is exercised here.
    fn challenge(&mut self, until: Ns) -> Observation<Digest>;
}

trait Clock {
    fn now(&mut self) -> Observation<Ns>;
}

#[derive(Clone, PartialEq, Eq)]
struct Unit {
    object: String,
    id: String,
    definition: Digest,
}
impl Unit {
    fn valid(&self) -> bool {
        self.object.starts_with("/org/freedesktop/systemd1/unit/")
            && !self.object.ends_with('/')
            && self.id.ends_with(".service")
            && self.id.len() > 8
            && self.definition != [0; 32]
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Managed {
    epoch: Epoch,
    bus_id: Id,
    owner: String,
    unit: Unit,
    invocation: Id,
    active: bool,
    running: bool,
    main: Credentials,
}
trait Manager<H> {
    /// Independent manager state for the original task.
    fn observe(&mut self, original: &H, until: Ns) -> Observation<Managed>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Files<'a> {
    held: [FileId; 2],
    named: [FileId; 2],
    passwd: &'a [u8],
    group: &'a [u8],
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct View<'a> {
    epoch: Epoch,
    files: Files<'a>,
    policy: Digest,
    candidate_launch: Digest,
    service_launch: Digest,
}
trait Custody<H> {
    fn sample(&mut self, step: Step, until: Ns) -> Observation<Sample<'_>>;
    /// Check the enrolled view before connection and against the original peer.
    fn observe(&mut self, original: Option<&H>, until: Ns) -> Observation<View<'_>>;
}

/// Trusted synthetic enrollment, independent of the frames.
struct Pins<'a> {
    view: View<'a>,
    candidate: Unit,
    service: Unit,
    bus_id: Id,
    owner: String,
}
impl Pins<'_> {
    fn valid(&self) -> bool {
        let v = self.view;
        let f = v.files;
        v.epoch.boot != [0; 16]
            && v.epoch.release != [0; 32]
            && v.policy != [0; 32]
            && v.candidate_launch != [0; 32]
            && v.service_launch != [0; 32]
            && v.candidate_launch != v.service_launch
            && f.held == f.named
            && f.held[0] != f.held[1]
            && f.held.iter().all(|id| id.valid())
            && (1..=owner_local::MAX_PASSWD_BYTES).contains(&f.passwd.len())
            && (1..=owner_local::MAX_GROUP_BYTES).contains(&f.group.len())
            && self.bus_id != [0; 16]
            && self.owner.starts_with(':')
            && self.owner.len() > 1
            && self.candidate.valid()
            && self.service.valid()
            && self.candidate.id != self.service.id
            && self.candidate.object != self.service.object
            && self.candidate.definition != self.service.definition
    }
}

// Finite proof budget, never evict, including aborted attempts. A clean
// ledger is ONLY valid at fresh boot. Restart must stop the proof unless
// exclusive state continuity is independently preserved.
const CAP: usize = 256;
type Draining<K> = (Ns, Connected<<K as Kernel>::Socket, <K as Kernel>::Pidfd>);
struct Runtime<'a, K: Kernel, M, C, T> {
    role: Role,
    pins: Pins<'a>,
    kernel: K,
    manager: M,
    custody: C,
    clock: T,
    last: Ns,
    challenges: BTreeSet<Digest>,
    cookies: BTreeSet<u64>,
    // Preserve the service end through the client's remaining window. No
    // acknowledgement or second packet is permitted. Keep the main alive.
    draining: Vec<Draining<K>>,
}
impl<'a, K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock> Runtime<'a, K, M, C, T> {
    fn fresh_boot(
        role: Role,
        pins: Pins<'a>,
        kernel: K,
        manager: M,
        custody: C,
        clock: T,
    ) -> Checked<Self> {
        if !pins.valid() {
            return Err(Stop::Enrollment);
        }
        Ok(Self {
            role,
            pins,
            kernel,
            manager,
            custody,
            clock,
            last: 0,
            challenges: BTreeSet::new(),
            cookies: BTreeSet::new(),
            draining: Vec::new(),
        })
    }
    fn tick(&mut self, until: Ns) -> Checked<Ns> {
        let n = self.clock.now()?;
        if n < self.last {
            return Err(Stop::Clock);
        }
        self.last = n;
        if n >= until {
            return Err(Stop::Clock);
        }
        Ok(n)
    }
    fn burn(&mut self, challenge: Digest) -> Checked<()> {
        if challenge == [0; 32] || !self.challenges.insert(challenge) {
            return Err(Stop::Replay);
        }
        Ok(())
    }
    fn begin(&mut self, role: Role, until: Ns) -> Checked<Session<'_, 'a, K, M, C, T>> {
        if self.role != role {
            return Err(Stop::Enrollment);
        }
        if self.cookies.len() >= CAP || self.challenges.len() >= CAP {
            return Err(Stop::Capacity);
        }
        self.tick(until)?;
        if self.custody.observe(None, until)? != self.pins.view {
            return Err(Stop::Custody);
        }
        self.tick(until)?;
        self.draining.retain(|(deadline, _)| *deadline > self.last);
        let conn = self.kernel.open(role, until)?;
        self.tick(until)?;
        let socket = self.kernel.socket(&conn.socket, until)?;
        if !socket.local.valid()
            || !socket.peer.valid()
            || socket.local.pid == socket.peer.pid
            || socket.local.uid == socket.peer.uid
            || !socket.peer_pidfs.valid()
            || !socket.passcred
            || !socket.passpidfd
            || socket.cookie == 0
            || !self.cookies.insert(socket.cookie)
        {
            return Err(Stop::Peer);
        }
        let mut session = Session {
            rt: self,
            conn,
            socket,
            until,
            managed: None,
        };
        session.check()?;
        Ok(session)
    }
}

struct Session<'r, 'a, K: Kernel, M, C, T> {
    rt: &'r mut Runtime<'a, K, M, C, T>,
    conn: Connected<K::Socket, K::Pidfd>,
    socket: Socket,
    until: Ns,
    managed: Option<Managed>,
}
impl<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock> Session<'_, '_, K, M, C, T> {
    fn tick(&mut self) -> Checked<Ns> {
        self.rt.tick(self.until)
    }
    fn live(&mut self) -> Checked<()> {
        let k = &mut self.rt.kernel;
        if k.socket(&self.conn.socket, self.until)? != self.socket
            || !k
                .live(&self.conn.original, self.until)?
                .matches(self.socket.peer, self.socket.peer_pidfs)
        {
            return Err(Stop::Peer);
        }
        self.tick()?;
        Ok(())
    }
    fn check(&mut self) -> Checked<Ns> {
        self.tick()?;
        self.live()?;
        let first = self.rt.manager.observe(&self.conn.original, self.until)?;
        self.tick()?;
        let pins = &self.rt.pins;
        let expected = match self.rt.role {
            Role::Candidate => &pins.service,
            Role::Service => &pins.candidate,
        };
        if first.epoch != pins.view.epoch
            || first.bus_id != pins.bus_id
            || first.owner != pins.owner
            || first.unit != *expected
            || first.invocation == [0; 16]
            || !first.active
            || !first.running
            || first.main != self.socket.peer
            || self.managed.as_ref().is_some_and(|old| old != &first)
        {
            return Err(Stop::Manager);
        }
        if self
            .rt
            .custody
            .observe(Some(&self.conn.original), self.until)?
            != pins.view
        {
            return Err(Stop::Custody);
        }
        self.tick()?;
        if self.rt.manager.observe(&self.conn.original, self.until)? != first {
            return Err(Stop::Manager);
        }
        self.tick()?;
        self.live()?;
        self.managed = Some(first);
        self.tick()
    }

    fn send(&mut self, bytes: &[u8], cap: usize) -> Checked<()> {
        if bytes.is_empty() || bytes.len() > cap {
            return Err(Stop::Frame);
        }
        self.check()?;
        if self
            .rt
            .kernel
            .send_record(&self.conn.socket, bytes, self.until)?
            != bytes.len()
        {
            return Err(Stop::Frame);
        }
        self.tick()?;
        self.rt
            .kernel
            .shutdown_write(&self.conn.socket, self.until)?;
        self.check()?;
        Ok(())
    }

    fn packet(&mut self, buf: &mut [u8]) -> Checked<usize> {
        self.check()?;
        let message = self.rt.kernel.recv(&self.conn.socket, buf, self.until)?;
        self.tick()?;
        if !message.clean()
            || message.kind != ReadKind::Packet
            || !(1..=buf.len()).contains(&message.bytes)
            || message.controls != 2
        {
            return Err(Stop::Frame);
        }
        let sender = message.sender.as_ref().ok_or(Stop::Frame)?;
        if message.credentials.ok_or(Stop::Frame)? != self.socket.peer
            || !self
                .rt
                .kernel
                .live(sender, self.until)?
                .matches(self.socket.peer, self.socket.peer_pidfs)
        {
            return Err(Stop::Peer);
        }
        self.check()?;
        Ok(message.bytes)
    }
    fn end(&mut self) -> Checked<Ns> {
        self.tick()?;
        // Nonempty scratch catches an extra data record, even if truncated.
        let tail = self
            .rt
            .kernel
            .recv(&self.conn.socket, &mut [0u8; 1], self.until)?;
        if !tail.end() {
            return Err(Stop::Frame);
        }
        self.check()
    }
}

/// Trusted call sites only. Stored values never enter the wire context.
#[derive(Clone, Copy)]
enum Site<'a> {
    Bind(&'a str),
    Revalidate(&'a str, &'a str, u32),
    Preflight(&'a str, &'a str, u32),
}
impl<'a> Site<'a> {
    fn parts(self) -> (Operation, Request<'a>) {
        match self {
            Site::Bind(login) => (Operation::Bind, Request::Bind { login }),
            Site::Revalidate(login, identity, primary_gid) => (
                Operation::Revalidate,
                Request::Bound {
                    login,
                    identity,
                    primary_gid,
                },
            ),
            Site::Preflight(login, identity, primary_gid) => (
                Operation::Preflight,
                Request::Bound {
                    login,
                    identity,
                    primary_gid,
                },
            ),
        }
    }
}

// Wrap the real collector's six checkpoints. The independent Qualification
// must be scoped to this login and invocation, default dispatch and the same
// enforced cutoff. A fresh instance is consumed for every resolution.
struct Guard<'a, F, Q> {
    boundary: F,
    evidence: Q,
    login: &'a str,
    failed: Option<Stop>,
}
impl<F: FnMut() -> Checked<()>, Q> Guard<'_, F, Q> {
    fn check(&mut self) -> Result<(), lookup::Error> {
        if let Err(stop) = (self.boundary)() {
            self.failed = Some(stop);
            return Err(lookup::Error::Unverified);
        }
        Ok(())
    }
}
impl<F: FnMut() -> Checked<()>, Q: Qualification> Qualification for Guard<'_, F, Q> {
    fn check_live(&mut self, login: &str) -> Result<(), lookup::Error> {
        if login != self.login {
            return Err(lookup::Error::Unverified);
        }
        self.check()?;
        self.evidence.check_live(login)?;
        self.check()
    }
    fn confirm_absence(&mut self, login: &str, key: &CStr) -> Result<(), lookup::Error> {
        if login != self.login {
            return Err(lookup::Error::Unverified);
        }
        self.check()?;
        self.evidence.confirm_absence(login, key)?;
        self.check()
    }
    fn verify_complete(&mut self, answers: Lookups<'_>) -> Result<(), lookup::Error> {
        self.check()?;
        self.evidence.verify_complete(answers)?;
        self.check()
    }
}
fn resolve(
    login: &str,
    source: &mut Fixture,
    evidence: impl Qualification,
    boundary: impl FnMut() -> Checked<()>,
) -> Checked<lookup::Records> {
    let mut guard = Guard {
        boundary,
        evidence,
        login,
        failed: None,
    };
    collect(login, source, &mut guard).map_err(|e| guard.failed.unwrap_or(Stop::Lookup(e)))
}

impl<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock> Runtime<'_, K, M, C, T> {
    /// Only the candidate decides. Use the original trusted call deadline
    /// (including earlier local work). This result never grants authority.
    fn client<Q: Qualification>(
        &mut self,
        site: Site<'_>,
        until: Ns,
        qualify: impl FnOnce(Ns) -> Observation<Q>,
    ) -> Checked<Agreement> {
        if self.role != Role::Candidate {
            return Err(Stop::Enrollment);
        }
        self.tick(until)?;
        let (operation, request) = site.parts();
        let login = request.login().map_err(Stop::Local)?;
        let view = self.pins.view;
        if self.custody.observe(None, until)? != view {
            return Err(Stop::Custody);
        }
        let snapshot = Snapshot::acquire(request, self, until)?;
        self.tick(until)?;
        let candidate = resolve(login, &mut provider(false), qualify(until)?, || {
            self.tick(until)?;
            if self.custody.observe(None, until)? != view {
                return Err(Stop::Custody);
            }
            self.tick(until).map(|_| ())
        })?;
        let (local_uid, local_gid) = snapshot.local_ids();
        let mut session = self.begin(Role::Candidate, until)?;
        let challenge = session.rt.kernel.challenge(until)?;
        session.rt.burn(challenge)?;
        let original = Call {
            operation,
            challenge,
            epoch: view.epoch,
            deadline_ns: until,
            local_uid,
            local_gid,
            login,
        };
        let bytes = codec::encode_request(original, session.check()?)?;
        session.send(&bytes, codec::MAX_REQUEST)?;
        let mut packet = [0; codec::MAX_REPLY];
        let n = session.packet(&mut packet)?;
        let received = session.end()?;
        let mut groups = [0; codec::GROUPS];
        let host = codec::decode_reply(&packet[..n], original, received, &mut groups)?;
        snapshot.finish(
            Answers {
                candidate: candidate.lookups(),
                host,
            },
            &mut session,
        )
    }

    /// Accept once under an independent finite horizon. Reject any larger
    /// wire deadline. Tighten before EOF, qualification or reply. The
    /// service knows only its enrollment and the authenticated request.
    /// A successful send is never evidence of the client's decision.
    fn serve<Q: Qualification>(
        &mut self,
        horizon: Ns,
        host: &mut Fixture,
        qualify: impl FnOnce(Ns) -> Observation<Q>,
    ) -> Checked<()> {
        let mut session = self.begin(Role::Service, horizon)?;
        let mut packet = [0; codec::MAX_REQUEST];
        let n = session.packet(&mut packet)?;
        let epoch = session.rt.pins.view.epoch;
        let request = codec::decode_request(&packet[..n], epoch, session.tick()?)?;
        if request.deadline_ns > horizon {
            return Err(Stop::Clock);
        }
        session.until = request.deadline_ns;
        session.rt.burn(request.challenge)?;
        session.end()?;
        let evidence = qualify(session.until)?;
        let facts = resolve(request.login, host, evidence, || {
            session.check().map(|_| ())
        })?;
        let reply = codec::encode_reply(request, facts.lookups(), session.check()?)?;
        session.send(&reply, codec::MAX_REPLY)?;
        session.rt.draining.push((session.until, session.conn));
        Ok(())
    }
}

#[path = "exchange_tests.rs"]
mod tests;
