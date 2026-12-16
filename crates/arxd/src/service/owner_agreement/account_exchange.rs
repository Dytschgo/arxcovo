//! Proof 2 exchange shared by the static candidate and system-glibc service.
//! Trusted adapters inside owner_agreement must establish the fixed endpoint,
//! enrollment and live evidence. The wire supplies none of those authorities.
#![forbid(unsafe_code)]

use super::account_codec::{self as codec, Call, Epoch, Operation};
use super::owner_compare::{Agreement, Answers, Lookups, Refusal, Request};
use super::owner_local::{self, with_local_rows};
use super::owner_lookup::{self as lookup, Qualification};

#[path = "exchange_custody.rs"]
mod custody;
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "guest_custody.rs"]
pub(super) mod guest_custody;
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "guest_manager.rs"]
pub(super) mod guest_manager;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "native_transport.rs"]
pub(super) mod native_transport;
#[path = "exchange_production.rs"]
pub(super) mod production;
// D2-2 production adapters over the native transport (ADR 0101), live at `d2-2`.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "agreed_resolver.rs"]
pub(super) mod agreed_resolver;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "bus_production.rs"]
pub(super) mod bus_production;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "custody_production.rs"]
pub(super) mod custody_production;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "enrollment_production.rs"]
pub(super) mod enrollment_production;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "manager_production.rs"]
pub(super) mod manager_production;
// The proof guest's pure D-Bus codec, re-included unchanged for production.
// Test builds also load it, privately, inside the proof guest.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "guest_manager_wire.rs"]
#[allow(clippy::duplicate_mod)]
mod production_wire;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "qualification_production.rs"]
pub(super) mod qualification_production;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "userdb_varlink.rs"]
pub(super) mod userdb_varlink;
// Reuse the bounded production bus for read-only logind and unit properties.
#[cfg(all(
    feature = "full",
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "guest_bus.rs"]
pub(crate) mod guest_bus;
// ADR 0101 D2-2 C3: the narrow service pair query (bus properties only).
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[cfg(feature = "full")]
#[path = "unit_query.rs"]
pub(super) mod unit_query;
use custody::Snapshot;
pub(super) use custody::{Sample, Step};
use std::collections::{BTreeSet, VecDeque};
use std::ffi::CStr;

pub(super) type Digest = [u8; 32];
pub(super) type Id = [u8; 16];
pub(super) type Ns = u64;
#[derive(Debug)]
pub(super) struct Missing;
pub(super) type Observation<T> = Result<T, Missing>;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stop {
    Missing,
    Clock,
    Enrollment,
    Decision,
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
pub(super) type Checked<T> = Result<T, Stop>;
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
pub(super) enum Role {
    Candidate,
    Service,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Credentials {
    pub(super) pid: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
}
impl Credentials {
    fn valid(self) -> bool {
        (2..=i32::MAX as u32).contains(&self.pid)
            && !matches!(self.uid, 0 | u32::MAX)
            && !matches!(self.gid, 0 | u32::MAX)
    }
}

/// The enrolled identity class of the candidate end. Independent of the
/// frames. The service end is never root under either enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Candidate {
    /// Proof 2: a non-root candidate. Both ends refuse UID 0 and GID 0.
    Unprivileged,
    /// Production: static `arxd` runs as root. Only the candidate end may be,
    /// and must be, exactly 0:0. The non-root service rule is unchanged.
    Root,
}
impl Candidate {
    fn admits(self, c: Credentials) -> bool {
        match self {
            Self::Unprivileged => c.valid(),
            Self::Root => (2..=i32::MAX as u32).contains(&c.pid) && c.uid == 0 && c.gid == 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileId {
    pub(super) dev: u64,
    pub(super) ino: u64,
}
impl FileId {
    fn valid(self) -> bool {
        self.dev != 0 && self.ino != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Task {
    pub(super) pidfs: FileId,
    pub(super) pid: u32,
    pub(super) tgid: u32,
    // Real, effective, saved, filesystem. Require all four, shared namespaces.
    pub(super) uids: [u32; 4],
    pub(super) gids: [u32; 4],
    pub(super) exited: bool,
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
pub(super) struct Socket {
    pub(super) cookie: u64,
    pub(super) local: Credentials,
    pub(super) peer: Credentials,
    pub(super) peer_pidfs: FileId,
    pub(super) passcred: bool,
    pub(super) passpidfd: bool,
}

/// Distinguish original handles from per-message handles, including on refusal.
pub(super) struct Connected<S, H> {
    pub(super) socket: S,
    pub(super) original: H,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadKind {
    Packet,
    VerifiedEnd,
    Ambiguous,
}

/// Keep multiplicity, truncation and unexpected controls separate.
pub(super) struct Message<H> {
    pub(super) kind: ReadKind,
    pub(super) bytes: usize,
    pub(super) truncated: bool,
    pub(super) control_truncated: bool,
    pub(super) controls: usize,
    pub(super) unexpected: bool,
    pub(super) credentials: Option<Credentials>,
    pub(super) sender: Option<H>,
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

pub(super) trait Kernel {
    type Socket;
    type Pidfd;
    /// Open the fixed, enrolled endpoint with its original peer handle.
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
    /// Generate a fresh unpredictable per-call challenge.
    fn challenge(&mut self, until: Ns) -> Observation<Digest>;
}

pub(super) trait Clock {
    fn now(&mut self) -> Observation<Ns>;
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Unit {
    pub(super) object: String,
    pub(super) id: String,
    pub(super) definition: Digest,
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
pub(super) struct Managed {
    pub(super) epoch: Epoch,
    pub(super) bus_id: Id,
    pub(super) owner: String,
    pub(super) unit: Unit,
    pub(super) invocation: Id,
    pub(super) active: bool,
    pub(super) running: bool,
    pub(super) main: Credentials,
}
pub(super) trait Manager<H> {
    /// Independent manager state for the original task.
    fn observe(&mut self, original: &H, until: Ns) -> Observation<Managed>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Files<'a> {
    pub(super) held: [FileId; 2],
    pub(super) named: [FileId; 2],
    pub(super) passwd: &'a [u8],
    pub(super) group: &'a [u8],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct View<'a> {
    pub(super) epoch: Epoch,
    pub(super) files: Files<'a>,
    pub(super) policy: Digest,
    pub(super) candidate_launch: Digest,
    pub(super) service_launch: Digest,
}
pub(super) trait Custody<H> {
    /// Enforce the decoded request cutoff externally before any further I/O.
    fn limit(&mut self, until: Ns) -> Observation<()>;
    fn sample(&mut self, step: Step, until: Ns) -> Observation<Sample<'_>>;
    /// Check the enrolled view before connection and against the original peer.
    fn observe(&mut self, original: Option<&H>, until: Ns) -> Observation<View<'_>>;
}

/// Trusted enrollment, independent of the frames.
pub(super) struct Pins<'a> {
    pub(super) view: View<'a>,
    pub(super) candidate: Unit,
    pub(super) service: Unit,
    pub(super) bus_id: Id,
    pub(super) owner: String,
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

// Finite budget. Never evict an aborted, refused or in-flight attempt. A
// clean ledger is ONLY valid at fresh boot. Restart must stop the proof unless
// exclusive state continuity is independently preserved.
//
// Rotation (ADR 0101 D2-2 activation, owner 2026-12-14) belongs to the
// production enrollment alone. Proof 2 never evicts any record. Under
// rotation only a completed exchange may leave, oldest first, once its own
// ledger set is full and only after its own absolute deadline has passed.
// Both codec directions bind the whole call, deadline included, and refuse
// it once now >= deadline, so an evicted call can never be accepted again.
// `floor` keeps the newest evicted deadline and refuses any later call at or
// below it.
const CAP: usize = 256;
/// Which ledger records may ever leave. Fixed by the constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rotation {
    /// Proof 2: every record stays for the boot. A full ledger is exhausted.
    Never,
    /// Production: a completed exchange may leave after its own deadline.
    CompletedAfterDeadline,
}
type Draining<K> = (Ns, Connected<<K as Kernel>::Socket, <K as Kernel>::Pidfd>);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Completed {
    challenge: Digest,
    cookie: u64,
    deadline: Ns,
}
pub(super) struct Runtime<'a, K: Kernel, M, C, T> {
    role: Role,
    pins: Pins<'a>,
    candidate: Candidate,
    rotation: Rotation,
    kernel: K,
    manager: M,
    custody: C,
    clock: T,
    last: Ns,
    challenges: BTreeSet<Digest>,
    cookies: BTreeSet<u64>,
    completed: VecDeque<Completed>,
    floor: Ns,
    // Preserve the service end through the client's remaining window. No
    // acknowledgement or second packet is permitted. Keep the main alive.
    draining: Vec<Draining<K>>,
}
impl<'a, K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock> Runtime<'a, K, M, C, T> {
    /// The Proof 2 enrollment: a non-root candidate and a ledger that never
    /// evicts any record.
    pub(super) fn fresh_boot(
        role: Role,
        pins: Pins<'a>,
        kernel: K,
        manager: M,
        custody: C,
        clock: T,
    ) -> Checked<Self> {
        Self::enrolled(
            role,
            pins,
            (Candidate::Unprivileged, Rotation::Never),
            (kernel, manager, custody, clock),
        )
    }

    /// The production enrollment: static `arxd` is the root candidate, and
    /// completed exchanges rotate out after their own deadlines.
    pub(super) fn production(role: Role, pins: Pins<'a>, parts: (K, M, C, T)) -> Checked<Self> {
        Self::enrolled(
            role,
            pins,
            (Candidate::Root, Rotation::CompletedAfterDeadline),
            parts,
        )
    }

    fn enrolled(
        role: Role,
        pins: Pins<'a>,
        (candidate, rotation): (Candidate, Rotation),
        (kernel, manager, custody, clock): (K, M, C, T),
    ) -> Checked<Self> {
        if !pins.valid() {
            return Err(Stop::Enrollment);
        }
        Ok(Self {
            role,
            pins,
            candidate,
            rotation,
            kernel,
            manager,
            custody,
            clock,
            last: 0,
            challenges: BTreeSet::new(),
            cookies: BTreeSet::new(),
            completed: VecDeque::new(),
            floor: 0,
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
    fn full(&self) -> bool {
        self.challenges.len() >= CAP || self.cookies.len() >= CAP
    }
    fn rotates(&self) -> bool {
        self.rotation == Rotation::CompletedAfterDeadline
    }
    // Production only: while `full` holds for the one ledger set about to
    // gain a record, evict the oldest completed exchange whose deadline is
    // at or before the last sampled clock. Each eviction frees one slot in
    // both sets, so an exchange never evicts twice for one insertion. Never
    // touches an aborted or in-flight record. Proof 2 never evicts.
    fn rotate(&mut self, full: fn(&Self) -> bool) {
        if !self.rotates() {
            return;
        }
        while full(self) {
            let last = self.last;
            let Some(index) = self.completed.iter().position(|c| c.deadline <= last) else {
                return;
            };
            let Some(old) = self.completed.remove(index) else {
                return;
            };
            self.challenges.remove(&old.challenge);
            self.cookies.remove(&old.cookie);
            self.floor = self.floor.max(old.deadline);
        }
    }
    // Record a cleanly finished exchange as eligible for later rotation.
    // Proof 2 keeps no rotation queue: none of its records may ever leave.
    fn complete(&mut self, challenge: Digest, cookie: u64, deadline: Ns) {
        if self.rotates() {
            self.completed.push_back(Completed {
                challenge,
                cookie,
                deadline,
            });
        }
    }
    /// Every slot is held by a record that can never rotate out, so no later
    /// connection can be served.
    pub(super) fn exhausted(&self) -> bool {
        self.full() && self.completed.is_empty()
    }
    fn burn(&mut self, challenge: Digest, deadline: Ns) -> Checked<()> {
        self.rotate(|rt| rt.challenges.len() >= CAP);
        if self.challenges.len() >= CAP {
            return Err(Stop::Capacity);
        }
        if challenge == [0; 32] || deadline <= self.floor || !self.challenges.insert(challenge) {
            return Err(Stop::Replay);
        }
        Ok(())
    }
    fn begin(&mut self, role: Role, until: Ns) -> Checked<Session<'_, 'a, K, M, C, T>> {
        if self.role != role {
            return Err(Stop::Enrollment);
        }
        // Rotate against a fresh clock sample. A stale `last` would keep an
        // already expired completed record and refuse every later call.
        self.tick(until)?;
        self.rotate(|rt| rt.cookies.len() >= CAP);
        if self.cookies.len() >= CAP {
            // Transient under rotation: drain the pending connection the
            // listener woke for, so the peer sees an immediate close and the
            // next wait blocks instead of waking again for the same peer.
            if role == Role::Service && self.rotates() {
                let _refused = self.kernel.open(role, until);
            }
            return Err(Stop::Capacity);
        }
        // Production: an unavailable own view is lost custody, which no later
        // connection can clear. Proof 2 keeps the audited per-call Missing.
        let rotates = self.rotates();
        let own = self.custody.observe(None, until).map_err(|Missing| {
            if rotates {
                Stop::Custody
            } else {
                Stop::Missing
            }
        })?;
        if own != self.pins.view {
            return Err(Stop::Custody);
        }
        self.tick(until)?;
        self.draining.retain(|(deadline, _)| *deadline > self.last);
        let conn = self.kernel.open(role, until)?;
        self.tick(until)?;
        let socket = self.kernel.socket(&conn.socket, until)?;
        let (candidate, service) = match role {
            Role::Candidate => (socket.local, socket.peer),
            Role::Service => (socket.peer, socket.local),
        };
        if !self.candidate.admits(candidate)
            || !service.valid()
            || socket.local.pid == socket.peer.pid
            || socket.local.uid == socket.peer.uid
            || !socket.peer_pidfs.valid()
            || !socket.passcred
            || !socket.passpidfd
            || socket.cookie == 0
            || self.cookies.contains(&socket.cookie)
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
        // Authenticate the peer against the manager and the enrolled view
        // before it may hold a ledger slot. A refused peer leaves no record.
        session.check()?;
        if !session.rt.cookies.insert(session.socket.cookie) {
            return Err(Stop::Peer);
        }
        Ok(session)
    }
}

// Missing can mean a departed peer (pidfd or manager) or lost local
// evidence (clock or custody). Keep the source until the drain decision.
enum CheckFailure {
    Peer(Stop),
    Local(Stop),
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
    fn live(&mut self) -> Result<(), CheckFailure> {
        let k = &mut self.rt.kernel;
        let missing = |Missing| CheckFailure::Peer(Stop::Missing);
        if k.socket(&self.conn.socket, self.until).map_err(missing)? != self.socket
            || !k
                .live(&self.conn.original, self.until)
                .map_err(missing)?
                .matches(self.socket.peer, self.socket.peer_pidfs)
        {
            return Err(CheckFailure::Peer(Stop::Peer));
        }
        self.tick().map_err(CheckFailure::Local)?;
        Ok(())
    }
    fn observe_manager(&mut self) -> Result<Managed, CheckFailure> {
        self.rt
            .manager
            .observe(&self.conn.original, self.until)
            .map_err(|Missing| CheckFailure::Peer(Stop::Missing))
    }
    fn check(&mut self) -> Checked<Ns> {
        self.check_bracket().map_err(|failure| match failure {
            CheckFailure::Peer(stop) | CheckFailure::Local(stop) => stop,
        })
    }
    fn check_bracket(&mut self) -> Result<Ns, CheckFailure> {
        use CheckFailure::{Local, Peer};

        self.tick().map_err(Local)?;
        self.live()?;
        let first = self.observe_manager()?;
        self.tick().map_err(Local)?;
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
            return Err(Peer(Stop::Manager));
        }
        if self
            .rt
            .custody
            .observe(Some(&self.conn.original), self.until)
            .map_err(|Missing| Local(Stop::Missing))?
            != pins.view
        {
            return Err(Local(Stop::Custody));
        }
        self.tick().map_err(Local)?;
        if self.observe_manager()? != first {
            return Err(Peer(Stop::Manager));
        }
        self.tick().map_err(Local)?;
        self.live()?;
        self.managed = Some(first);
        self.tick().map_err(Local)
    }

    fn send(&mut self, bytes: &[u8], cap: usize) -> Checked<()> {
        self.send_and_shutdown(bytes, cap)?;
        self.check()?;
        Ok(())
    }

    fn send_and_shutdown(&mut self, bytes: &[u8], cap: usize) -> Checked<()> {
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

// Use the actual owner call site. Stored values never enter the wire context.
pub(super) use crate::service::lookup_site::LinuxOwnerLookup as Site;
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
    fn verify_complete(
        &mut self,
        answers: Lookups<'_>,
        packing: [lookup::Packing; 2],
    ) -> Result<(), lookup::Error> {
        self.check()?;
        self.evidence.verify_complete(answers, packing)?;
        self.check()
    }
    fn verify_reply(&mut self, host: Lookups<'_>) -> Result<(), lookup::Error> {
        self.check()?;
        self.evidence.verify_reply(host)?;
        self.check()
    }
}
// Non-test proof builds have exactly one dispatch and no script parameter.
fn dispatch(
    login: &str,
    evidence: &mut impl Qualification,
    #[cfg(test)] script: Option<&mut tests::Script>,
) -> Result<lookup::Records, lookup::Error> {
    #[cfg(test)]
    if let Some(script) = script {
        return script.scripted(login, evidence);
    }
    #[cfg(target_os = "linux")]
    {
        lookup::resolve_default(login, evidence)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(lookup::Error::Unverified)
    }
}

fn resolve<Q: Qualification>(
    login: &str,
    #[cfg(test)] script: Option<&mut tests::Script>,
    evidence: Q,
    boundary: impl FnMut() -> Checked<()>,
) -> Checked<(lookup::Records, Q)> {
    let mut guard = Guard {
        boundary,
        evidence,
        login,
        failed: None,
    };
    let records = dispatch(
        login,
        &mut guard,
        #[cfg(test)]
        script,
    )
    .map_err(|e| guard.failed.unwrap_or(Stop::Lookup(e)))?;
    Ok((records, guard.evidence))
}

impl<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock> Runtime<'_, K, M, C, T> {
    /// Only the candidate decides. Use the original trusted call deadline
    /// (including earlier local work). This result never grants authority.
    #[cfg(target_os = "linux")]
    pub(super) fn client<Q: Qualification>(
        &mut self,
        site: Site<'_>,
        until: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
    ) -> Checked<Agreement> {
        self.client_inner(
            site,
            until,
            qualify,
            #[cfg(test)]
            None,
        )
    }

    fn client_inner<Q: Qualification>(
        &mut self,
        site: Site<'_>,
        until: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
        #[cfg(test)] script: Option<&mut tests::Script>,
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
        // Scope both libc observations to one challenge. Even a failed
        // candidate lookup consumes it before it can leave this process.
        let (local_uid, local_gid) = snapshot.local_ids();
        let challenge = self.kernel.challenge(until)?;
        self.burn(challenge, until)?;
        let original = Call {
            operation,
            challenge,
            epoch: view.epoch,
            deadline_ns: until,
            local_uid,
            local_gid,
            login,
        };
        let (candidate, mut qualified) = resolve(
            login,
            #[cfg(test)]
            script,
            qualify(original)?,
            || {
                self.tick(until)?;
                if self.custody.observe(None, until)? != view {
                    return Err(Stop::Custody);
                }
                self.tick(until).map(|_| ())
            },
        )?;
        let mut session = self.begin(Role::Candidate, until)?;
        let cookie = session.socket.cookie;
        let decided = round_trip(&mut session, original, &candidate, &mut qualified, snapshot);
        drop(session);
        // Only a finished exchange, its connection now closed, may rotate.
        // Every other refusal keeps its challenge and cookie for the boot.
        if matches!(decided, Ok(_) | Err(Stop::Compare(_))) {
            self.complete(challenge, cookie, until);
        }
        decided
    }

    /// Accept once under an independent finite horizon. Reject any larger
    /// wire deadline. Tighten before EOF, qualification or reply. The
    /// service knows only its enrollment and the authenticated request.
    /// A successful send is never evidence of the client's decision.
    #[cfg(target_os = "linux")]
    pub(super) fn serve<Q: Qualification>(
        &mut self,
        horizon: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
    ) -> Checked<()> {
        self.serve_inner(
            horizon,
            qualify,
            #[cfg(test)]
            None,
        )
    }

    fn serve_inner<Q: Qualification>(
        &mut self,
        horizon: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
        #[cfg(test)] script: Option<&mut tests::Script>,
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
        session.rt.burn(request.challenge, request.deadline_ns)?;
        // The peer may leave its write side open. The receive in end() must
        // already be covered by the shorter cutoff, even if it never returns.
        session.rt.custody.limit(session.until)?;
        session.end()?;
        let evidence = qualify(request)?;
        let (facts, _qualified) = resolve(
            request.login,
            #[cfg(test)]
            script,
            evidence,
            || session.check().map(|_| ()),
        )?;
        let reply = codec::encode_reply(request, facts.lookups(), session.check()?)?;
        session.send_and_shutdown(&reply, codec::MAX_REPLY)?;
        // The client can consume EOF and exit during this final check.
        // Drain a peer refusal without completing it. Local failures close now.
        let checked = match session.check_bracket() {
            Ok(_) => Ok(()),
            Err(CheckFailure::Peer(stop)) => Err(stop),
            Err(CheckFailure::Local(stop)) => return Err(stop),
        };
        let (cookie, until) = (session.socket.cookie, session.until);
        session.rt.draining.push((until, session.conn));
        checked?;
        session.rt.complete(request.challenge, cookie, until);
        Ok(())
    }
}

// The candidate's request, reply and final custody, on one authenticated
// session. Any error leaves the burned challenge and cookie in the ledger.
fn round_trip<K: Kernel, M: Manager<K::Pidfd>, C: Custody<K::Pidfd>, T: Clock, Q: Qualification>(
    session: &mut Session<'_, '_, K, M, C, T>,
    original: Call<'_>,
    candidate: &lookup::Records,
    qualified: &mut Q,
    snapshot: Snapshot<'_>,
) -> Checked<Agreement> {
    let bytes = codec::encode_request(original, session.check()?)?;
    session.send(&bytes, codec::MAX_REQUEST)?;
    let mut packet = [0; codec::MAX_REPLY];
    let n = session.packet(&mut packet)?;
    let received = session.end()?;
    let mut groups = [0; codec::GROUPS];
    let host = codec::decode_reply(&packet[..n], original, received, &mut groups)?;
    qualified.verify_reply(host).map_err(Stop::Lookup)?;
    snapshot.finish(
        Answers {
            candidate: candidate.lookups(),
            host,
        },
        session,
    )
}

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod tests;
