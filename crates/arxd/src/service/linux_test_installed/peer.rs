//! ADR 0101 D2-2 C3: (c) peer authentication of the registered M1 pair, the A transport's
//! use-time validity, and the provisional P2 session's pure rules.
//!
//! This module holds the portable, kernel-free parts so every rule runs in hosted tests:
//!
//! - [`Sender`] is the kernel's `SCM_CREDENTIALS` identity of one received span.
//! - [`Latch`] invalidates a generation, lane or channel permanently. Nothing resets it.
//! - [`shortened`] is the only cutoff arithmetic: an exchange may shorten the enclosing
//!   operation cutoff to `entry + limit`, never extend it. A registered exchange shortens
//!   the **shared** context cutoff ([`OperationContext::shorten`]), so the whole operation,
//!   nested exchanges included, stays inside one budget.
//! - [`OperationContext`] is the scoped, synchronous `RequestScope` context: the immutable
//!   original binding (registration, generation, request, attempt, purpose and the original
//!   issuer view), one shared earliest cutoff, cancellation and a revocation hook. It is
//!   entered on a thread through an RAII [`ScopeGuard`] (not `Send`), propagated explicitly
//!   (clone and re-enter) across workers, attempts, `Held` and polls, and a missing,
//!   replaced or mismatched context refuses. No global "latest" binding exists.
//! - [`lock_until`] bounds every authority mutex acquisition by the caller's absolute
//!   cutoff and fails closed on poison.
//! - [`bracketed_roster`], [`filter_evidence`], [`actor_task`] and [`supervisor_task`] are
//!   the self-census rules: a stable task roster read before and after, and every task's
//!   IDs, groups, five capability masks, `NoNewPrivs`, inherited seccomp filter and
//!   placement.
//! - [`check_actor_peer`] / [`check_supervisor_peer`] are the per-lane role tables.
//! - [`grant_request`], [`auth_reply`] and [`payload_fault`] fix the `ARXAUTH1` framing
//!   (33-byte request, 177-byte reply). The child verb stays closed in production.
//! - The actor waits for ordinary lane traffic after acknowledging issuer readiness.
//!
//! The Linux kernel paths (credential-aware streams, the registered pair and link, the
//! manager query and the self-censuses) live in the `wire` and `registered` children. Every
//! kernel, manager, ACL and cgroup path there is **unverified on real hardware**.
#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    marker::PhantomData,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod generation;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod registered;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod use_time;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod wire;

#[cfg(test)]
mod tests;

/// The exchange limit of one `ARXAUTH1` round trip (`installed.rs` `DEADLINE`).
pub(crate) const EXCHANGE_LIMIT: Duration = Duration::from_secs(2);
pub(crate) const AUTH_MAGIC: &[u8; 8] = b"ARXAUTH1";
pub(crate) const AUTH_REQUEST: usize = 33;
pub(crate) const AUTH_PAYLOAD: usize = 152;
pub(crate) const AUTH_REPLY: usize = 8 + 1 + 16 + AUTH_PAYLOAD;
pub(crate) const VERB_GRANT: u8 = 1;
pub(crate) const VERB_CHILD: u8 = 2;
/// The only KVM API a child binding may attest.
const KVM_API: u32 = 12;

/// The kernel sender of one received span (`SCM_CREDENTIALS`), or a peer's `SO_PEERCRED`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Sender {
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// A permanent invalidation latch shared by every clone.
#[derive(Clone, Debug, Default)]
pub(crate) struct Latch(Arc<AtomicBool>);

impl Latch {
    pub(crate) fn trip(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub(crate) fn tripped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The earlier of the enclosing cutoff and `entry + limit`: never later than either.
pub(crate) fn shortened(enclosing: Option<Instant>, entry: Instant, limit: Duration) -> Instant {
    let own = entry.checked_add(limit).unwrap_or(entry);
    enclosing.map_or(own, |cutoff| cutoff.min(own))
}

/// The lock-wait slice of a bounded mutex acquisition.
const LOCK_SLICE: Duration = Duration::from_millis(1);

/// Acquires `lock` before the absolute `until`, never blocking past it. A poisoned mutex
/// is a refusal, never recovered.
///
/// # Errors
///
/// The cutoff passed while another holder kept the lock, or the lock is poisoned.
pub(crate) fn lock_until<T: ?Sized>(
    lock: &Mutex<T>,
    until: Instant,
) -> anyhow::Result<MutexGuard<'_, T>> {
    loop {
        match lock.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => anyhow::bail!("authority lock poisoned"),
            Err(TryLockError::WouldBlock) => {
                let left = until.saturating_duration_since(Instant::now());
                anyhow::ensure!(!left.is_zero(), "authority lock contended past the cutoff");
                std::thread::sleep(LOCK_SLICE.min(left));
            }
        }
    }
}
/// `at` as nanoseconds after `base`: `0` for anything not after it, saturating far ahead.
fn after(base: Instant, at: Instant) -> u64 {
    u64::try_from(at.saturating_duration_since(base).as_nanos()).unwrap_or(u64::MAX)
}

/// Why a scoped operation refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScopeFault {
    /// A registered call ran with no entered context.
    Missing,
    /// Another context was entered while this one was active.
    Replaced,
    /// The entered context is not the one this call was bound to.
    Mismatched,
    Cancelled,
    Revoked,
    Expired,
}

/// The revocation state a context consults at every check. C3 installs a local latch; C4
/// supplies the supervisor's shared read-only generation object through the same hook.
pub(crate) trait Revocation: Send + Sync {
    fn revoked(&self) -> bool;
}

impl Revocation for Latch {
    fn revoked(&self) -> bool {
        self.tripped()
    }
}

/// The original issuer view an operation is bound to: the enrollment and issuer epoch the
/// issuer's first verified grant named.
pub(crate) type IssuerView = ([u8; 16], [u8; 16]);

/// The issuer view a verified grant payload names: its enrollment and issuer epoch.
pub(crate) fn grant_view(payload: &[u8; AUTH_PAYLOAD]) -> IssuerView {
    (id_at(payload, 0), id_at(payload, 16))
}

/// What an operation context may authorize.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Purpose {
    /// Issuer-open's bounded reverse witness before any guest request: grant reads only.
    EnrollmentOnly,
    /// One guest operation attempt: grants and its own child binding.
    Operation,
}

/// The immutable original binding of one operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OperationBinding {
    /// The registered launch ID (never the manager invocation).
    pub(crate) registration: [u8; 16],
    pub(crate) generation: u64,
    pub(crate) request: [u8; 16],
    pub(crate) attempt: [u8; 16],
    pub(crate) purpose: Purpose,
    /// The original issuer view. `None` only for issuer-open's enrollment-only context,
    /// whose first verified grant pins the channel's view; a guest operation must carry it.
    pub(crate) issuer: Option<IssuerView>,
}

impl OperationBinding {
    /// An operation is bound to an issuer view; only enrollment may open one.
    pub(crate) fn well_formed(&self) -> bool {
        match self.purpose {
            Purpose::EnrollmentOnly => self.issuer.is_none() && self.attempt == [0; 16],
            Purpose::Operation => self
                .issuer
                .is_some_and(|(enrollment, epoch)| enrollment != [0; 16] && epoch != [0; 16]),
        }
    }
}

struct ContextInner {
    binding: OperationBinding,
    /// The cutoff's origin: never later than the original cutoff or the creation time.
    base: Instant,
    /// The shared earliest cutoff in nanoseconds after `base`. Lock-free (it is read inside
    /// effect sections) and only ever lowered. A cutoff before `base` is stored as `base`,
    /// which is already past at every check.
    cutoff: AtomicU64,
    revocation: Arc<dyn Revocation>,
    cancelled: Latch,
    /// The one issuer (its address while borrowed) this operation's child uses bind to.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        )),
        allow(dead_code, reason = "only the Linux child row binds an issuer")
    )]
    issuer: OnceLock<usize>,
}

/// One operation's scoped context. Clones share the binding, the earliest cutoff,
/// cancellation and revocation; nothing in it can be extended or rebound.
#[derive(Clone)]
pub(crate) struct OperationContext(Arc<ContextInner>);

thread_local! {
    static CURRENT: RefCell<Option<OperationContext>> = const { RefCell::new(None) };
}

/// The RAII entry of a context on this thread. Not `Send`: a worker re-enters its own clone.
pub(crate) struct ScopeGuard {
    previous: Option<OperationContext>,
    _thread: PhantomData<*const ()>,
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CURRENT.with(|current| *current.borrow_mut() = previous);
    }
}

impl OperationContext {
    pub(crate) fn new(
        binding: OperationBinding,
        cutoff: Instant,
        revocation: Arc<dyn Revocation>,
    ) -> Self {
        let base = cutoff.min(Instant::now());
        Self(Arc::new(ContextInner {
            binding,
            base,
            cutoff: AtomicU64::new(after(base, cutoff)),
            revocation,
            cancelled: Latch::default(),
            issuer: OnceLock::new(),
        }))
    }

    /// Issuer-open's bounded enrollment-only context: grant reads, no guest operation.
    pub(crate) fn enrollment_only(
        registration: [u8; 16],
        generation: u64,
        cutoff: Instant,
        revocation: Arc<dyn Revocation>,
    ) -> Self {
        Self::new(
            OperationBinding {
                registration,
                generation,
                request: [0; 16],
                attempt: [0; 16],
                purpose: Purpose::EnrollmentOnly,
                issuer: None,
            },
            cutoff,
            revocation,
        )
    }

    pub(crate) fn binding(&self) -> OperationBinding {
        self.0.binding
    }

    /// The shared earliest cutoff. One atomic load: it never blocks.
    pub(crate) fn cutoff(&self) -> Instant {
        let nanos = self.0.cutoff.load(Ordering::SeqCst);
        self.0
            .base
            .checked_add(Duration::from_nanos(nanos))
            .unwrap_or(self.0.base)
    }

    /// Shortens the shared earliest cutoff to at most `until` and returns it. It never
    /// extends: a later, longer limit leaves the earlier cutoff in force. Lock-free.
    pub(crate) fn shorten(&self, until: Instant) -> Instant {
        self.0
            .cutoff
            .fetch_min(after(self.0.base, until), Ordering::SeqCst);
        self.cutoff()
    }

    pub(crate) fn cancel(&self) {
        self.0.cancelled.trip();
    }

    /// Binds this operation's child uses to one issuer: the first binding holds, any other
    /// issuer refuses. The address only distinguishes issuers; it authenticates nothing.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        )),
        allow(dead_code, reason = "only the Linux child row binds an issuer")
    )]
    pub(crate) fn bind_issuer(&self, issuer: usize) -> Result<(), ScopeFault> {
        let bound = *self.0.issuer.get_or_init(|| issuer);
        (bound == issuer)
            .then_some(())
            .ok_or(ScopeFault::Mismatched)
    }

    /// Cancellation, revocation and the earliest cutoff, in that order. A malformed binding
    /// (an operation without its issuer view) is cancelled. Nonblocking: atomics, the
    /// immutable binding and the revocation hook's own nonblocking read only.
    pub(crate) fn check(&self, now: Instant) -> Result<(), ScopeFault> {
        if self.0.cancelled.tripped() || !self.0.binding.well_formed() {
            return Err(ScopeFault::Cancelled);
        }
        if self.0.revocation.revoked() {
            return Err(ScopeFault::Revoked);
        }
        if now >= self.cutoff() {
            return Err(ScopeFault::Expired);
        }
        Ok(())
    }

    /// Whether `verb` with `arg` is inside this binding: a grant read needs the zero
    /// argument; a child binding is only this operation's own nonzero attempt.
    pub(crate) fn permits(&self, verb: u8, arg: [u8; 16]) -> bool {
        let b = self.0.binding;
        match (verb, b.purpose) {
            (VERB_GRANT, _) => arg == [0; 16],
            (VERB_CHILD, Purpose::Operation) => arg != [0; 16] && arg == b.attempt,
            _ => false,
        }
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Enters this context on the current thread for one synchronous call. Re-entering the
    /// same context nests; entering a different one while another is active refuses.
    pub(crate) fn enter(&self) -> Result<ScopeGuard, ScopeFault> {
        CURRENT.with(|current| {
            let mut current = current.borrow_mut();
            if current.as_ref().is_some_and(|active| !active.same(self)) {
                return Err(ScopeFault::Replaced);
            }
            let previous = current.replace(self.clone());
            Ok(ScopeGuard {
                previous,
                _thread: PhantomData,
            })
        })
    }

    /// The context entered on this thread, if any.
    pub(crate) fn current() -> Option<Self> {
        CURRENT.with(|current| current.borrow().clone())
    }

    /// This exact context is the one entered on this thread.
    pub(crate) fn expect_current(&self) -> Result<(), ScopeFault> {
        match Self::current() {
            None => Err(ScopeFault::Missing),
            Some(active) if active.same(self) => Ok(()),
            Some(_) => Err(ScopeFault::Mismatched),
        }
    }
}

/// The challenge of an exact 33-byte grant request (verb 1, zero argument). Every other
/// request, including the still-closed child verb, is `None`.
pub(crate) fn grant_request(request: &[u8]) -> Option<[u8; 16]> {
    let request: &[u8; AUTH_REQUEST] = request.try_into().ok()?;
    (request[0] == VERB_GRANT && request[17..].iter().all(|b| *b == 0))
        .then(|| request[1..17].try_into().ok())
        .flatten()
}

/// The exact 177-byte reply echoing `verb` and `challenge`.
pub(crate) fn auth_reply(
    verb: u8,
    challenge: [u8; 16],
    payload: &[u8; AUTH_PAYLOAD],
) -> [u8; AUTH_REPLY] {
    let mut reply = [0; AUTH_REPLY];
    reply[..8].copy_from_slice(AUTH_MAGIC);
    reply[8] = verb;
    reply[9..25].copy_from_slice(&challenge);
    reply[25..].copy_from_slice(payload);
    reply
}

/// Which refusal a malformed payload maps to (`Refusal::Binding` or `Refusal::Child`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PayloadFault {
    Binding,
    Child,
}

fn id_at(payload: &[u8; AUTH_PAYLOAD], at: usize) -> [u8; 16] {
    let mut id = [0; 16];
    id.copy_from_slice(&payload[at..at + 16]);
    id
}

/// Validates a verb's payload inside the exchange, before it disarms retirement. A grant
/// must carry nonzero identities with distinct invocations and, when `invocations` is
/// registered, exactly `(manager invocation, launch ID)`; a child binding must carry a
/// nonzero operation, KVM API 12, a nonzero policy and zero padding.
pub(crate) fn payload_fault(
    verb: u8,
    payload: &[u8; AUTH_PAYLOAD],
    invocations: Option<([u8; 16], [u8; 16])>,
) -> Option<PayloadFault> {
    match verb {
        VERB_GRANT => {
            let ids: Vec<[u8; 16]> = (0..7).map(|i| id_at(payload, i * 16)).collect();
            let generation = u64::from_le_bytes(payload[112..120].try_into().ok()?);
            let pair = (ids[3], ids[4]);
            let ok = ids.iter().all(|id| *id != [0; 16])
                && pair.0 != pair.1
                && invocations.is_none_or(|expected| expected == pair)
                && generation != 0
                && payload[120..].iter().any(|b| *b != 0);
            (!ok).then_some(PayloadFault::Binding)
        }
        VERB_CHILD => {
            let api = u32::from_le_bytes(payload[16..20].try_into().ok()?);
            let generation = u64::from_le_bytes(payload[20..28].try_into().ok()?);
            let ok = id_at(payload, 0) != [0; 16]
                && api == KVM_API
                && generation != 0
                && payload[28..60].iter().any(|b| *b != 0)
                && payload[60..].iter().all(|b| *b == 0);
            (!ok).then_some(PayloadFault::Child)
        }
        _ => Some(PayloadFault::Binding),
    }
}

/// What one side observed of its connected peer before any protocol byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PeerSeen {
    /// `SO_PEERCRED`.
    pub(crate) credentials: Sender,
    /// pidfs `(dev, ino)` of `SO_PEERPIDFD`.
    pub(crate) pidfs: (u64, u64),
    /// The peer pidfd and the socket are live (no exit, no hangup).
    pub(crate) live: bool,
}

/// Why a lane peer refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerFault {
    Exited,
    Credentials,
    /// The connected task is not the original registered role handle.
    Handle,
    /// The peer is (or claims to be) the unit's main process in the wrong role.
    Role,
}

/// The supervisor's table for one accepted actor lane: the birth child, as the owner, the
/// original spawn-time task, and never the supervisor itself.
pub(crate) fn check_actor_peer(
    seen: &PeerSeen,
    child: Sender,
    birth_pidfs: (u64, u64),
    supervisor_pid: u32,
) -> Result<(), PeerFault> {
    if !seen.live {
        return Err(PeerFault::Exited);
    }
    if child.uid == 0 || child.gid == 0 || seen.credentials != child {
        return Err(PeerFault::Credentials);
    }
    if birth_pidfs == (0, 0) || seen.pidfs != birth_pidfs {
        return Err(PeerFault::Handle);
    }
    if child.pid == supervisor_pid {
        return Err(PeerFault::Role);
    }
    Ok(())
}

/// The actor's table for one connected lane: the registered supervisor as root, the same
/// task as the registration peer, and never the actor itself.
pub(crate) fn check_supervisor_peer(
    seen: &PeerSeen,
    supervisor: Sender,
    registration_pidfs: (u64, u64),
    own_pid: u32,
) -> Result<(), PeerFault> {
    if !seen.live {
        return Err(PeerFault::Exited);
    }
    if (supervisor.uid, supervisor.gid) != (0, 0) || seen.credentials != supervisor {
        return Err(PeerFault::Credentials);
    }
    if registration_pidfs == (0, 0) || seen.pidfs != registration_pidfs {
        return Err(PeerFault::Handle);
    }
    if supervisor.pid == own_pid {
        return Err(PeerFault::Role);
    }
    Ok(())
}

/// The unit cgroup of a side whose own single unified `/proc/self/cgroup` line ends in
/// exactly `/<leaf>` (`supervisor` or `actor/process`). `None` for anything else.
pub(crate) fn unit_cgroup(own: &str, leaf: &str) -> Option<String> {
    let mut lines = own.lines();
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return None;
    };
    let path = line.strip_prefix("0::")?;
    let unit = path.strip_suffix(leaf)?.strip_suffix('/')?;
    let clean = unit.starts_with('/')
        && unit.len() > 1
        && !unit.ends_with('/')
        && unit
            .split('/')
            .skip(1)
            .all(|c| !c.is_empty() && c != "." && c != "..");
    clean.then(|| unit.to_owned())
}

/// Most tasks a self-census accepts.
pub(crate) const ROSTER_MAX: usize = 64;

/// One bracketed self-census: the task roster is read, every task is read and checked, and
/// the roster read again must be the same bounded set. Both reads must list `main`, the
/// thread-group leader, so its absence is never mistaken for churn. The TIDs are kept and
/// returned; a task that appears, exits or is replaced in between refuses.
///
/// # Errors
///
/// An unreadable, oversized or changed roster, one without `main`, or any refused task.
/// Only a changed roster is [`Churn`].
pub(crate) fn bracketed_roster(
    main: u32,
    mut roster: impl FnMut() -> anyhow::Result<Vec<u32>>,
    mut task: impl FnMut(u32) -> anyhow::Result<()>,
) -> anyhow::Result<Vec<u32>> {
    let mut read = || -> anyhow::Result<Vec<u32>> {
        let mut tids = roster()?;
        tids.sort_unstable();
        tids.dedup();
        anyhow::ensure!(
            tids.len() <= ROSTER_MAX && !tids.contains(&0),
            "task roster bound"
        );
        anyhow::ensure!(tids.contains(&main), "task roster lacks its main thread");
        Ok(tids)
    };
    let before = read()?;
    for tid in &before {
        task(*tid)?;
    }
    if read()? != before {
        return Err(Churn("task roster changed during the census").into());
    }
    Ok(before)
}

/// Transient task churn seen by one roster census: a non-main task that exited mid-census,
/// or a roster that changed between its two reads. Only [`retry_churn`] ever retries it;
/// [`bracketed_roster`] itself still refuses it at once.
#[derive(Debug)]
pub(crate) struct Churn(pub(crate) &'static str);

impl std::fmt::Display for Churn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Churn {}

/// Whole census attempts before persistent churn fails closed.
#[cfg(target_os = "linux")]
pub(crate) const CHURN_ATTEMPTS: u32 = 8;
#[cfg(target_os = "linux")]
const CHURN_PAUSE: Duration = Duration::from_millis(2);

/// Runs one whole `census` up to [`CHURN_ATTEMPTS`] times, pausing [`CHURN_PAUSE`] after
/// each attempt that failed only with [`Churn`]. Every other error, and the last attempt's
/// churn, returns at once, so an accepted result is always one complete census.
#[cfg(target_os = "linux")]
pub(crate) fn retry_churn<T>(mut census: impl FnMut() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let mut attempt = 1;
    loop {
        match census() {
            Err(error) if attempt < CHURN_ATTEMPTS && error.downcast_ref::<Churn>().is_some() => {
                attempt += 1;
                std::thread::sleep(CHURN_PAUSE);
            }
            done => return done,
        }
    }
}

/// `error` is a procfs entry whose task is gone: `ENOENT` at the open, or `ESRCH` when the
/// task exits between the open and the read.
#[cfg(target_os = "linux")]
pub(crate) fn vanished(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
    })
}

fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    let mut values = status.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.trim())
    });
    match (values.next(), values.next()) {
        (Some(value), None) => Some(value),
        _ => None,
    }
}

/// The inherited seccomp filter evidence of one task status: `Seccomp: 2` (filter mode) and
/// its nonzero `Seccomp_filters` count. `None` for anything else.
pub(crate) fn filter_evidence(status: &str) -> Option<u64> {
    let count: u64 = status_field(status, "Seccomp_filters")?.parse().ok()?;
    (status_field(status, "Seccomp")? == "2" && count != 0).then_some(count)
}

/// One actor task: the enrolled non-root profile (`check_actor_status`: four equal IDs, no
/// groups, `NoNewPrivs`, five empty capability masks) with exactly the enrolled IDs, the
/// pinned inherited filter, and the exact unified placement line `0::<unit>/actor/process`.
///
/// # Errors
///
/// Any difference.
pub(crate) fn actor_task(
    status: &str,
    cgroup: &str,
    owner: (u32, u32),
    filters: u64,
    unit: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        super::actor::check_actor_status(status)? == owner,
        "actor task changed credentials"
    );
    anyhow::ensure!(
        filter_evidence(status) == Some(filters),
        "actor task lost its inherited filter"
    );
    anyhow::ensure!(
        cgroup == format!("0::{unit}/actor/process\n"),
        "actor task placement"
    );
    Ok(())
}

/// One supervisor task: `profile` is the caller's closed (or, for the pinned main of an
/// `Eligible` slot only, eligible) root profile verdict; the task's groups are the pinned
/// main's, its inherited filter the pinned one, and its unified placement exactly
/// `0::<unit>/supervisor`.
///
/// # Errors
///
/// Any difference.
pub(crate) fn supervisor_task(
    status: &str,
    cgroup: &str,
    profile: bool,
    (groups, filters): (&str, u64),
    unit: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(profile, "supervisor task profile");
    anyhow::ensure!(
        status_field(status, "Groups") == Some(groups),
        "supervisor task groups"
    );
    anyhow::ensure!(
        filter_evidence(status) == Some(filters),
        "supervisor task lost its inherited filter"
    );
    anyhow::ensure!(
        cgroup == format!("0::{unit}/supervisor\n"),
        "supervisor task placement"
    );
    Ok(())
}

/// The supervisor's pinned task facts from its main status: `(groups, filter count)`.
pub(crate) fn supervisor_pins(status: &str) -> Option<(String, u64)> {
    Some((
        status_field(status, "Groups")?.to_owned(),
        filter_evidence(status)?,
    ))
}

/// Wait without consuming a byte or starting a worker. Only the supervisor
/// can send the first normal frame, after publication. A failed P3 or shipping
/// check shuts down the lanes. Hangup, revocation and expiry win even with
/// queued data. The generation has no pollable fd, so sample it between waits.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn join_issuer_ready(
    request: std::os::fd::BorrowedFd<'_>,
    control: std::os::fd::BorrowedFd<'_>,
    authority: std::os::fd::BorrowedFd<'_>,
    revocation: &dyn Revocation,
    until: Instant,
) -> anyhow::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let remaining = || -> anyhow::Result<Duration> {
        anyhow::ensure!(!revocation.revoked(), "issuer-ready link revoked");
        let left = until.saturating_duration_since(Instant::now());
        anyhow::ensure!(!left.is_zero(), "issuer-ready join expired");
        Ok(left)
    };
    let mut lanes = [request, control, authority]
        .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN | PollFlags::RDHUP));
    loop {
        let slice = Timespec::try_from(remaining()?.min(Duration::from_millis(100)))?;
        match poll(&mut lanes, Some(&slice)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(_) => break,
            Err(error) => return Err(error.into()),
        }
    }
    remaining()?;
    anyhow::ensure!(
        lanes[2].revents().is_empty()
            && lanes[..2]
                .iter()
                .all(|lane| (lane.revents() - PollFlags::IN).is_empty())
            && lanes[..2]
                .iter()
                .any(|lane| lane.revents().contains(PollFlags::IN)),
        "supervisor retired before actor dispatch"
    );
    Ok(())
}
