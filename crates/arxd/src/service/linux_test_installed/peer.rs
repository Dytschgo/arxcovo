//! ADR 0101 D2-2 C3: (c) peer authentication of the registered M1 pair, the A transport's
//! use-time validity, and the provisional P2 session's pure rules.
//!
//! This module holds the portable, kernel-free parts so every rule runs in hosted tests:
//!
//! - [`Sender`] is the kernel's `SCM_CREDENTIALS` identity of one received span.
//! - [`Latch`] invalidates a generation, lane or channel permanently. Nothing resets it.
//! - [`shortened`] is the only cutoff arithmetic: an exchange may shorten the enclosing
//!   operation cutoff to `entry + limit`, never extend it.
//! - [`OperationContext`] is the scoped, synchronous `RequestScope` context: the immutable
//!   original binding, one shared earliest cutoff, cancellation and a revocation hook. It is
//!   entered on a thread through an RAII [`ScopeGuard`] (not `Send`), propagated explicitly
//!   (clone and re-enter) across workers, attempts, `Held` and polls, and a missing,
//!   replaced or mismatched context refuses. No global "latest" binding exists.
//! - [`check_actor_peer`] / [`check_supervisor_peer`] are the per-lane role tables.
//! - [`grant_request`], [`auth_reply`] and [`payload_fault`] fix the `ARXAUTH1` framing
//!   (33-byte request, 177-byte reply). The child verb stays closed in production.
//! - [`join_issuer_ready`] always refuses: `issuer-ready` belongs to C5 and
//!   `attest_accepted` to PR D.
//!
//! The Linux kernel paths (credential-aware streams, the registered pair and link, the
//! manager query and the self-censuses) live in the `wire` and `registered` children. Every
//! kernel, manager, ACL and cgroup path there is **unverified on real hardware**.
#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    marker::PhantomData,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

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

/// What an operation context may authorize.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Purpose {
    /// Issuer-open's bounded reverse witness before any guest request: grant reads only.
    EnrollmentOnly,
    /// One guest operation attempt: grants and its own child binding.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "C4/C5 enter guest operation contexts")
    )]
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
}

struct ContextInner {
    binding: OperationBinding,
    cutoff: Mutex<Instant>,
    revocation: Arc<dyn Revocation>,
    cancelled: Latch,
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
        Self(Arc::new(ContextInner {
            binding,
            cutoff: Mutex::new(cutoff),
            revocation,
            cancelled: Latch::default(),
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
            },
            cutoff,
            revocation,
        )
    }

    pub(crate) fn binding(&self) -> OperationBinding {
        self.0.binding
    }

    pub(crate) fn cutoff(&self) -> Instant {
        *self.0.cutoff.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Shortens the shared earliest cutoff to at most `until` and returns it. It never
    /// extends: a later, longer limit leaves the earlier cutoff in force.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "C4/C5 propagate nested operation limits")
    )]
    pub(crate) fn shorten(&self, until: Instant) -> Instant {
        let mut cutoff = self.0.cutoff.lock().unwrap_or_else(PoisonError::into_inner);
        *cutoff = (*cutoff).min(until);
        *cutoff
    }

    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "C4/C5 cancel guest operation contexts")
    )]
    pub(crate) fn cancel(&self) {
        self.0.cancelled.trip();
    }

    /// Cancellation, revocation and the earliest cutoff, in that order.
    pub(crate) fn check(&self, now: Instant) -> Result<(), ScopeFault> {
        if self.0.cancelled.tripped() {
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

/// The actor's thread census: every task's own status is the enrolled non-root profile
/// (`check_actor_status`) with exactly the enrolled IDs. An empty roster refuses.
pub(crate) fn actor_threads(statuses: &[String], owner: (u32, u32)) -> anyhow::Result<()> {
    anyhow::ensure!(!statuses.is_empty(), "empty actor thread roster");
    for status in statuses {
        anyhow::ensure!(
            super::actor::check_actor_status(status)? == owner,
            "actor thread changed credentials"
        );
    }
    Ok(())
}

/// The C3 provisional session never joins `issuer-ready`: C5 owns records 10–11 and PR D
/// owns `attest_accepted`. Neither side reaches dispatch, the actor slot, guest or control
/// workers, the grants registry, the heartbeat or the journal.
///
/// # Errors
///
/// Always.
pub(crate) fn join_issuer_ready() -> anyhow::Result<()> {
    anyhow::bail!("issuer-ready join is closed until D2-2 C5 and PR D")
}
