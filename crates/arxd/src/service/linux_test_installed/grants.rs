//! Revocable cross-process public effect grants (alignment §4.5/§4.6).
//!
//! The service registers an `EffectGrant` while its release guards are held and pushes the
//! wire form to the owner actor or storage worker. Each grant carries a `CLOCK_MONOTONIC`
//! deadline capped at `min(by, receipt expiry, now + LEASE_MS)`, so actor loss retires every
//! grant within the lease with no revoke. Shutdown immediately seals admission. An already
//! guarded `SQLite` commit finishes before its revoke becomes deliverable. The registry mutex
//! is a leaf after `public_gate` and is never held across an `.await` or an RPC. Effects the
//! actor reports after its last renewal stay charged until accounted `Delivered`. Issue is
//! private: production reaches it only through `issue_held`, which takes the held
//! `ReleaseCommitGuard` as its evidence. Heartbeat renewal is pushed over the actor session's
//! control lane (`ActorSession::spawn_heartbeat`), never behind a long guest request.
//!
//! Guest Start/Stop grants are minted by the actor proxy inside `DeliveryFence::deliver`. The
//! installed delivery fence arms one mint from its held guard for exactly the duration of that
//! synchronous transfer on that thread ([`armed`]); [`issue_armed`] spends it once. Outside an
//! armed transfer nothing can issue, so no grant ever exists without the held guards.
#![forbid(unsafe_code)]

mod armed;
#[cfg(test)]
use armed::{ARMED, Disarm, Mint};

use super::release::ReleaseCommitGuard;
pub(super) use armed::armed;
pub(crate) use armed::issue_armed;
use std::{
    collections::BTreeMap,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU8, Ordering},
    },
};

/// Heartbeat lease (an unrenewed grant expires this long after issue) and the fixed wire form.
pub(crate) const LEASE_MS: u64 = 2_000;
pub(crate) const GRANT_WIRE: usize = 101;
const MAGIC: &[u8; 4] = b"ARXG";

/// The single physical operation a grant may authorize.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantKind {
    Clone = 1,
    Start = 2,
    Stop = 3,
}

impl GrantKind {
    /// The wire kind byte of a guest grant; only Start and Stop cross to the actor.
    pub(crate) fn guest(code: u8) -> Option<Self> {
        match code {
            2 => Some(Self::Start),
            3 => Some(Self::Stop),
            _ => None,
        }
    }
}

/// One operation-scoped public effect grant. Fields are private: only
/// `GrantRegistry::issue` (private to this module) builds one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EffectGrant {
    grant_id: [u8; 16],
    boot: [u8; 16],
    operation: [u8; 16],
    kind: GrantKind,
    activation_digest: [u8; 32],
    epoch: u64,
    deadline_mono_ms: u64,
}

/// Inputs bound when the release guards are held at issue time.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GrantRequest {
    pub(crate) boot: [u8; 16],
    pub(crate) operation: [u8; 16],
    pub(crate) kind: GrantKind,
    pub(crate) activation_digest: [u8; 32],
    /// The caller's operation deadline, `CLOCK_MONOTONIC` ms.
    pub(crate) by_mono_ms: u64,
    /// `min(lh02, lh03).expires_monotonic_ms`.
    pub(crate) receipts_expire_mono_ms: u64,
}

impl EffectGrant {
    #[cfg(test)]
    pub(crate) fn grant_id(&self) -> [u8; 16] {
        self.grant_id
    }
    #[cfg(test)]
    pub(crate) fn deadline_mono_ms(&self) -> u64 {
        self.deadline_mono_ms
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(super) fn clone_deadline(self, vm: [u8; 16], operation: [u8; 16]) -> Option<u64> {
        // Clone grants use the wire's boot field for the VM, before any guest boot exists.
        (self.kind == GrantKind::Clone && self.boot == vm && self.operation == operation)
            .then_some(self.deadline_mono_ms)
    }
    /// The fixed-layout wire form pushed over the private actor protocol.
    pub(crate) fn wire(&self) -> [u8; GRANT_WIRE] {
        let mut out = [0; GRANT_WIRE];
        out[..4].copy_from_slice(MAGIC);
        out[4..20].copy_from_slice(&self.grant_id);
        out[20..36].copy_from_slice(&self.boot);
        out[36..52].copy_from_slice(&self.operation);
        out[52] = self.kind as u8;
        out[53..85].copy_from_slice(&self.activation_digest);
        out[85..93].copy_from_slice(&self.epoch.to_le_bytes());
        out[93..101].copy_from_slice(&self.deadline_mono_ms.to_le_bytes());
        out
    }
}

/// Actor-reported outcome of one effect that started under a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EffectReport {
    Delivered,
    Uncertain,
}

/// The actor's ACK of `Revoke(epoch)`: in-flight reached zero, then these
/// effects (started after its last renewal) were reported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RevokeAck {
    pub(crate) epoch: u64,
    pub(crate) effects: Vec<([u8; 16], EffectReport)>,
}

/// Largest number of effects one ACK may report (bounded by the actor protocol body).
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) const MAX_ACK_EFFECTS: usize = 128;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl RevokeAck {
    /// Strict wire form: epoch (8, LE), count (2, LE), then `count` × (grant id 16, report 1)
    /// with report `1` Delivered and `2` Uncertain. Anything else, or trailing data, refuses.
    pub(crate) fn decode(body: &[u8]) -> Option<Self> {
        let epoch = u64::from_le_bytes(body.get(..8)?.try_into().ok()?);
        let count = usize::from(u16::from_le_bytes(body.get(8..10)?.try_into().ok()?));
        if count > MAX_ACK_EFFECTS || body.len() != 10 + count * 17 {
            return None;
        }
        let effects = body[10..]
            .chunks_exact(17)
            .map(|e| {
                let report = match e[16] {
                    1 => EffectReport::Delivered,
                    2 => EffectReport::Uncertain,
                    _ => return None,
                };
                Some((e[..16].try_into().ok()?, report))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self { epoch, effects })
    }
}

/// Inverse disposition: `Revoked` only after a complete matching ACK with no
/// uncertain effect; otherwise the charges stay retained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RevokeOutcome {
    Revoked,
    Unconfirmed { charged: Vec<[u8; 16]> },
}

#[derive(Default)]
struct Inner {
    live: BTreeMap<[u8; 16], EffectGrant>,
    caps: BTreeMap<[u8; 16], u64>,
    charged: BTreeMap<[u8; 16], EffectReport>,
}

const CLOSING: u8 = 1;
const TAKEN: u8 = 2;

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
mod checkpoint;
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) use checkpoint::CheckpointGuard;

/// Service-side registry of outstanding grants for one release epoch.
pub(crate) struct GrantRegistry {
    epoch: u64,
    state: AtomicU8,
    inner: Mutex<Inner>,
    // Bound only after the runtime owns this exact published registry. The
    // journal cannot keep a retired runtime (or its release) alive.
    pub(super) runtime: std::sync::OnceLock<std::sync::Weak<super::runtime::InstalledTestRuntime>>,
}

impl GrantRegistry {
    pub(crate) fn new(epoch: u64) -> Option<Self> {
        (epoch != 0).then(|| Self {
            epoch,
            state: AtomicU8::new(0),
            inner: Mutex::default(),
            runtime: std::sync::OnceLock::new(),
        })
    }

    /// Shutdown/clock failure must seal new work even while a checkpoint is committing.
    pub(crate) fn request_close(&self) {
        self.state.fetch_or(CLOSING, Ordering::SeqCst);
    }

    /// A synchronous revoke waits for a previously admitted commit. This leaf lock
    /// never enters the VM store, calls a clock callback or performs IPC.
    pub(crate) fn close(&self) {
        self.request_close();
        self.wait_for_checkpoints();
    }

    /// After sealing, wait for a final guard to finish its commit.
    pub(super) fn wait_for_checkpoints(&self) {
        drop(self.inner());
    }

    pub(super) fn closing(&self) -> bool {
        self.state.load(Ordering::SeqCst) & CLOSING != 0
    }

    pub(super) fn revoke_taken(&self) -> bool {
        self.state.load(Ordering::SeqCst) == (CLOSING | TAKEN)
    }

    /// Deliver once, after the last admitted checkpoint has released its commit guard.
    pub(crate) fn take_revoke(&self) -> Option<u64> {
        self.state
            .compare_exchange(CLOSING, CLOSING | TAKEN, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| self.epoch)
    }
}

impl GrantRegistry {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The only production issue path: the held release guard is the evidence that the live
    /// predicate passed and stays held while the grant is registered. The guard's activation
    /// digest overrides the request's, so a grant never names another activation.
    pub(super) fn issue_held(
        &self,
        held: &ReleaseCommitGuard<'_>,
        req: GrantRequest,
        now_mono_ms: u64,
    ) -> Option<EffectGrant> {
        let activation_digest = held.proof.activation_digest;
        let receipts_expire_mono_ms = held.receipts_expire_mono_ms(req.receipts_expire_mono_ms);
        self.issue(
            GrantRequest {
                activation_digest,
                receipts_expire_mono_ms,
                ..req
            },
            now_mono_ms,
        )
    }

    /// Atomically registers a grant while the caller holds the release
    /// guards. Refuses once closed, at or past any cap, or on a zero id.
    fn issue(&self, req: GrantRequest, now_mono_ms: u64) -> Option<EffectGrant> {
        let cap = req.by_mono_ms.min(req.receipts_expire_mono_ms);
        let deadline = cap.min(now_mono_ms.checked_add(LEASE_MS)?);
        if self.closing()
            || deadline <= now_mono_ms
            || req.boot == [0; 16]
            || req.operation == [0; 16]
            || req.activation_digest == [0; 32]
        {
            return None;
        }
        let mut grant_id = [0; 16];
        getrandom::fill(&mut grant_id).ok()?;
        grant_id[0] |= 1;
        let grant = EffectGrant {
            grant_id,
            boot: req.boot,
            operation: req.operation,
            kind: req.kind,
            activation_digest: req.activation_digest,
            epoch: self.epoch,
            deadline_mono_ms: deadline,
        };
        let mut inner = self.inner();
        // Recheck under the leaf lock; a close racing past it still fails closed in `accept_ack`.
        if self.closing() {
            return None;
        }
        inner.live.insert(grant_id, grant);
        inner.caps.insert(grant_id, cap);
        Some(grant)
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(super) fn guest_admitted(
        &self,
        boot: [u8; 16],
        kind: u8,
        wire: &[u8],
        digest: [u8; 32],
        now: u64,
    ) -> bool {
        let Some(kind) = GrantKind::guest(kind) else {
            return false;
        };
        let Some(id) = wire.get(4..20).and_then(|v| <[u8; 16]>::try_from(v).ok()) else {
            return false;
        };
        let Some(expiry) = wire
            .get(93..)
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map(u64::from_le_bytes)
        else {
            return false;
        };
        let inner = self.inner();
        inner.live.get(&id).is_some_and(|g| {
            // Heartbeats can advance only the deadline of the original token.
            g.boot == boot
                && g.operation == boot
                && g.kind == kind
                && g.activation_digest == digest
                && (1..=g.deadline_mono_ms).contains(&expiry)
                && wire[..93] == g.wire()[..93]
                && self.matches(&inner, g, now)
                && !self.closing()
        })
    }

    /// Service-side liveness of exactly this grant at `now`: the registered entry must name
    /// the same boot, operation, kind, activation and epoch, and its (possibly renewed)
    /// deadline must lie strictly after `now`. A forged or substituted grant admits nothing.
    pub(crate) fn admits(&self, grant: &EffectGrant, now_mono_ms: u64) -> bool {
        !self.closing() && self.matches(&self.inner(), grant, now_mono_ms)
    }

    fn matches(&self, inner: &Inner, grant: &EffectGrant, now_mono_ms: u64) -> bool {
        grant.epoch == self.epoch
            && inner.live.get(&grant.grant_id).is_some_and(|g| {
                (g.boot, g.operation, g.kind, g.activation_digest, g.epoch)
                    == (
                        grant.boot,
                        grant.operation,
                        grant.kind,
                        grant.activation_digest,
                        grant.epoch,
                    )
                    && now_mono_ms < g.deadline_mono_ms
            })
    }

    /// Retires every outstanding grant of one activation at its first loss or revoke, so a
    /// held token from that epoch admits nothing even inside its lease.
    pub(crate) fn retire_activation(&self, digest: [u8; 32]) -> usize {
        let mut inner = self.inner();
        let before = inner.live.len();
        inner.live.retain(|_, g| g.activation_digest != digest);
        let Inner { live, caps, .. } = &mut *inner;
        caps.retain(|id, _| live.contains_key(id));
        before - inner.live.len()
    }

    /// Drops lapsed grants; actor loss needs no revoke to retire them.
    pub(crate) fn expire(&self, now_mono_ms: u64) -> usize {
        let mut inner = self.inner();
        let before = inner.live.len();
        inner.live.retain(|_, g| now_mono_ms < g.deadline_mono_ms);
        let Inner { live, caps, .. } = &mut *inner;
        caps.retain(|id, _| live.contains_key(id));
        before - inner.live.len()
    }
}

impl GrantRegistry {
    /// Registers a grant outside the release guards, for route tests only.
    #[cfg(test)]
    pub(crate) fn issue_fixture(&self, req: GrantRequest, now_mono_ms: u64) -> Option<EffectGrant> {
        self.issue(req, now_mono_ms)
    }

    /// The ids of every live grant, for the heartbeat.
    pub(crate) fn live_ids(&self) -> Vec<[u8; 16]> {
        self.inner().live.keys().copied().collect()
    }

    /// Heartbeat renewal: extends to `min(original cap, now + LEASE_MS)`.
    pub(crate) fn renew(&self, grant_id: [u8; 16], now_mono_ms: u64) -> Option<EffectGrant> {
        if self.closing() {
            return None;
        }
        let mut inner = self.inner();
        let cap = *inner.caps.get(&grant_id)?;
        let grant = inner.live.get_mut(&grant_id)?;
        if now_mono_ms >= grant.deadline_mono_ms {
            return None;
        }
        grant.deadline_mono_ms = cap.min(now_mono_ms.checked_add(LEASE_MS)?);
        Some(*grant)
    }

    /// Accounts the actor's ACK. Every reported effect is charged; only a matching-epoch ACK
    /// covering every outstanding grant, with no uncertain charge ever recorded, retires the
    /// registry as `Revoked`. Uncertain or unknown effects stay charged.
    pub(crate) fn accept_ack(&self, ack: &RevokeAck) -> RevokeOutcome {
        let mut inner = self.inner();
        let mut certain = self.closing() && ack.epoch == self.epoch;
        for (id, report) in &ack.effects {
            let known = inner.live.contains_key(id) || inner.charged.contains_key(id);
            certain &= known && *report == EffectReport::Delivered;
            let entry = inner.charged.entry(*id).or_insert(*report);
            if *report == EffectReport::Uncertain || !known {
                *entry = EffectReport::Uncertain;
            }
        }
        // Every outstanding grant must be accounted for, and an earlier uncertain charge is
        // never erased by a later all-delivered ACK.
        certain &= inner
            .live
            .keys()
            .all(|id| ack.effects.iter().any(|(e, _)| e == id))
            && inner
                .charged
                .values()
                .all(|r| *r == EffectReport::Delivered);
        if certain {
            inner.live.clear();
            inner.caps.clear();
            return RevokeOutcome::Revoked;
        }
        RevokeOutcome::Unconfirmed {
            charged: inner
                .charged
                .iter()
                .filter(|(_, r)| **r == EffectReport::Uncertain)
                .map(|(id, _)| *id)
                .collect(),
        }
    }
}

/// Composed route tests: the runtime's own guest authorization (`authorize_guest`) bound to
/// this registry, reached as the native actor session's release adapter reaches it, without
/// the session itself. Closed until the runtime bound the registry.
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) struct RuntimeGuestAuthorization(pub(crate) std::sync::Arc<GrantRegistry>);

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl crate::vm::linux_installed::LiveAuthorization for RuntimeGuestAuthorization {
    fn authorize(&self, until: std::time::Instant, apply: &mut dyn FnMut()) -> bool {
        self.authorize_guest(until, None, apply)
    }

    fn authorize_guest(
        &self,
        until: std::time::Instant,
        grant: Option<([u8; 16], u8, &[u8])>,
        apply: &mut dyn FnMut(),
    ) -> bool {
        self.0
            .runtime
            .get()
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|runtime| runtime.authorize_guest(until, grant, apply))
    }
}

#[cfg(test)]
mod tests;
