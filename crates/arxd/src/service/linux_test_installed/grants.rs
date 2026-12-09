//! Revocable cross-process public effect grants (alignment §4.5/§4.6).
//!
//! The service registers an `EffectGrant` while its release guards are held and pushes the
//! wire form to the owner actor or storage worker. Each grant carries a `CLOCK_MONOTONIC`
//! deadline capped at `min(by, receipt expiry, now + LEASE_MS)`, so actor loss retires every
//! grant within the lease with no revoke. Closing is lock-free: one compare-exchange on
//! `closed` queues `Revoke(epoch)` exactly once, however many closers race. The registry mutex
//! is a leaf after `public_gate` and is never held across an `.await` or an RPC. Effects the
//! actor reports after its last renewal stay charged until accounted `Delivered`. Issue is
//! private: production reaches it only through `issue_held`, which takes the held
//! `ReleaseCommitGuard` as its evidence. Heartbeat renewal is pushed over the actor session's
//! control lane (`ActorSession::spawn_heartbeat`), never behind a long guest request.
//!
//! Guest Start/Stop grants are minted by the actor proxy inside `DeliveryFence::deliver`. The
//! installed delivery fence arms one [`Mint`] from its held guard for exactly the duration of
//! that synchronous transfer on that thread ([`armed`]); [`issue_armed`] spends it once. Outside
//! an armed transfer nothing can issue, so no grant ever exists without the held guards.
#![forbid(unsafe_code)]

use super::release::ReleaseCommitGuard;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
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

/// One-shot issuing capability derived from a held release guard (see [`armed`]).
struct Mint {
    registry: Arc<GrantRegistry>,
    activation_digest: [u8; 32],
    receipts_expire_mono_ms: u64,
    now_mono_ms: u64,
}

thread_local! {
    static ARMED: RefCell<Option<Mint>> = const { RefCell::new(None) };
}

/// Disarms on every exit, including unwinding, so a mint never outlives its transfer.
struct Disarm;

impl Drop for Disarm {
    fn drop(&mut self) {
        ARMED.with(|slot| slot.borrow_mut().take());
    }
}

/// Runs `transfer` with one grant mint armed from `held` on this thread. The guard stays
/// borrowed (and therefore held) for the whole call.
pub(super) fn armed<R>(
    held: &ReleaseCommitGuard<'_>,
    registry: &Arc<GrantRegistry>,
    now_mono_ms: u64,
    transfer: impl FnOnce() -> R,
) -> R {
    let mint = Mint {
        registry: Arc::clone(registry),
        activation_digest: held.proof.activation_digest,
        receipts_expire_mono_ms: held.receipts_expire_mono_ms(u64::MAX),
        now_mono_ms,
    };
    ARMED.with(|slot| *slot.borrow_mut() = Some(mint));
    let _disarm = Disarm;
    transfer()
}

/// Spends the armed mint of the current transfer for one guest grant bound to `boot` (also
/// its operation), or refuses when no transfer is armed on this thread.
pub(crate) fn issue_armed(boot: [u8; 16], kind: GrantKind, by_mono_ms: u64) -> Option<EffectGrant> {
    let mint = ARMED.with(|slot| slot.borrow_mut().take())?;
    mint.registry.issue(
        GrantRequest {
            boot,
            operation: boot,
            kind,
            activation_digest: mint.activation_digest,
            by_mono_ms,
            receipts_expire_mono_ms: mint.receipts_expire_mono_ms,
        },
        mint.now_mono_ms,
    )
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

/// Service-side registry of outstanding grants for one release epoch.
pub(crate) struct GrantRegistry {
    epoch: u64,
    closed: AtomicBool,
    revoke_pending: AtomicU64,
    inner: Mutex<Inner>,
}

impl GrantRegistry {
    pub(crate) fn new(epoch: u64) -> Option<Self> {
        (epoch != 0).then(|| Self {
            epoch,
            closed: AtomicBool::new(false),
            revoke_pending: AtomicU64::new(0),
            inner: Mutex::default(),
        })
    }

    /// Lock-free close: no new grant issues and `Revoke(epoch)` is queued exactly once. Only
    /// the closer that wins the compare-exchange queues it, so a clock latch racing shutdown
    /// (or any repeated close) never duplicates or re-queues an already taken revoke.
    pub(crate) fn close(&self) {
        if self
            .closed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.revoke_pending.store(self.epoch, Ordering::SeqCst);
        }
    }

    /// Takes the queued `Revoke(epoch)` for the actor; only a closed registry has one.
    pub(crate) fn take_revoke(&self) -> Option<u64> {
        let epoch = self.revoke_pending.swap(0, Ordering::SeqCst);
        (self.closed.load(Ordering::SeqCst) && epoch != 0).then_some(epoch)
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
        if self.closed.load(Ordering::SeqCst)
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
        if self.closed.load(Ordering::SeqCst) {
            return None;
        }
        inner.live.insert(grant_id, grant);
        inner.caps.insert(grant_id, cap);
        Some(grant)
    }

    /// Service-side liveness of exactly this grant at `now`: the registered entry must name
    /// the same boot, operation, kind, activation and epoch, and its (possibly renewed)
    /// deadline must lie strictly after `now`. A forged or substituted grant admits nothing.
    pub(crate) fn admits(&self, grant: &EffectGrant, now_mono_ms: u64) -> bool {
        !self.closed.load(Ordering::SeqCst)
            && grant.epoch == self.epoch
            && self.inner().live.get(&grant.grant_id).is_some_and(|g| {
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
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn issue_fixture(&self, req: GrantRequest, now_mono_ms: u64) -> Option<EffectGrant> {
        self.issue(req, now_mono_ms)
    }

    /// The ids of every live grant, for the heartbeat.
    pub(crate) fn live_ids(&self) -> Vec<[u8; 16]> {
        self.inner().live.keys().copied().collect()
    }

    /// Heartbeat renewal: extends to `min(original cap, now + LEASE_MS)`.
    pub(crate) fn renew(&self, grant_id: [u8; 16], now_mono_ms: u64) -> Option<EffectGrant> {
        if self.closed.load(Ordering::SeqCst) {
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
        let mut certain = self.closed.load(Ordering::SeqCst) && ack.epoch == self.epoch;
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

#[cfg(test)]
mod tests;
