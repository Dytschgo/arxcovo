//! Revocable cross-process public effect grants (alignment §4.5/§4.6).
//!
//! The service registers an `EffectGrant` while its release guards are held and pushes the
//! wire form to the owner actor or storage worker. Each grant carries a `CLOCK_MONOTONIC`
//! deadline capped at `min(by, receipt expiry, now + LEASE_MS)`, so actor loss retires every
//! grant within the lease with no revoke. Closing is lock-free: an atomic `closed` flag plus a
//! pending `Revoke(epoch)`. The registry mutex is a leaf after `public_gate` and is never held
//! across an `.await` or an RPC. Effects the actor reports after its last renewal stay charged
//! until accounted `Delivered`. The runtime holds the registry and its close/revoke latch now;
//! the issue/renew/ACK surface compiles under test until F-3b composes the actor push.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(test)]
use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

/// Heartbeat lease (an unrenewed grant expires this long after issue) and the fixed wire form.
#[cfg(test)]
pub(crate) const LEASE_MS: u64 = 2_000;
#[cfg(test)]
pub(crate) const GRANT_WIRE: usize = 101;
#[cfg(test)]
const MAGIC: &[u8; 4] = b"ARXG";

/// The single physical operation a grant may authorize.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantKind {
    Clone = 1,
    Start = 2,
    Stop = 3,
}

/// One operation-scoped public effect grant. Fields are private: only
/// `GrantRegistry::issue` inside `service::linux_test_installed` builds one.
#[cfg(test)]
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
#[cfg(test)]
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

#[cfg(test)]
impl EffectGrant {
    pub(crate) fn grant_id(&self) -> [u8; 16] {
        self.grant_id
    }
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
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EffectReport {
    Delivered,
    Uncertain,
}

/// The actor's ACK of `Revoke(epoch)`: in-flight reached zero, then these
/// effects (started after its last renewal) were reported.
#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RevokeAck {
    pub(crate) epoch: u64,
    pub(crate) effects: Vec<([u8; 16], EffectReport)>,
}

/// Inverse disposition: `Revoked` only after a complete matching ACK with no
/// uncertain effect; otherwise the charges stay retained.
#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RevokeOutcome {
    Revoked,
    Unconfirmed { charged: Vec<[u8; 16]> },
}

#[cfg(test)]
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
    #[cfg(test)]
    inner: Mutex<Inner>,
}

impl GrantRegistry {
    pub(crate) fn new(epoch: u64) -> Option<Self> {
        (epoch != 0).then(|| Self {
            epoch,
            closed: AtomicBool::new(false),
            revoke_pending: AtomicU64::new(0),
            #[cfg(test)]
            inner: Mutex::default(),
        })
    }

    /// Lock-free close: no new grant issues and `Revoke(epoch)` is queued.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.revoke_pending.store(self.epoch, Ordering::SeqCst);
    }

    /// Takes the queued `Revoke(epoch)` for the actor; only a closed registry has one.
    pub(crate) fn take_revoke(&self) -> Option<u64> {
        let epoch = self.revoke_pending.swap(0, Ordering::SeqCst);
        (self.closed.load(Ordering::SeqCst) && epoch != 0).then_some(epoch)
    }
}

#[cfg(test)]
impl GrantRegistry {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Atomically registers a grant while the caller holds the release
    /// guards. Refuses once closed, at or past any cap, or on a zero id.
    pub(super) fn issue(&self, req: GrantRequest, now_mono_ms: u64) -> Option<EffectGrant> {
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

    /// Service-side liveness of a grant at `now`.
    pub(crate) fn is_live(&self, grant_id: [u8; 16], now_mono_ms: u64) -> bool {
        !self.closed.load(Ordering::SeqCst)
            && self
                .inner()
                .live
                .get(&grant_id)
                .is_some_and(|g| now_mono_ms < g.deadline_mono_ms)
    }

    /// Drops lapsed grants; actor loss needs no revoke to retire them.
    pub(crate) fn expire(&self, now_mono_ms: u64) -> usize {
        let mut inner = self.inner();
        let before = inner.live.len();
        inner.live.retain(|_, g| now_mono_ms < g.deadline_mono_ms);
        let live: Vec<_> = inner.live.keys().copied().collect();
        inner.caps.retain(|id, _| live.contains(id));
        before - inner.live.len()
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
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;
    fn request(kind: GrantKind) -> GrantRequest {
        GrantRequest {
            boot: [1; 16],
            operation: [2; 16],
            kind,
            activation_digest: [3; 32],
            by_mono_ms: NOW + 60_000,
            receipts_expire_mono_ms: NOW + 600_000,
        }
    }

    #[test]
    fn issue_caps_deadline_at_lease_operation_and_receipt_expiry() {
        let reg = GrantRegistry::new(7).unwrap();
        let g = reg.issue(request(GrantKind::Start), NOW).unwrap();
        assert_eq!(g.deadline_mono_ms(), NOW + LEASE_MS);
        let mut short = request(GrantKind::Stop);
        short.by_mono_ms = NOW + 500;
        assert_eq!(reg.issue(short, NOW).unwrap().deadline_mono_ms(), NOW + 500);
        short.receipts_expire_mono_ms = NOW + 100;
        assert_eq!(reg.issue(short, NOW).unwrap().deadline_mono_ms(), NOW + 100);
        short.receipts_expire_mono_ms = NOW;
        assert!(reg.issue(short, NOW).is_none(), "equality is expired");
        for bad in [
            GrantRequest {
                boot: [0; 16],
                ..request(GrantKind::Clone)
            },
            GrantRequest {
                operation: [0; 16],
                ..request(GrantKind::Clone)
            },
            GrantRequest {
                activation_digest: [0; 32],
                ..request(GrantKind::Clone)
            },
        ] {
            assert!(reg.issue(bad, NOW).is_none());
        }
        let wire = g.wire();
        assert_eq!((&wire[..4], wire[52]), (&MAGIC[..], GrantKind::Start as u8));
        assert_eq!(wire[4..20], g.grant_id());
        assert_eq!(wire[93..101], (NOW + LEASE_MS).to_le_bytes());
        assert!(GrantRegistry::new(0).is_none());
    }

    #[test]
    fn grant_lease_expires_without_actor_contact() {
        let reg = GrantRegistry::new(1).unwrap();
        let g = reg.issue(request(GrantKind::Clone), NOW).unwrap();
        assert!(reg.is_live(g.grant_id(), NOW + LEASE_MS - 1));
        assert!(!reg.is_live(g.grant_id(), NOW + LEASE_MS));
        // A heartbeat inside the lease extends it, never past the cap.
        let renewed = reg.renew(g.grant_id(), NOW + 1_500).unwrap();
        assert_eq!(renewed.deadline_mono_ms(), NOW + 1_500 + LEASE_MS);
        // Silence: no renewal and no revoke still retires it.
        assert_eq!(reg.expire(NOW + 1_499 + LEASE_MS), 0);
        assert_eq!(reg.expire(NOW + 1_500 + LEASE_MS), 1);
        assert!(reg.renew(g.grant_id(), NOW + 1_600).is_none());
        assert!(!reg.is_live(g.grant_id(), NOW));
        let mut capped = request(GrantKind::Stop);
        capped.by_mono_ms = NOW + 2_500;
        let c = reg.issue(capped, NOW).unwrap();
        assert_eq!(
            reg.renew(c.grant_id(), NOW + 1_900)
                .unwrap()
                .deadline_mono_ms(),
            NOW + 2_500
        );
        assert!(reg.renew(c.grant_id(), NOW + 2_500).is_none());
    }

    #[test]
    fn effect_after_close_is_reported_uncertain_and_charged() {
        let reg = GrantRegistry::new(9).unwrap();
        let a = reg.issue(request(GrantKind::Start), NOW).unwrap();
        let b = reg.issue(request(GrantKind::Stop), NOW).unwrap();
        reg.close();
        assert!(reg.issue(request(GrantKind::Clone), NOW).is_none());
        assert!(reg.renew(a.grant_id(), NOW + 10).is_none());
        assert!(!reg.is_live(a.grant_id(), NOW + 10));
        assert_eq!(reg.take_revoke(), Some(9));
        assert_eq!(reg.take_revoke(), None);
        // A possible write between service close and actor revoke stays charged.
        let ack = RevokeAck {
            epoch: 9,
            effects: vec![
                (a.grant_id(), EffectReport::Delivered),
                (b.grant_id(), EffectReport::Uncertain),
            ],
        };
        assert_eq!(
            reg.accept_ack(&ack),
            RevokeOutcome::Unconfirmed {
                charged: vec![b.grant_id()]
            }
        );
        // A later all-delivered ACK cannot erase the retained uncertain charge.
        let only_a = RevokeAck {
            epoch: 9,
            effects: vec![(a.grant_id(), EffectReport::Delivered)],
        };
        assert!(matches!(
            reg.accept_ack(&only_a),
            RevokeOutcome::Unconfirmed { charged } if charged == vec![b.grant_id()]
        ));
    }

    #[test]
    fn revoked_only_after_matching_complete_ack() {
        let reg = GrantRegistry::new(4).unwrap();
        let a = reg.issue(request(GrantKind::Start), NOW).unwrap();
        let ack = |epoch| RevokeAck {
            epoch,
            effects: vec![(a.grant_id(), EffectReport::Delivered)],
        };
        // Before close, or for another epoch, an ACK confirms nothing.
        assert!(matches!(
            reg.accept_ack(&ack(4)),
            RevokeOutcome::Unconfirmed { .. }
        ));
        reg.close();
        assert!(matches!(
            reg.accept_ack(&ack(3)),
            RevokeOutcome::Unconfirmed { .. }
        ));
        let forged = RevokeAck {
            epoch: 4,
            effects: vec![([0xee; 16], EffectReport::Delivered)],
        };
        assert!(matches!(
            reg.accept_ack(&forged),
            RevokeOutcome::Unconfirmed { charged } if charged == vec![[0xee; 16]]
        ));
        let fresh = GrantRegistry::new(4).unwrap();
        let g = fresh.issue(request(GrantKind::Start), NOW).unwrap();
        fresh.close();
        let done = RevokeAck {
            epoch: 4,
            effects: vec![(g.grant_id(), EffectReport::Delivered)],
        };
        assert_eq!(fresh.accept_ack(&done), RevokeOutcome::Revoked);
        assert!(!fresh.is_live(g.grant_id(), NOW));
    }
}
