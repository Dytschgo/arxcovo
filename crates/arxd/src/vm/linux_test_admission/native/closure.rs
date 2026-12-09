//! Sealed closure evidence for the native guest ledger: `ClosedAttemptEvidence`
//! is the sole `MarkClosed` payload, built only from objects the fence holds.
//! Constructors are native-subtree only; F-3 owns a future `remote` child.
#![forbid(unsafe_code)]

use std::{
    os::fd::BorrowedFd,
    time::{Duration, Instant},
};

use rustix::fs as rfs;
use serde::{Deserialize, Serialize};

use super::super::{
    ChildClosure, ClosedAttempt, EndpointBinding, Id, Refusal, Result,
    owner_custody::{
        AttemptKey, ChildClosureReceipt, EndpointRetirement, InstalledOwnerScope, ScopeIdentity,
    },
};
use super::{
    AttemptPhase, AttemptRecord, FLAG_STOP_INTENT, ReleaseRouteKind as Route,
    birth::{GuestPipes, LeafMembership, classify_leaf},
};
use crate::vm::{linux_cgroup_spawn::WaitOutcome as Wait, paths::FileIdentity};

#[cfg(test)]
pub(super) mod tests;
// Service-side seal of an actor-observed closure; private, and the F-3d guest journal route
// composes only these re-exports (never the serializable report itself).
mod remote;
pub(in crate::vm) use remote::{ActorSession, ServiceWitness, closure_report, seal_closure_report};

/// Maximum age of a same-boot residue observation at its terminal commit.
pub(super) const CLOSURE_FRESHNESS: Duration = Duration::from_secs(2);
const DENY: Refusal = Refusal::CleanupUnconfirmed;

/// Persisted closure form; private, so siblings can neither name nor submit it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum Closure {
    NeverPlaced,
    Reaped(Id, Id, (Id, Id, u64, Id)),
    OtherBoot(Id),
}

/// Persisted residue fact. `observer` is the original actor invocation that
/// observed the empty leaf, never merely the process that ran the read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum Residue {
    SameBoot {
        observer: Id,
        leaf: (u64, Id),
        writer_epoch: i64,
        endpoints: Option<(Id, Id)>,
        drains: u8,
    },
    OtherBoot {
        current_boot: Id,
    },
}

/// Child closure only: an issuer reap receipt, durable non-acquisition or a
/// different boot. It never closes a record without a residue fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ClosureEvidence(Closure);

impl ClosureEvidence {
    pub(in crate::vm::linux_test_admission::native) const NEVER_PLACED: Self =
        Self(Closure::NeverPlaced);
    pub(in crate::vm::linux_test_admission::native) fn reaped(
        receipt: ChildClosureReceipt,
    ) -> Result<Self> {
        let (key, child, origin, outcome) = receipt.parts();
        matches!(outcome, Wait::Exited(_) | Wait::Killed(_) | Wait::Dumped(_))
            .then_some(Self(Closure::Reaped(key.spawn_attempt_id(), child, origin)))
            .ok_or(DENY)
    }
    pub(in crate::vm::linux_test_admission::native) fn other_boot(
        current: &InstalledOwnerScope,
    ) -> Self {
        Self(Closure::OtherBoot(current.identity().boot))
    }
}

/// What the parent knows about the direct child when it reads the leaf.
pub(in crate::vm::linux_test_admission::native) enum ChildState {
    NeverPlaced(AttemptKey),
    Reaped(ChildClosureReceipt),
}

/// Kernel-observed emptiness of the original leaf, taken under the fence writer
/// permit after the child closure it names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct LeafEmptyEvidence {
    boot: Id,
    observer: Id,
    issuer_epoch: Id,
    writer_epoch: i64,
    attempt: Id,
    leaf: FileIdentity,
    child: Option<(Id, Id)>,
    observed: Instant,
}

impl LeafEmptyEvidence {
    /// The caller holds the fence writer permit and the original leaf
    /// directory `dir`; the read happens after the closure named by `after`.
    pub(in crate::vm::linux_test_admission::native) fn observe(
        dir: BorrowedFd<'_>,
        leaf: FileIdentity,
        scope: &InstalledOwnerScope,
        writer_epoch: i64,
        after: &ChildState,
    ) -> Result<Self> {
        let st = rfs::fstat(dir).map_err(|_| DENY)?;
        let held = (st.st_dev, u128::from(st.st_ino).to_le_bytes());
        if held != (leaf.volume, leaf.file) || classify_leaf(dir, None)? != LeafMembership::Empty {
            return Err(DENY);
        }
        let (attempt, child) = match after {
            ChildState::NeverPlaced(key) => (key.spawn_attempt_id(), None),
            ChildState::Reaped(receipt) => {
                let (key, child, ..) = receipt.parts();
                let attempt = key.spawn_attempt_id();
                (attempt, Some((attempt, child)))
            }
        };
        let s = scope.identity();
        Ok(Self {
            boot: s.boot,
            observer: s.actor.id,
            issuer_epoch: s.issuer_epoch,
            writer_epoch,
            attempt,
            leaf,
            child,
            observed: Instant::now(),
        })
    }
}

/// Both endpoint leases dropped (fd closed, then marked), the issuer slot
/// closed, and both pipe drains joined.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct TransportsRetired {
    attempt: Id,
    endpoints: Option<(Id, Id)>,
    drains: u8,
}

impl TransportsRetired {
    /// Both leases dropped and the issuer slot closed (after the reap), then
    /// both drains joined by `until`. Without a lease only the slot counts.
    pub(in crate::vm::linux_test_admission::native) fn observe(
        key: AttemptKey,
        leased: Option<&EndpointRetirement>,
        slot_closed: bool,
        pipes: Option<&mut GuestPipes>,
        until: Instant,
    ) -> Result<Self> {
        if !slot_closed || leased.is_some_and(|r| !r.retired() || r.key() != key) {
            return Err(DENY);
        }
        let drains = pipes.map_or(Ok(0), |p| p.join(until))?;
        let endpoints = leased.map(EndpointRetirement::endpoints);
        let attempt = key.spawn_attempt_id();
        Ok(Self {
            attempt,
            endpoints,
            drains,
        })
    }
}

/// The current scope attests a boot different from the record's original one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct BootTurnover {
    prior_boot: Id,
    current_boot: Id,
}

impl BootTurnover {
    pub(in crate::vm::linux_test_admission::native) fn observe(
        current: &InstalledOwnerScope,
        prior_boot: Id,
    ) -> Result<Self> {
        let current_boot = current.identity().boot;
        (current_boot != prior_boot && current_boot != [0; 16] && prior_boot != [0; 16])
            .then_some(Self {
                prior_boot,
                current_boot,
            })
            .ok_or(DENY)
    }
}

/// Sole `MarkClosed` payload: a child closure plus its matching residue.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ClosedAttemptEvidence {
    route: Route,
    closure: Closure,
    residue: Residue,
    bound: Option<(Id, Id, Id)>,
    observed: Instant,
}

impl ClosedAttemptEvidence {
    pub(in crate::vm::linux_test_admission::native) fn seal_same_boot(
        route: Route,
        ev: ClosureEvidence,
        leaf: &LeafEmptyEvidence,
        transports: &TransportsRetired,
    ) -> Result<Self> {
        let (attempt, endpoints, drains) = (leaf.attempt, transports.endpoints, transports.drains);
        let child_ok = match ev.0 {
            Closure::Reaped(a, child, _) => leaf.child == Some((a, child)) && a == attempt,
            Closure::NeverPlaced => leaf.child.is_none(),
            Closure::OtherBoot(_) => false,
        };
        let residue = Residue::SameBoot {
            observer: leaf.observer,
            leaf: (leaf.leaf.volume, leaf.leaf.file),
            writer_epoch: leaf.writer_epoch,
            endpoints,
            drains,
        };
        (child_ok
            && transports.attempt == attempt
            && pairs(ev.0, residue)
            && leaf.observed.elapsed() <= CLOSURE_FRESHNESS)
            .then_some(Self {
                route,
                closure: ev.0,
                residue,
                bound: Some((attempt, leaf.boot, leaf.issuer_epoch)),
                observed: leaf.observed,
            })
            .ok_or(DENY)
    }

    pub(in crate::vm::linux_test_admission::native) fn seal_other_boot(
        route: Route,
        ev: ClosureEvidence,
        turnover: BootTurnover,
    ) -> Result<Self> {
        let Closure::OtherBoot(current_boot) = ev.0 else {
            return Err(DENY);
        };
        let residue = Residue::OtherBoot { current_boot };
        (current_boot == turnover.current_boot && current_boot != turnover.prior_boot)
            .then(|| Self {
                route,
                closure: ev.0,
                residue,
                bound: None,
                observed: Instant::now(),
            })
            .ok_or(DENY)
    }

    /// Projection for `StopProof::Closed`; the ledger never accepts it.
    pub(in crate::vm) fn portable(&self, l: FileIdentity, e: EndpointBinding) -> ClosedAttempt {
        let (child, want) = match self.closure {
            Closure::Reaped(_, child, _) => (ChildClosure::Reaped(child), 2),
            Closure::NeverPlaced | Closure::OtherBoot(_) => (ChildClosure::NeverPlaced, 0),
        };
        let same = self.residue.same_boot();
        let (key, pair) = ((l.volume, l.file), (e.monitor, e.guest));
        ClosedAttempt {
            child,
            empty_leaf: same.filter(|s| s.1 == key).map(|_| l),
            closed_endpoints: same.filter(|s| s.3.is_none_or(|p| p == pair)).map(|_| e),
            workers_joined: same.is_some_and(|s| s.4 == want),
            forced: self.route != Route::Graceful,
        }
    }

    pub(in crate::vm) fn route(&self) -> Route {
        self.route
    }

    pub(super) fn parts(&self) -> (Closure, Residue) {
        (self.closure, self.residue)
    }

    /// Re-checks the seal against the row re-read inside the write transaction.
    pub(super) fn validate_for(
        &self,
        rec: &AttemptRecord,
        route: Route,
        reconciling: bool,
        current: &ScopeIdentity,
        writer_epoch: i64,
        sticky_foreign: bool,
    ) -> Result<()> {
        if self.route != route {
            return Err(DENY);
        }
        let ev = ClosureEvidence(self.closure);
        rec.validate_closure(route, ev, reconciling, current, sticky_foreign)?;
        let (boot, actor, volume, file) = rec.host_actor_leaf;
        let cur = current.boot;
        let residue_ok = match (self.residue.same_boot(), self.bound) {
            (Some((observer, leaf, epoch, ends, _)), Some(bound)) => {
                (observer, leaf, epoch) == (actor, (volume, file), writer_epoch)
                    && ends.is_none_or(|ends| ends == rec.endpoints)
                    && bound == (rec.attempt_id(), cur, current.issuer_epoch)
                    && boot == cur
                    && self.observed.elapsed() <= CLOSURE_FRESHNESS
            }
            (None, None) => {
                self.residue == Residue::OtherBoot { current_boot: cur }
                    && cur != boot
                    && route == Route::Recover
                    && reconciling
            }
            _ => false,
        };
        (residue_ok && pairs(self.closure, self.residue))
            .then_some(())
            .ok_or(DENY)
    }
}

type SameBoot = (Id, (u64, Id), i64, Option<(Id, Id)>, u8);

impl Residue {
    /// Same-boot `(observer, leaf, writer_epoch, endpoints, drains)`.
    fn same_boot(self) -> Option<SameBoot> {
        match self {
            Self::SameBoot {
                observer,
                leaf,
                writer_epoch,
                endpoints,
                drains,
            } => Some((observer, leaf, writer_epoch, endpoints, drains)),
            Self::OtherBoot { .. } => None,
        }
    }
}

/// Valid pairings: a reap with both drains joined, non-acquisition with no
/// endpoints or drains, and another boot naming the same current boot.
fn pairs(c: Closure, r: Residue) -> bool {
    match (c, r.same_boot()) {
        (Closure::Reaped(..), Some((.., d))) => d == 2,
        (Closure::NeverPlaced, Some((.., e, d))) => d == 0 && e.is_none(),
        (Closure::OtherBoot(b), None) => r == Residue::OtherBoot { current_boot: b },
        _ => false,
    }
}

impl AttemptRecord {
    fn closure_compatible(&self, route: Route, c: Closure) -> bool {
        match c {
            // Durable non-acquisition: spawn intent is write-ahead, so no
            // spawn/birth/release flag and no foreign member means no child.
            Closure::NeverPlaced => {
                self.child_birth.is_none()
                    && self.flags & !FLAG_STOP_INTENT == 0
                    && self.foreign_member_evidence.is_none()
            }
            Closure::Reaped(_, child, _) => self.child_birth == Some(child),
            Closure::OtherBoot(boot) => route == Route::Recover && boot != self.host_actor_leaf.0,
        }
    }
    /// A durable closure needs its persisted residue in a valid pairing.
    pub(super) fn reap_consistent(&self) -> bool {
        matches!(
            (self.closure, self.residue, self.release_route),
            (Some(c), Some(r), Some(route)) if self.closure_compatible(route, c) && pairs(c, r)
        )
    }
    /// Same boot needs the original parent's exact receipt or durable non-acquisition;
    /// foreign/quarantine evidence stays charged. Other boot: reconciled `Recover` only.
    fn validate_closure(
        &self,
        route: Route,
        ev: ClosureEvidence,
        reconciling: bool,
        current: &ScopeIdentity,
        sticky_foreign: bool,
    ) -> Result<()> {
        let same_boot = current.boot == self.host_actor_leaf.0;
        let clean_history =
            self.foreign_member_evidence.is_none() && self.terminal_evidence.is_none();
        let evidence_ok = match ev.0 {
            Closure::NeverPlaced => clean_history,
            Closure::Reaped(attempt, _, origin) => {
                same_boot
                    && clean_history
                    && origin == self.host_actor_leaf
                    && attempt == self.attempt_id()
            }
            Closure::OtherBoot(boot) => reconciling && !same_boot && boot == current.boot,
        };
        let phase_ok = if reconciling {
            !matches!(
                self.phase,
                AttemptPhase::Closed | AttemptPhase::SettledReleased | AttemptPhase::SettledDirty
            )
        } else {
            self.phase == AttemptPhase::StopIntent && !self.sticky_charge
        };
        let route_ok = match route {
            Route::Graceful => {
                !reconciling && !sticky_foreign && self.stop_route == Some(Route::Graceful)
            }
            Route::Force | Route::Recover => {
                self.stop_route != Some(Route::Graceful) || reconciling || sticky_foreign
            }
        };
        (phase_ok && evidence_ok && route_ok && self.closure_compatible(route, ev.0))
            .then_some(())
            .ok_or(DENY)
    }
}
