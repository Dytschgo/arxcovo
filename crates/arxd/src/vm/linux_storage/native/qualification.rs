//! Disposable LH-03 storage qualification probe. It runs on one separately
//! designated claim in the enrolled namespace with bounded charges that the
//! host manifest predeclares, and never fills the filesystem to provoke a
//! refusal. It drives the same typed `StorageEffects` path as clones. Any
//! ambiguity after the first possible allocation retains the charge and
//! withholds the receipt.
#![forbid(unsafe_code)]

use super::effects::owner_authority::contract::{INNER_CEILING, QuotaLimits};
use crate::{
    store::vm::linux_test::{ReleaseOwner, ReleaseRoute},
    vm::{
        Id,
        linux_storage::clone::writer::{
            Allocation, ClaimAllocation, ClaimScope, Denied, ObjectIdentity, Presence,
            StorageEffects, WriterEpoch,
        },
    },
};

/// Largest predeclared probe charge.
pub(in crate::vm::linux_storage) const MAX_PROBE_BYTES: u64 = 1 << 20;
const PROBE_BLOCK: u64 = 4096;
const PROBE_FILL: u8 = 0xa5;

/// The storage probe section of the host manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct ProbePlan {
    /// The scope the host manifest designates for qualification only.
    pub(in crate::vm::linux_storage) designated: Id,
    pub(in crate::vm::linux_storage) claim: Allocation,
    pub(in crate::vm::linux_storage) scope: ClaimScope,
    pub(in crate::vm::linux_storage) limits: QuotaLimits,
    /// The installing owner expected to hold the writer.
    pub(in crate::vm::linux_storage) owner: u32,
    /// The last durably recorded writer epoch; the probe may not run below it.
    pub(in crate::vm::linux_storage) prior_epoch: i64,
    /// Bytes actually written once, within the claim's headroom.
    pub(in crate::vm::linux_storage) charge_bytes: u64,
    /// A reservation size that must be refused. It is only requested.
    pub(in crate::vm::linux_storage) over_budget_bytes: u64,
    /// The designated cleanup owner for the probe's staged object.
    pub(in crate::vm::linux_storage) cleanup: ReleaseOwner,
}

impl ProbePlan {
    fn check(&self) -> Result<(), Step> {
        let (scope, limits, claim) = (self.scope, self.limits, self.claim);
        let headroom = limits.bytes.checked_sub(scope.baseline_bytes);
        let objects = limits.objects.checked_sub(scope.baseline_objects);
        if self.designated == [0; 16]
            || self.designated != scope.id
            || self.owner == 0
            || self.prior_epoch < 0
            || claim.activity <= 0
            || [claim.operation, claim.generation, claim.key, claim.vars].contains(&[0; 16])
            || claim.key == claim.vars
            || self.charge_bytes == 0
            || self.charge_bytes > MAX_PROBE_BYTES
            || !self.charge_bytes.is_multiple_of(PROBE_BLOCK)
            || headroom.is_none_or(|free| free < self.charge_bytes)
            || objects.is_none_or(|free| free == 0)
            || headroom.is_none_or(|free| self.over_budget_bytes <= free)
            || self.over_budget_bytes > INNER_CEILING
            || self.cleanup.activity <= 0
            || self.cleanup.route != ReleaseRoute::Staging
            || self.cleanup.boot.is_some()
        {
            return Err(Step::Plan);
        }
        Ok(())
    }
}

/// The current writer as the supervisor journal records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct WriterStamp {
    pub(in crate::vm::linux_storage) owner: u32,
    pub(in crate::vm::linux_storage) epoch: WriterEpoch,
    pub(in crate::vm::linux_storage) lease: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum CleanupState {
    /// Durable cleanup activity committed for exactly this owner.
    Settled(i64),
    Pending,
    Unknown,
}

/// Read-only supervisor readbacks used by the probe.
pub(in crate::vm::linux_storage) trait ProbeCustody {
    fn stamp(&self) -> Result<WriterStamp, Denied>;
    fn cleanup(&self, owner: ReleaseOwner) -> Result<CleanupState, Denied>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Step {
    Plan,
    Writer,
    Readback,
    OverBudget,
    Staging,
    Reopen,
    Recovery,
    Cleanup,
    Baseline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum ProbeFailure {
    /// Nothing was allocated; no charge remains.
    Refused(Step),
    /// A charge may remain. Keep it held for attended recovery.
    Retained(Step),
}

/// The probe result the service may record as LH-03. It can only be
/// constructed by a probe run that returned to the original baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct Lh03 {
    claim: Allocation,
    scope: ClaimScope,
    writer: WriterStamp,
    cleanup_activity: i64,
    charged: ClaimAllocation,
    refused_bytes: u64,
}

impl Lh03 {
    pub(in crate::vm::linux_storage) fn claim(&self) -> (Allocation, ClaimScope) {
        (self.claim, self.scope)
    }

    pub(in crate::vm::linux_storage) fn writer(&self) -> WriterStamp {
        self.writer
    }

    pub(in crate::vm::linux_storage) fn cleanup_activity(&self) -> i64 {
        self.cleanup_activity
    }

    /// The peak readback during the probe and the refused reservation size.
    pub(in crate::vm::linux_storage) fn charges(&self) -> (ClaimAllocation, u64) {
        (self.charged, self.refused_bytes)
    }
}

const ZERO: ClaimAllocation = ClaimAllocation {
    live_objects: 0,
    charged_bytes: 0,
};

/// Run the probe once. The effects guard must already hold the writer for
/// the plan's claim; the probe never selects or widens a scope.
pub(in crate::vm::linux_storage) fn run<G: StorageEffects>(
    plan: &ProbePlan,
    effects: &mut G,
    custody: &dyn ProbeCustody,
) -> Result<Lh03, ProbeFailure> {
    use ProbeFailure::{Refused, Retained};

    plan.check().map_err(Refused)?;
    let (claim, scope) = (plan.claim, plan.scope);
    let before = custody.stamp().map_err(|_| Refused(Step::Writer))?;
    if before.owner != plan.owner || before.epoch.number < plan.prior_epoch.max(1) {
        return Err(Refused(Step::Writer));
    }

    // (a) One admissible readback at the original baseline.
    effects
        .check_scope(claim, scope)
        .map_err(|_| Refused(Step::Readback))?;
    if usage(effects, plan) != Some(ZERO)
        || effects.presence(claim, scope).ok() != Some(Presence::Absent)
        || effects.check_headroom(plan.charge_bytes, 1).is_err()
    {
        return Err(Refused(Step::Readback));
    }

    // (b) The over-budget reservation is refused and allocates nothing.
    if effects.check_headroom(plan.over_budget_bytes, 1).is_ok() {
        return Err(Refused(Step::OverBudget));
    }
    if usage(effects, plan) != Some(ZERO) {
        return Err(Retained(Step::OverBudget));
    }

    // (c) Interrupted staging: the anonymous object is charged while held
    // and its unlinked charge is gone after the descriptor closes.
    let (staged, _) = effects
        .stage_empty(scope)
        .map_err(|_| Retained(Step::Staging))?;
    if usage(effects, plan).is_none_or(|held| held.live_objects != 1) {
        return Err(Retained(Step::Staging));
    }
    drop(staged);
    if effects.presence(claim, scope).ok() != Some(Presence::Absent)
        || usage(effects, plan) != Some(ZERO)
    {
        return Err(Retained(Step::Reopen));
    }

    // Recovery of the same exact claim: publish, charge, reopen by name.
    let charged = charge(effects, plan).map_err(|()| Retained(Step::Recovery))?;
    let identity = charged.0;
    effects
        .remove(claim, scope, identity, plan.cleanup)
        .and_then(|()| effects.sync_parent(claim, scope))
        .map_err(|_| Retained(Step::Cleanup))?;
    if effects.presence(claim, scope).ok() != Some(Presence::Absent) {
        return Err(Retained(Step::Cleanup));
    }
    if usage(effects, plan) != Some(ZERO) {
        return Err(Retained(Step::Baseline));
    }

    let after = custody.stamp().map_err(|_| Retained(Step::Writer))?;
    if after != before {
        return Err(Retained(Step::Writer));
    }
    match custody.cleanup(plan.cleanup) {
        Ok(CleanupState::Settled(activity)) if activity == plan.cleanup.activity => {}
        _ => return Err(Retained(Step::Cleanup)),
    }
    if usage(effects, plan) != Some(ZERO) || custody.stamp().ok() != Some(before) {
        return Err(Retained(Step::Baseline));
    }
    Ok(Lh03 {
        claim,
        scope,
        writer: after,
        cleanup_activity: plan.cleanup.activity,
        charged: charged.1,
        refused_bytes: plan.over_budget_bytes,
    })
}

/// Usage above the baseline, refused if it exceeds the enforcing limits.
fn usage<G: StorageEffects>(effects: &G, plan: &ProbePlan) -> Option<ClaimAllocation> {
    let usage = effects.observe_allocation(plan.claim, plan.scope).ok()?;
    let objects = plan
        .limits
        .objects
        .checked_sub(plan.scope.baseline_objects)?;
    let bytes = plan.limits.bytes.checked_sub(plan.scope.baseline_bytes)?;
    (usage.live_objects <= objects && usage.charged_bytes <= bytes).then_some(usage)
}

fn charge<G: StorageEffects>(
    effects: &mut G,
    plan: &ProbePlan,
) -> Result<(ObjectIdentity, ClaimAllocation), ()> {
    let (claim, scope) = (plan.claim, plan.scope);
    let (staged, identity) = effects.stage_empty(scope).map_err(drop)?;
    effects
        .publish(claim, scope, staged, identity)
        .map_err(drop)?;
    let data = vec![PROBE_FILL; usize::try_from(plan.charge_bytes).map_err(drop)?];
    effects.write(claim, scope, identity, &data).map_err(drop)?;
    let charged = usage(effects, plan).ok_or(())?;
    match effects.presence(claim, scope).map_err(drop)? {
        Presence::Owned(found, bytes)
            if found == identity
                && charged.live_objects == 1
                && charged.charged_bytes == bytes
                && bytes >= plan.charge_bytes =>
        {
            Ok((identity, charged))
        }
        _ => Err(()),
    }
}

#[cfg(test)]
#[path = "qualification/tests.rs"]
pub(super) mod tests;
