//! Disposable LH-03 storage qualification probe. It runs on one separately
//! designated, reserved TEST claim in the enrolled namespace with bounded
//! charges that the host manifest predeclares, and never fills the
//! filesystem to provoke a refusal. Every step uses the canonical
//! `StorageWriter`: the over-budget request is refused by the writer's own
//! reservation plan, staging is interrupted by dropping the writer, a fresh
//! writer is reacquired at a later epoch, and the same claim is disposed
//! only by `StorageWriter::recover`, which journals the designated owner and
//! durable disposal intent before its single native removal. Any ambiguity
//! after the first possible allocation retains the charge and withholds the
//! receipt.
#![forbid(unsafe_code)]

use super::{
    effects::owner_authority::contract::{INNER_CEILING, QuotaLimits},
    installed::no_open_attempt,
};
use crate::{
    store::vm::{
        VmStore,
        linux_test::{self, ReleaseOwner, ReleaseRoute},
    },
    vm::{
        Id, Status,
        linux_storage::clone::{
            enrollment::{Enrollment, EnrollmentEvidence},
            writer::{
                Allocation, ClaimAllocation, ClaimScope, Denied, ObjectIdentity, Presence,
                StorageEffects, StorageWriter, WriterCustody, WriterEpoch, receipt,
            },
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
    /// The last durably recorded writer epoch; the probe must acquire above it.
    pub(in crate::vm::linux_storage) prior_epoch: i64,
    /// The full shared-ledger charge reserved for the designated claim.
    pub(in crate::vm::linux_storage) claim_bytes: u64,
    /// Bytes actually written once, within the claim's charge.
    pub(in crate::vm::linux_storage) charge_bytes: u64,
    /// A reservation size that must be refused. It is only requested.
    pub(in crate::vm::linux_storage) over_budget_bytes: u64,
}

impl ProbePlan {
    pub(in crate::vm::linux_storage) fn check(&self) -> Result<(), Step> {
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
            || self.claim_bytes < self.charge_bytes
            || headroom.is_none_or(|free| free < self.claim_bytes)
            || objects.is_none_or(|free| free == 0)
            || headroom.is_none_or(|free| self.over_budget_bytes <= free)
            || self.over_budget_bytes > INNER_CEILING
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

/// Read-only supervisor readback of the writer the probe holds.
pub(in crate::vm::linux_storage) trait ProbeCustody {
    fn stamp(&self) -> Result<WriterStamp, Denied>;
}

/// The enrolled store and writer custody the probe acquires from.
pub(in crate::vm::linux_storage) struct ProbeStorage<'a, C> {
    pub(in crate::vm::linux_storage) store: &'a VmStore,
    pub(in crate::vm::linux_storage) enrollment: &'a Enrollment<'a>,
    pub(in crate::vm::linux_storage) held: &'a dyn EnrollmentEvidence,
    pub(in crate::vm::linux_storage) custody: &'a C,
}

impl<'a, C: WriterCustody> ProbeStorage<'a, C> {
    fn acquire(&self) -> Option<StorageWriter<'a, C::Guard>> {
        StorageWriter::acquire_gated(
            self.store,
            self.enrollment,
            self.held,
            self.custody,
            no_open_attempt,
        )
        .ok()
    }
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
    opened: WriterEpoch,
    writer: WriterStamp,
    cleanup: ReleaseOwner,
    staged: ClaimAllocation,
    charged: ClaimAllocation,
    reopened: ClaimAllocation,
    refused_bytes: u64,
}

impl Lh03 {
    pub(in crate::vm::linux_storage) fn claim(&self) -> (Allocation, ClaimScope) {
        (self.claim, self.scope)
    }

    /// The interrupted writer's epoch and the reacquired writer's stamp.
    pub(in crate::vm::linux_storage) fn writers(&self) -> (WriterEpoch, WriterStamp) {
        (self.opened, self.writer)
    }

    pub(in crate::vm::linux_storage) fn cleanup_activity(&self) -> i64 {
        self.cleanup.activity
    }

    /// The peak readback during the probe and the refused reservation size.
    pub(in crate::vm::linux_storage) fn charges(&self) -> (ClaimAllocation, u64) {
        (self.charged, self.refused_bytes)
    }

    /// The charge of the staged unlinked object while its descriptor was
    /// open, and the charge still held after reopening, before cleanup.
    pub(in crate::vm::linux_storage) fn interrupted(&self) -> [ClaimAllocation; 2] {
        [self.staged, self.reopened]
    }
}

const ZERO: ClaimAllocation = ClaimAllocation {
    live_objects: 0,
    charged_bytes: 0,
};

/// Run the probe once on the plan's reserved claim. The probe acquires and
/// reacquires its own writer; it never selects or widens a scope.
pub(in crate::vm::linux_storage) fn run<C: WriterCustody>(
    plan: &ProbePlan,
    storage: &ProbeStorage<'_, C>,
    probe: &dyn ProbeCustody,
    now: i64,
) -> Result<Lh03, ProbeFailure> {
    use ProbeFailure::{Refused, Retained};

    plan.check().map_err(Refused)?;
    let mut writer = storage.acquire().ok_or(Refused(Step::Writer))?;
    let opened = writer.epoch();
    if opened.number <= plan.prior_epoch || stamp(probe, plan, opened).is_none() {
        return Err(Refused(Step::Writer));
    }
    admissible(&writer, plan)?;
    let (identity, staged, charged) = stage_and_charge(&mut writer, plan)?;

    // Interrupt with the claim journaled and charged, then reopen.
    drop(writer);
    let mut writer = storage.acquire().ok_or(Retained(Step::Reopen))?;
    let current = writer.epoch();
    let Some(held) = stamp(probe, plan, current) else {
        return Err(Retained(Step::Reopen));
    };
    // Reserved and unlinked bytes are still charged to the claim here.
    let reopened = charge(&writer.guard, plan, identity);
    if current.binding != opened.binding
        || current.number <= opened.number
        || reopened != Some(charged)
        || journaled(&writer, plan.scope) != Some((1, 1))
    {
        return Err(Retained(Step::Reopen));
    }

    let cleanup = recover(&mut writer, plan, now)?;
    if probe.stamp().ok() != Some(held) {
        return Err(Retained(Step::Writer));
    }
    Ok(Lh03 {
        claim: plan.claim,
        scope: plan.scope,
        opened,
        writer: held,
        cleanup,
        staged,
        charged,
        reopened: charged,
        refused_bytes: plan.over_budget_bytes,
    })
}

/// The supervisor readback must name the installing owner, a lease and
/// exactly the writer epoch this probe holds.
fn stamp(probe: &dyn ProbeCustody, plan: &ProbePlan, epoch: WriterEpoch) -> Option<WriterStamp> {
    probe
        .stamp()
        .ok()
        .filter(|held| held.owner == plan.owner && held.epoch == epoch && held.lease != [0; 16])
}

/// (a) One admissible readback at the original baseline, then (b) the
/// oversized request refused by the enforcing limit and by the writer's own
/// reservation plan, before it journals any claim or scope.
fn admissible<G: StorageEffects>(
    writer: &StorageWriter<'_, G>,
    plan: &ProbePlan,
) -> Result<(), ProbeFailure> {
    use ProbeFailure::{Refused, Retained};

    let (claim, scope, guard) = (plan.claim, plan.scope, &writer.guard);
    let baseline = |guard: &G| {
        usage(guard, plan) == Some(ZERO)
            && guard.presence(claim, scope).ok() == Some(Presence::Absent)
            && journaled(writer, scope) == Some((0, 0))
    };
    if guard.check_scope(claim, scope).is_err()
        || !baseline(guard)
        || guard.check_headroom(plan.claim_bytes, 1).is_err()
    {
        return Err(Refused(Step::Readback));
    }
    if guard.check_headroom(plan.over_budget_bytes, 1).is_ok() {
        return Err(Refused(Step::OverBudget));
    }
    if writer
        .plan(writer.epoch(), claim, plan.over_budget_bytes)
        .is_ok()
        || !baseline(guard)
    {
        return Err(Retained(Step::OverBudget));
    }
    Ok(())
}

/// (c) Plan the claim and stage its anonymous object, an unlinked inode
/// charged only while its descriptor is open; then publish and write the
/// bounded charge through the same writer edges a clone uses.
fn stage_and_charge<G: StorageEffects>(
    writer: &mut StorageWriter<'_, G>,
    plan: &ProbePlan,
) -> Result<(ObjectIdentity, ClaimAllocation, ClaimAllocation), ProbeFailure> {
    use ProbeFailure::{Refused, Retained};

    let failed = |_: anyhow::Error| Retained(Step::Staging);
    let (claim, scope, epoch, store) = (plan.claim, plan.scope, writer.epoch(), writer.store);
    writer
        .plan(epoch, claim, plan.claim_bytes)
        .map_err(|_| Refused(Step::Staging))?;
    let (staged, identity) = store
        .transact(|db| writer.stage(db, epoch, claim))
        .map_err(failed)?;
    let Some(unlinked) = usage(&writer.guard, plan).filter(|held| held.live_objects == 1) else {
        return Err(Retained(Step::Staging));
    };
    if writer.guard.presence(claim, scope).ok() != Some(Presence::Absent) {
        return Err(Retained(Step::Staging));
    }
    writer.identify(epoch, claim, identity).map_err(failed)?;
    writer
        .intend_publish(epoch, claim, identity)
        .map_err(failed)?;
    store
        .transact(|db| writer.publish(db, epoch, claim, staged, identity))
        .map_err(failed)?;
    let size = usize::try_from(plan.charge_bytes).map_err(|_| Retained(Step::Staging))?;
    let data = vec![PROBE_FILL; size];
    store
        .transact(|db| writer.write(db, epoch, claim, identity, &data))
        .map_err(failed)?;
    let charged = charge(&writer.guard, plan, identity).ok_or(Retained(Step::Staging))?;
    Ok((identity, unlinked, charged))
}

/// (d) Designate the staging cleanup owner under the current epoch, then
/// dispose of the same claim only through `StorageWriter::recover`. Settled
/// means the canonical receipt is durable, the owner's activity succeeded,
/// the directory was synced, and usage is back at the original baseline.
fn recover<G: StorageEffects>(
    writer: &mut StorageWriter<'_, G>,
    plan: &ProbePlan,
    now: i64,
) -> Result<ReleaseOwner, ProbeFailure> {
    use ProbeFailure::Retained;

    let (claim, scope) = (plan.claim, plan.scope);
    let journal = writer.enrollment.journal_binding();
    let owner = writer
        .store
        .transact(|db| {
            writer.check_in(db, writer.epoch())?;
            linux_test::designate_disposal(db, claim.operation, scope.id, now)
        })
        .ok()
        .flatten()
        .filter(|owner| {
            owner.activity > 0 && owner.route == ReleaseRoute::Staging && owner.boot.is_none()
        })
        .ok_or(Retained(Step::Recovery))?;
    writer
        .recover(claim, now)
        .map_err(|_| Retained(Step::Cleanup))?;
    let settled = writer.store.read_only(|db| {
        let status: i64 = db.query_row(
            "SELECT status FROM activity WHERE id=?1",
            [owner.activity],
            |row| row.get(0),
        )?;
        Ok(receipt(db, claim, journal)? && status == Status::Succeeded.code())
    });
    if settled.ok() != Some(true) {
        return Err(Retained(Step::Cleanup));
    }
    if writer.guard.presence(claim, scope).ok() != Some(Presence::Absent)
        || usage(&writer.guard, plan) != Some(ZERO)
        || journaled(writer, scope) != Some((0, 1))
    {
        return Err(Retained(Step::Baseline));
    }
    Ok(owner)
}

/// `(held allocations, journaled scope rows for this scope)`.
fn journaled<G>(writer: &StorageWriter<'_, G>, scope: ClaimScope) -> Option<(i64, i64)> {
    writer
        .store
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT (SELECT count(*) FROM linux_test_allocation_v1
                         WHERE held_generation IS NOT NULL),
                        (SELECT count(*) FROM linux_test_scope_v1 WHERE id=?1)",
                [scope.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        })
        .ok()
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

/// The named object must be exactly the published identity, and the quota
/// observation (allocated, delayed-allocation reserved and unlinked bytes)
/// must equal its allocated size.
fn charge<G: StorageEffects>(
    effects: &G,
    plan: &ProbePlan,
    identity: ObjectIdentity,
) -> Option<ClaimAllocation> {
    let charged = usage(effects, plan)?;
    match effects.presence(plan.claim, plan.scope).ok()? {
        Presence::Owned(found, bytes)
            if found == identity
                && charged.live_objects == 1
                && charged.charged_bytes == bytes
                && bytes >= plan.charge_bytes =>
        {
            Some(charged)
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "qualification/tests.rs"]
mod tests;
