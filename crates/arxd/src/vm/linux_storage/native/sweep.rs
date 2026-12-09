//! Scoped failed-clone and prepared-claim cleanup. A request names exactly
//! one enrollment journal, operation, original generation and claim, and the
//! designated cleanup owner. The sweep reads only the ledger rows for that
//! operation, refuses any row outside the request, and never enumerates other
//! VMs, static resources, backups or the qualification claim. Removal reuses
//! the typed `StorageEffects`/`PreparedStorage` release path, and the
//! tombstone commits only after usage is back at the claim's baseline.
#![forbid(unsafe_code)]

use crate::{
    store::vm::linux_test::{ReleaseOwner, ReleaseRoute},
    vm::{
        Id, Refusal,
        linux_storage::{
            clone::writer::{
                Allocation, ClaimAllocation, ClaimScope, CloneLayout, Denied, Presence,
            },
            preparation::PreparedStorage,
        },
    },
};

const UNCONFIRMED: Denied = Denied(Refusal::CleanupUnconfirmed);

/// Upper bound on ledger rows for one operation. One is expected.
pub(in crate::vm::linux_storage) const MAX_ROWS: usize = 8;

/// Which caller fed the sweep. It is recorded with the tombstone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Trigger {
    Startup,
    CreateFailure,
    Scheduler,
}

/// The only kind of resource this sweep may dispose of is a TEST clone
/// claim. Every other kind is listed so that a ledger row for it refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Resource {
    TestClone,
    Qualification,
    Static,
    Backup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct CleanupRequest {
    pub(in crate::vm::linux_storage) journal: [u8; 32],
    pub(in crate::vm::linux_storage) operation: Id,
    pub(in crate::vm::linux_storage) generation: Id,
    pub(in crate::vm::linux_storage) claim: Id,
    pub(in crate::vm::linux_storage) owner: ReleaseOwner,
    pub(in crate::vm::linux_storage) trigger: Trigger,
}

impl CleanupRequest {
    fn check(&self) -> Result<(), Denied> {
        // A public stop preserves the disk and its charge; it never disposes.
        if self.journal == [0; 32]
            || [self.operation, self.generation, self.claim].contains(&[0; 16])
            || self.owner.activity <= 0
            || self.owner.route == ReleaseRoute::Stop
        {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }
}

/// One durable ledger row as the storage journal records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct Candidate {
    pub(in crate::vm::linux_storage) journal: [u8; 32],
    pub(in crate::vm::linux_storage) allocation: Allocation,
    pub(in crate::vm::linux_storage) scope: ClaimScope,
    pub(in crate::vm::linux_storage) resource: Resource,
    pub(in crate::vm::linux_storage) layout: CloneLayout,
    pub(in crate::vm::linux_storage) owner: Option<ReleaseOwner>,
    pub(in crate::vm::linux_storage) settled: bool,
}

/// The journal side of the sweep. Both calls are keyed by the request; no
/// call lists rows across operations or enrollments.
pub(in crate::vm::linux_storage) trait CleanupLedger {
    /// Rows recorded for exactly this operation in this journal.
    fn candidates(&self, journal: [u8; 32], operation: Id) -> Result<Vec<Candidate>, Denied>;

    /// Commit the tombstone and cleanup activity for the exact target. Called
    /// only after the claim's usage is verified back at its baseline.
    fn commit(
        &self,
        target: &Candidate,
        owner: ReleaseOwner,
        trigger: Trigger,
    ) -> Result<i64, Denied>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Outcome {
    /// The journal has no row for this generation and claim.
    Nothing,
    /// The tombstone was already committed by an earlier sweep.
    AlreadySettled,
    /// Removed, verified at baseline, and committed with this activity.
    Settled(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Halt {
    /// Refused before any storage effect.
    Refused,
    /// A storage effect may have run. The charge stays held, uncommitted.
    Retained,
}

/// Pick the one row the request names. A row from another journal or
/// operation means the ledger answered outside the request; a matching row
/// that is not a TEST clone, or whose cleanup owner differs, is refused.
pub(in crate::vm::linux_storage) fn select(
    request: &CleanupRequest,
    rows: &[Candidate],
) -> Result<Option<Candidate>, Denied> {
    if rows.len() > MAX_ROWS {
        return Err(UNCONFIRMED);
    }
    let mut matched = None;
    for row in rows {
        if row.journal != request.journal || row.allocation.operation != request.operation {
            return Err(UNCONFIRMED);
        }
        if row.allocation.generation != request.generation || row.scope.id != request.claim {
            continue;
        }
        if row.resource != Resource::TestClone
            || row.owner != Some(request.owner)
            || matched.replace(*row).is_some()
        {
            return Err(UNCONFIRMED);
        }
    }
    Ok(matched)
}

const ZERO: ClaimAllocation = ClaimAllocation {
    live_objects: 0,
    charged_bytes: 0,
};

/// Run one scoped sweep through the typed release path.
pub(in crate::vm::linux_storage) fn sweep<G: PreparedStorage>(
    request: &CleanupRequest,
    ledger: &dyn CleanupLedger,
    effects: &mut G,
) -> Result<Outcome, Halt> {
    request.check().map_err(|_| Halt::Refused)?;
    let rows = ledger
        .candidates(request.journal, request.operation)
        .map_err(|_| Halt::Refused)?;
    let Some(target) = select(request, &rows).map_err(|_| Halt::Refused)? else {
        return Ok(Outcome::Nothing);
    };
    if target.settled {
        return Ok(Outcome::AlreadySettled);
    }
    let (allocation, scope, owner) = (target.allocation, target.scope, request.owner);
    effects
        .check_scope(allocation, scope)
        .and_then(|()| effects.check_released(allocation, scope))
        .map_err(|_| Halt::Refused)?;
    match target.layout {
        CloneLayout::Flat => dispose_flat(effects, allocation, scope, owner)?,
        CloneLayout::Prepared => {
            // The preparation session's own released fence removes members.
            // The sweep only confirms the slot is gone and its parent synced.
            effects
                .verify_release_owner(allocation, scope, owner)
                .map_err(|_| Halt::Refused)?;
            effects
                .sync_preparation_absence(allocation, scope)
                .map_err(|_| Halt::Retained)?;
        }
    }
    effects
        .sync_parent(allocation, scope)
        .map_err(|_| Halt::Retained)?;
    if effects.presence(allocation, scope).ok() != Some(Presence::Absent)
        || effects.observe_allocation(allocation, scope).ok() != Some(ZERO)
    {
        return Err(Halt::Retained);
    }
    let activity = ledger
        .commit(&target, owner, request.trigger)
        .map_err(|_| Halt::Retained)?;
    if activity <= 0 {
        return Err(Halt::Retained);
    }
    Ok(Outcome::Settled(activity))
}

fn dispose_flat<G: PreparedStorage>(
    effects: &mut G,
    allocation: Allocation,
    scope: ClaimScope,
    owner: ReleaseOwner,
) -> Result<(), Halt> {
    effects
        .verify_disposal_owner(allocation, scope, owner)
        .map_err(|_| Halt::Refused)?;
    let usage = effects
        .observe_allocation(allocation, scope)
        .map_err(|_| Halt::Refused)?;
    match effects
        .presence(allocation, scope)
        .map_err(|_| Halt::Refused)?
    {
        Presence::Owned(found, bytes)
            if usage.live_objects == 1 && usage.charged_bytes == bytes =>
        {
            effects
                .remove(allocation, scope, found, owner)
                .map_err(|_| Halt::Retained)
        }
        Presence::Absent if usage == ZERO => Ok(()),
        // A foreign name, a hidden charge or a mismatched count is never
        // guessed away; the charge stays with its owning scope.
        _ => Err(Halt::Refused),
    }
}

#[cfg(test)]
#[path = "sweep/tests.rs"]
mod tests;
