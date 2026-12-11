//! Scoped failed-clone and prepared-claim cleanup. A request names exactly
//! one enrollment journal, operation, original generation and claim, and the
//! designated cleanup owner. The sweep reads only the ledger rows for that
//! operation, refuses any row outside the request, and never enumerates other
//! VMs, static resources, backups or the qualification claim. Disposal runs
//! only through storage's typed release paths, `StorageWriter::recover` and
//! the `PreparationSession` release fence, and the tombstone commits only
//! after their canonical disposal receipt is durable.
#![forbid(unsafe_code)]

use crate::{
    store::vm::linux_test::{self, ReleaseOwner, ReleaseRoute},
    vm::{
        Id, Refusal,
        linux_storage::{
            clone::writer::{
                Allocation, ClaimScope, CloneLayout, Denied, StorageWriter, load_claim, receipt,
            },
            preparation::{PreparationSession, PreparedStorage},
        },
        template::linux_prepare::recovery::{InterruptedSlot, recover_interrupted},
    },
};
use anyhow::ensure;
use std::path::Path;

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
    /// only after the canonical disposal receipt for the claim is durable.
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
    /// Disposed through the canonical path and committed with this activity.
    Settled(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Halt {
    /// Refused before any storage effect.
    Refused,
    /// The canonical release path ran and did not settle. The charge stays
    /// held and no tombstone is committed.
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

/// Run one scoped sweep. The sweep removes nothing itself: a flat claim is
/// disposed only by `StorageWriter::recover`, which checks the current
/// epoch, the journaled object identity and the designated owner and
/// journals durable disposal intent before its single native removal; a
/// prepared claim only through its `PreparationSession` release fence and
/// the checkpointed preparation recovery. The tombstone follows the
/// canonical disposal receipt.
pub(in crate::vm::linux_storage) trait SweepStorage {
    fn journal(&self) -> [u8; 32];
    fn admit(&self, target: &Candidate, owner: ReleaseOwner) -> anyhow::Result<bool>;
    fn release(
        &mut self,
        target: &Candidate,
        preparation_root: &Path,
        now: i64,
    ) -> Result<(), Halt>;
    fn has_receipt(&self, allocation: Allocation) -> anyhow::Result<bool>;
}

pub(in crate::vm::linux_storage) fn sweep(
    request: &CleanupRequest,
    ledger: &dyn CleanupLedger,
    writer: &mut impl SweepStorage,
    preparation_root: &Path,
    now: i64,
) -> Result<Outcome, Halt> {
    request.check().map_err(|_| Halt::Refused)?;
    if request.journal != writer.journal() {
        return Err(Halt::Refused);
    }
    let rows = ledger
        .candidates(request.journal, request.operation)
        .map_err(|_| Halt::Refused)?;
    let Some(target) = select(request, &rows).map_err(|_| Halt::Refused)? else {
        return Ok(Outcome::Nothing);
    };
    if target.settled {
        return Ok(Outcome::AlreadySettled);
    }
    let allocation = target.allocation;
    if !writer
        .admit(&target, request.owner)
        .map_err(|_| Halt::Refused)?
    {
        writer.release(&target, preparation_root, now)?;
    }
    let settled = writer.has_receipt(allocation).map_err(|_| Halt::Retained)?;
    if !settled {
        return Err(Halt::Retained);
    }
    let activity = ledger
        .commit(&target, request.owner, request.trigger)
        .map_err(|_| Halt::Retained)?;
    if activity <= 0 {
        return Err(Halt::Retained);
    }
    Ok(Outcome::Settled(activity))
}

impl<G: PreparedStorage> SweepStorage for StorageWriter<'_, G> {
    fn journal(&self) -> [u8; 32] {
        self.enrollment.journal_binding()
    }

    fn admit(&self, target: &Candidate, owner: ReleaseOwner) -> anyhow::Result<bool> {
        admit(self, target, owner)
    }

    fn release(
        &mut self,
        target: &Candidate,
        preparation_root: &Path,
        now: i64,
    ) -> Result<(), Halt> {
        release(
            self,
            target.layout,
            target.allocation,
            preparation_root,
            now,
        )
    }

    fn has_receipt(&self, allocation: Allocation) -> anyhow::Result<bool> {
        self.store
            .read_only(|db| receipt(db, allocation, self.journal()))
    }
}

/// Check the selected row against the writer's own journal before any
/// effect: the current writer epoch and live guard, the journaled claim,
/// scope and layout, and the designated cleanup owner. Returns whether the
/// canonical disposal receipt is already durable.
fn admit<G: PreparedStorage>(
    writer: &StorageWriter<'_, G>,
    target: &Candidate,
    owner: ReleaseOwner,
) -> anyhow::Result<bool> {
    let (allocation, scope) = (target.allocation, target.scope);
    let journal = writer.enrollment.journal_binding();
    writer.store.read_only(|db| {
        // A writer replaced by a later acquisition, or a superseded guard,
        // stops here before any storage effect.
        writer.check_in(db, writer.epoch())?;
        if receipt(db, allocation, journal)? {
            return Ok(true);
        }
        let held = load_claim(db, allocation, journal)?;
        let layout = match held.state.as_str() {
            "pending" | "identified" | "linking" | "active" => CloneLayout::Flat,
            "preparing" | "prepared" => CloneLayout::Prepared,
            _ => return Err(UNCONFIRMED.into()),
        };
        ensure!(
            held.scope == scope
                && layout == target.layout
                && linux_test::disposal_owner(db, allocation.operation, scope.id)? == Some(owner),
            UNCONFIRMED
        );
        writer.guard.check_scope(allocation, scope)?;
        writer.guard.check_released(allocation, scope)?;
        Ok(false)
    })
}

fn release<G: PreparedStorage>(
    writer: &mut StorageWriter<'_, G>,
    layout: CloneLayout,
    allocation: Allocation,
    preparation_root: &Path,
    now: i64,
) -> Result<(), Halt> {
    match layout {
        CloneLayout::Flat => writer.recover(allocation, now).map_err(|_| Halt::Retained),
        CloneLayout::Prepared => {
            // The fence pins the owner and journals each disposal step before
            // the recovery unlinks that exact checkpointed member.
            let session = PreparationSession::new(writer, allocation, now);
            match recover_interrupted(preparation_root, session.key(), &session) {
                InterruptedSlot::Cleared => Ok(()),
                InterruptedSlot::Unattributed | InterruptedSlot::ChargedQuarantine => {
                    Err(Halt::Retained)
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "sweep/fixture.rs"]
pub(in crate::vm::linux_storage) mod fixture;

#[cfg(test)]
#[path = "sweep/model.rs"]
mod model;
#[cfg(test)]
#[path = "sweep/tests.rs"]
mod tests;
