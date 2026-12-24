//! Readbacks derived from the existing VM, boot, and cleanup journals.
#![forbid(unsafe_code)]

use super::require_held_scope;
use crate::{
    store::vm::linux_test::{
        BootEpoch, ReleaseOwner, ReleaseRoute, current_boot_with_release, disposal_owner,
        live_release_owner, start_permit,
    },
    vm::{
        Id,
        linux_storage::{
            clone::writer::{Allocation, load_claim},
            native::{
                effects::owner_authority::contract::{
                    DisposalIntent, LeasePin, PriorBoot, Released, WorkerRelease,
                },
                installed::UNCONFIRMED,
            },
        },
        linux_test_admission::native::ledger::closed_run,
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};

pub(super) fn released(db: &Connection, pin: LeasePin) -> Result<Released> {
    let allocation = allocated(db, &pin)?;
    let scope = pin.assignment.scope;
    let run = current_boot_with_release(db, scope.id)?;
    // The pin's enrollment names the current host boot. Prior-boot recovery reads the writer
    // row before advancing it, so only this comparison refuses a permit cancelled before a
    // reboot (ADR 0096 addition: no case is recovered after a reboot).
    let host_boot = pin.assignment.enrollment.boot;
    let worker = match run {
        None => WorkerRelease::NeverLaunched,
        Some((boot, _))
            if start_permit::cancelled(db, scope.id, allocation.operation, boot, host_boot)? =>
        {
            WorkerRelease::CancelledBeforeReserve(boot)
        }
        Some((boot, _)) => {
            closed_run(db, allocation.operation, boot)?;
            WorkerRelease::Reaped(boot)
        }
    };
    let owner = match (disposal_owner(db, allocation.operation, scope.id)?, run) {
        (Some(owner), _) => Some(owner),
        (None, Some((boot, Some(activity)))) => Some(recorded_owner(db, activity, boot)?),
        (None, Some((boot, None))) => live_release_owner(db, allocation.operation, scope.id, boot)?,
        (None, None) => None,
    };
    let released = Released { pin, worker, owner };
    released.require(&pin, None)?;
    Ok(released)
}

fn recorded_owner(db: &Connection, activity: i64, boot: BootEpoch) -> Result<ReleaseOwner> {
    let action: i64 = db.query_row("SELECT action FROM activity WHERE id=?1", [activity], |r| {
        r.get(0)
    })?;
    // A failed Start (action 3) records its own activity as the run's release owner. That
    // proves the boot released, but a Start is no cleanup route: storage settles such a run
    // only through the designated Expiry disposal owner (which `released` reads first), or a
    // later Recovery after restart. Never map it to another route.
    ensure!(action != 3, UNCONFIRMED);
    let route = match action {
        4 => ReleaseRoute::Stop,
        10 => ReleaseRoute::Recovery,
        7 => ReleaseRoute::Expiry,
        _ => return Err(UNCONFIRMED.into()),
    };
    Ok(ReleaseOwner {
        activity,
        route,
        boot: Some(boot),
    })
}

pub(super) fn disposal_intent(db: &Connection, pin: LeasePin) -> Result<DisposalIntent> {
    let allocation = allocated(db, &pin)?;
    let scope = pin.assignment.scope;
    let owner = disposal_owner(db, allocation.operation, scope.id)?.ok_or(UNCONFIRMED)?;
    let claim = load_claim(db, allocation, pin.assignment.enrollment.journal)?;
    let cleanup: i64 = db.query_row(
        "SELECT flat_cleanup_owner FROM linux_test_allocation_v1
         WHERE operation=?1 AND scope_id=?2 AND dispose_intent=1
           AND state IN ('linking','active')",
        params![allocation.operation, scope.id],
        |r| r.get(0),
    )?;
    let object = claim.identity.ok_or(UNCONFIRMED)?;
    ensure!(
        owner.activity == cleanup && claim.intent && claim.recovering,
        UNCONFIRMED
    );
    let intent = DisposalIntent { pin, owner, object };
    intent.require(&pin, object)?;
    Ok(intent)
}

pub(super) fn prior_boot(db: &Connection, pin: LeasePin, measured_uuid: Id) -> Result<PriorBoot> {
    let enrollment = pin.assignment.enrollment;
    let boot: Id = db.query_row(
        "SELECT boot_id FROM linux_test_writer_v1
         WHERE singleton=1 AND journal=?1 AND boot_id<>?2",
        params![enrollment.journal, enrollment.boot],
        |row| row.get(0),
    )?;
    let prior = PriorBoot {
        pin,
        boot,
        journal: enrollment.journal,
        ext4_uuid: measured_uuid,
    };
    prior.require(&pin, boot)?;
    Ok(prior)
}

fn allocated(db: &Connection, pin: &LeasePin) -> Result<Allocation> {
    let allocation = pin.assignment.allocation.ok_or(UNCONFIRMED)?;
    require_held_scope(db, pin)?;
    Ok(allocation)
}
