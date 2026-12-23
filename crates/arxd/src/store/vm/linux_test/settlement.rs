use super::super::{
    activity,
    artifacts::{abandon_inactive, settle_clone},
    cleanup_work, count, finish, interrupt_pending, require_headroom, settle_cleanup,
    settle_operation,
};
use super::{ReleaseOwner, ReleaseRoute, boots::record_release, current_boot};
use crate::vm::{
    Action, ArtifactEvidence, Completion, Id, PairSlots, Status,
    reaper::{CleanupKind, CleanupWork, ReconcileOutcome},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};

/// Transfer the same held disk/VARS claim into the stopped VM generation.
pub(crate) fn finish_prepared(
    db: &Connection,
    operation: Id,
    pair: PairSlots,
    evidence: [ArtifactEvidence; 2],
    now: i64,
) -> Result<()> {
    let (activity, charge): (i64, i64) = db.query_row(
        "SELECT a.activity_id,c.staging FROM linux_test_allocation_v1 a
         JOIN vm_disk_claims c ON c.vm=a.vm AND c.activity_id=a.activity_id
         WHERE a.operation=?1 AND a.held_generation=?2 AND a.object_key=?3 AND a.vars_key=?4
           AND a.state='preparing' AND a.recovering=0",
        params![
            operation,
            pair.disk.generation,
            pair.disk.key,
            pair.vars.key
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    // The normal clone settlement validates and publishes the exact pair. The
    // immediate transaction keeps temporary hold and staging changes private.
    db.execute(
        "UPDATE linux_test_allocation_v1 SET state='settled',held_generation=NULL WHERE operation=?1",
        [operation],
    )?;
    ensure!(
        settle_clone(db, activity, pair, Some(evidence), true, now, None)? == Status::Succeeded,
        "Linux TEST preparation publication refused"
    );
    ensure!(
        db.execute(
            "UPDATE vm_disk_claims SET staging=?2 WHERE activity_id=?1",
            params![activity, charge],
        )? == 1,
        "Linux TEST preparation charge changed"
    );
    db.execute(
        "UPDATE linux_test_allocation_v1 SET state='prepared',held_generation=generation
         WHERE operation=?1",
        [operation],
    )?;
    require_headroom(db)
}

const STOP_OWNER: &str = "SELECT o.activity_id FROM vm_instances v
    JOIN vm_operations o ON o.vm=v.id
    JOIN activity r ON r.id=o.activity_id AND r.vm=v.id
    WHERE v.id=?1 AND v.state=2 AND v.cleanup_id IS NULL
      AND o.principal=v.principal AND o.action=4 AND o.status=0
      AND r.action=4 AND r.status=0";
const RECOVERY_OWNER: &str = "SELECT v.cleanup_id FROM vm_instances v
    JOIN activity r ON r.id=v.cleanup_id AND r.vm=v.id
    WHERE v.id=?1 AND v.state=3 AND v.cleanup_route IS NULL
      AND r.action=10 AND r.status=0";

/// Return only the unique pending Stop or Recovery recipient accepted by release_boot.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn live_release_owner(
    db: &Connection,
    operation: Id,
    scope: Id,
    boot: super::BootEpoch,
) -> Result<Option<ReleaseOwner>> {
    use rusqlite::OptionalExtension;

    let Some(vm): Option<Id> = db
        .query_row(
            "SELECT a.vm FROM linux_test_allocation_v1 a
         JOIN vm_generations g ON g.id=a.held_generation AND g.vm_id=a.vm
         WHERE a.operation=?1 AND a.scope_id=?2 AND a.state='prepared'
           AND a.recovering=0 AND g.active=1",
            params![operation, scope],
            |r| r.get(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let mut stops = db.prepare(&format!("{STOP_OWNER} LIMIT 2"))?;
    let mut rows = stops.query([vm])?;
    if let Some(row) = rows.next()? {
        let activity = row.get(0)?;
        ensure!(rows.next()?.is_none(), "Linux TEST stop owner is ambiguous");
        return Ok(Some(ReleaseOwner {
            activity,
            route: ReleaseRoute::Stop,
            boot: Some(boot),
        }));
    }
    let recovery = db
        .query_row(RECOVERY_OWNER, [vm], |r| r.get(0))
        .optional()?;
    Ok(recovery.map(|activity| ReleaseOwner {
        activity,
        route: ReleaseRoute::Recovery,
        boot: Some(boot),
    }))
}

/// Release one independently verified boot while retaining its prepared media.
pub(crate) fn release_boot(
    db: &Connection,
    operation: Id,
    scope: Id,
    owner: ReleaseOwner,
    now: i64,
) -> Result<()> {
    let boot = owner
        .boot
        .ok_or_else(|| anyhow::anyhow!("missing Linux TEST boot"))?;
    ensure!(
        current_boot(db, scope)? == Some(boot),
        "Linux TEST boot epoch changed"
    );
    let vm: Id = db.query_row(
        "SELECT a.vm FROM linux_test_allocation_v1 a
         JOIN vm_generations g ON g.id=a.held_generation AND g.vm_id=a.vm
         WHERE a.operation=?1 AND a.scope_id=?2 AND a.state='prepared' AND a.recovering=0
           AND g.active=1",
        params![operation, scope],
        |r| r.get(0),
    )?;
    match owner.route {
        ReleaseRoute::Stop => {
            ensure!(
                count(
                    db,
                    &format!("SELECT count(*) FROM ({STOP_OWNER}) WHERE activity_id=?2"),
                    params![vm, owner.activity],
                )? == 1,
                "Linux TEST stop owner changed"
            );
            record_release(db, scope, boot, owner.activity)?;
            ensure!(
                settle_operation(db, owner.activity, now, Completion::Succeeded)?
                    == Status::Succeeded,
                "Linux TEST stop settlement refused"
            );
        }
        ReleaseRoute::Recovery => {
            ensure!(
                count(
                    db,
                    &format!("SELECT count(*) FROM ({RECOVERY_OWNER}) WHERE cleanup_id=?2"),
                    params![vm, owner.activity],
                )? == 1,
                "Linux TEST recovery owner changed"
            );
            record_release(db, scope, boot, owner.activity)?;
            interrupt_pending(db, vm, now, true)?;
            ensure!(
                db.execute(
                    "UPDATE vm_instances SET state=1,cleanup_id=NULL WHERE id=?1 AND state=3 AND cleanup_id=?2",
                    params![vm, owner.activity],
                )? == 1,
                "Linux TEST recovery owner changed"
            );
            finish(db, owner.activity, Status::Succeeded, now, Some(true))?;
        }
        _ => anyhow::bail!("Linux TEST cleanup owner cannot settle a boot"),
    }
    Ok(())
}

/// Obtain the current designated cleanup activity and run epoch together.
pub(crate) fn disposal_owner(
    db: &Connection,
    operation: Id,
    scope: Id,
) -> Result<Option<ReleaseOwner>> {
    use rusqlite::OptionalExtension;
    let owner = db
        .query_row(
            "SELECT v.cleanup_id,a.state='prepared' FROM linux_test_allocation_v1 a
         JOIN vm_instances v ON v.id=a.vm
         JOIN activity r ON r.id=v.cleanup_id AND r.vm=v.id
         WHERE a.operation=?1 AND a.scope_id=?2 AND a.held_generation IS NOT NULL
           AND v.state=4 AND r.status=0
           AND ((a.state IN ('pending','identified','linking','active','preparing')
                AND v.cleanup_route='staging' AND r.action=10)
             OR (a.state='prepared' AND v.cleanup_route='lease' AND r.action=7))",
            params![operation, scope],
            |r| Ok((r.get(0)?, r.get::<_, bool>(1)?)),
        )
        .optional()?;
    let Some((activity, prepared)) = owner else {
        return Ok(None);
    };
    Ok(Some(ReleaseOwner {
        activity,
        route: if prepared {
            ReleaseRoute::Expiry
        } else {
            ReleaseRoute::Staging
        },
        boot: current_boot(db, scope)?,
    }))
}

pub(crate) fn designate_disposal(
    db: &Connection,
    operation: Id,
    scope: Id,
    now: i64,
) -> Result<Option<ReleaseOwner>> {
    use rusqlite::OptionalExtension;
    if let Some(owner) = disposal_owner(db, operation, scope)? {
        return Ok(Some(owner));
    }
    let staging = db
        .query_row(
            "SELECT a.vm,a.activity_id,a.generation,v.state=0 FROM linux_test_allocation_v1 a
         JOIN vm_instances v ON v.id=a.vm
         WHERE a.operation=?1 AND a.scope_id=?2
           AND a.state IN ('pending','identified','linking','active','preparing')
           AND ((v.state=0 AND v.cleanup_id IS NULL)
             OR (v.state=4 AND v.cleanup_route='staging' AND v.cleanup_id IS NULL))",
            params![operation, scope],
            |r| {
                Ok((
                    r.get::<_, Id>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Id>(2)?,
                    r.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((vm, original, generation, pending)) = staging else {
        return Ok(None);
    };
    if pending {
        settle_operation(db, original, now, Completion::CleanupUnconfirmed)?;
    }
    prepare_staging(db, vm, generation, now)?;
    disposal_owner(db, operation, scope)
}

/// Bind a flat allocation to its cleanup owner before any unlink intent.
pub(crate) fn pin_flat_disposal(
    db: &Connection,
    operation: Id,
    scope: Id,
    owner: ReleaseOwner,
) -> Result<()> {
    ensure!(
        disposal_owner(db, operation, scope)? == Some(owner)
            && owner.route == ReleaseRoute::Staging
            && owner.boot.is_none(),
        "Linux TEST flat disposal owner changed"
    );
    ensure!(
        db.execute(
            "UPDATE linux_test_allocation_v1 SET flat_cleanup_owner=?3,recovering=1
             WHERE operation=?1 AND scope_id=?2
               AND state IN ('pending','identified','linking','active')
               AND (flat_cleanup_owner=?3 OR (flat_cleanup_owner IS NULL AND dispose_intent=0))",
            params![operation, scope, owner.activity],
        )? == 1,
        "Linux TEST flat disposal owner or prior intent is unconfirmed"
    );
    Ok(())
}

/// The caller has independently confirmed this precise owner and boot.
pub(crate) fn pin_disposal_release(
    db: &Connection,
    operation: Id,
    scope: Id,
    owner: ReleaseOwner,
) -> Result<()> {
    ensure!(
        disposal_owner(db, operation, scope)? == Some(owner),
        "Linux TEST disposal owner changed"
    );
    if let Some(boot) = owner.boot
        && !run_is_released(db, scope)?
    {
        record_release(db, scope, boot, owner.activity)?;
    }
    ensure!(
        db.execute(
            "UPDATE linux_test_preparation_v1 SET cleanup_owner=?2
             WHERE scope_id=?1 AND (cleanup_owner IS NULL OR cleanup_owner=?2)",
            params![scope, owner.activity],
        )? == 1,
        "Linux TEST disposal owner changed"
    );
    Ok(())
}

pub(crate) fn require_disposal_release(
    db: &Connection,
    operation: Id,
    scope: Id,
    owner: ReleaseOwner,
) -> Result<()> {
    ensure!(
        disposal_owner(db, operation, scope)? == Some(owner),
        "Linux TEST disposal owner changed"
    );
    let saved: Option<i64> = db.query_row(
        "SELECT CASE WHEN a.state IN ('preparing','prepared') THEN p.cleanup_owner
                     ELSE a.flat_cleanup_owner END
         FROM linux_test_allocation_v1 a LEFT JOIN linux_test_preparation_v1 p USING(scope_id)
         WHERE a.operation=?1 AND a.scope_id=?2",
        params![operation, scope],
        |r| r.get(0),
    )?;
    ensure!(
        saved == Some(owner.activity) && (owner.boot.is_none() || run_is_released(db, scope)?),
        "Linux TEST disposal release is unconfirmed"
    );
    Ok(())
}

fn run_is_released(db: &Connection, scope: Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_run_v1 WHERE scope_id=?1 AND release_owner IS NOT NULL)",
        [scope], |r| r.get(0),
    )?)
}

/// Consume Linux absence proof, shared staging work and the single charge in
/// one transaction. The caller holds current descriptor custody throughout.
pub(crate) fn settle_released(
    db: &Connection,
    operation: Id,
    owner: ReleaseOwner,
    now: i64,
) -> Result<()> {
    settle_released_inner(db, operation, owner, |db, work, outcome| {
        settle_cleanup(db, work, now, outcome)
    })
}

/// Scope-isolated variant of `settle_released` for installed Linux TEST expiry sweeps,
/// preventing enrollment A's tombstone purge/eviction from touching enrollment B's rows.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn settle_released_scoped(
    db: &Connection,
    operation: Id,
    owner: ReleaseOwner,
    scope: &super::super::installed_linux::InstalledScope,
    now: i64,
) -> Result<()> {
    settle_released_inner(db, operation, owner, |db, work, outcome| {
        super::super::recovery::settle_cleanup_scoped(db, work, scope, now, outcome)
    })
}

fn settle_released_inner(
    db: &Connection,
    operation: Id,
    owner: ReleaseOwner,
    settle: impl FnOnce(&Connection, &CleanupWork, ReconcileOutcome) -> Result<bool>,
) -> Result<()> {
    let (vm, original, generation, key, vars, state, scope) = db.query_row(
        "SELECT a.vm,a.activity_id,a.generation,a.object_key,a.vars_key,
                a.state,a.scope_id
         FROM linux_test_allocation_v1 a
         JOIN vm_instances v ON v.id=a.vm
         JOIN vm_disk_claims c ON c.vm=a.vm AND c.activity_id=a.activity_id
         JOIN vm_generations g ON g.id=a.held_generation AND g.vm_id=v.id
         WHERE a.operation=?1 AND a.recovering=1 AND g.static_id IS NULL
           AND ((a.state<>'prepared' AND g.active=0
                 AND v.state=4 AND v.cleanup_route='staging' AND v.cleanup_id IS NOT NULL)
                OR (a.state='prepared' AND g.active=1 AND v.state=4
                    AND v.cleanup_route='lease' AND v.cleanup_id IS NOT NULL))",
        [operation],
        |row| {
            Ok((
                row.get::<_, Id>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Id>(2)?,
                row.get::<_, Id>(3)?,
                row.get::<_, Id>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Id>(6)?,
            ))
        },
    )?;
    let prepared = state == "prepared";
    require_disposal_release(db, operation, scope, owner)?;
    let kind = if prepared {
        CleanupKind::Expiry {
            vm,
            activity_id: owner.activity,
        }
    } else {
        CleanupKind::Staging {
            vm,
            activity_id: owner.activity,
        }
    };
    ensure!(
        db.execute(
            "INSERT INTO linux_test_disposal_v1
             SELECT operation,vm,activity_id,generation,object_key,vars_key,scope_id,principal
             FROM linux_test_allocation_v1 WHERE operation=?1 AND recovering=1",
            [operation],
        )? == 1,
        "Linux TEST receipt scope changed"
    );
    ensure!(
        db.execute(
            "UPDATE linux_test_allocation_v1 SET state='settled',held_generation=NULL
             WHERE operation=?1 AND recovering=1",
            [operation],
        )? == 1,
        "Linux TEST hold changed"
    );
    if prepared {
        // Generic expiry expects the staging component already released.
        // Drop it only inside this terminal transaction, after disposal proof.
        ensure!(
            db.execute(
                "UPDATE vm_disk_claims SET staging=0 WHERE vm=?1 AND activity_id=?2",
                params![vm, original],
            )? == 1,
            "Linux TEST expiry charge changed"
        );
    }
    let work = validated_cleanup_work(db, kind, generation, key, vars, prepared)?;
    let outcome = ReconcileOutcome {
        released: true,
        disposed: true,
    };
    ensure!(
        settle(db, &work, outcome)?,
        "Linux TEST staging settlement incomplete"
    );
    db.execute("DELETE FROM linux_test_run_v1 WHERE scope_id=?1", [scope])?;
    super::start_permit::discard_scope(db, scope)?;
    db.execute(
        "DELETE FROM linux_test_preparation_v1
         WHERE scope_id=(SELECT scope_id FROM linux_test_disposal_v1 WHERE operation=?1)",
        [operation],
    )?;
    Ok(())
}

fn validated_cleanup_work(
    db: &Connection,
    kind: CleanupKind,
    generation: Id,
    key: Id,
    vars: Id,
    prepared: bool,
) -> Result<CleanupWork> {
    let Some(work) = cleanup_work(db, kind)? else {
        anyhow::bail!("Linux TEST cleanup owner missing");
    };
    ensure!(
        work.accounted
            && !work.release_only
            && work.artifacts.len() == 2
            && work.artifacts.iter().all(|artifact| {
                artifact.generation == generation
                    && if prepared {
                        artifact.state == "active"
                            && artifact.identity.is_some()
                            && artifact.directory.is_some()
                    } else {
                        artifact.state == "quarantined"
                            && artifact.identity.is_none()
                            && artifact.directory.is_none()
                    }
            })
            && work
                .artifacts
                .iter()
                .any(|artifact| artifact.role == "disk" && artifact.key == key)
            && work
                .artifacts
                .iter()
                .any(|artifact| artifact.role == "vars" && artifact.key == vars),
        "Linux TEST cleanup scope changed"
    );
    Ok(work)
}

fn prepare_staging(db: &Connection, vm: Id, generation: Id, now: i64) -> Result<()> {
    abandon_inactive(db, Some(generation))?;
    let id = activity(db, "arxd", vm, Action::Recover, now)?;
    ensure!(
        db.execute(
            "UPDATE vm_instances SET cleanup_id=?1 WHERE id=?2 AND state=4
             AND cleanup_route='staging' AND cleanup_id IS NULL",
            params![id, vm],
        )? == 1,
        "Linux TEST staging state changed"
    );
    Ok(())
}
