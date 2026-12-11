use super::{
    MAX_CALLER_PENDING, activity,
    artifacts::{abandon_inactive, classify_abandoned_builds, forget_generations, identity_bytes},
    count, finish, finish_with_script, linux_test, native, publish, snapshot, static_vm,
};
use crate::vm::{
    Action, Completion, ExpiredVm, ExpiryClaim, FailureReason, Id, RecoveryClaim, ScriptResult,
    Status,
    paths::FileIdentity,
    reaper::{CleanupArtifact, CleanupKind, CleanupWork},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) const MAX_TOMBSTONES: i64 = 32;
pub(super) const TOMBSTONE_LIFETIME_MS: i64 = 24 * 60 * 60 * 1000;

/// Preserve all charges on uncertainty, including on restart.
pub(crate) fn recover(db: &Connection, now: i64) -> Result<()> {
    purge_tombstones(db, now)?;
    snapshot::recover(db, now)?;
    abandon_inactive(db, None)?;
    classify_abandoned_builds(db, None)?;
    static_vm::recover(db, now)?;
    publish::recover(db, now)?;
    linux_test::recover_unregistered_starts(db, now)?;
    db.execute(
        "UPDATE vm_instances SET state=4 WHERE state=0
         AND id NOT IN (SELECT vm FROM linux_test_qualification_v1)",
        [],
    )?;
    let mut stmt = db.prepare(
        "SELECT id FROM vm_instances WHERE state IN (1,2)
        AND (state=2 OR id IN (SELECT vm FROM activity WHERE status=0 AND action<=6))
        AND id NOT IN (SELECT vm FROM linux_test_qualification_v1)
        AND id NOT IN (
            SELECT vm_id FROM installed_linux_outbox
            WHERE kind IN ('start','stop') AND state IN ('pending','dispatched')
        ) LIMIT 8",
    )?;
    let interrupted = stmt
        .query_map([], |row| row.get::<_, Id>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for vm in interrupted {
        begin_recovery(db, vm, now)?;
    }
    let mut stmt = db.prepare(
        "SELECT id FROM activity WHERE status=0 AND (action<=6 OR action IN (11,12,18))
         AND (vm IS NULL OR vm NOT IN (SELECT vm FROM linux_test_qualification_v1))
         AND NOT (
             action IN (3, 4)
             AND id IN (
                 SELECT activity_id FROM installed_linux_outbox
                 WHERE kind IN ('start','stop') AND state IN ('pending','dispatched')
             )
         )
         ORDER BY id LIMIT ?1",
    )?;
    let pending = stmt
        .query_map([MAX_CALLER_PENDING], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in pending {
        finish(db, id, Status::Interrupted, now, Some(false))?;
    }
    Ok(())
}

pub(crate) fn begin_recovery(db: &Connection, vm: Id, now: i64) -> Result<()> {
    let id = activity(db, "arxd", vm, Action::Recover, now)?;
    db.execute(
        "UPDATE vm_instances SET state=3,cleanup_id=?2 WHERE id=?1",
        params![vm, id],
    )?;
    Ok(())
}

pub(crate) fn settle_operation(
    db: &Connection,
    id: i64,
    now: i64,
    completion: Completion,
) -> Result<Status> {
    settle_with_script(db, id, now, completion, None, None)
}

/// Settle a VM worker. `cause` is the worker's proven, closed failure cause;
/// it is recorded independently of whether release is proven.
pub(crate) fn settle_with_script(
    db: &Connection,
    id: i64,
    now: i64,
    completion: Completion,
    script: Option<ScriptResult>,
    cause: Option<FailureReason>,
) -> Result<Status> {
    if let Some(status) = static_vm::settle_operation(db, id, now, completion, script, cause)? {
        return Ok(status);
    }
    settle_test_operation(db, id, now, completion, script, cause)
}

pub(super) fn settle_test_operation(
    db: &Connection,
    id: i64,
    now: i64,
    completion: Completion,
    script: Option<ScriptResult>,
    cause: Option<FailureReason>,
) -> Result<Status> {
    let (vm, action, state, expires_ms): (Id, i64, i64, i64) = db.query_row(
        "SELECT a.vm,a.action,v.state,v.expires_ms FROM activity a JOIN vm_instances v ON a.vm=v.id
         WHERE a.id=?1 AND a.status=0 AND a.action<=4",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    ensure!(
        script.is_none() || action == Action::Script as i64,
        "invalid script worker"
    );
    if completion == Completion::Succeeded
        && (action == Action::Start as i64 || action == Action::Stop as i64)
    {
        ensure!(
            linux_test::permits_run_completion(db, vm, id, action == Action::Start as i64)?,
            "Linux TEST run requires exact storage custody"
        );
    }
    let clone_due = action == Action::Clone as i64 && now >= expires_ms;
    if completion == Completion::CleanupUnconfirmed
        || state == 4
        || clone_due
        || (action == Action::Clone as i64 && linux_test::holds_vm(db, vm)?)
    {
        if state == 0 {
            db.execute("UPDATE vm_instances SET state=4 WHERE id=?1", [vm])?;
        } else if state != 4 {
            begin_recovery(db, vm, now)?;
        }
        finish_with_script(db, id, Status::Interrupted, now, Some(false), None, cause)?;
        return Ok(Status::Interrupted);
    }

    let status = if completion == Completion::Succeeded {
        Status::Succeeded
    } else {
        Status::Failed
    };
    let state = match (completion, action) {
        (Completion::Succeeded, x) if x == Action::Start as i64 => 2,
        (Completion::Succeeded, x) if x == Action::Stop as i64 || x == Action::Clone as i64 => 1,
        // Failure still requires teardown proof for partially created instances.
        (Completion::Failed, x) if x == Action::Clone as i64 => 4,
        _ => state,
    };
    db.execute(
        "UPDATE vm_instances SET state=?2 WHERE id=?1",
        params![vm, state],
    )?;
    release_staging(db, id)?;
    let failure = match (status, action) {
        (Status::Failed, 1) => Some(cause.unwrap_or(FailureReason::CloneFailed)),
        (Status::Failed, 3) => Some(cause.unwrap_or(FailureReason::BootFailed)),
        (Status::Failed, 4) => Some(cause.unwrap_or(FailureReason::DirtyStop)),
        (Status::Failed, _) => cause,
        _ => None,
    };
    // A failed stop has not proven the boot released.
    let cleanup = !(status == Status::Failed && action == Action::Stop as i64);
    finish_with_script(db, id, status, now, Some(cleanup), script, failure)?;
    Ok(status)
}

fn release_staging(db: &Connection, id: i64) -> Result<()> {
    db.execute(
        "DELETE FROM vm_disk_claims WHERE activity_id=?1 AND persistent=0",
        [id],
    )?;
    db.execute(
        "UPDATE vm_disk_claims SET staging=0 WHERE activity_id=?1",
        [id],
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn expiry_claims(db: &Connection, now: i64) -> Result<Vec<ExpiryClaim>> {
    expiry_claims_excluding(db, now, None)
}

pub(crate) fn expiry_claims_excluding(
    db: &Connection,
    now: i64,
    retained_vm: Option<Id>,
) -> Result<Vec<ExpiryClaim>> {
    purge_tombstones(db, now)?;
    claim_staging(db, now, retained_vm)?;
    let mut stmt = db.prepare(
        "SELECT id,cleanup_id FROM vm_instances v WHERE state<>4 AND expires_ms<=?1 AND id IS NOT ?2
         AND id NOT IN (SELECT vm FROM linux_test_qualification_v1)
        ORDER BY expires_ms,id LIMIT 8",
    )?;
    let due = stmt
        .query_map(params![now, retained_vm], |row| {
            Ok((row.get::<_, Id>(0)?, row.get::<_, Option<i64>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    due.into_iter()
        .map(|(vm, previous)| begin_expiry(db, vm, previous, now))
        .collect()
}

/// Select only a committed daemon-owned TEST clone. Unpublished clone
/// generations still belong to the normal staging recovery route.
pub(crate) fn vault_test_expiry(db: &Connection, vm: Id, now: i64) -> Result<Option<ExpiryClaim>> {
    let row: Option<(i64, Option<i64>, Option<String>)> = db
        .query_row(
            "SELECT state,cleanup_id,cleanup_route FROM vm_instances
             WHERE id=?1 AND principal='arxd' AND expires_ms<=?2",
            params![vm, now],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    match row {
        Some((1..=3, previous, _)) => begin_expiry(db, vm, previous, now).map(Some),
        Some((4, Some(activity_id), Some(route))) if route == "lease" => {
            Ok(Some(ExpiryClaim { vm, activity_id }))
        }
        _ => Ok(None),
    }
}

pub(super) fn begin_expiry(
    db: &Connection,
    vm: Id,
    previous: Option<i64>,
    now: i64,
) -> Result<ExpiryClaim> {
    if let Some(previous) = previous {
        db.execute(
            "UPDATE vm_instances SET state=4,cleanup_route='lease',cleanup_id=NULL WHERE id=?1",
            [vm],
        )?;
        finish(db, previous, Status::Interrupted, now, Some(false))?;
    }
    let activity_id = activity(db, "arxd", vm, Action::Expire, now)?;
    db.execute(
        "UPDATE vm_instances SET state=4,cleanup_route='lease',cleanup_id=?2 WHERE id=?1",
        params![vm, activity_id],
    )?;
    snapshot::claim_expiry(db, vm, activity_id, now)?;
    Ok(ExpiryClaim { vm, activity_id })
}

pub(crate) fn purge_tombstones(db: &Connection, now: i64) -> Result<()> {
    db.execute(
        "DELETE FROM vm_tombstones WHERE expired_at_ms<=?1",
        [now - TOMBSTONE_LIFETIME_MS],
    )?;
    Ok(())
}

pub(crate) fn record_expired(db: &Connection, claim: ExpiryClaim, now: i64) -> Result<()> {
    record_expired_inner(
        db,
        claim,
        #[cfg(any(test, target_os = "linux"))]
        None,
        now,
    )
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn record_expired_scoped(
    db: &Connection,
    claim: ExpiryClaim,
    scope: &super::installed_linux::InstalledScope,
    now: i64,
) -> Result<()> {
    let attributable: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM installed_linux_vms s
         JOIN vm_instances v ON v.id=s.vm_id AND v.principal=s.principal
         WHERE s.vm_id=?1 AND s.enrollment_id=?2 AND s.owner_id=?3 AND s.principal=?4
           AND v.cleanup_id=?5)",
        params![
            claim.vm,
            scope.enrollment_id,
            scope.owner_id,
            scope.principal,
            claim.activity_id
        ],
        |r| r.get(0),
    )?;
    ensure!(
        attributable,
        "scoped expiry lacks installed origin or cleanup owner"
    );
    record_expired_inner(db, claim, Some(scope), now)
}

fn record_expired_inner(
    db: &Connection,
    claim: ExpiryClaim,
    #[cfg(any(test, target_os = "linux"))] scope: Option<&super::installed_linux::InstalledScope>,
    now: i64,
) -> Result<()> {
    ensure!(
        !snapshot::expiry_waits(db, claim.vm)?,
        "snapshot expiry work remains"
    );
    #[cfg(any(test, target_os = "linux"))]
    if let Some(s) = scope {
        db.execute(
            "DELETE FROM vm_tombstones
             WHERE expired_at_ms<=?1
               AND id IN (
                   SELECT vm_id FROM installed_linux_tombstones
                   WHERE enrollment_id=?2 AND owner_id=?3 AND principal=?4
               )",
            params![
                now - TOMBSTONE_LIFETIME_MS,
                s.enrollment_id,
                s.owner_id,
                s.principal,
            ],
        )?;
    } else {
        purge_tombstones(db, now)?;
    }
    #[cfg(not(test))]
    purge_tombstones(db, now)?;
    db.execute(
        "INSERT INTO vm_tombstones(id,principal,activity_id,expired_at_ms)
        SELECT id,principal,cleanup_id,?2 FROM vm_instances WHERE id=?1",
        params![claim.vm, now],
    )?;
    super::installed_linux::record_tombstone(db, claim.vm, claim.activity_id, now)?;
    #[cfg(any(test, target_os = "linux"))]
    if let Some(s) = scope {
        db.execute(
            "DELETE FROM vm_tombstones WHERE id IN (
                 SELECT t.id FROM vm_tombstones t
                 JOIN installed_linux_tombstones s ON s.vm_id=t.id
                 WHERE s.enrollment_id=?2 AND s.owner_id=?3 AND s.principal=?4
                 ORDER BY (t.id=?5) DESC, t.expired_at_ms DESC, t.activity_id DESC
                 LIMIT -1 OFFSET ?1
             )",
            params![
                MAX_TOMBSTONES,
                s.enrollment_id,
                s.owner_id,
                s.principal,
                claim.vm,
            ],
        )?;
    } else {
        db.execute(
            "DELETE FROM vm_tombstones WHERE id IN
            (SELECT id FROM vm_tombstones ORDER BY (id=?2) DESC, expired_at_ms DESC, activity_id DESC
             LIMIT -1 OFFSET ?1)",
            params![MAX_TOMBSTONES, claim.vm],
        )?;
    }
    #[cfg(not(test))]
    db.execute(
        "DELETE FROM vm_tombstones WHERE id IN
        (SELECT id FROM vm_tombstones ORDER BY (id=?2) DESC, expired_at_ms DESC, activity_id DESC
         LIMIT -1 OFFSET ?1)",
        params![MAX_TOMBSTONES, claim.vm],
    )?;
    forget_generations(db, claim.vm, false)?;
    db.execute("DELETE FROM vm_instances WHERE id=?1", [claim.vm])?;
    finish(db, claim.activity_id, Status::Succeeded, now, Some(true))
}

pub(crate) fn expired_status(
    db: &Connection,
    principal: &str,
    vm: Id,
) -> Result<Option<ExpiredVm>> {
    Ok(db
        .query_row(
            "SELECT expired_at_ms,activity_id FROM vm_tombstones WHERE id=?1 AND principal=?2",
            params![vm, principal],
            |row| {
                Ok(ExpiredVm {
                    expired_at_ms: row.get(0)?,
                    activity_id: row.get(1)?,
                })
            },
        )
        .optional()?)
}

/// The tombstone's expiry receipt and its cleanup proof, only when the same
/// join attributes that receipt to this VM, owner and daemon expiry. An
/// attributed legacy receipt can still carry no proof.
pub(crate) fn tombstone_proof(
    db: &Connection,
    principal: &str,
    vm: Id,
) -> Result<Option<(i64, Option<bool>)>> {
    Ok(db
        .query_row(
            "SELECT a.id,a.cleanup_confirmed FROM vm_tombstones t JOIN activity a ON a.id=t.activity_id
         WHERE t.id=?1 AND t.principal=?2 AND a.vm=t.id AND a.vm_owner=t.principal
           AND a.actor='daemon' AND a.action=7",
            params![vm, principal],
            |row| Ok((row.get(0)?, row.get::<_, Option<bool>>(1)?)),
        )
        .optional()?)
}

pub(crate) fn expiry_intents(db: &Connection) -> Result<Vec<ExpiryClaim>> {
    let mut stmt = db.prepare(
        "SELECT id,cleanup_id FROM vm_instances WHERE cleanup_route='lease' AND cleanup_id IS NOT NULL
         ORDER BY id LIMIT 8",
    )?;
    Ok(stmt
        .query_map([], |row| {
            Ok(ExpiryClaim {
                vm: row.get(0)?,
                activity_id: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub(crate) fn recovery_intents(db: &Connection) -> Result<Vec<RecoveryClaim>> {
    let mut stmt =
        db.prepare("SELECT id,cleanup_id FROM vm_instances WHERE state=3 ORDER BY id LIMIT 8")?;
    Ok(stmt
        .query_map([], |row| {
            Ok(RecoveryClaim {
                vm: row.get(0)?,
                activity_id: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub(crate) fn has_failed_clone_cleanup(db: &Connection) -> Result<bool> {
    Ok(count(
        db,
        "SELECT EXISTS(SELECT 1 FROM vm_instances v
        JOIN vm_generations g ON g.vm_id=v.id WHERE v.cleanup_route='staging'
        AND v.id NOT IN (SELECT vm FROM linux_test_qualification_v1))",
        [],
    )? != 0)
}

fn claim_staging(db: &Connection, now: i64, retained_vm: Option<Id>) -> Result<()> {
    // Use the staging route for an unpublished durable clone, including
    // when its lease became due while the clone worker was still live.
    db.execute(
        "UPDATE vm_instances AS v SET state=4,cleanup_route='staging'
         WHERE state=0 AND expires_ms<=?1 AND v.id IS NOT ?2
           AND v.id NOT IN (SELECT vm FROM linux_test_qualification_v1)
           AND EXISTS(SELECT 1 FROM vm_generations WHERE vm_id=v.id)",
        params![now, retained_vm],
    )?;
    let mut stmt = db.prepare(
        "SELECT v.id,v.cleanup_id,coalesce(a.status=0,0)
         FROM vm_instances v LEFT JOIN activity a ON a.id=v.cleanup_id
         WHERE v.cleanup_route='staging' AND v.id IS NOT ?1 AND (v.cleanup_id IS NULL OR a.action=7)
           AND v.id NOT IN (SELECT vm FROM linux_test_qualification_v1)
         ORDER BY v.id LIMIT 8",
    )?;
    let staging = stmt
        .query_map([retained_vm], |row| {
            Ok((
                row.get::<_, Id>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (vm, old_expiry, pending) in staging {
        let mut stmt =
            db.prepare("SELECT id FROM vm_generations WHERE vm_id=?1 AND active=0 LIMIT 2")?;
        let generations = stmt
            .query_map([vm], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<Id>>>()?;
        for generation in generations {
            abandon_inactive(db, Some(generation))?;
        }
        let id = activity(db, "arxd", vm, Action::Recover, now)?;
        db.execute(
            "UPDATE vm_instances SET cleanup_id=?2 WHERE id=?1",
            params![vm, id],
        )?;
        if let Some(old) = old_expiry.filter(|_| pending) {
            finish(db, old, Status::Interrupted, now, Some(false))?;
        }
    }
    Ok(())
}

pub(crate) fn cleanup_kinds(db: &Connection) -> Result<Vec<CleanupKind>> {
    let mut builds = db.prepare(
        "SELECT id FROM vm_build_intents WHERE state IN ('pending_disposal','quarantined')
         ORDER BY id LIMIT 4",
    )?;
    let mut items = builds
        .query_map([], |row| Ok(CleanupKind::Build(row.get(0)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut staging = db.prepare(
        "SELECT id,cleanup_id FROM vm_instances WHERE cleanup_route='staging' AND cleanup_id IS NOT NULL
         AND id NOT IN (SELECT vm FROM linux_test_qualification_v1)
         ORDER BY id LIMIT 8",
    )?;
    items.extend(
        staging
            .query_map([], |row| {
                Ok(CleanupKind::Staging {
                    vm: row.get(0)?,
                    activity_id: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    );
    items.extend(expiry_intents(db)?.into_iter().map(CleanupKind::from));
    items.extend(recovery_intents(db)?.into_iter().map(CleanupKind::from));
    items.extend(snapshot::cleanup_kinds(db)?);
    Ok(items)
}

pub(crate) fn legacy_cleanup_uncertain(db: &Connection) -> Result<bool> {
    Ok(count(
        db,
        "SELECT count(*) FROM vm_instances WHERE cleanup_route='legacy_unknown'",
        [],
    )? > 0)
}

fn collect_cleanup_artifacts(
    db: &Connection,
    id: Id,
    build: bool,
    retain: bool,
    route: Option<&str>,
) -> Result<(Vec<CleanupArtifact>, bool)> {
    let mut stmt = db.prepare(
        "SELECT g.id,g.generation,g.active,a.role,a.object_key,a.state,a.volume_id,a.directory_id,a.file_id
         FROM vm_generations g LEFT JOIN vm_artifacts a ON a.generation_id=g.id
         WHERE (?2 AND g.build_id=?1) OR (NOT ?2 AND g.vm_id=?1
            AND (NOT ?3 OR g.active=1))
         ORDER BY g.generation,a.role LIMIT 6",
    )?;
    let mut rows = stmt.query(params![id, build, route != Some("staging")])?;
    let mut layout = Vec::new();
    let mut artifacts = Vec::new();
    let mut complete = true;
    while let Some(row) = rows.next()? {
        let ordinal: i64 = row.get(1)?;
        let active: bool = row.get(2)?;
        let (Some(role), Some(state)): (Option<String>, Option<String>) =
            (row.get(3)?, row.get(5)?)
        else {
            complete = false;
            break;
        };
        let directory = row.get::<_, Option<Vec<u8>>>(7)?.and_then(identity_bytes);
        let file = row.get::<_, Option<Vec<u8>>>(8)?.and_then(identity_bytes);
        let volume = row.get::<_, Option<[u8; 8]>>(6)?.map(u64::from_be_bytes);
        layout.push((ordinal, active, role.clone(), state.clone()));
        artifacts.push(CleanupArtifact {
            generation: row.get(0)?,
            role,
            key: row.get(4)?,
            state,
            directory,
            identity: volume
                .zip(file)
                .map(|(volume, file)| FileIdentity { volume, file }),
            retain: active && retain,
        });
    }
    let expected: &[(i64, &str)] = if build {
        &[
            (1, "disk"),
            (1, "seed"),
            (1, "vars"),
            (2, "vars"),
            (2, "verification_overlay"),
        ]
    } else {
        &[(1, "disk"), (1, "vars")]
    };
    let active = !build && route != Some("staging");
    let accounted = complete
        && layout.len() == expected.len()
        && layout
            .iter()
            .zip(expected)
            .all(|((ordinal, live, role, state), expected)| {
                (!build || *ordinal == expected.0)
                    && role.as_str() == expected.1
                    && *live == active
                    && if active {
                        state == "active"
                    } else {
                        matches!(state.as_str(), "pending_disposal" | "quarantined")
                    }
            })
        && (route != Some("lease")
            || count(
                db,
                "SELECT count(*) FROM vm_generations WHERE vm_id=?1",
                [id],
            )? == 1)
        && (build
            || count(
                db,
                "SELECT count(*) FROM vm_disk_claims WHERE vm=?1 AND snapshot IS NULL
            AND persistent>0 AND (?2 OR staging=0)",
                params![id, !active],
            )? == 1
                && count(db, "SELECT count(*) FROM vm_disk_claims WHERE vm=?1", [id])? == 1
                && count(db, "SELECT count(*) FROM vm_snapshots WHERE vm=?1", [id])? == 0);
    Ok((artifacts, accounted))
}

pub(crate) fn cleanup_work(db: &Connection, kind: CleanupKind) -> Result<Option<CleanupWork>> {
    if let Some(vm) = kind.vm()
        && linux_test::holds_vm(db, vm)?
    {
        return Ok(None);
    }
    if let CleanupKind::Snapshot { vm, generation } = kind {
        return snapshot::cleanup_work(db, kind, vm, generation);
    }
    let id = kind.subject();
    let build = matches!(kind, CleanupKind::Build(_));
    let retain = matches!(kind, CleanupKind::Recovery { .. });
    let (activity_id, state, route) = match kind {
        CleanupKind::Build(_) => (None, None, None),
        CleanupKind::Staging { activity_id, .. } => (Some(activity_id), Some(4), Some("staging")),
        CleanupKind::Expiry { activity_id, .. } => (Some(activity_id), Some(4), Some("lease")),
        CleanupKind::Recovery { activity_id, .. } => (Some(activity_id), Some(3), None),
        CleanupKind::Snapshot { .. } => unreachable!("snapshot authority checked separately"),
    };
    let owned = if build {
        count(
            db,
            "SELECT count(*) FROM vm_build_intents WHERE id=?1 AND state IN
            ('pending_disposal','quarantined') AND template_id IS NULL
            AND NOT EXISTS(SELECT 1 FROM vm_templates WHERE id=?1)",
            [id],
        )?
    } else {
        count(
            db,
            "SELECT count(*) FROM vm_instances WHERE id=?1 AND cleanup_id=?2
            AND state=?3 AND cleanup_route IS ?4",
            params![id, activity_id, state, route],
        )?
    };
    if owned != 1 {
        return Ok(None);
    }
    if native::recovery::requires_release(db, kind)?
        || (route == Some("lease") && snapshot::expiry_waits(db, id)?)
    {
        // Split expiry's release proof from active media disposal: let the
        // reaper quiesce or force-reap the owned TEST job without disposing
        // active media while snapshot pairs remain.
        let pending_worker = db
            .query_row(
                "SELECT id FROM activity WHERE vm=?1 AND status=0 AND (action<=6 OR action=18)",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        return Ok(Some(CleanupWork {
            kind,
            pending_worker,
            snapshot_phase: None,
            artifacts: Vec::new(),
            accounted: false,
            release_only: true,
        }));
    }
    let (artifacts, accounted) = collect_cleanup_artifacts(db, id, build, retain, route)?;
    let pending_worker = if build {
        None
    } else {
        db.query_row(
            "SELECT id FROM activity WHERE vm=?1 AND status=0 AND (action<=6 OR action=18)",
            [id],
            |row| row.get(0),
        )
        .optional()?
    };
    Ok(Some(CleanupWork {
        kind,
        pending_worker,
        snapshot_phase: None,
        artifacts,
        accounted,
        release_only: false,
    }))
}

/// Claim exactly the selected objects after independent runtime quiescence.
/// Terminal cleanup phases already exclude publication. A live-copy candidate
/// additionally needs its pending receipt fenced durably before filesystem I/O:
/// a failed disposal or settlement must never revive the publishing worker.
pub(crate) fn claim_disposal(db: &Connection, work: &CleanupWork, now: i64) -> Result<bool> {
    let Some(mut current) = cleanup_work(db, work.kind)? else {
        return Ok(false);
    };
    // Sweeps retains the joined worker ID across receipt settlement. It is
    // a runtime hint; an outstanding durable worker must still match exactly.
    if current.pending_worker.is_none() {
        current.pending_worker = work.pending_worker;
    }
    if &current != work {
        return Ok(false);
    }
    if current.snapshot_phase.as_deref() == Some("copy") {
        let activity = current
            .pending_worker
            .ok_or_else(|| anyhow::anyhow!("missing snapshot copy receipt"))?;
        if count(
            db,
            "SELECT count(*) FROM activity WHERE id=?1 AND status=0",
            [activity],
        )? == 1
        {
            finish(db, activity, Status::Interrupted, now, Some(false))?;
        }
    }
    Ok(true)
}

pub(crate) fn settle_cleanup(
    db: &Connection,
    work: &CleanupWork,
    now: i64,
    outcome: crate::vm::reaper::ReconcileOutcome,
) -> Result<bool> {
    settle_cleanup_inner(
        db,
        work,
        #[cfg(any(test, target_os = "linux"))]
        None,
        now,
        outcome,
    )
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn settle_cleanup_scoped(
    db: &Connection,
    work: &CleanupWork,
    scope: &super::installed_linux::InstalledScope,
    now: i64,
    outcome: crate::vm::reaper::ReconcileOutcome,
) -> Result<bool> {
    settle_cleanup_inner(db, work, Some(scope), now, outcome)
}

fn settle_cleanup_inner(
    db: &Connection,
    work: &CleanupWork,
    #[cfg(any(test, target_os = "linux"))] scope: Option<&super::installed_linux::InstalledScope>,
    now: i64,
    outcome: crate::vm::reaper::ReconcileOutcome,
) -> Result<bool> {
    if let CleanupKind::Snapshot { vm, generation } = work.kind {
        return snapshot::settle_cleanup(db, work, vm, generation, now, outcome);
    }
    let Some(current) = cleanup_work(db, work.kind)? else {
        return Ok(true);
    };
    if work.release_only {
        if !current.release_only || native::recovery::requires_release(db, work.kind)? {
            return Ok(false);
        }
        if let Some(vm) = work.kind.vm() {
            interrupt_pending(db, vm, now, outcome.released)?;
        }
        if !outcome.released
            && let CleanupKind::Expiry { activity_id, .. } = work.kind
        {
            db.execute(
                "UPDATE activity SET cleanup_confirmed=0 WHERE id=?1",
                [activity_id],
            )?;
        }
        return Ok(false);
    }
    let confirmed = outcome.released
        && outcome.disposed
        && !current.release_only
        && current.accounted
        && current.artifacts == work.artifacts
        && native::disposal::work_disposed(db, &current)?;
    if let Some(vm) = work.kind.vm() {
        interrupt_pending(db, vm, now, confirmed)?;
    }
    match work.kind {
        CleanupKind::Snapshot { .. } => unreachable!("snapshot settlement handled separately"),
        CleanupKind::Build(id) if confirmed => {
            forget_generations(db, id, true)?;
            db.execute("DELETE FROM vm_build_intents WHERE id=?1", [id])?;
        }
        CleanupKind::Build(id) => {
            db.execute(
                "UPDATE vm_build_intents SET state='quarantined' WHERE id=?1",
                [id],
            )?;
        }
        CleanupKind::Staging { vm, activity_id } if confirmed => {
            forget_generations(db, vm, false)?;
            db.execute("DELETE FROM vm_instances WHERE id=?1", [vm])?;
            finish(db, activity_id, Status::Succeeded, now, Some(true))?;
        }
        CleanupKind::Expiry { vm, activity_id } if confirmed => {
            #[cfg(any(test, target_os = "linux"))]
            if let Some(s) = scope {
                record_expired_scoped(db, ExpiryClaim { vm, activity_id }, s, now)?;
            } else {
                record_expired(db, ExpiryClaim { vm, activity_id }, now)?;
            }
            #[cfg(not(test))]
            record_expired(db, ExpiryClaim { vm, activity_id }, now)?;
        }
        CleanupKind::Recovery { vm, activity_id } if confirmed => {
            record_recovered(db, RecoveryClaim { vm, activity_id }, now)?;
        }
        CleanupKind::Staging { activity_id, .. }
        | CleanupKind::Expiry { activity_id, .. }
        | CleanupKind::Recovery { activity_id, .. } => {
            db.execute(
                "UPDATE activity SET cleanup_confirmed=0 WHERE id=?1",
                [activity_id],
            )?;
        }
    }
    Ok(confirmed)
}

pub(crate) fn interrupt_pending(db: &Connection, vm: Id, now: i64, released: bool) -> Result<()> {
    let pending = db
        .query_row(
            "SELECT id FROM activity WHERE vm=?1 AND status=0 AND (action<=6 OR action=18)",
            [vm],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = pending {
        finish(db, id, Status::Interrupted, now, Some(released))?;
    }
    Ok(())
}

pub(crate) fn record_recovered(db: &Connection, claim: RecoveryClaim, now: i64) -> Result<()> {
    let vm = claim.vm;
    ensure!(db.execute(
        "UPDATE vm_instances SET state=1,cleanup_id=NULL WHERE id=?1 AND state=3 AND cleanup_id=?2",
        params![vm, claim.activity_id],
    )? == 1, "invalid recovery intent");
    db.execute(
        "DELETE FROM vm_disk_claims WHERE vm=?1 AND persistent=0",
        [vm],
    )?;
    db.execute("UPDATE vm_disk_claims SET staging=0 WHERE vm=?1", [vm])?;
    finish(db, claim.activity_id, Status::Succeeded, now, Some(true))
}
