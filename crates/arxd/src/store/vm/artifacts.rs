use super::{
    count, finish, finish_with_script, native, require_headroom, settle_operation,
    settle_with_script, snapshot,
};
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use crate::vm::paths::FileIdentity;
use crate::vm::{
    ArtifactEvidence, ArtifactSlot, BuildRequest, BuildSlots, Completion, FailureReason, Guest, Id,
    OperationRef, PairSlots, Status,
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

pub(crate) fn disk_bytes(db: &Connection) -> Result<Option<u64>> {
    let mut stmt = db.prepare(
        "SELECT bytes FROM vm_templates
        UNION ALL SELECT persistent FROM vm_disk_claims
        UNION ALL SELECT staging FROM vm_disk_claims
        UNION ALL SELECT staging_bytes FROM vm_build_intents
        UNION ALL SELECT persistent FROM vm_static_instances
        UNION ALL SELECT staging FROM vm_static_instances
        UNION ALL SELECT charge FROM vm_restore_points
        UNION ALL SELECT persistent FROM vm_snapshot_work
        UNION ALL SELECT staging FROM vm_snapshot_work
        UNION ALL SELECT host_staging_charge FROM vm_compose_backups b
            WHERE NOT EXISTS (SELECT 1 FROM vm_compose_backup_retirements r
                WHERE r.backup_id=b.id AND r.finished_ms IS NOT NULL)
        UNION ALL SELECT retained_charge FROM vm_compose_backups b
            WHERE NOT EXISTS (SELECT 1 FROM vm_compose_backup_retirements r
                WHERE r.backup_id=b.id AND r.finished_ms IS NOT NULL)",
    )?;
    let mut rows = stmt.query([])?;
    let mut total = 0u64;
    while let Some(row) = rows.next()? {
        let Some(sum) = total.checked_add(row.get::<_, u64>(0)?) else {
            return Ok(None);
        };
        total = sum;
    }
    Ok(Some(total))
}

pub(crate) fn new_id() -> Result<Id> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| anyhow::anyhow!("VM identity unavailable"))?;
    Ok(id)
}

fn new_generation(db: &Connection, build: Option<Id>, vm: Option<Id>, ordinal: i64) -> Result<Id> {
    let id = new_id()?;
    db.execute(
        "INSERT INTO vm_generations(id,build_id,vm_id,generation) VALUES(?1,?2,?3,?4)",
        params![id, build, vm, ordinal],
    )?;
    Ok(id)
}

pub(super) fn plan(db: &Connection, generation: Id, role: &'static str) -> Result<ArtifactSlot> {
    let key = new_id()?;
    db.execute(
        "INSERT INTO vm_artifacts(generation_id,role,object_key,state) VALUES(?1,?2,?3,'planned')",
        params![generation, role, key],
    )?;
    Ok(ArtifactSlot {
        generation,
        role,
        key,
    })
}

fn plan_pair(db: &Connection, generation: Id, disk_role: &'static str) -> Result<PairSlots> {
    Ok(PairSlots {
        disk: plan(db, generation, disk_role)?,
        vars: plan(db, generation, "vars")?,
    })
}

pub(crate) fn reserve_build(
    db: &Connection,
    request: BuildRequest<'_>,
    operation: OperationRef,
    peak: u64,
) -> Result<BuildSlots> {
    let id = new_id()?;
    ensure!(
        db.execute(
            "INSERT INTO vm_build_intents(id,operation_id,recipe_id,recipe_digest,staging_bytes,state)
             SELECT ?1,operation_id,recipe_id,recipe_digest,?3,'pending' FROM vm_operations
             WHERE operation_id=?2 AND principal=?4 AND request_key=?5 AND action=11 AND status=0
               AND activity_id=?6 AND recipe_id=?7 AND recipe_digest=?8",
            params![id, operation.id, peak, request.principal, request.key.key,
                operation.receipt.activity_id, request.recipe, request.digest],
        )? == 1,
        "invalid build reservation binding"
    );
    let golden = new_generation(db, Some(id), None, 1)?;
    let verification = new_generation(db, Some(id), None, 2)?;
    Ok(BuildSlots {
        id,
        pair: plan_pair(db, golden, "disk")?,
        seed: plan(db, golden, "seed")?,
        verification: plan_pair(db, verification, "verification_overlay")?,
    })
}

pub(crate) fn plan_clone(db: &Connection, vm: Id) -> Result<PairSlots> {
    plan_pair(db, new_generation(db, None, Some(vm), 1)?, "disk")
}

pub(crate) fn created(db: &Connection, slot: ArtifactSlot) -> Result<()> {
    ensure!(
        db.execute(
            "UPDATE vm_artifacts SET state='created'
             WHERE generation_id=?1 AND role=?2 AND object_key=?3 AND state IN ('planned','created')",
            params![slot.generation, slot.role, slot.key],
        )? == 1,
        "invalid created artifact"
    );
    Ok(())
}

pub(crate) fn identify(
    db: &Connection,
    slot: ArtifactSlot,
    evidence: ArtifactEvidence,
) -> Result<()> {
    let volume = evidence.identity.volume.to_be_bytes();
    ensure!(
        db.execute(
            "UPDATE vm_artifacts SET state='identified',volume_id=?4,directory_id=?5,file_id=?6,
                content_digest=?7,bytes=?8
             WHERE generation_id=?1 AND role=?2 AND object_key=?3
               AND (state='created' OR (state='identified' AND volume_id=?4 AND directory_id=?5
                    AND file_id=?6 AND content_digest=?7 AND bytes=?8))",
            params![
                slot.generation,
                slot.role,
                slot.key,
                volume,
                evidence.directory,
                evidence.identity.file,
                evidence.pin.sha256,
                evidence.pin.size
            ],
        )? == 1,
        "invalid artifact identity"
    );
    Ok(())
}

pub(crate) fn sealed_pair(
    db: &Connection,
    recipe: &str,
    digest: [u8; 32],
) -> Result<Option<(Id, PairSlots)>> {
    Ok(db.query_row(
        "SELECT t.id,g.id,d.object_key,v.object_key FROM vm_templates t
         JOIN vm_build_intents b ON b.template_id=t.id
         JOIN vm_generations g ON g.build_id=b.id AND g.active=1
         JOIN vm_artifacts d ON d.generation_id=g.id AND d.role='disk' AND d.state='sealed'
         JOIN vm_artifacts v ON v.generation_id=g.id AND v.role='vars' AND v.state='sealed'
         WHERE b.state='sealed' AND b.recipe_id=?1 AND b.recipe_digest=?2
           AND t.recipe_digest=?2 AND t.disk_digest=d.content_digest AND t.vars_digest=v.content_digest",
        params![recipe, digest],
        |row| {
            let generation = row.get(1)?;
            Ok((row.get(0)?, PairSlots {
                disk: ArtifactSlot { generation, role: "disk", key: row.get(2)? },
                vars: ArtifactSlot { generation, role: "vars", key: row.get(3)? },
            }))
        },
    ).optional()?)
}

pub(crate) fn evidence_matches(
    db: &Connection,
    slot: ArtifactSlot,
    proof: ArtifactEvidence,
    state: &str,
) -> Result<bool> {
    Ok(count(db,
        "SELECT EXISTS(SELECT 1 FROM vm_artifacts WHERE generation_id=?1 AND role=?2 AND object_key=?3
         AND volume_id=?4 AND directory_id=?5 AND file_id=?6 AND content_digest=?7 AND bytes=?8 AND state=?9)",
        params![slot.generation, slot.role, slot.key, proof.identity.volume.to_be_bytes(),
            proof.directory, proof.identity.file, proof.pin.sha256, proof.pin.size, state],
    )? != 0)
}

pub(crate) fn publish_build(
    db: &Connection,
    activity_id: i64,
    slots: BuildSlots,
    request: BuildRequest<'_>,
    guest: Guest,
    proof: [ArtifactEvidence; 2],
    now: i64,
) -> Result<()> {
    publish_build_inner(db, activity_id, slots, request, guest, proof, now, false)
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[allow(
    clippy::too_many_arguments,
    reason = "one native build publication transaction"
)]
pub(crate) fn publish_native_build(
    db: &Connection,
    activity_id: i64,
    slots: BuildSlots,
    request: BuildRequest<'_>,
    guest: Guest,
    scope: native::Scope,
    proof: [ArtifactEvidence; 2],
    now: i64,
) -> Result<()> {
    ensure!(
        native::bound(db, scope)?
            && slots.pair.disk.generation == scope.generation
            && slots.pair.vars.generation == scope.generation,
        "invalid native build scope"
    );
    for (slot, evidence) in [slots.pair.disk, slots.pair.vars].into_iter().zip(proof) {
        ensure!(
            evidence.directory == scope.workspace.file
                && evidence.identity.volume == scope.production.volume
                && native::leaf(db, slot)?
                    == native::Leaf::Verified(evidence.identity.file, evidence.pin),
            "invalid native golden evidence"
        );
    }
    publish_build_inner(db, activity_id, slots, request, guest, proof, now, true)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one build publication transaction"
)]
fn publish_build_inner(
    db: &Connection,
    activity_id: i64,
    slots: BuildSlots,
    request: BuildRequest<'_>,
    guest: Guest,
    proof: [ArtifactEvidence; 2],
    now: i64,
    native: bool,
) -> Result<()> {
    let [disk, vars] = proof;
    let retained = request
        .retained
        .persistent()
        .ok_or_else(|| anyhow::anyhow!("invalid retained charge"))?;
    let peak = retained
        .checked_add(
            request
                .transient
                .total()
                .ok_or_else(|| anyhow::anyhow!("invalid transient charge"))?,
        )
        .ok_or_else(|| anyhow::anyhow!("invalid build peak"))?;
    ensure!(
        slots.pair.disk.role == "disk"
            && slots.pair.vars.role == "vars"
            && slots.pair.disk.generation == slots.pair.vars.generation
            && disk.identity != vars.identity
            && disk
                .pin
                .size
                .checked_add(vars.pin.size)
                .is_some_and(|bytes| bytes <= request.retained.images)
            && evidence_matches(db, slots.pair.disk, disk, "identified")?
            && evidence_matches(db, slots.pair.vars, vars, "identified")?,
        "invalid sealed artifact evidence"
    );
    let retained = if native {
        disk.pin
            .size
            .checked_add(vars.pin.size)
            .and_then(|bytes| bytes.checked_add(request.retained.metadata))
            .filter(|bytes| *bytes <= retained)
            .ok_or_else(|| anyhow::anyhow!("build exceeds admitted retained claim"))?
    } else {
        retained
    };
    let template = slots.id;
    ensure!(db.execute(
        "INSERT INTO vm_templates
         SELECT ?1,?2,b.recipe_digest,?3,?4,?5 FROM vm_build_intents b
         JOIN vm_operations o USING(operation_id)
         JOIN vm_generations g ON g.build_id=b.id AND g.generation=1
         WHERE b.id=?6 AND g.id=?7 AND b.state='pending' AND b.staging_bytes=?13
           AND o.activity_id=?8 AND o.action=11 AND o.status=0 AND b.recipe_id=?9 AND b.recipe_digest=?10
           AND o.recipe_id=b.recipe_id AND o.recipe_digest=b.recipe_digest
           AND o.principal=?11 AND o.request_key=?12",
        params![template, guest as i64, disk.pin.sha256, vars.pin.sha256,
            retained, slots.id, slots.pair.disk.generation, activity_id, request.recipe,
            request.digest, request.principal, request.key.key, peak],
    )? == 1, "invalid build publication binding");
    // The caller has proved release and removed the transient files.
    native::disposal::forget_disposed_seed(db, slots)?;
    ensure!(db.execute(
        "DELETE FROM vm_artifacts WHERE generation_id=?1 AND role='seed' AND object_key=?2 AND state='identified'",
        params![slots.pair.disk.generation, slots.seed.key],
    )? == 1, "invalid released seed");
    ensure!(
        count(
            db,
            "SELECT count(*) FROM vm_generations g JOIN vm_artifacts a ON a.generation_id=g.id
         WHERE g.id=?1 AND g.build_id=?2 AND g.generation=2 AND g.active=0
           AND a.object_key IN (?3,?4) AND a.state='identified'",
            params![
                slots.verification.disk.generation,
                slots.id,
                slots.verification.disk.key,
                slots.verification.vars.key
            ],
        )? == 2,
        "invalid released verification pair"
    );
    forget_generation(db, slots.verification.disk.generation)?;
    activate(db, slots.pair, "sealed")?;
    db.execute(
        "UPDATE vm_build_intents SET state='sealed',template_id=?2,staging_bytes=0,health_verified=1 WHERE id=?1",
        params![slots.id, template],
    )?;
    finish(db, activity_id, Status::Succeeded, now, Some(true))?;
    require_headroom(db)
}

pub(super) fn activate(db: &Connection, pair: PairSlots, state: &str) -> Result<()> {
    ensure!(
        pair.disk.generation == pair.vars.generation
            && db.execute(
                "UPDATE vm_artifacts SET state=?4 WHERE generation_id=?1 AND state='identified'
                 AND object_key IN (?2,?3)",
                params![pair.disk.generation, pair.disk.key, pair.vars.key, state],
            )? == 2,
        "invalid generation pair"
    );
    ensure!(
        db.execute(
            "UPDATE vm_generations SET active=1 WHERE id=?1 AND active=0",
            [pair.disk.generation],
        )? == 1,
        "invalid generation activation"
    );
    Ok(())
}

pub(super) fn forget_generation(db: &Connection, generation: Id) -> Result<()> {
    native::disposal::forget_disposed(db, generation)?;
    db.execute(
        "DELETE FROM vm_artifacts WHERE generation_id=?1",
        [generation],
    )?;
    db.execute("DELETE FROM vm_generations WHERE id=?1", [generation])?;
    Ok(())
}

pub(crate) fn cancel_untouched_build(
    db: &Connection,
    slots: BuildSlots,
    activity_id: i64,
    now: i64,
) -> Result<()> {
    ensure!(
        count(
            db,
            "SELECT count(*) FROM vm_build_intents b JOIN vm_operations o USING(operation_id)
         WHERE b.id=?1 AND b.state='pending' AND o.activity_id=?2
           AND NOT EXISTS(SELECT 1 FROM vm_artifacts a JOIN vm_generations g ON g.id=a.generation_id
               WHERE g.build_id=b.id AND a.state<>'planned')",
            params![slots.id, activity_id],
        )? == 1,
        "invalid untouched build"
    );
    let mut stmt = db.prepare("SELECT id FROM vm_generations WHERE build_id=?1")?;
    for generation in stmt
        .query_map([slots.id], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
    {
        forget_generation(db, generation)?;
    }
    db.execute("DELETE FROM vm_build_intents WHERE id=?1", [slots.id])?;
    finish_with_script(
        db,
        activity_id,
        Status::Failed,
        now,
        Some(true),
        None,
        Some(FailureReason::Cancelled),
    )
}

pub(crate) fn abandon_build(db: &Connection, id: Id, activity_id: i64, now: i64) -> Result<()> {
    abandon_build_with(db, id, activity_id, now, None)
}

/// As [`abandon_build`], recording the worker's proven cause.
pub(crate) fn abandon_build_with(
    db: &Connection,
    id: Id,
    activity_id: i64,
    now: i64,
    cause: Option<FailureReason>,
) -> Result<()> {
    ensure!(count(db,
        "SELECT count(*) FROM vm_build_intents WHERE id=?1 AND state='pending'
         AND operation_id=(SELECT operation_id FROM vm_operations WHERE activity_id=?2 AND status=0)",
        params![id, activity_id],
    )? == 1, "invalid interrupted build");
    let mut stmt = db.prepare("SELECT id FROM vm_generations WHERE build_id=?1")?;
    for generation in stmt.query_map([id], |row| row.get(0))? {
        abandon_inactive(db, Some(generation?))?;
    }
    classify_abandoned_builds(db, Some(id))?;
    finish_with_script(
        db,
        activity_id,
        Status::Interrupted,
        now,
        Some(false),
        None,
        cause,
    )
}

/// Settle a reservation whose worker was never handed out for media creation.
pub(crate) fn fail_untouched_clone(
    db: &Connection,
    operation: Id,
    activity: i64,
    pair: PairSlots,
    now: i64,
) -> Result<()> {
    let vm: Id = db.query_row(
        "SELECT o.vm FROM vm_operations o
         JOIN vm_instances v ON v.id=o.vm AND v.principal=o.principal AND v.template=o.subject_id
         JOIN vm_generations g ON g.vm_id=v.id AND g.id=?3
         JOIN vm_artifacts d ON d.generation_id=g.id AND d.role='disk' AND d.object_key=?4
         JOIN vm_artifacts a ON a.generation_id=g.id AND a.role='vars' AND a.object_key=?5
         WHERE o.operation_id=?1 AND o.activity_id=?2 AND o.binding_kind='template'
           AND o.action=1 AND o.status=0 AND v.state=0 AND v.cleanup_id IS NULL
           AND g.active=0 AND g.static_id IS NULL AND d.state='planned' AND a.state='planned'
           AND (SELECT count(*) FROM vm_artifacts WHERE generation_id=g.id)=2",
        params![
            operation,
            activity,
            pair.disk.generation,
            pair.disk.key,
            pair.vars.key
        ],
        |row| row.get(0),
    )?;
    ensure!(
        pair.disk.generation == pair.vars.generation
            && !super::linux_test::holds_generation(db, pair.disk.generation)?,
        "clone already has storage custody"
    );
    forget_generation(db, pair.disk.generation)?;
    db.execute("DELETE FROM vm_instances WHERE id=?1", [vm])?;
    finish_with_script(
        db,
        activity,
        Status::Failed,
        now,
        Some(true),
        None,
        Some(FailureReason::CloneFailed),
    )
}

/// Settle a linked clone, recording the worker's proven cause when it
/// supplies no publishable pair.
pub(crate) fn settle_clone(
    db: &Connection,
    activity_id: i64,
    pair: PairSlots,
    proof: Option<[ArtifactEvidence; 2]>,
    before_worker_deadline: bool,
    now: i64,
    cause: Option<FailureReason>,
) -> Result<Status> {
    ensure!(
        pair.disk.generation == pair.vars.generation
            && pair.disk.role == "disk"
            && pair.vars.role == "vars",
        "invalid clone settlement pair"
    );
    ensure!(
        !super::linux_test::holds_generation(db, pair.disk.generation)?,
        "Linux TEST clone requires Linux custody settlement"
    );
    let (state, expires, receipt) = db.query_row(
        "SELECT v.state,v.expires_ms,o.status FROM vm_operations o JOIN vm_instances v ON v.id=o.vm
         JOIN vm_generations g ON g.vm_id=v.id
         WHERE o.activity_id=?1 AND o.action=1 AND o.binding_kind='template'
           AND o.subject_id=v.template AND o.principal=v.principal AND g.id=?2 AND g.active=0
           AND (v.state=0 OR v.cleanup_route='staging')",
        params![activity_id, pair.disk.generation],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                Status::from_code(row.get(2)?)?,
            ))
        },
    )?;
    ensure!(
        receipt == Status::Pending || (state == 4 && receipt == Status::Interrupted),
        "invalid clone settlement receipt"
    );

    if let Some([disk, vars]) = proof {
        ensure!(disk.identity != vars.identity, "shared clone artifact");
        for (slot, evidence) in [(pair.disk, disk), (pair.vars, vars)] {
            // A worker that lost the claim can still hand off identity for
            // its own unpublished slots. Its publication and receipt stay fenced.
            if state == 4 && evidence_matches(db, slot, evidence, "pending_disposal")? {
                continue;
            }
            if state == 4 {
                db.execute(
                    "UPDATE vm_artifacts SET state='created'
                     WHERE generation_id=?1 AND role=?2 AND object_key=?3
                       AND state='quarantined' AND file_id IS NULL",
                    params![slot.generation, slot.role, slot.key],
                )?;
            }
            if !evidence_matches(db, slot, evidence, "identified")? {
                created(db, slot)?;
                identify(db, slot, evidence)?;
            }
        }
    }

    let status = if state == 0 && expires > now && before_worker_deadline && proof.is_some() {
        activate(db, pair, "active")?;
        snapshot::initial_release(db, pair.disk.generation)?;
        settle_operation(db, activity_id, now, Completion::Succeeded)?
    } else {
        abandon_inactive(db, Some(pair.disk.generation))?;
        if receipt == Status::Pending {
            let cause = cause.filter(|_| proof.is_none());
            settle_with_script(
                db,
                activity_id,
                now,
                Completion::CleanupUnconfirmed,
                None,
                cause,
            )?;
        }
        Status::Interrupted
    };
    require_headroom(db)?;
    Ok(status)
}

/// Whether a native TEST clone's custody holds exactly this verified pair:
/// a bound clone-origin workspace with no disposal progress, and both slots
/// verified as these objects with these contents (7c 11).
#[cfg(all(windows, target_arch = "x86_64"))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
)]
pub(crate) fn native_clone_verified(
    db: &Connection,
    pair: PairSlots,
    proof: [ArtifactEvidence; 2],
) -> Result<bool> {
    use native::disposal::{GenerationDisposal, GenerationState, generation_state};
    let GenerationState::Bound {
        scope,
        disposal: GenerationDisposal::None,
    } = generation_state(db, pair.disk.generation)?
    else {
        return Ok(false);
    };
    if count(
        db,
        "SELECT count(*) FROM vm_native_generations WHERE generation=?1 AND origin='clone'",
        [scope.generation],
    )? != 1
    {
        return Ok(false);
    }
    for (slot, evidence) in [(pair.disk, proof[0]), (pair.vars, proof[1])] {
        if slot.generation != scope.generation
            || evidence.directory != scope.workspace.file
            || evidence.identity.volume != scope.production.volume
            || native::leaf(db, slot)?
                != native::Leaf::Verified(evidence.identity.file, evidence.pin)
        {
            return Ok(false);
        }
    }
    // The verified bytes must fit the clone's single retained claim, as
    // the build publication requires of its pair.
    let mut claims = db.prepare(
        "SELECT c.persistent FROM vm_disk_claims c JOIN vm_generations g ON g.vm_id=c.vm
         WHERE g.id=?1 AND c.snapshot IS NULL",
    )?;
    let retained = claims
        .query_map([scope.generation], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [retained] = retained.as_slice() else {
        return Ok(false);
    };
    Ok(proof[0]
        .pin
        .size
        .checked_add(proof[1].pin.size)
        .zip(u64::try_from(*retained).ok())
        .is_some_and(|(bytes, retained)| bytes <= retained))
}

/// The exact sealed golden a pending clone operation was admitted for: an
/// active sealed generation of `template`, both slots sealed in the ledger
/// and verified in native custody as the same objects and contents, and
/// the clone's single positive retained claim (7c 11).
#[cfg(all(windows, target_arch = "x86_64"))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
)]
pub(crate) fn sealed_golden(
    db: &Connection,
    template: Id,
    generation: Id,
    activity_id: i64,
) -> Result<Option<(PairSlots, [ArtifactEvidence; 2], u64)>> {
    if count(
        db,
        "SELECT count(*) FROM vm_build_intents b JOIN vm_generations g ON g.build_id=b.id
         WHERE b.template_id=?1 AND b.state='sealed' AND g.active=1 AND g.id=?2
           AND g.static_id IS NULL",
        params![template, generation],
    )? != 1
    {
        return Ok(None);
    }
    let mut claims = db.prepare(
        "SELECT c.persistent FROM vm_disk_claims c JOIN vm_operations o ON o.activity_id=c.activity_id
         WHERE c.activity_id=?1 AND c.vm=o.vm AND c.snapshot IS NULL AND o.status=0 AND o.action=1",
    )?;
    let retained = claims
        .query_map([activity_id], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let Some(retained) = (match retained.as_slice() {
        [bytes] => u64::try_from(*bytes).ok().filter(|bytes| *bytes > 0),
        _ => None,
    }) else {
        return Ok(None);
    };
    Ok(native_golden_pair(db, generation)?.map(|(slots, pair)| (slots, pair, retained)))
}

/// Read the two native checkpoints of a sealed pair. The caller binds the
/// generation to a selected TEST recipe and an active template.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn native_golden_pair(
    db: &Connection,
    generation: Id,
) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
    let mut found = Vec::with_capacity(2);
    for role in ["disk", "vars"] {
        let row = db
            .query_row(
                "SELECT object_key,volume_id,directory_id,file_id,content_digest,bytes
                 FROM vm_artifacts WHERE generation_id=?1 AND role=?2 AND state='sealed'",
                params![generation, role],
                |row| {
                    Ok((
                        row.get::<_, Id>(0)?,
                        row.get::<_, Option<[u8; 8]>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, Option<[u8; 32]>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((key, Some(volume), Some(directory), Some(file), Some(sha256), Some(size))) = row
        else {
            return Ok(None);
        };
        let (Some(directory), Some(file), Ok(size)) = (
            identity_bytes(directory),
            identity_bytes(file),
            u64::try_from(size),
        ) else {
            return Ok(None);
        };
        let slot = ArtifactSlot {
            generation,
            role,
            key,
        };
        let pin = crate::vm::paths::ArtifactPin { size, sha256 };
        if native::leaf(db, slot)? != native::Leaf::Verified(file, pin) {
            return Ok(None);
        }
        let evidence = ArtifactEvidence {
            identity: FileIdentity {
                volume: u64::from_be_bytes(volume),
                file,
            },
            directory,
            pin,
        };
        found.push((slot, evidence));
    }
    let [(disk, disk_evidence), (vars, vars_evidence)] = found.as_slice() else {
        return Ok(None);
    };
    Ok(Some((
        PairSlots {
            disk: *disk,
            vars: *vars,
        },
        [*disk_evidence, *vars_evidence],
    )))
}

pub(crate) fn abandon_inactive(db: &Connection, generation: Option<Id>) -> Result<()> {
    // Identity is custody evidence, never evidence that a process exited.
    // Keep every charge and never publish an incomplete generation.
    // Typed snapshot candidates keep their own durable leaf classification.
    db.execute(
        "UPDATE vm_artifacts SET state=CASE WHEN state='identified' THEN 'pending_disposal' ELSE 'quarantined' END
         WHERE state IN ('planned','created','identified') AND generation_id IN
            (SELECT id FROM vm_generations WHERE active=0 AND static_id IS NULL AND (?1 IS NULL OR id=?1)
             AND id NOT IN (SELECT candidate FROM vm_snapshot_work WHERE candidate IS NOT NULL)
             AND (?1 IS NOT NULL OR id NOT IN (SELECT generation FROM linux_test_qualification_v1)))",
        [generation],
    )?;
    Ok(())
}

pub(super) fn classify_abandoned_builds(db: &Connection, id: Option<Id>) -> Result<()> {
    db.execute(
        "UPDATE vm_build_intents SET state=CASE WHEN EXISTS(
            SELECT 1 FROM vm_artifacts a JOIN vm_generations g ON g.id=a.generation_id
            WHERE g.build_id=vm_build_intents.id AND a.state='quarantined')
         THEN 'quarantined' ELSE 'pending_disposal' END
         WHERE state='pending' AND (?1 IS NULL OR id=?1)",
        [id],
    )?;
    Ok(())
}

pub(super) fn identity_bytes(bytes: Vec<u8>) -> Option<Id> {
    match bytes.len() {
        16 => bytes.try_into().ok(),
        8 => {
            let mut id = [0; 16];
            id[8..].copy_from_slice(&bytes);
            Some(id)
        }
        _ => None,
    }
}

/// Whether an owned TEST VM has durable generation custody rows.
#[cfg(test)]
pub(crate) fn has_test_generation(db: &Connection, principal: &str, vm: Id) -> Result<bool> {
    Ok(count(
        db,
        "SELECT EXISTS(
            SELECT 1 FROM vm_instances v JOIN vm_generations g ON g.vm_id=v.id
            WHERE v.id=?1 AND v.principal=?2
         )",
        params![vm, principal],
    )? != 0)
}

/// Rehydrate the committed pair of a stopped TEST VM after reopen or commit.
/// The caller re-verifies identity and content before any boot.
#[cfg(test)]
pub(crate) fn active_test_pair(
    db: &Connection,
    principal: &str,
    vm: Id,
) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
    let mut stmt = db.prepare(
        "SELECT g.id,a.role,a.object_key,a.volume_id,a.directory_id,a.file_id,a.content_digest,a.bytes
         FROM vm_instances v JOIN vm_generations g ON g.vm_id=v.id AND g.active=1
         JOIN vm_artifacts a ON a.generation_id=g.id AND a.state='active'
         WHERE v.id=?1 AND v.principal=?2 AND v.state=1 AND a.role IN ('disk','vars')
         ORDER BY a.role",
    )?;
    let rows = stmt
        .query_map(params![vm, principal], |row| {
            let role = match row.get::<_, String>(1)?.as_str() {
                "disk" => "disk",
                "vars" => "vars",
                _ => return Err(rusqlite::Error::InvalidQuery),
            };
            let slot = ArtifactSlot {
                generation: row.get(0)?,
                role,
                key: row.get(2)?,
            };
            let volume = row.get::<_, Option<[u8; 8]>>(3)?.map(u64::from_be_bytes);
            let directory = row.get::<_, Option<Vec<u8>>>(4)?.and_then(identity_bytes);
            let file = row.get::<_, Option<Vec<u8>>>(5)?.and_then(identity_bytes);
            let digest = row.get::<_, Option<[u8; 32]>>(6)?;
            let size = row.get::<_, Option<u64>>(7)?;
            let evidence = match (volume, directory, file, digest, size) {
                (Some(volume), Some(directory), Some(file), Some(sha256), Some(size)) => {
                    Some(ArtifactEvidence {
                        identity: FileIdentity { volume, file },
                        directory,
                        pin: crate::vm::paths::ArtifactPin { size, sha256 },
                    })
                }
                _ => None,
            };
            Ok((slot, evidence))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(match rows[..] {
        [(disk, Some(disk_proof)), (vars, Some(vars_proof))]
            if disk.role == "disk" && vars.role == "vars" =>
        {
            Some((PairSlots { disk, vars }, [disk_proof, vars_proof]))
        }
        _ => None,
    })
}

pub(super) fn forget_generations(db: &Connection, id: Id, build: bool) -> Result<()> {
    let mut stmt = db.prepare(
        "SELECT id FROM vm_generations
        WHERE (?2 AND build_id=?1) OR (NOT ?2 AND vm_id=?1)",
    )?;
    let generations = stmt
        .query_map(params![id, build], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for generation in generations {
        forget_generation(db, generation)?;
    }
    Ok(())
}
