use crate::{
    store::vm::{self, Binding, fail_untouched_clone, plan_clone},
    vm::{Action, ArtifactSlot, Id, PairSlots, RequestId, Status, Subject},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, named_params, params};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct PreparationPin {
    pub(crate) id: Id,
    pub(crate) nonce: [u8; 32],
    pub(crate) stage: [u8; 32],
    pub(crate) deployment: Id,
    pub(crate) release: [u8; 32],
    pub(crate) candidate: [u8; 32],
    pub(crate) invocation: Id,
    pub(crate) boot: Id,
    pub(crate) selection: i64,
    pub(crate) deadline_utc_ms: i64,
    pub(crate) deadline_monotonic_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QualificationScope {
    pub(crate) id: Id,
    pub(crate) gid: u32,
    pub(crate) anchor: Id,
    pub(crate) objects: u64,
    pub(crate) bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    Reserved,
    Materialized,
    Cancelled,
    Disposed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Reservation {
    pub(crate) id: Id,
    pub(crate) vm: Id,
    pub(crate) operation: Id,
    pub(crate) activity: i64,
    pub(crate) slots: PairSlots,
    pub(crate) journal: [u8; 32],
    pub(crate) scope: QualificationScope,
    pub(crate) charge: u64,
    pub(crate) phase: Phase,
}

const RECORD: &str = "preparation,vm,operation,activity,generation,disk_key,vars_key,
                      journal,scope,gid,anchor,baseline_objects,baseline_bytes,claim_bytes,phase";

fn decode(row: &Row<'_>) -> rusqlite::Result<Reservation> {
    let generation = row.get(4)?;
    Ok(Reservation {
        id: row.get(0)?,
        vm: row.get(1)?,
        operation: row.get(2)?,
        activity: row.get(3)?,
        slots: PairSlots {
            disk: ArtifactSlot {
                generation,
                role: "disk",
                key: row.get(5)?,
            },
            vars: ArtifactSlot {
                generation,
                role: "vars",
                key: row.get(6)?,
            },
        },
        journal: row.get(7)?,
        scope: QualificationScope {
            id: row.get(8)?,
            gid: row.get(9)?,
            anchor: row.get(10)?,
            objects: row.get(11)?,
            bytes: row.get(12)?,
        },
        charge: row.get(13)?,
        phase: match row.get::<_, String>(14)?.as_str() {
            "reserved" => Phase::Reserved,
            "materialized" => Phase::Materialized,
            "cancelled" => Phase::Cancelled,
            "disposed" => Phase::Disposed,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
    })
}

pub(crate) fn reservation(db: &Connection, id: Id) -> Result<Option<Reservation>> {
    Ok(db
        .query_row(
            &format!("SELECT {RECORD} FROM linux_test_qualification_v1 WHERE preparation=?1"),
            [id],
            decode,
        )
        .optional()?)
}

pub(crate) fn outstanding(db: &Connection) -> Result<Option<Reservation>> {
    let mut query = db.prepare(&format!(
        "SELECT {RECORD} FROM linux_test_qualification_v1
         WHERE phase IN ('reserved','materialized') LIMIT 2"
    ))?;
    let mut rows = query.query([])?;
    let record = rows.next()?.map(decode).transpose()?;
    ensure!(
        rows.next()?.is_none(),
        "multiple outstanding qualifications"
    );
    Ok(record)
}

pub(crate) struct Reserve<'a> {
    pub(crate) pin: &'a PreparationPin,
    pub(crate) journal: [u8; 32],
    pub(crate) scope: QualificationScope,
    pub(crate) charge: u64,
    pub(crate) template: Id,
    pub(crate) recipe: [u8; 32],
    pub(crate) principal: &'a str,
    pub(crate) now: i64,
}

/// Called inside the immediate admission transaction after the live witnesses
/// and the ordinary sealed-catalog and owner-reserve predicates are established.
pub(crate) fn reserve(db: &Connection, input: &Reserve<'_>) -> Result<Reservation> {
    let Reserve {
        pin,
        journal,
        scope,
        charge,
        template,
        recipe,
        principal,
        now,
    } = *input;
    ensure!(
        outstanding(db)?.is_none()
            && reservation(db, pin.id)?.is_none()
            && vm::count(
                db,
                "SELECT EXISTS(SELECT 1 FROM linux_test_scope_v1
                               WHERE id=?1 OR (journal=?2 AND (gid=?3 OR anchor=?4)))
                     OR EXISTS(SELECT 1 FROM linux_test_allocation_v1
                               WHERE state<>'settled' OR held_generation IS NOT NULL)",
                params![scope.id, journal, scope.gid, scope.anchor],
            )? == 0,
        "qualification scope or claim already in use"
    );
    ensure!(
        vm::static_vm::instance_count(db)? < vm::MAX_INSTANCES
            && vm::count(db, "SELECT count(*) FROM vm_operations", [])? < vm::ledger::MAX_LEDGER
            && vm::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
                < vm::MAX_CALLER_PENDING
            && !vm::has_failed_clone_cleanup(db)?
            && vm::count(db,
                "SELECT EXISTS(SELECT 1 FROM vm_build_intents WHERE state<>'sealed')
                     OR EXISTS(SELECT 1 FROM vm_static_instances WHERE state IN (0,2,3))
                     OR EXISTS(SELECT 1 FROM vm_operations WHERE status=0 AND binding_kind='template')",
                [],
            )? == 0,
        "qualification capacity unavailable"
    );
    let vm = vm::new_id()?;
    let binding = Binding {
        principal,
        key: RequestId {
            key: vm::new_id()?,
            issued_at_ms: now,
        },
        subject: Subject::Template(template, recipe),
        action: Action::Clone as i64,
    };
    let operation = binding.record(db, now, Some(vm), Some(pin.deadline_utc_ms))?;
    let activity = operation.receipt.activity_id;
    db.execute(
        "INSERT INTO vm_instances(id,template,principal,expires_ms) VALUES(?1,?2,?3,?4)",
        params![vm, template, principal, pin.deadline_utc_ms],
    )?;
    db.execute(
        "INSERT INTO vm_disk_claims(activity_id,vm,persistent,staging) VALUES(?1,?2,?3,0)",
        params![activity, vm, charge],
    )?;
    let slots = plan_clone(db, vm)?;
    db.execute(
        "INSERT INTO linux_test_qualification_v1
          (preparation,nonce,stage_digest,deployment,release_digest,candidate_digest,invocation,
           boot,selection_incarnation,deadline_utc_ms,deadline_monotonic_ms,operation,vm,activity,
           generation,disk_key,vars_key,claim_bytes,journal,scope,gid,anchor,baseline_objects,
           baseline_bytes,phase)
         VALUES(:id,:nonce,:stage,:deployment,:release,:candidate,:invocation,:boot,:selection,
           :utc,:mono,:operation,:vm,:activity,:generation,:disk,:vars,:charge,:journal,:scope,
           :gid,:anchor,:objects,:bytes,'reserved')",
        named_params! {
            ":id": pin.id, ":nonce": pin.nonce, ":stage": pin.stage, ":deployment": pin.deployment,
            ":release": pin.release, ":candidate": pin.candidate, ":invocation": pin.invocation,
            ":boot": pin.boot, ":selection": pin.selection, ":utc": pin.deadline_utc_ms,
            ":mono": pin.deadline_monotonic_ms, ":operation": operation.id, ":vm": vm,
            ":activity": activity, ":generation": slots.disk.generation, ":disk": slots.disk.key,
            ":vars": slots.vars.key, ":charge": charge, ":journal": journal, ":scope": scope.id,
            ":gid": scope.gid, ":anchor": scope.anchor, ":objects": scope.objects, ":bytes": scope.bytes,
        },
    )?;
    vm::require_headroom(db)?;
    reservation(db, pin.id)?.ok_or_else(|| anyhow::anyhow!("qualification reservation missing"))
}

pub(crate) fn verify_admitted(
    db: &Connection,
    record: Reservation,
    pin: &PreparationPin,
) -> Result<()> {
    ensure!(
        record.phase == Phase::Reserved && outstanding(db)? == Some(record)
            && vm::count(db,
                "SELECT count(*) FROM linux_test_qualification_v1 q
                 JOIN vm_operations o ON o.operation_id=q.operation AND o.vm=q.vm AND o.activity_id=q.activity
                   AND o.action=1 AND o.binding_kind='template' AND o.status=0
                 JOIN activity a ON a.id=q.activity AND a.vm=q.vm AND a.status=0
                 JOIN vm_instances v ON v.id=q.vm AND v.state=0 AND v.cleanup_id IS NULL
                 JOIN vm_disk_claims c ON c.vm=q.vm AND c.activity_id=q.activity AND c.snapshot IS NULL
                   AND c.persistent+c.staging=q.claim_bytes
                 JOIN vm_generations g ON g.id=q.generation AND g.vm_id=q.vm AND g.active=0 AND g.static_id IS NULL
                 JOIN vm_artifacts d ON d.generation_id=g.id AND d.object_key=q.disk_key AND d.role='disk' AND d.state='planned'
                 JOIN vm_artifacts r ON r.generation_id=g.id AND r.object_key=q.vars_key AND r.role='vars' AND r.state='planned'
                 WHERE q.preparation=?1 AND q.nonce=?2 AND q.stage_digest=?3 AND q.deployment=?4
                  AND q.release_digest=?5 AND q.candidate_digest=?6 AND q.invocation=?7 AND q.boot=?8
                  AND q.selection_incarnation=?9 AND q.deadline_utc_ms=?10 AND q.deadline_monotonic_ms=?11
                  AND (SELECT count(*) FROM vm_artifacts WHERE generation_id=g.id)=2
                  AND (SELECT count(*) FROM vm_disk_claims WHERE vm=q.vm)=1
                  AND NOT EXISTS (SELECT 1 FROM linux_test_allocation_v1 WHERE operation=q.operation)",
                params![pin.id,pin.nonce,pin.stage,pin.deployment,pin.release,pin.candidate,pin.invocation,
                    pin.boot,pin.selection,pin.deadline_utc_ms,pin.deadline_monotonic_ms],
            )? == 1,
        "qualification reservation could not be read back"
    );
    Ok(())
}

/// The caller holds the admission gate and a proven drain. The phase and
/// exact untouched rows are checked again in the charge discharge transaction.
pub(crate) fn cancel(db: &Connection, record: Reservation, now: i64) -> Result<()> {
    ensure!(
        record.phase == Phase::Reserved
            && reservation(db, record.id)? == Some(record)
            && vm::count(
                db,
                "SELECT count(*) FROM vm_disk_claims
                 WHERE vm=?1 AND activity_id=?2 AND snapshot IS NULL AND persistent+staging=?3",
                params![record.vm, record.activity, record.charge],
            )? == 1
            && vm::count(
                db,
                "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1 WHERE operation=?1 OR vm=?2)
                     OR EXISTS(SELECT 1 FROM linux_test_disposal_v1 WHERE operation=?1 OR vm=?2)
                     OR EXISTS(SELECT 1 FROM linux_test_scope_v1 WHERE id=?4)
                     OR EXISTS(SELECT 1 FROM linux_test_qualification_start_v1
                               WHERE preparation=?3 AND state='pending')",
                params![record.operation, record.vm, record.id, record.scope.id],
            )? == 0,
        "qualification cannot prove no storage effect"
    );
    fail_untouched_clone(db, record.operation, record.activity, record.slots, now)?;
    ensure!(
        db.execute(
            "UPDATE linux_test_qualification_v1 SET phase='cancelled',trigger='reopen'
             WHERE preparation=?1 AND phase='reserved'",
            [record.id],
        )? == 1,
        "qualification disposition changed"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn materialize(db: &Connection, record: Reservation) -> Result<()> {
    ensure!(
        record.phase == Phase::Reserved
            && reservation(db, record.id)? == Some(record)
            && db.execute(
                "UPDATE linux_test_qualification_v1 SET phase='materialized'
                           WHERE preparation=?1 AND phase='reserved'",
                [record.id]
            )? == 1,
        "qualification plan state changed"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn pin_cleanup(
    db: &Connection,
    record: Reservation,
    activity: i64,
    reopen: bool,
) -> Result<()> {
    ensure!(
        db.execute("UPDATE linux_test_qualification_v1 SET cleanup_activity=?2,trigger=coalesce(trigger,?3)
          WHERE preparation=?1 AND phase='materialized'
            AND (cleanup_activity IS NULL OR cleanup_activity=?2)",
            params![record.id,activity,if reopen { "reopen" } else { "live_probe" }])? == 1,
        "qualification cleanup owner changed"
    );
    Ok(())
}

pub(crate) fn finish_disposed(db: &Connection, record: Reservation) -> Result<()> {
    ensure!(
        record.phase == Phase::Materialized && reservation(db, record.id)? == Some(record),
        "qualification disposition changed"
    );
    ensure!(
        db.execute(
            "UPDATE linux_test_qualification_v1 AS q SET phase='disposed'
             WHERE q.preparation=?1 AND q.trigger IS NOT NULL
              AND EXISTS (SELECT 1 FROM linux_test_disposal_v1 d
                   JOIN vm_operations o ON o.operation_id=d.operation AND o.activity_id=d.activity_id
                    AND o.vm=d.vm AND o.principal=d.principal AND o.action=1 AND o.binding_kind='template'
                   JOIN linux_test_scope_v1 s ON s.id=d.scope_id
                   JOIN activity a ON a.id=q.cleanup_activity AND a.vm=d.vm
                    AND a.action=10 AND a.status=?2 AND a.cleanup_confirmed=1
                   WHERE d.operation=q.operation AND d.activity_id=q.activity AND d.vm=q.vm
                    AND d.generation=q.generation AND d.object_key=q.disk_key AND d.vars_key=q.vars_key
                    AND s.id=q.scope AND s.journal=q.journal AND s.gid=q.gid AND s.anchor=q.anchor
                    AND s.baseline_objects=q.baseline_objects AND s.baseline_bytes=q.baseline_bytes)
              AND NOT EXISTS (SELECT 1 FROM vm_disk_claims WHERE vm=q.vm)",
            params![record.id, Status::Succeeded.code()],
        )? == 1,
        "qualification disposal evidence incomplete"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartAttempt {
    pub(crate) preparation: Id,
    pub(crate) boot: Id,
    pub(crate) scope: Id,
    pub(crate) supervisor: Id,
    pub(crate) challenge: Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StartOutcome {
    Pending,
    Started(Id),
    NotSubmitted,
    PriorBoot,
}

pub(crate) fn start_attempt(
    db: &Connection,
    id: Id,
) -> Result<Option<(StartAttempt, StartOutcome)>> {
    Ok(db
        .query_row(
            "SELECT boot,scope,supervisor,challenge,state,helper
         FROM linux_test_qualification_start_v1 WHERE preparation=?1",
            [id],
            |row| {
                let attempt = StartAttempt {
                    preparation: id,
                    boot: row.get(0)?,
                    scope: row.get(1)?,
                    supervisor: row.get(2)?,
                    challenge: row.get(3)?,
                };
                let outcome = match row.get::<_, String>(4)?.as_str() {
                    "pending" => StartOutcome::Pending,
                    "started" => StartOutcome::Started(row.get(5)?),
                    "not_submitted" => StartOutcome::NotSubmitted,
                    "prior_boot" => StartOutcome::PriorBoot,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                Ok((attempt, outcome))
            },
        )
        .optional()?)
}

pub(crate) fn begin_start(db: &Connection, start: StartAttempt) -> Result<()> {
    ensure!(
        db.execute(
            "INSERT INTO linux_test_qualification_start_v1
                (preparation,boot,scope,supervisor,challenge,state,helper)
             SELECT preparation,?2,scope,?4,?5,'pending',NULL FROM linux_test_qualification_v1
             WHERE preparation=?1 AND scope=?3 AND phase IN ('reserved','materialized')
             ON CONFLICT(preparation) DO UPDATE SET boot=excluded.boot,scope=excluded.scope,
               supervisor=excluded.supervisor,challenge=excluded.challenge,state='pending',helper=NULL,
               last_started=CASE WHEN boot=excluded.boot AND scope=excluded.scope
                                 THEN coalesce(helper,last_started) END
             WHERE state<>'pending' AND challenge<>excluded.challenge",
            params![start.preparation,start.boot,start.scope,start.supervisor,start.challenge],
        )? == 1,
        "qualification start is outstanding"
    );
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn last_started(db: &Connection, start: StartAttempt) -> Result<Option<Id>> {
    Ok(db
        .query_row(
            "SELECT coalesce(helper,last_started) FROM linux_test_qualification_start_v1
         WHERE preparation=?1 AND boot=?2 AND scope=?3",
            params![start.preparation, start.boot, start.scope],
            |row| row.get(0),
        )
        .optional()?
        .flatten())
}

pub(crate) fn resolve_start(
    db: &Connection,
    start: StartAttempt,
    outcome: StartOutcome,
) -> Result<()> {
    let (state, helper) = match outcome {
        StartOutcome::Started(helper) => ("started", Some(helper)),
        StartOutcome::NotSubmitted => ("not_submitted", None),
        StartOutcome::Pending | StartOutcome::PriorBoot => {
            anyhow::bail!("invalid live start outcome")
        }
    };
    ensure!(
        db.execute(
            "UPDATE linux_test_qualification_start_v1 SET state=?6,helper=?7
             WHERE preparation=?1 AND boot=?2 AND scope=?3 AND supervisor=?4 AND challenge=?5
               AND state='pending'",
            params![
                start.preparation,
                start.boot,
                start.scope,
                start.supervisor,
                start.challenge,
                state,
                helper
            ],
        )? == 1,
        "qualification start outcome changed"
    );
    Ok(())
}

pub(crate) fn retire_old_start(db: &Connection, id: Id, boot: Id) -> Result<()> {
    ensure!(boot != [0; 16], "qualification boot unavailable");
    if let Some((start, StartOutcome::Pending)) = start_attempt(db, id)? {
        ensure!(
            start.boot != boot,
            "qualification start unconfirmed; reboot and reopen with compatible custody"
        );
        ensure!(
            db.execute(
                "UPDATE linux_test_qualification_start_v1 SET state='prior_boot'
                 WHERE preparation=?1 AND challenge=?2 AND boot=?3 AND state='pending'",
                params![id, start.challenge, start.boot],
            )? == 1,
            "qualification start changed"
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WriterPin {
    pub(crate) helper: Id,
    pub(crate) boot: Id,
    pub(crate) binding: [u8; 32],
    pub(crate) epoch: i64,
    pub(crate) lease: Id,
    pub(crate) generation: u64,
}

#[cfg(target_os = "linux")]
pub(crate) fn commit_writer_pin(
    db: &Connection,
    record: Reservation,
    pin: WriterPin,
) -> Result<()> {
    let Some((start, StartOutcome::Started(helper))) = start_attempt(db, record.id)? else {
        anyhow::bail!("qualification start not attested");
    };
    ensure!(
        start.boot == pin.boot && helper == pin.helper && start.scope == record.scope.id,
        "qualification writer differs from the attested start"
    );
    ensure!(
        db.execute(
            "UPDATE linux_test_qualification_v1 SET writer_helper=?2,writer_boot=?3,
             writer_binding=?4,writer_epoch=?5,writer_lease=?6,writer_generation=?7
             WHERE preparation=?1 AND phase IN ('reserved','materialized')",
            params![
                record.id,
                pin.helper,
                pin.boot,
                pin.binding,
                pin.epoch,
                pin.lease,
                pin.generation
            ],
        )? == 1,
        "qualification writer pin missing"
    );
    ensure!(
        writer_pin(db, record)? == pin,
        "qualification writer grant changed"
    );
    Ok(())
}

pub(crate) fn writer_pin(db: &Connection, record: Reservation) -> Result<WriterPin> {
    Ok(db.query_row(
        "SELECT q.writer_helper,q.writer_boot,q.writer_binding,q.writer_epoch,q.writer_lease,q.writer_generation
         FROM linux_test_qualification_v1 q
         JOIN linux_test_writer_v1 w ON w.journal=q.journal AND w.boot_id=q.writer_boot
            AND w.binding=q.writer_binding AND w.epoch=q.writer_epoch
         JOIN linux_test_grant_v1 g ON g.lease=q.writer_lease AND g.generation=q.writer_generation
            AND g.pin_boot=w.boot_id AND g.pin_binding=w.binding AND g.journal=w.journal
            AND g.scope_id=q.scope AND g.scope_gid=q.gid AND g.scope_anchor=q.anchor
            AND g.scope_baseline_objects=q.baseline_objects AND g.scope_baseline_bytes=q.baseline_bytes
            AND g.alloc_operation=q.operation AND g.alloc_generation=q.generation
            AND g.alloc_activity=q.activity AND g.alloc_vars=q.vars_key AND g.alloc_key=q.disk_key
         WHERE q.preparation=?1 AND q.phase IN ('reserved','materialized')",
        [record.id],
        |row| Ok(WriterPin {
            helper: row.get(0)?, boot: row.get(1)?, binding: row.get(2)?, epoch: row.get(3)?,
            lease: row.get(4)?, generation: row.get(5)?,
        }),
    )?)
}

#[cfg(test)]
mod tests;
