use super::{compose, count, headroom, prune, require_headroom};
use crate::{
    store::validate_principal,
    vm::{
        Action, FailureReason, Guest, Id, OperationRef, OperationStatus, RETRY_WINDOW_MS, Receipt,
        Refusal, RequestId, ScriptResult, Status, Subject, VmStatus,
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) const MAX_RECEIPTS: i64 = 128;
pub(super) const MAX_LEDGER: i64 = 512;

pub(crate) fn activity(
    db: &Connection,
    principal: &str,
    vm: Id,
    action: Action,
    now: i64,
) -> Result<i64> {
    validate_principal(principal)?;
    db.execute(
        "INSERT INTO activity(principal,vm,action,started_ms,actor,vm_owner)
         VALUES(?1,?2,?3,?4,?5,CASE WHEN ?3 IN (7,10)
         THEN coalesce((SELECT principal FROM vm_instances WHERE id=?2),
            (SELECT principal FROM vm_static_instances WHERE id=?2)) END)",
        params![
            principal,
            vm,
            action as i64,
            now,
            if matches!(
                action,
                Action::Expire | Action::SealTemplate | Action::Recover
            ) {
                "daemon"
            } else {
                "agent"
            }
        ],
    )?;
    Ok(db.last_insert_rowid())
}

pub(crate) fn refusal(
    db: &Connection,
    principal: &str,
    vm: Id,
    action: Action,
    now: i64,
    reason: Refusal,
) -> Result<()> {
    refusal_for(db, principal, Some(vm), action as i64, now, reason)
}

pub(crate) fn refusal_for(
    db: &Connection,
    principal: &str,
    vm: Option<Id>,
    action: i64,
    now: i64,
    reason: Refusal,
) -> Result<()> {
    if headroom(db)? {
        validate_principal(principal)?;
        let vm = match vm {
            Some(id)
                if count(
                    db,
                    "SELECT EXISTS(
                SELECT 1 FROM vm_instances WHERE id=?1 AND principal=?2
                UNION ALL SELECT 1 FROM vm_static_instances WHERE id=?1 AND principal=?2
                UNION ALL SELECT 1 FROM vm_tombstones WHERE id=?1 AND principal=?2
            )",
                    params![id, principal],
                )? != 0 =>
            {
                Some(id)
            }
            _ => None,
        };
        db.execute(
            "INSERT INTO activity(principal,vm,action,started_ms,status,reason,finished_ms,actor,terminal_order)
             VALUES(?1,?2,?3,?4,4,?5,?4,'agent',
               (SELECT coalesce(max(terminal_order),0)+1 FROM activity))",
            params![principal, vm, action, now, reason as i64],
        )?;
        prune(db)?;
        require_headroom(db)?;
    }
    Ok(())
}

pub(crate) fn finish(
    db: &Connection,
    id: i64,
    status: Status,
    now: i64,
    cleanup: Option<bool>,
) -> Result<()> {
    finish_with_script(db, id, status, now, cleanup, None, None)
}

pub(crate) fn finish_with_script(
    db: &Connection,
    id: i64,
    status: Status,
    now: i64,
    cleanup: Option<bool>,
    script: Option<ScriptResult>,
    failure: Option<FailureReason>,
) -> Result<()> {
    ensure!(
        db.execute(
            "UPDATE activity SET status=?2,finished_ms=?3,cleanup_confirmed=?4,
           terminal_order=(SELECT coalesce(max(terminal_order),0)+1 FROM activity)
         WHERE id=?1 AND status=0",
            params![id, status.code(), now, cleanup],
        )? == 1,
        "VM activity already terminal"
    );
    let (result, code) = match script {
        Some(ScriptResult::Exited(code)) => (Some("exited"), Some(code)),
        Some(ScriptResult::Unavailable) => (Some("unavailable"), None),
        Some(ScriptResult::TimedOut) => (Some("timed_out"), None),
        Some(ScriptResult::LaunchFailed) => (Some("launch_failed"), None),
        Some(ScriptResult::Terminated) => (Some("terminated"), None),
        None => (None, None),
    };
    db.execute(
        "UPDATE vm_operations SET status=?2,script_result=CASE
            WHEN action=2 AND binding_kind='vm' AND ?2=3 THEN 'interrupted'
            ELSE coalesce(?3,script_result) END,script_exit_code=?4,
            cleanup_confirmed=?5,failure_reason=coalesce(?6,CASE
                WHEN ?2=3 AND ?5=0 THEN 11
                WHEN ?2=3 AND action=2 THEN 9 END)
         WHERE activity_id=?1",
        params![
            id,
            status.code(),
            result,
            code,
            cleanup,
            failure.map(|reason| reason as i64)
        ],
    )?;
    prune(db)
}

/// Prune the audit window while keeping `retained`, a terminal receipt
/// written in this same transaction, outside the window's ordering. Without
/// it a receipt that is neither tombstoned nor a cleanup pointer sorts last
/// and is dropped by its own transaction once the window already holds
/// [`MAX_RECEIPTS`] cleanup-linked receipts. A later prune applies the
/// ordinary retention policy to it.
pub(crate) fn prune_retaining(db: &Connection, retained: Option<i64>) -> Result<()> {
    db.execute(
        "DELETE FROM activity WHERE id IN
         (SELECT id FROM activity WHERE status<>0 AND id IS NOT ?2
          AND NOT EXISTS (SELECT 1 FROM linux_test_qualification_v1 q
                           WHERE q.phase='materialized' AND activity.id IN (q.activity,q.cleanup_activity))
          ORDER BY (EXISTS(SELECT 1 FROM vm_tombstones WHERE activity_id=activity.id)
                 OR EXISTS(SELECT 1 FROM vm_instances WHERE cleanup_id=activity.id)) DESC,
                   terminal_order DESC LIMIT -1 OFFSET ?1)",
        params![MAX_RECEIPTS, retained],
    )?;
    Ok(())
}

pub(crate) fn retry_time(db: &Connection, now: i64) -> Result<i64> {
    Ok(db.query_row(
        "UPDATE vm_retry_clock SET high_water_ms=max(high_water_ms,?1) RETURNING high_water_ms",
        [now],
        |row| row.get(0),
    )?)
}

/// The retry clock's high water as [`retry_time`] would return it, without
/// advancing it, for reads such as an operation poll.
fn retry_time_readonly(db: &Connection, now: i64) -> Result<i64> {
    Ok(db.query_row(
        "SELECT max(high_water_ms,?1) FROM vm_retry_clock",
        [now],
        |row| row.get(0),
    )?)
}

pub(crate) struct Binding<'a> {
    pub principal: &'a str,
    pub key: RequestId,
    pub subject: Subject<'a>,
    pub action: i64,
}

pub(crate) struct Replay {
    pub operation: OperationRef,
    pub lease_end: Option<i64>,
}

impl Binding<'_> {
    fn lookup_replay(
        &self,
        db: &Connection,
        now: i64,
        retry_now: i64,
    ) -> Result<Result<Option<Replay>, Refusal>> {
        if self.valid_through() < retry_now {
            return Ok(Err(Refusal::StaleKey));
        }
        let previous = db
            .query_row(
                "SELECT action,vm,activity_id,status,lease_end_ms,operation_id,binding_kind,
                    subject_id,request_digest,recipe_id,recipe_digest FROM vm_operations
             WHERE principal=?1 AND request_key=?2
               AND operation_id NOT IN (SELECT operation FROM linux_test_qualification_v1)",
                params![self.principal, self.key.key],
                |row| {
                    let matches = row.get::<_, i64>(0)? == self.action
                        && match (self.subject, row.get::<_, String>(6)?.as_str()) {
                            (Subject::Vm(id), "legacy_vm" | "vm") => {
                                row.get::<_, Option<Id>>(1)? == Some(id)
                            }
                            (Subject::Snapshot(id, digest), "snapshot")
                            | (Subject::Template(id, digest), "template") => {
                                row.get::<_, Option<Id>>(7)? == Some(id)
                                    && row.get::<_, Option<[u8; 32]>>(8)? == Some(digest)
                            }
                            (Subject::Recipe(id, digest), "recipe") => {
                                row.get::<_, Option<String>>(9)?.as_deref() == Some(id)
                                    && (digest.is_none()
                                        || row.get::<_, Option<[u8; 32]>>(10)? == digest)
                            }
                            _ => false,
                        };
                    Ok((
                        matches,
                        Replay {
                            operation: OperationRef {
                                id: row.get(5)?,
                                receipt: Receipt {
                                    activity_id: row.get(2)?,
                                    status: Status::from_code(row.get(3)?)?,
                                },
                            },
                            lease_end: row.get(4)?,
                        },
                    ))
                },
            )
            .optional()?;
        if let Some((matches, prior)) = previous {
            return Ok(if matches {
                Ok(Some(prior))
            } else {
                Err(Refusal::KeyCollision)
            });
        }
        if compose::uses_key(db, self.principal, self.key.key)? {
            return Ok(Err(Refusal::KeyCollision));
        }
        if self.key.issued_at_ms > now || compose::compacted_key(db, self.principal, self.key.key)?
        {
            return Ok(Err(Refusal::StaleKey));
        }
        Ok(Ok(None))
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn replay_readonly(
        &self,
        db: &Connection,
        now: i64,
        closed: bool,
    ) -> Result<Result<Option<Replay>, Refusal>> {
        let retry_now = retry_time_readonly(db, now)?;
        match self.lookup_replay(db, now, retry_now)? {
            Ok(Some(prior)) => return Ok(Ok(Some(prior))),
            Err(reason) => return Ok(Err(reason)),
            Ok(None) => {}
        }
        if closed {
            return Ok(Err(Refusal::Shutdown));
        }
        Ok(Ok(None))
    }

    pub(crate) fn replay(
        &self,
        db: &Connection,
        now: i64,
        closed: bool,
    ) -> Result<Result<Option<Replay>, Refusal>> {
        let retry_now = retry_time(db, now)?;
        match self.lookup_replay(db, now, retry_now)? {
            Ok(Some(prior)) => return Ok(Ok(Some(prior))),
            Err(reason) => return Ok(Err(reason)),
            Ok(None) => {}
        }
        if closed {
            return Ok(Err(Refusal::Shutdown));
        }
        if !headroom(db)? {
            return Ok(Err(Refusal::StateHeadroom));
        }
        db.execute(
            "DELETE FROM vm_operations WHERE status<>0 AND valid_through_ms<?1
             AND NOT EXISTS (SELECT 1 FROM linux_test_allocation_v1
                             WHERE operation=operation_id AND held_generation IS NOT NULL)
             AND operation_id NOT IN (SELECT operation FROM linux_test_qualification_v1
                                      WHERE phase IN ('reserved','materialized'))",
            [retry_now],
        )?;
        if count(db, "SELECT count(*) FROM vm_operations", [])? >= MAX_LEDGER {
            return Ok(Err(Refusal::ReplayFull));
        }
        Ok(Ok(None))
    }

    fn valid_through(&self) -> i64 {
        self.key.issued_at_ms + RETRY_WINDOW_MS
    }

    pub(crate) fn record(
        &self,
        db: &Connection,
        now: i64,
        vm: Option<Id>,
        lease_end: Option<i64>,
    ) -> Result<OperationRef> {
        self.record_with_status(db, now, vm, lease_end, Status::Pending)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn record_interrupted_stop(
        &self,
        db: &Connection,
        now: i64,
        vm: Id,
    ) -> Result<OperationRef> {
        ensure!(
            self.action == Action::Stop as i64,
            "invalid TEST stop action"
        );
        self.record_with_status(db, now, Some(vm), None, Status::Interrupted)
    }

    pub(super) fn record_with_status(
        &self,
        db: &Connection,
        now: i64,
        vm: Option<Id>,
        lease_end: Option<i64>,
        status: Status,
    ) -> Result<OperationRef> {
        let terminal = status != Status::Pending;
        db.execute(
            "INSERT INTO activity(principal,vm,action,started_ms,actor,status,finished_ms,
                 terminal_order,cleanup_confirmed)
             VALUES(?1,?2,?3,?4,'agent',?5,CASE WHEN ?6 THEN ?4 END,
                 CASE WHEN ?6 THEN (SELECT coalesce(max(terminal_order),0)+1 FROM activity) END,
                 CASE WHEN ?6 THEN 0 END)",
            params![
                self.principal,
                vm,
                self.action,
                now,
                status.code(),
                terminal
            ],
        )?;
        let activity_id = db.last_insert_rowid();
        let (kind, subject, request, recipe, digest) = match self.subject {
            Subject::Vm(id) => {
                // The existing public clone API still binds its supplied VM ID.
                let kind = if self.action == Action::Clone as i64 {
                    "legacy_vm"
                } else {
                    "vm"
                };
                (kind, (kind == "vm").then_some(id), None, None, None)
            }
            Subject::Snapshot(id, digest) => ("snapshot", Some(id), Some(digest), None, None),
            Subject::Template(id, digest) => ("template", Some(id), Some(digest), None, None),
            Subject::Recipe(id, Some(digest)) => ("recipe", None, None, Some(id), Some(digest)),
            Subject::Recipe(_, None) => anyhow::bail!("missing recipe evidence for new operation"),
        };
        let id = db.query_row(
            "INSERT INTO vm_operations(principal,request_key,vm,action,activity_id,valid_through_ms,
                lease_end_ms,binding_kind,subject_id,request_digest,recipe_id,recipe_digest,script_result,
                status,cleanup_confirmed,failure_reason)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,CASE WHEN ?4=2 THEN 'legacy' END,
                ?13,CASE WHEN ?14 THEN 0 END,?15)
             RETURNING operation_id",
            params![self.principal, self.key.key, vm, self.action, activity_id, self.valid_through(),
                lease_end, kind, subject, request, recipe, digest, status.code(), terminal,
                terminal.then_some(FailureReason::CleanupUnconfirmed as i64)],
            |row| row.get(0),
        )?;
        Ok(OperationRef {
            id,
            receipt: Receipt {
                activity_id,
                status,
            },
        })
    }
}

#[allow(dead_code, reason = "foreground MCP projection is wired in 4d")]
pub(crate) fn operation_status(
    db: &Connection,
    principal: &str,
    operation: Id,
    now: i64,
) -> Result<Option<OperationStatus>> {
    // Keep the receipt read separate from any clock advance on expiry so
    // active polling does not hold the store lock through a commit.
    let now = retry_time_readonly(db, now)?;
    Ok(db
        .query_row(
            // Only immutable ledger evidence names a template. A legacy clone
            // bound to a reusable VM ID has none, so its receipt omits it.
            "SELECT o.action,o.status,o.vm,o.recipe_id,
                CASE WHEN o.action IN (1,12) AND o.binding_kind='template' THEN o.subject_id
                    WHEN o.action=11 AND o.status=1 THEN (SELECT b.template_id FROM vm_build_intents b
                        WHERE b.state='sealed' AND b.recipe_id=o.recipe_id
                            AND b.recipe_digest=o.recipe_digest) END,
                o.lease_end_ms,o.script_result,o.script_exit_code,o.cleanup_confirmed,o.failure_reason,o.snapshot_result
         FROM vm_operations o
         WHERE o.principal=?1 AND o.operation_id=?2 AND (o.status=0 OR o.valid_through_ms>=?3)
             AND o.operation_id NOT IN (SELECT operation FROM linux_test_qualification_v1)",
            params![principal, operation, now],
            |row| {
                let action: i64 = row.get(0)?;
                let state = Status::from_code(row.get(1)?)?;
                let (action, phase) = match action {
                    1 => ("create", Some("cloning")),
                    2 => ("run_script", Some("executing")),
                    3 => ("start", Some("booting")),
                    4 => ("stop", Some("stopping")),
                    5 => ("snapshot", Some("queued")),
                    6 => ("restore", Some("queued")),
                    8 => ("extend", None),
                    11 => ("template_build", Some("staging")),
                    12 => ("static_create", Some("cloning")),
                    15 => ("publish", Some("publishing")),
                    16 => ("unpublish", Some("revoking")),
                    18 => ("snapshot_delete", Some("deleting")),
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                let script = match row.get::<_, Option<String>>(6)?.as_deref() {
                    Some("exited") => Some(ScriptResult::Exited(row.get(7)?)),
                    Some("unavailable") => Some(ScriptResult::Unavailable),
                    Some("timed_out") => Some(ScriptResult::TimedOut),
                    Some("launch_failed") => Some(ScriptResult::LaunchFailed),
                    Some("terminated") => Some(ScriptResult::Terminated),
                    _ => None,
                };
                // Only the proof persisted with the terminal ledger update counts.
                let cleanup = row
                    .get::<_, Option<bool>>(8)?
                    .map(|confirmed| if confirmed { "confirmed" } else { "unconfirmed" });
                Ok(OperationStatus {
                    id: operation,
                    action,
                    state,
                    stage: phase.filter(|_| state == Status::Pending),
                    cleanup,
                    vm: row.get(2)?,
                    recipe: row.get(3)?,
                    template: if matches!(action, "create" | "template_build" | "static_create") {
                        row.get(4)?
                    } else {
                        None
                    },
                    expires_at_ms: row.get(5)?,
                    snapshot: row.get(10)?,
                    script,
                    failure: row.get::<_, Option<i64>>(9)?.map(FailureReason::from_code).transpose()?,
                })
            },
        )
        .optional()?)
}

/// A retained receipt was hidden by this poll's wall time and would still
/// be visible at the persisted retry-clock high water.
pub(crate) fn operation_expiry_needs_clock_advance(
    db: &Connection,
    principal: &str,
    operation: Id,
    now: i64,
) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM vm_operations o CROSS JOIN vm_retry_clock c
            WHERE o.principal=?1 AND o.operation_id=?2 AND o.status<>0
              AND o.valid_through_ms>=c.high_water_ms AND o.valid_through_ms<?3
              AND o.operation_id NOT IN (SELECT operation FROM linux_test_qualification_v1)
        )",
        params![principal, operation, now],
        |row| row.get(0),
    )?)
}

#[allow(dead_code, reason = "foreground MCP projection is wired in 4d")]
pub(crate) fn vm_status_rows(
    db: &Connection,
    principal: &str,
    exact: Option<Id>,
    after: Option<Id>,
    limit: u32,
    now: i64,
    template: Option<Id>,
) -> Result<Vec<VmStatus>> {
    let mut stmt = db.prepare(
        "SELECT v.id,v.template,t.guest,v.state,v.expires_ms,a.cleanup_confirmed
         FROM vm_instances v JOIN vm_templates t ON t.id=v.template
         LEFT JOIN activity a ON a.id=v.cleanup_id
         WHERE v.principal=?1 AND (?2 IS NULL OR v.id=?2) AND (?3 IS NULL OR v.id>?3)
             AND (?5 IS NULL OR v.template=?5)
             AND v.id NOT IN (SELECT vm FROM linux_test_qualification_v1)
         ORDER BY v.id LIMIT ?4",
    )?;
    let items = stmt.query_map(params![principal, exact, after, limit, template], |row| {
        let expires: i64 = row.get(4)?;
        let state = match (row.get::<_, i64>(3)?, expires <= now) {
            (0..=4, true) | (4, _) => "teardown",
            (0, _) => "creating",
            (1, _) => "stopped",
            (2, _) => "running",
            (3, _) => "recovering",
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        let cleanup = match (row.get::<_, Option<bool>>(5)?, state) {
            (Some(false), _) => Some("unconfirmed"),
            (_, "teardown" | "recovering") => Some("pending"),
            _ => None,
        };
        Ok(VmStatus {
            id: row.get(0)?,
            template: Some(row.get(1)?),
            guest: Some(match row.get::<_, i64>(2)? {
                1 => Guest::UbuntuX86_64,
                2 => Guest::WindowsX86_64,
                _ => return Err(rusqlite::Error::InvalidQuery),
            }),
            state,
            ready: false,
            expires_at_ms: Some(expires),
            expired_at_ms: None,
            cleanup,
            snapshots: [],
            cleanup_activity: None,
        })
    })?;
    Ok(items.collect::<rusqlite::Result<_>>()?)
}
