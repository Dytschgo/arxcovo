//! Row API of the Start reservation permission. Every write runs inside its caller's immediate
//! transaction; a refusal returns an error so that nothing the caller wrote commits.

use super::super::boots::{BootEpoch, BootRequest};
use crate::vm::Id;
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};

const PENDING: i64 = 1;
const RESERVED: i64 = 2;
const CANCELLED: i64 = 3;

/// The reservation's own view of the run it reserves, already validated against its origin.
pub(crate) struct PermitRun<'a> {
    pub(crate) preparation: Id,
    pub(crate) boot: BootEpoch,
    pub(crate) principal: &'a str,
    pub(crate) owner: Id,
    pub(crate) vm: Id,
    pub(crate) generation: Id,
    pub(crate) claim: Id,
}

/// The exact boot whose permission recovery asks to cancel.
#[derive(Clone, Copy)]
pub(crate) struct PermitTarget {
    pub(crate) owner: Id,
    pub(crate) vm: Id,
    pub(crate) generation: Id,
    pub(crate) claim: Id,
    pub(crate) boot: Id,
}

/// The service's current, already verified writer authority and attested owner credentials.
#[derive(Clone, Copy)]
pub(crate) struct CurrentWriter {
    pub(crate) owner_uid: u32,
    pub(crate) owner_gid: u32,
    pub(crate) binding: [u8; 32],
    pub(crate) epoch: i64,
}

/// Typed proof that the registered boot epoch's unused permission is cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CancelledStart {
    pub(crate) boot: BootEpoch,
}

/// Issues the `Pending` permission for the boot epoch the same transaction just registered.
/// History is bounded: only the prior epoch's terminal permission is kept, because a refused
/// restart rolls back to exactly that run. A prior epoch's unspent permission is retired: its
/// run is already released (the epoch only advances past a released run) and its origin no
/// longer matches any reservation.
pub(crate) fn issue(db: &Connection, preparation: Id, scope: Id, boot: BootEpoch) -> Result<()> {
    db.execute(
        "DELETE FROM linux_test_start_permit_v1
         WHERE scope_id=?1 AND epoch<?2 AND (state=?3 OR epoch<?2-1)",
        params![scope, boot.epoch, PENDING],
    )?;
    let open: i64 = db.query_row(
        "SELECT count(*) FROM linux_test_start_permit_v1
         WHERE scope_id=?1 AND (state=?2 OR epoch>=?3)",
        params![scope, PENDING, boot.epoch],
        |r| r.get(0),
    )?;
    ensure!(open == 0, "Linux TEST start permit already outstanding");
    let r = boot.request;
    let issued = db.execute(
        "INSERT INTO linux_test_start_permit_v1
            (schema_version,scope_id,epoch,preparation,principal,vm,generation,owner,claim,
             enrollment,operation,activity,boot,worker,transport,writer_journal,host_boot,
             writer_binding,writer_epoch,state,installation)
         SELECT 1,a.scope_id,r.epoch,a.operation,a.principal,a.vm,a.generation,
             CASE WHEN i.vm_id IS NULL THEN s.anchor ELSE i.owner_id END,
             CASE WHEN i.vm_id IS NULL THEN a.operation ELSE a.scope_id END,
             i.enrollment_id,r.operation,r.activity,r.boot,r.worker,r.transport,
             w.journal,w.boot_id,w.binding,w.epoch,?9,NULL
         FROM linux_test_allocation_v1 a
         JOIN linux_test_run_v1 r ON r.scope_id=a.scope_id
         JOIN linux_test_scope_v1 s ON s.id=a.scope_id
         JOIN linux_test_writer_v1 w ON w.singleton=a.singleton
         LEFT JOIN installed_linux_vms i ON i.vm_id=a.vm
         WHERE a.operation=?1 AND a.scope_id=?2 AND r.epoch=?3 AND r.operation=?4
           AND r.activity=?5 AND r.boot=?6 AND r.worker=?7 AND r.transport=?8
           AND r.release_owner IS NULL",
        params![
            preparation,
            scope,
            boot.epoch,
            r.operation,
            r.activity,
            r.boot,
            r.worker,
            r.transport,
            PENDING
        ],
    )?;
    ensure!(issued == 1, "Linux TEST start permit binding unavailable");
    Ok(())
}

/// Removes exactly the tentative epoch's `Pending` permission when confirmed non-delivery rolls
/// the epoch back. A boot registered before V26 has none; any other state refuses.
pub(in crate::store::vm::linux_test) fn withdraw_unstarted(
    db: &Connection,
    scope: Id,
    recorded: BootEpoch,
) -> Result<()> {
    let r = recorded.request;
    let removed = db.execute(
        "DELETE FROM linux_test_start_permit_v1
         WHERE scope_id=?1 AND epoch=?2 AND operation=?3 AND activity=?4 AND boot=?5
           AND worker=?6 AND transport=?7 AND state=?8",
        params![
            scope,
            recorded.epoch,
            r.operation,
            r.activity,
            r.boot,
            r.worker,
            r.transport,
            PENDING
        ],
    )?;
    if removed == 0 {
        let any: i64 = db.query_row(
            "SELECT count(*) FROM linux_test_start_permit_v1
             WHERE scope_id=?1 AND (epoch=?2 OR boot=?3)",
            params![scope, recorded.epoch, r.boot],
            |row| row.get(0),
        )?;
        ensure!(any == 0, "Linux TEST start permit rollback mismatch");
    }
    Ok(())
}

/// Settlement retires every permission of the settled scope with its run row.
pub(in crate::store::vm::linux_test) fn discard_scope(db: &Connection, scope: Id) -> Result<()> {
    db.execute(
        "DELETE FROM linux_test_start_permit_v1 WHERE scope_id=?1",
        [scope],
    )?;
    Ok(())
}

/// Spends the exact `Pending` permission inside the reservation transaction. `false`: no such
/// permission (missing, legacy, cancelled, already reserved or bound to another identity).
pub(crate) fn reserve(db: &Connection, run: &PermitRun<'_>, installation: Id) -> Result<bool> {
    ensure!(installation != [0; 16], "Linux TEST installation missing");
    let r = run.boot.request;
    let spent = db.execute(
        "UPDATE linux_test_start_permit_v1 SET state=?1, installation=?2
         WHERE state=?3 AND preparation=?4 AND epoch=?5 AND operation=?6 AND activity=?7
           AND boot=?8 AND worker=?9 AND transport=?10 AND principal=?11 AND owner=?12
           AND vm=?13 AND generation=?14 AND claim=?15",
        params![
            RESERVED,
            installation,
            PENDING,
            run.preparation,
            run.boot.epoch,
            r.operation,
            r.activity,
            r.boot,
            r.worker,
            r.transport,
            run.principal,
            run.owner,
            run.vm,
            run.generation,
            run.claim
        ],
    )?;
    Ok(spent == 1)
}

struct Permit {
    scope: Id,
    preparation: Id,
    principal: String,
    enrollment: Option<Id>,
    boot: BootEpoch,
    writer_journal: [u8; 32],
    host_boot: Id,
    writer_epoch: i64,
    state: i64,
}

fn load(db: &Connection, t: &PermitTarget) -> Result<Permit> {
    let permit = db
        .query_row(
            "SELECT scope_id,preparation,principal,enrollment,epoch,operation,activity,worker,
                    transport,writer_journal,host_boot,writer_epoch,state
             FROM linux_test_start_permit_v1
             WHERE boot=?1 AND vm=?2 AND generation=?3 AND owner=?4 AND claim=?5
               AND schema_version=1",
            params![t.boot, t.vm, t.generation, t.owner, t.claim],
            |r| {
                Ok(Permit {
                    scope: r.get(0)?,
                    preparation: r.get(1)?,
                    principal: r.get(2)?,
                    enrollment: r.get(3)?,
                    boot: BootEpoch {
                        epoch: r.get(4)?,
                        request: BootRequest {
                            operation: r.get(5)?,
                            activity: r.get(6)?,
                            boot: t.boot,
                            worker: r.get(7)?,
                            transport: r.get(8)?,
                        },
                    },
                    writer_journal: r.get(9)?,
                    host_boot: r.get(10)?,
                    writer_epoch: r.get(11)?,
                    state: r.get(12)?,
                })
            },
        )
        .optional()?;
    permit.ok_or_else(|| anyhow::anyhow!("Linux TEST start permit missing or conflicting"))
}

/// No guest attempt names this boot or its Start operation, in any installation.
fn require_no_attempt(db: &Connection, boot: BootEpoch) -> Result<()> {
    let table: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='linux_test_guest_attempt_v1'",
        [],
        |r| r.get(0),
    )?;
    if table == 0 {
        return Ok(());
    }
    let attempts: i64 = db.query_row(
        "SELECT count(*) FROM linux_test_guest_attempt_v1 WHERE boot_id=?1 OR operation_id=?2",
        params![boot.request.boot, boot.request.operation],
        |r| r.get(0),
    )?;
    ensure!(attempts == 0, "Linux TEST start permit has an attempt");
    Ok(())
}

/// The permission's run, preparation, VM binding and writer are still exactly the registered
/// ones under the current writer; a changed host boot needs a reconciled (newer) writer epoch.
fn require_bindings(
    db: &Connection,
    t: &PermitTarget,
    p: &Permit,
    current: &CurrentWriter,
) -> Result<Option<i64>> {
    let r = p.boot.request;
    let release_owner: Option<i64> = db
        .query_row(
            "SELECT release_owner FROM linux_test_run_v1
             WHERE scope_id=?1 AND epoch=?2 AND operation=?3 AND activity=?4 AND boot=?5
               AND worker=?6 AND transport=?7",
            params![
                p.scope,
                p.boot.epoch,
                r.operation,
                r.activity,
                r.boot,
                r.worker,
                r.transport
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("Linux TEST start permit run mismatch"))?;
    let allocated: i64 = db.query_row(
        "SELECT count(*) FROM linux_test_allocation_v1
         WHERE operation=?1 AND scope_id=?2 AND vm=?3 AND generation=?4 AND principal=?5
           AND state='prepared' AND held_generation IS generation",
        params![p.preparation, p.scope, t.vm, t.generation, p.principal],
        |row| row.get(0),
    )?;
    ensure!(
        allocated == 1,
        "Linux TEST start permit allocation mismatch"
    );
    let bound: i64 = match p.enrollment {
        Some(enrollment) => {
            ensure!(t.claim == p.scope, "Linux TEST start permit claim mismatch");
            // The installed VM still belongs to the same enrollment, whose owner credentials
            // are the service's attested owner.
            db.query_row(
                "SELECT count(*) FROM installed_linux_vms i
                 JOIN installed_linux_enrollments e ON e.id=i.enrollment_id
                    AND e.owner_id=i.owner_id AND e.principal=i.principal
                 WHERE i.vm_id=?1 AND i.generation=?2 AND i.owner_id=?3 AND i.enrollment_id=?4
                   AND i.principal=?5 AND i.claim_scope=?6 AND e.uid=?7 AND e.gid=?8",
                params![
                    t.vm,
                    t.generation,
                    t.owner,
                    enrollment,
                    p.principal,
                    p.scope,
                    current.owner_uid,
                    current.owner_gid
                ],
                |row| row.get(0),
            )?
        }
        None => {
            ensure!(
                t.claim == p.preparation,
                "Linux TEST start permit claim mismatch"
            );
            db.query_row(
                "SELECT count(*) FROM linux_test_scope_v1 s
                 WHERE s.id=?1 AND s.anchor=?2
                   AND NOT EXISTS (SELECT 1 FROM installed_linux_vms WHERE vm_id=?3)",
                params![p.scope, t.owner, t.vm],
                |row| row.get(0),
            )?
        }
    };
    ensure!(bound == 1, "Linux TEST start permit owner mismatch");
    let (journal, host_boot, binding, epoch): ([u8; 32], Id, [u8; 32], i64) = db.query_row(
        "SELECT journal,boot_id,binding,epoch FROM linux_test_writer_v1 WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let reconciled = if host_boot == p.host_boot {
        epoch >= p.writer_epoch
    } else {
        epoch > p.writer_epoch
    };
    ensure!(
        journal == p.writer_journal
            && (binding, epoch) == (current.binding, current.epoch)
            && reconciled,
        "Linux TEST start permit writer unreconciled"
    );
    Ok(release_owner)
}

/// Cancels the exact unused permission of a registered boot. Idempotent for an already
/// cancelled one; a reserved permission refuses (ordinary attempt reconciliation only), as does
/// any missing, conflicting or inconsistent binding.
pub(crate) fn cancel(
    db: &Connection,
    target: &PermitTarget,
    current: &CurrentWriter,
) -> Result<CancelledStart> {
    let p = load(db, target)?;
    require_no_attempt(db, p.boot)?;
    let release_owner = require_bindings(db, target, &p, current)?;
    match p.state {
        PENDING => {
            ensure!(
                release_owner.is_none(),
                "Linux TEST start permit run already released"
            );
            let cancelled = db.execute(
                "UPDATE linux_test_start_permit_v1 SET state=?1
                 WHERE scope_id=?2 AND epoch=?3 AND boot=?4 AND state=?5",
                params![CANCELLED, p.scope, p.boot.epoch, target.boot, PENDING],
            )?;
            ensure!(cancelled == 1, "Linux TEST start permit already spent");
        }
        CANCELLED => {}
        RESERVED => bail!("Linux TEST start permit reserved: reconcile its attempt"),
        _ => bail!("Linux TEST start permit state invalid"),
    }
    Ok(CancelledStart { boot: p.boot })
}

/// Whether the recorded run of `scope` is released by its cancelled, unused permission.
/// `false`: no permission says so (the ordinary closed-attempt proof still applies). A
/// cancelled permission that an attempt contradicts refuses.
pub(crate) fn cancelled(
    db: &Connection,
    scope: Id,
    preparation: Id,
    boot: BootEpoch,
) -> Result<bool> {
    let r = boot.request;
    let state: Option<i64> = db
        .query_row(
            "SELECT state FROM linux_test_start_permit_v1
             WHERE scope_id=?1 AND epoch=?2 AND preparation=?3 AND operation=?4 AND activity=?5
               AND boot=?6 AND worker=?7 AND transport=?8 AND schema_version=1",
            params![
                scope,
                boot.epoch,
                preparation,
                r.operation,
                r.activity,
                r.boot,
                r.worker,
                r.transport
            ],
            |row| row.get(0),
        )
        .optional()?;
    if state != Some(CANCELLED) {
        return Ok(false);
    }
    require_no_attempt(db, boot)?;
    Ok(true)
}
