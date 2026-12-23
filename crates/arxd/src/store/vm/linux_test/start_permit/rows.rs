//! Row API of the Start reservation permission. Every write runs inside its caller's immediate
//! transaction; a refusal returns an error so that nothing the caller wrote commits. Issue,
//! spend, cancel and replay all pass the same verifier over the complete stored identity.

use super::super::boots::{BootEpoch, BootRequest};
use super::{GUEST_ATTEMPT_V1, require_canonical};
use crate::vm::Id;
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, Row, params};

const PENDING: i64 = 1;
const RESERVED: i64 = 2;
const CANCELLED: i64 = 3;
const ATTEMPTS: &str = "linux_test_guest_attempt_v1";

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

/// Every stored fact of one permission.
struct Permit {
    scope: Id,
    preparation: Id,
    principal: String,
    vm: Id,
    generation: Id,
    owner: Id,
    claim: Id,
    enrollment: Option<Id>,
    incarnation: Option<i64>,
    boot: BootEpoch,
    journal: [u8; 32],
    host_boot: Id,
    binding: [u8; 32],
    writer_epoch: i64,
    state: i64,
}

const SELECT: &str = "SELECT scope_id,preparation,principal,vm,generation,owner,claim,enrollment,
    incarnation,epoch,operation,activity,boot,worker,transport,writer_journal,host_boot,
    writer_binding,writer_epoch,state FROM linux_test_start_permit_v1 WHERE schema_version=1";

fn decode(r: &Row<'_>) -> rusqlite::Result<Permit> {
    Ok(Permit {
        scope: r.get(0)?,
        preparation: r.get(1)?,
        principal: r.get(2)?,
        vm: r.get(3)?,
        generation: r.get(4)?,
        owner: r.get(5)?,
        claim: r.get(6)?,
        enrollment: r.get(7)?,
        incarnation: r.get(8)?,
        boot: BootEpoch {
            epoch: r.get(9)?,
            request: BootRequest {
                operation: r.get(10)?,
                activity: r.get(11)?,
                boot: r.get(12)?,
                worker: r.get(13)?,
                transport: r.get(14)?,
            },
        },
        journal: r.get(15)?,
        host_boot: r.get(16)?,
        binding: r.get(17)?,
        writer_epoch: r.get(18)?,
        state: r.get(19)?,
    })
}

fn by_boot(db: &Connection, boot: Id) -> Result<Option<Permit>> {
    let sql = format!("{SELECT} AND boot=?1");
    Ok(db.query_row(&sql, [boot], decode).optional()?)
}

fn by_epoch(db: &Connection, scope: Id, epoch: i64) -> Result<Option<Permit>> {
    let sql = format!("{SELECT} AND scope_id=?1 AND epoch=?2");
    Ok(db
        .query_row(&sql, params![scope, epoch], decode)
        .optional()?)
}

/// The guest attempt table exists in its one canonical form. Absent, it is created only while no
/// permission exists at all (a ledger that never served a reservation); otherwise it is lost
/// history and refuses, before any lazy creation could hide that.
pub(crate) fn ensure_attempt_table(db: &Connection) -> Result<()> {
    let present: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [ATTEMPTS],
        |r| r.get(0),
    )?;
    if !present {
        let issued: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_start_permit_v1)",
            [],
            |r| r.get(0),
        )?;
        ensure!(!issued, "Linux TEST guest attempt history missing");
        db.execute_batch(GUEST_ATTEMPT_V1)?;
    }
    require_canonical(db, GUEST_ATTEMPT_V1, ATTEMPTS)
}

/// How a use observes the writer: spend and cancel hold the service's current grant, and a
/// cancel also matches the attested owner's credentials to the enrollment; issue and storage
/// replay hold none and accept only the registering writer's lineage.
#[derive(Clone, Copy)]
enum Writer<'a> {
    Spend(&'a CurrentWriter),
    Cancel(&'a CurrentWriter),
    Replay,
}

/// The one verifier. Every stored fact must still match its independent row: the run, the
/// prepared allocation, the owner binding (the installed VM's persistent
/// enrollment with its credential incarnation, or the anchor), and the registering writer's
/// journal, host boot and binding with a nondecreasing epoch, as the writer row records them.
/// During prior-boot startup recovery that row still names the previous host boot, so storage
/// replay ([`cancelled`]) also requires the caller's current host boot. Returns the run's
/// release owner.
fn verify(db: &Connection, p: &Permit, writer: Writer<'_>) -> Result<Option<i64>> {
    ensure_attempt_table(db)?;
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
    let allocated: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1 a
           WHERE a.operation=?1 AND a.scope_id=?2 AND a.vm=?3 AND a.generation=?4
             AND a.principal=?5 AND a.state='prepared' AND a.held_generation IS a.generation)",
        params![p.preparation, p.scope, p.vm, p.generation, p.principal],
        |row| row.get(0),
    )?;
    ensure!(allocated, "Linux TEST start permit allocation mismatch");
    let owner = match writer {
        Writer::Cancel(c) => Some((c.owner_uid, c.owner_gid)),
        Writer::Spend(_) | Writer::Replay => None,
    };
    let bound: bool = if let Some(enrollment) = p.enrollment {
        ensure!(p.claim == p.scope, "Linux TEST start permit claim mismatch");
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM installed_linux_vms i
               JOIN installed_linux_enrollments e ON e.id=i.enrollment_id
               JOIN linux_test_allocation_v1 a ON a.operation=i.create_operation
                AND a.activity_id=i.create_activity_id AND a.generation=i.generation
               WHERE i.vm_id=?1 AND i.generation=?2 AND i.owner_id=?3 AND e.owner_id=?3
                 AND i.enrollment_id=?4 AND i.principal=?5 AND e.principal=?5
                 AND i.claim_scope=?6 AND i.create_operation=?7
                 AND i.credential_incarnation=?8 AND e.credential_incarnation=?8
                 AND i.template_id=e.template_id AND i.golden_generation=e.golden_generation
                 AND (?9 IS NULL OR (e.uid=?9 AND e.gid=?10)))",
            params![
                p.vm,
                p.generation,
                p.owner,
                enrollment,
                p.principal,
                p.scope,
                p.preparation,
                p.incarnation,
                owner.map(|o| o.0),
                owner.map(|o| o.1)
            ],
            |row| row.get(0),
        )?
    } else {
        ensure!(
            p.claim == p.preparation,
            "Linux TEST start permit claim mismatch"
        );
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_scope_v1 WHERE id=?1 AND anchor=?2)
                AND NOT EXISTS(SELECT 1 FROM installed_linux_vms WHERE vm_id=?3)",
            params![p.scope, p.owner, p.vm],
            |row| row.get(0),
        )?
    };
    ensure!(bound, "Linux TEST start permit owner mismatch");
    let (journal, host_boot, binding, epoch): ([u8; 32], Id, [u8; 32], i64) = db.query_row(
        "SELECT journal,boot_id,binding,epoch FROM linux_test_writer_v1 WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let current = match writer {
        Writer::Spend(c) | Writer::Cancel(c) => (binding, epoch) == (c.binding, c.epoch),
        Writer::Replay => true,
    };
    ensure!(
        (journal, host_boot, binding) == (p.journal, p.host_boot, p.binding)
            && epoch >= p.writer_epoch
            && current,
        "Linux TEST start permit writer lineage mismatch"
    );
    Ok(release_owner)
}

/// No guest attempt names this boot or its Start operation, in any installation.
fn require_no_attempt(db: &Connection, boot: BootEpoch) -> Result<()> {
    let attempts: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_guest_attempt_v1
           WHERE boot_id=?1 OR operation_id=?2)",
        params![boot.request.boot, boot.request.operation],
        |r| r.get(0),
    )?;
    ensure!(!attempts, "Linux TEST start permit has an attempt");
    Ok(())
}

/// Issues the `Pending` permission for the boot epoch the same transaction just registered,
/// under the writer that registers it. An outstanding `Pending` permission refuses: it is
/// never deleted to make room. History keeps one terminal predecessor, because a refused
/// restart rolls back to exactly that run.
pub(crate) fn issue(db: &Connection, preparation: Id, scope: Id, boot: BootEpoch) -> Result<()> {
    ensure_attempt_table(db)?;
    let open: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_start_permit_v1
           WHERE scope_id=?1 AND (state=?2 OR epoch>=?3))",
        params![scope, PENDING, boot.epoch],
        |r| r.get(0),
    )?;
    ensure!(!open, "Linux TEST start permit already outstanding");
    db.execute(
        "DELETE FROM linux_test_start_permit_v1 WHERE scope_id=?1 AND epoch<?2-1",
        params![scope, boot.epoch],
    )?;
    let r = boot.request;
    let issued = db.execute(
        "INSERT INTO linux_test_start_permit_v1
            (schema_version,scope_id,epoch,preparation,principal,vm,generation,owner,claim,
             enrollment,incarnation,operation,activity,boot,worker,transport,writer_journal,
             host_boot,writer_binding,writer_epoch,state,installation)
         SELECT 1,a.scope_id,r.epoch,a.operation,a.principal,a.vm,a.generation,
             CASE WHEN i.vm_id IS NULL THEN s.anchor ELSE i.owner_id END,
             CASE WHEN i.vm_id IS NULL THEN a.operation ELSE a.scope_id END,
             i.enrollment_id,i.credential_incarnation,r.operation,r.activity,r.boot,r.worker,
             r.transport,w.journal,w.boot_id,w.binding,w.epoch,?9,NULL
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
    let p = by_epoch(db, scope, boot.epoch)?
        .ok_or_else(|| anyhow::anyhow!("Linux TEST start permit missing"))?;
    verify(db, &p, Writer::Replay)?;
    require_no_attempt(db, boot)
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
        let any: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_start_permit_v1
               WHERE scope_id=?1 AND (epoch=?2 OR boot=?3))",
            params![scope, recorded.epoch, r.boot],
            |row| row.get(0),
        )?;
        ensure!(!any, "Linux TEST start permit rollback mismatch");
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

/// Spends the exact `Pending` permission inside the reservation transaction, after the shared
/// verifier under the current writer. Any other state, identity or binding refuses unwritten.
pub(crate) fn reserve(
    db: &Connection,
    run: &PermitRun<'_>,
    installation: Id,
    current: &CurrentWriter,
) -> Result<()> {
    ensure!(installation != [0; 16], "Linux TEST installation missing");
    let p = by_boot(db, run.boot.request.boot)?
        .ok_or_else(|| anyhow::anyhow!("Linux TEST start permit missing"))?;
    ensure!(
        (p.preparation, p.boot, p.principal.as_str()) == (run.preparation, run.boot, run.principal)
            && (p.owner, p.vm, p.generation, p.claim)
                == (run.owner, run.vm, run.generation, run.claim)
            && p.state == PENDING,
        "Linux TEST start permit unavailable"
    );
    ensure!(
        verify(db, &p, Writer::Spend(current))?.is_none(),
        "Linux TEST start permit run already released"
    );
    require_no_attempt(db, p.boot)?;
    let spent = db.execute(
        "UPDATE linux_test_start_permit_v1 SET state=?1, installation=?2
         WHERE scope_id=?3 AND epoch=?4 AND state=?5",
        params![RESERVED, installation, p.scope, p.boot.epoch, PENDING],
    )?;
    ensure!(spent == 1, "Linux TEST start permit already spent");
    Ok(())
}

/// Cancels the exact unused permission of a registered boot. Idempotent for an already
/// cancelled one; a reserved permission refuses (ordinary attempt reconciliation only), as does
/// any missing, conflicting or inconsistent binding.
pub(crate) fn cancel(
    db: &Connection,
    target: &PermitTarget,
    current: &CurrentWriter,
) -> Result<CancelledStart> {
    let p = by_boot(db, target.boot)?
        .filter(|p| {
            (p.owner, p.vm, p.generation, p.claim)
                == (target.owner, target.vm, target.generation, target.claim)
        })
        .ok_or_else(|| anyhow::anyhow!("Linux TEST start permit missing or conflicting"))?;
    let release_owner = verify(db, &p, Writer::Cancel(current))?;
    require_no_attempt(db, p.boot)?;
    match p.state {
        PENDING => {
            ensure!(
                release_owner.is_none(),
                "Linux TEST start permit run already released"
            );
            let cancelled = db.execute(
                "UPDATE linux_test_start_permit_v1 SET state=?1
                 WHERE scope_id=?2 AND epoch=?3 AND state=?4",
                params![CANCELLED, p.scope, p.boot.epoch, PENDING],
            )?;
            ensure!(cancelled == 1, "Linux TEST start permit already spent");
        }
        CANCELLED => {}
        RESERVED => bail!("Linux TEST start permit reserved: reconcile its attempt"),
        _ => bail!("Linux TEST start permit state invalid"),
    }
    Ok(CancelledStart { boot: p.boot })
}

/// What one local cancellation established for a registered boot (ADR 0096 addition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CancelOutcome {
    /// The boot's exact unused permission is cancelled, now or already: the release proof.
    Cancelled(CancelledStart),
    /// No permission names the boot (registered before V26, or its scope already settled), or
    /// a reserved one: ordinary attempt reconciliation decides. Nothing was written.
    NotCancelled,
    /// A pending or cancelled permission names the boot, but [`cancel`] refuses it durably: it
    /// names another target, fails the shared verifier, an attempt names the boot or its
    /// operation, or its run is already released. Nothing was written, and no other proof may
    /// release the boot.
    Contradicted,
}

/// Classifies, then cancels, inside the caller's immediate transaction. Transient failures are
/// errors, never a classification: a writer grant the store no longer holds (stale epoch or
/// another binding) and any store error. The transaction then rolls back and the caller treats
/// it like a lock or deadline miss. Only a durable refusal by [`cancel`] under the current
/// grant is [`CancelOutcome::Contradicted`].
pub(crate) fn cancel_unreserved(
    db: &Connection,
    target: &PermitTarget,
    current: &CurrentWriter,
) -> Result<CancelOutcome> {
    let held: ([u8; 32], i64) = db.query_row(
        "SELECT binding,epoch FROM linux_test_writer_v1 WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure!(
        held == (current.binding, current.epoch),
        "Linux TEST start permit writer grant is stale"
    );
    let state: Option<i64> = db
        .query_row(
            "SELECT state FROM linux_test_start_permit_v1 WHERE boot=?1",
            [target.boot],
            |r| r.get(0),
        )
        .optional()?;
    match state {
        None | Some(RESERVED) => Ok(CancelOutcome::NotCancelled),
        Some(_) => match cancel(db, target, current) {
            Ok(cancelled) => Ok(CancelOutcome::Cancelled(cancelled)),
            Err(e) if e.downcast_ref::<rusqlite::Error>().is_some() => Err(e),
            Err(_) => Ok(CancelOutcome::Contradicted),
        },
    }
}

/// Fixtures whose fake guest never runs the real ledger settle the boot's `Pending` permission
/// as it would: a launched boot reserves it, an unlaunched one cancels it.
#[cfg(test)]
pub(crate) fn settle_for_fixture(db: &Connection, boot: Id, launched: bool) -> Result<()> {
    let (state, installation) = if launched {
        (RESERVED, Some([0x7e_u8; 16]))
    } else {
        (CANCELLED, None)
    };
    db.execute(
        "UPDATE linux_test_start_permit_v1 SET state=?1, installation=?2
         WHERE boot=?3 AND state=?4",
        params![state, installation, boot, PENDING],
    )?;
    Ok(())
}

/// A refused Start's registered boot is still unspent (ADR 0096 addition): the permission for
/// exactly this run is `Pending`, or `Cancelled` by a local cancellation whose answer came too
/// late, it passes the shared verifier with its run unreleased, and no attempt names the boot or
/// its operation. Every other state refuses, including a missing, reserved, mismatched or
/// contradicted permission. Writes nothing.
pub(crate) fn require_unspent(
    db: &Connection,
    scope: Id,
    preparation: Id,
    boot: BootEpoch,
) -> Result<()> {
    let p = by_epoch(db, scope, boot.epoch)?
        .ok_or_else(|| anyhow::anyhow!("Linux TEST start permit missing"))?;
    ensure!(
        (p.preparation, p.boot) == (preparation, boot) && matches!(p.state, PENDING | CANCELLED),
        "Linux TEST start permit spent or conflicting"
    );
    ensure!(
        verify(db, &p, Writer::Replay)?.is_none(),
        "Linux TEST start permit run already released"
    );
    require_no_attempt(db, boot)
}

/// Whether the recorded run of `scope` is released by its cancelled, unused permission, read
/// on `host_boot`, the caller's current host boot. `false`: no permission, or a pending or
/// reserved one (the ordinary closed-attempt proof still applies). Every other case is an error
/// and never falls through to the closed-attempt proof: a permission for that epoch with another
/// identity, a cancelled one registered on another host boot, one that fails verification, or
/// one an attempt contradicts. The writer row alone cannot show a reboot here: prior-boot
/// startup recovery reads it before advancing it.
pub(crate) fn cancelled(
    db: &Connection,
    scope: Id,
    preparation: Id,
    boot: BootEpoch,
    host_boot: Id,
) -> Result<bool> {
    let Some(p) = by_epoch(db, scope, boot.epoch)? else {
        return Ok(false);
    };
    ensure!(
        (p.preparation, p.boot) == (preparation, boot),
        "Linux TEST start permit conflicts with its run"
    );
    if p.state != CANCELLED {
        return Ok(false);
    }
    ensure!(
        p.host_boot == host_boot,
        "Linux TEST start permit cancelled on another host boot"
    );
    verify(db, &p, Writer::Replay)?;
    require_no_attempt(db, boot)?;
    Ok(true)
}
