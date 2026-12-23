//! Private versioned service-side guest operation ledger.
#![forbid(unsafe_code)]

use rusqlite::{Connection, OptionalExtension, Row, params};
use std::time::Instant;

use super::super::{AdmissionError, Disposition, Id, Refusal, Result};
use super::{ALL_KNOWN_FLAGS, nonzero};
pub(in crate::vm) use super::{
    ActiveCapacityCharge, AttemptPhase, AttemptRecord, AttemptTransition, FLAG_BIRTH_RECORDED,
    FLAG_BIRTH_UNCERTAIN, FLAG_EXEC_INTENT, FLAG_GO_CONFIRMED, FLAG_PAUSED_OBSERVED,
    FLAG_RESUME_INTENT, FLAG_RUNNING_CONFIRMED, FLAG_SPAWN_INTENT, FLAG_STOP_INTENT,
    LedgerAuthority, ReleaseRouteKind, ReplayQuery, ReserveAttempt, TransitionScope,
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    store::vm::{
        VmStore,
        linux_test::start_permit::{self, CancelledStart, CurrentWriter, PermitRun, PermitTarget},
    },
    vm::linux_test_admission::owner_custody::ScopeIdentity,
};

const MAX_EVIDENCE: usize = 512;
const MAX_RECORD_BYTES: usize = 4096;

const CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS linux_test_guest_attempt_v1 (
    schema_version INTEGER NOT NULL CHECK (schema_version=1),
    installation BLOB NOT NULL CHECK (length(installation)=16 AND installation<>zeroblob(16)),
    principal TEXT NOT NULL CHECK (length(principal) BETWEEN 1 AND 256),
    vm_id BLOB NOT NULL CHECK (length(vm_id)=16 AND vm_id<>zeroblob(16)),
    generation BLOB NOT NULL CHECK (length(generation)=16 AND generation<>zeroblob(16)),
    boot_id BLOB NOT NULL CHECK (length(boot_id)=16 AND boot_id<>zeroblob(16)),
    operation_id BLOB NOT NULL CHECK (length(operation_id)=16 AND operation_id<>zeroblob(16)),
    boot_nonce BLOB NOT NULL CHECK (length(boot_nonce)=16 AND boot_nonce<>zeroblob(16)),
    revision INTEGER NOT NULL CHECK (revision>=1),
    phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 15),
    active_slot INTEGER CHECK (active_slot IS NULL OR active_slot=1),
    disposition INTEGER NOT NULL CHECK (disposition BETWEEN 0 AND 3),
    sticky_charge INTEGER NOT NULL DEFAULT 0 CHECK (sticky_charge IN (0,1)),
    foreign_present INTEGER NOT NULL DEFAULT 0 CHECK (foreign_present IN (0,1)),
    record BLOB NOT NULL CHECK (length(record) BETWEEN 2 AND 4096),
    UNIQUE (installation,operation_id), UNIQUE (installation,vm_id,generation,boot_id),
    UNIQUE (installation,boot_nonce), UNIQUE (installation,active_slot),
    CHECK (foreign_present=0 OR phase<>13),
    CHECK ((phase IN (13,14) AND active_slot IS NULL AND sticky_charge=0)
        OR (phase NOT IN (13,14) AND active_slot=1))
) STRICT;";

const SELECT_SQL: &str = "SELECT installation,principal,vm_id,generation,boot_id,operation_id,boot_nonce,revision,phase,active_slot,disposition,sticky_charge,foreign_present,record FROM linux_test_guest_attempt_v1";

const ORIGIN_SQL: &str = "SELECT count(*) FROM linux_test_run_v1 r
JOIN linux_test_allocation_v1 a ON a.scope_id=r.scope_id
JOIN linux_test_scope_v1 s ON s.id=a.scope_id
JOIN linux_test_clone_origin c ON c.scope_id=a.scope_id AND c.generation=a.held_generation
 AND c.operation=a.operation AND c.principal=a.principal
JOIN vm_instances v ON v.id=a.vm AND v.principal=a.principal
JOIN vm_generations g ON g.id=a.held_generation AND g.vm_id=v.id AND g.static_id IS NULL AND g.active=1
JOIN vm_operations o ON o.operation_id=r.operation AND o.activity_id=r.activity AND o.vm=v.id AND o.principal=a.principal
JOIN activity act ON act.id=o.activity_id AND act.vm=v.id AND act.principal=a.principal
WHERE a.operation=?1 AND a.vm=?2 AND a.generation=?3 AND a.principal=?4
  AND ((a.operation=?12 AND s.anchor=?5
        AND NOT EXISTS(SELECT 1 FROM installed_linux_vms WHERE vm_id=a.vm))
    OR (s.id=?12 AND EXISTS(SELECT 1 FROM installed_linux_vms i
          JOIN installed_linux_operations io ON io.operation_id=r.operation
           AND io.vm_id=i.vm_id AND io.owner_id=i.owner_id AND io.enrollment_id=i.enrollment_id
           AND io.principal=i.principal AND io.live_key=r.operation
          WHERE i.vm_id=a.vm AND i.generation=a.generation AND i.owner_id=?5 AND i.principal=a.principal
           AND i.claim_scope=a.scope_id AND i.create_operation=a.operation AND i.create_activity_id=a.activity_id
           AND i.template_id=c.template AND i.golden_generation=c.golden)))
  AND a.state='prepared' AND a.recovering=0
  AND o.action=3 AND o.status=0 AND o.binding_kind='vm' AND o.subject_id=v.id
  AND act.action=3 AND act.status=0
  AND r.epoch=?6 AND r.operation=?7 AND r.activity=?8 AND r.boot=?9
  AND r.worker=?10 AND r.transport=?11 AND r.release_owner IS NULL";

/// A service request's original deadline follows the write through storage admission,
/// the transaction lock, row validation, SQL execution and the final commit guard.
#[derive(Clone, Copy)]
struct WriteDeadline(Option<Instant>);

impl WriteDeadline {
    fn check(self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.0.is_none_or(|end| Instant::now() < end),
            "guest journal cutoff"
        );
        Ok(())
    }
}

pub(in crate::vm) struct GuestLedger<'a> {
    store: &'a VmStore,
    deadline: WriteDeadline,
}

impl<'a> GuestLedger<'a> {
    pub(in crate::vm) fn open_private(store: &'a VmStore) -> Result<Self> {
        Self::open_until(store, None)
    }

    pub(super) fn open_until(store: &'a VmStore, cutoff: Option<Instant>) -> Result<Self> {
        let deadline = WriteDeadline(cutoff);
        deadline.check().map_err(|_| Refusal::Ledger)?;
        store
            .transact_guarded(
                |db| {
                    deadline.check()?;
                    db.execute_batch(CREATE_SQL)?;
                    let q =
                        "SELECT count(*) FROM linux_test_guest_attempt_v1 WHERE schema_version<>1";
                    let bad: i64 = db.query_row(q, [], |r| r.get(0))?;
                    anyhow::ensure!(bad == 0, "unsupported guest ledger schema");
                    Ok(())
                },
                |_| deadline.check(),
            )
            .map_err(|_| Refusal::Ledger)?;
        Ok(Self { store, deadline })
    }

    pub(in crate::vm) fn authenticate_replay(
        &self,
        q: &ReplayQuery,
        auth: &LedgerAuthority,
    ) -> Result<Option<Disposition>> {
        self.read_attempt(q, auth)?
            .map(|r| r.disposition())
            .transpose()
    }

    pub(in crate::vm) fn read_attempt(
        &self,
        q: &ReplayQuery,
        auth: &LedgerAuthority,
    ) -> Result<Option<AttemptRecord>> {
        Self::read_records(self.store, auth, Some(q))
    }

    /// Evidence calls after journal initialization do not need a schema write.
    /// Even calls without a query verify the current writer binding and epoch.
    pub(in crate::vm) fn read_records(
        store: &VmStore,
        auth: &LedgerAuthority,
        query: Option<&ReplayQuery>,
    ) -> Result<Option<AttemptRecord>> {
        if let Some(q) = query {
            q.validate()?;
        }
        store
            .read_only(|db| {
                if let Err(e) = verify_current_authority(db, auth) {
                    return Ok(Err(e));
                }
                let Some(q) = query else {
                    return Ok(Ok(None));
                };
                if q.owner != auth.scope.identity().owner {
                    return Ok(Err(Refusal::Binding));
                }
                Ok(lookup_exact(db, q))
            })
            .map_err(|_| Refusal::Ledger)?
    }

    pub(in crate::vm) fn active_charge(
        &self,
        inst: Id,
        auth: &LedgerAuthority,
    ) -> Result<Option<ActiveCapacityCharge>> {
        nonzero(&[inst])?;
        let sql = format!("{SELECT_SQL} WHERE installation=?1 AND active_slot=1");
        self.store
            .read_only(|db| {
                if let Err(e) = verify_current_authority(db, auth) {
                    return Ok(Err(e));
                }
                let row = db.query_row(&sql, [inst], decode_row).optional()?;
                Ok(row.transpose().map(|o| {
                    o.map(|r| ActiveCapacityCharge {
                        charge: r.charge,
                        phase: r.phase,
                        sticky_charge: r.sticky_charge,
                    })
                }))
            })
            .map_err(|_| Refusal::Ledger)?
    }

    pub(in crate::vm) fn reserve(
        &self,
        req: &ReserveAttempt,
        auth: &LedgerAuthority,
    ) -> std::result::Result<AttemptRecord, AdmissionError> {
        req.validate(auth).map_err(AdmissionError::Refused)?;
        let _admission = self
            .store
            .storage_admission()
            .map_err(|_| AdmissionError::Refused(Refusal::CleanupUnconfirmed))?;
        self.deadline
            .check()
            .map_err(|_| AdmissionError::Refused(Refusal::Ledger))?;
        self.store
            .transact_guarded(
                |db| run_reserve(db, req, auth, self.deadline),
                |_| self.deadline.check(),
            )
            .map_err(|_| AdmissionError::Refused(Refusal::Ledger))?
    }

    /// Recovery's only proof that a registered boot never launched: its exact unused
    /// reservation permission, cancelled in one immediate transaction under the current writer.
    /// The reservation transaction spends the same permission, so exactly one of them wins; a
    /// reserved, missing, conflicting or legacy permission refuses and nothing commits.
    pub(in crate::vm) fn cancel_before_reserve(
        &self,
        boot: &BootIdentity,
        auth: &LedgerAuthority,
    ) -> Result<CancelledStart> {
        self.deadline.check().map_err(|_| Refusal::Ledger)?;
        let target = PermitTarget {
            owner: boot.vm.owner,
            vm: boot.vm.vm_id,
            generation: boot.vm.generation,
            claim: boot.vm.claim,
            boot: boot.boot_id,
        };
        let owner = auth.scope.identity().owner;
        let current = CurrentWriter {
            owner_uid: owner.uid,
            owner_gid: owner.primary_gid,
            binding: auth.storage_writer.binding,
            epoch: auth.storage_writer.epoch,
        };
        self.store
            .transact_guarded(
                |db| {
                    self.deadline.check()?;
                    anyhow::ensure!(
                        verify_current_authority(db, auth).is_ok(),
                        "guest journal writer authority"
                    );
                    let cancelled = start_permit::cancel(db, &target, &current)?;
                    self.deadline.check()?;
                    Ok(cancelled)
                },
                |_| self.deadline.check(),
            )
            .map_err(|_| Refusal::CleanupUnconfirmed)
    }

    pub(in crate::vm) fn transition(
        &self,
        inst: Id,
        op: Id,
        rev: i64,
        auth: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        self.apply(inst, op, rev, auth, tr, false)
    }

    pub(in crate::vm) fn reconcile(
        &self,
        inst: Id,
        op: Id,
        rev: i64,
        auth: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        let ok = matches!(&tr, AttemptTransition::MarkClosed(r, _) if *r != ReleaseRouteKind::Graceful)
            || matches!(tr, AttemptTransition::SettleRuntime(Disposition::Dirty));
        if !ok {
            return Err(Refusal::CleanupUnconfirmed);
        }
        self.apply(inst, op, rev, auth, tr, true)
    }

    fn apply(
        &self,
        inst: Id,
        op: Id,
        rev: i64,
        auth: &LedgerAuthority,
        tr: AttemptTransition,
        reconciling: bool,
    ) -> Result<AttemptRecord> {
        if nonzero(&[inst, op]).is_err() || rev < 1 {
            return Err(Refusal::Binding);
        }
        self.store
            .transact_guarded(
                |db| run_apply(db, (inst, op, rev), auth, tr, reconciling, self.deadline),
                |_| self.deadline.check(),
            )
            .map_err(|_| Refusal::Ledger)?
    }
}

fn verify_current_authority(db: &Connection, auth: &LedgerAuthority) -> Result<()> {
    let s = auth.scope.identity();
    let w = auth.storage_writer;
    if w.epoch <= 0
        || w.binding == [0; 32]
        || s.policy_generation == 0
        || s.workload_policy == [0; 32]
    {
        return Err(Refusal::Binding);
    }
    nonzero(&[
        s.enrollment,
        s.issuer_epoch,
        s.writer_epoch,
        s.boot,
        s.actor.id,
    ])?;
    let sql =
        "SELECT count(*) FROM linux_test_writer_v1 WHERE singleton=1 AND binding=?1 AND epoch=?2";
    let active: i64 = db
        .query_row(sql, params![w.binding, w.epoch], |r| r.get(0))
        .map_err(|_| Refusal::Ledger)?;
    (active == 1).then_some(()).ok_or(Refusal::Binding)
}

fn verify_foreign_origin(db: &Connection, req: &ReserveAttempt) -> Result<()> {
    let (q, r) = (&req.query, req.run_epoch.request);
    let p = params![
        req.prep_operation,
        q.boot.vm.vm_id,
        q.boot.vm.generation,
        q.principal,
        q.boot.vm.owner,
        req.run_epoch.epoch,
        r.operation,
        r.activity,
        r.boot,
        r.worker,
        r.transport,
        q.boot.vm.claim,
    ];
    let n: i64 = db
        .query_row(ORIGIN_SQL, p, |row| row.get(0))
        .map_err(|_| Refusal::Ledger)?;
    (n == 1).then_some(()).ok_or(Refusal::Binding)
}

fn run_reserve(
    db: &Connection,
    req: &ReserveAttempt,
    auth: &LedgerAuthority,
    deadline: WriteDeadline,
) -> anyhow::Result<std::result::Result<AttemptRecord, AdmissionError>> {
    deadline.check()?;
    if let Err(e) = verify_current_authority(db, auth) {
        return Ok(Err(AdmissionError::Refused(e)));
    }
    match lookup_exact(db, &req.query) {
        Ok(Some(ex)) => {
            let res = ex.disposition().map_or_else(
                |e| Err(AdmissionError::Refused(e)),
                |d| Err(AdmissionError::Replay(d)),
            );
            return Ok(res);
        }
        Err(e) => return Ok(Err(AdmissionError::Refused(e))),
        Ok(None) => {}
    }
    if let Err(e) = verify_foreign_origin(db, req) {
        return Ok(Err(AdmissionError::Refused(e)));
    }
    let busy_sql =
        "SELECT count(*) FROM linux_test_guest_attempt_v1 WHERE installation=?1 AND active_slot=1";
    if db.query_row(busy_sql, [req.query.installation], |r| r.get::<_, i64>(0))? > 0 {
        return Ok(Err(AdmissionError::Refused(Refusal::Ledger)));
    }
    let rec = match AttemptRecord::new_reserved(req, auth) {
        Ok(r) => r,
        Err(e) => return Ok(Err(AdmissionError::Refused(e))),
    };
    // Spend the boot's single-use permission in this transaction; the insert below commits or
    // rolls back with it. No pending permission (cancelled, spent, legacy) refuses unwritten.
    let run = PermitRun {
        preparation: req.prep_operation,
        boot: req.run_epoch,
        principal: &req.query.principal,
        owner: req.query.boot.vm.owner,
        vm: req.query.boot.vm.vm_id,
        generation: req.query.boot.vm.generation,
        claim: req.query.boot.vm.claim,
    };
    if !start_permit::reserve(db, &run, rec.installation)? {
        return Ok(Err(AdmissionError::Refused(Refusal::Binding)));
    }
    let raw = encode_json(&rec)?;
    let ins = "INSERT INTO linux_test_guest_attempt_v1 (schema_version,installation,principal,vm_id,generation,boot_id,operation_id,boot_nonce,revision,phase,active_slot,disposition,sticky_charge,foreign_present,record) VALUES (1,?1,?2,?3,?4,?5,?6,?7,1,0,1,0,0,0,?8)";
    let p = params![
        rec.installation,
        rec.principal,
        rec.boot.vm.vm_id,
        rec.boot.vm.generation,
        rec.boot.boot_id,
        rec.operation_id(),
        rec.subject_meta.4,
        raw
    ];
    deadline.check()?;
    db.execute(ins, p)?;
    Ok(load_op(db, rec.installation, rec.operation_id())?
        .ok_or(AdmissionError::Refused(Refusal::Ledger)))
}

fn run_apply(
    db: &Connection,
    (inst, op, rev): (Id, Id, i64),
    auth: &LedgerAuthority,
    tr: AttemptTransition,
    reconciling: bool,
    deadline: WriteDeadline,
) -> anyhow::Result<Result<AttemptRecord>> {
    deadline.check()?;
    if let Err(e) = verify_current_authority(db, auth) {
        return Ok(Err(e));
    }
    let Some(mut rec) = load_op(db, inst, op)? else {
        return Ok(Err(Refusal::Ledger));
    };
    if rec.revision != rev {
        return Ok(Err(Refusal::Ledger));
    }
    let sid = auth.scope.identity();
    let cur = TransitionScope::from_scope(&sid);
    let we = auth.storage_writer.epoch;
    let auth_ok = if reconciling {
        sid.enrollment == rec.scope.enrollment
            && (sid.owner.uid, sid.owner.primary_gid) == (rec.owner.0, rec.owner.1)
            && we >= rec.storage_writer_epoch
    } else {
        // Ordinary transitions belong to the original actor on the original boot.
        rec.scope == cur
            && rec.storage_writer_epoch == we
            && (sid.boot, sid.actor.id) == (rec.host_actor_leaf.0, rec.host_actor_leaf.1)
    };
    if !auth_ok {
        return Ok(Err(Refusal::Binding));
    }
    let slot = match advance(&mut rec, tr, reconciling, &sid, we) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    if reconciling {
        (rec.scope, rec.storage_writer_epoch) = (cur, we);
    }
    let Some(next_rev) = rev.checked_add(1) else {
        return Ok(Err(Refusal::Ledger));
    };
    rec.revision = next_rev;
    let raw = encode_json(&rec)?;
    let upd = "UPDATE linux_test_guest_attempt_v1 SET revision=?4,phase=?5,active_slot=?6,disposition=?7,sticky_charge=?8,foreign_present=?9,record=?10 WHERE installation=?1 AND operation_id=?2 AND revision=?3";
    let p = params![
        rec.installation,
        rec.operation_id(),
        rev,
        next_rev,
        i64::from(rec.phase as u8),
        slot,
        i64::from(rec.disposition_code),
        i64::from(rec.sticky_charge),
        i64::from(rec.foreign_member_evidence.is_some()),
        raw,
    ];
    deadline.check()?;
    if db.execute(upd, p)? != 1 {
        return Ok(Err(Refusal::Ledger));
    }
    Ok(load_op(db, inst, op)?.ok_or(Refusal::Ledger))
}

fn linear_step(tr: &AttemptTransition) -> Option<(AttemptPhase, AttemptPhase, u32)> {
    use AttemptPhase as P;
    match tr {
        AttemptTransition::LeafConfigured => Some((P::Reserved, P::LeafConfigured, 0)),
        AttemptTransition::SpawnIntent => {
            Some((P::LeafConfigured, P::SpawnIntent, FLAG_SPAWN_INTENT))
        }
        AttemptTransition::Ready => Some((P::BirthRecorded, P::Ready, 0)),
        AttemptTransition::ExecIntent => Some((P::Ready, P::ExecIntent, FLAG_EXEC_INTENT)),
        AttemptTransition::GoConfirmed => Some((P::ExecIntent, P::GoConfirmed, FLAG_GO_CONFIRMED)),
        AttemptTransition::PausedObserved => {
            Some((P::GoConfirmed, P::PausedObserved, FLAG_PAUSED_OBSERVED))
        }
        AttemptTransition::ResumeIntent => {
            Some((P::PausedObserved, P::ResumeIntent, FLAG_RESUME_INTENT))
        }
        AttemptTransition::RunningConfirmed => {
            Some((P::ResumeIntent, P::RunningConfirmed, FLAG_RUNNING_CONFIRMED))
        }
        _ => None,
    }
}

fn advance(
    rec: &mut AttemptRecord,
    tr: AttemptTransition,
    reconciling: bool,
    sid: &ScopeIdentity,
    writer_epoch: i64,
) -> Result<Option<i64>> {
    if matches!(
        rec.phase,
        AttemptPhase::SettledReleased | AttemptPhase::SettledDirty
    ) {
        return Err(Refusal::Spent);
    }
    if let Some((need, to, flag)) = linear_step(&tr) {
        if rec.phase != need {
            return Err(Refusal::Ledger);
        }
        if flag != 0 && rec.has_flag(flag) {
            return Err(Refusal::Spent);
        }
        (rec.flags, rec.phase) = (rec.flags | flag, to);
        return Ok(Some(1));
    }
    let sf = rec.sticky_charge
        || rec.foreign_member_evidence.is_some()
        || rec.has_flag(FLAG_BIRTH_UNCERTAIN)
        || matches!(
            rec.stop_route.or(rec.release_route),
            Some(ReleaseRouteKind::Force | ReleaseRouteKind::Recover)
        );
    match tr {
        AttemptTransition::BirthRecorded(c) => {
            if c == [0; 16] {
                return Err(Refusal::Child);
            }
            if rec.phase != AttemptPhase::SpawnIntent {
                return Err(Refusal::Ledger);
            }
            rec.flags |= FLAG_BIRTH_RECORDED;
            (rec.child_birth, rec.phase) = (Some(c), AttemptPhase::BirthRecorded);
        }
        AttemptTransition::BirthUncertain(c) => {
            if c.is_some_and(|id| id == [0; 16]) {
                return Err(Refusal::Child);
            }
            if rec.phase != AttemptPhase::SpawnIntent {
                return Err(Refusal::Ledger);
            }
            rec.flags |= FLAG_BIRTH_UNCERTAIN;
            (
                rec.child_birth,
                rec.sticky_charge,
                rec.disposition_code,
                rec.phase,
            ) = (c, true, 3, AttemptPhase::BirthUncertain);
        }
        AttemptTransition::StopIntent(route) => {
            if matches!(rec.phase, AttemptPhase::Closed | AttemptPhase::Quarantined)
                || (route == ReleaseRouteKind::Graceful && sf)
            {
                return Err(Refusal::CleanupUnconfirmed);
            }
            rec.flags |= FLAG_STOP_INTENT;
            (rec.stop_route, rec.release_route, rec.phase) =
                (Some(route), Some(route), AttemptPhase::StopIntent);
        }
        AttemptTransition::RecordForeignMember(ev) => {
            if ev.is_empty() || ev.len() > MAX_EVIDENCE {
                return Err(Refusal::Ledger);
            }
            if rec.foreign_member_evidence.is_none() {
                rec.foreign_member_evidence = Some(ev);
            }
            (rec.sticky_charge, rec.disposition_code, rec.phase) =
                (true, 3, AttemptPhase::Quarantined);
        }
        AttemptTransition::Quarantine(ev) => {
            if ev.is_empty() || ev.len() > MAX_EVIDENCE {
                return Err(Refusal::Ledger);
            }
            rec.terminal_evidence = Some(ev);
            (rec.sticky_charge, rec.disposition_code, rec.phase) =
                (true, 3, AttemptPhase::Quarantined);
        }
        AttemptTransition::MarkClosed(route, ev) => {
            ev.validate_for(rec, route, reconciling, sid, writer_epoch, sf)?;
            let (c, r) = ev.parts();
            (rec.release_route, rec.closure, rec.residue) = (Some(route), Some(c), Some(r));
            (rec.sticky_charge, rec.phase) = (false, AttemptPhase::Closed);
        }
        AttemptTransition::SettleRuntime(d) => return settle_runtime(rec, d),
        _ => return Err(Refusal::Ledger),
    }
    Ok(Some(1))
}

fn settle_runtime(rec: &mut AttemptRecord, d: Disposition) -> Result<Option<i64>> {
    let ready = rec.phase == AttemptPhase::Closed
        && !rec.sticky_charge
        && rec.closure.is_some()
        && rec.reap_consistent();
    if !ready {
        return Err(Refusal::CleanupUnconfirmed);
    }
    let clean = rec.release_route == Some(ReleaseRouteKind::Graceful)
        && rec.stop_route == Some(ReleaseRouteKind::Graceful)
        && rec.foreign_member_evidence.is_none()
        && !rec.has_flag(FLAG_BIRTH_UNCERTAIN);
    (rec.phase, rec.disposition_code) = match d {
        Disposition::Released if clean => (AttemptPhase::SettledReleased, 1),
        Disposition::Dirty => (AttemptPhase::SettledDirty, 2),
        _ => return Err(Refusal::CleanupUnconfirmed),
    };
    Ok(None)
}

fn lookup_exact(db: &Connection, q: &ReplayQuery) -> Result<Option<AttemptRecord>> {
    let sql = format!(
        "{SELECT_SQL} WHERE installation=?1 AND (operation_id=?2 OR (vm_id=?3 AND generation=?4 AND boot_id=?5) OR boot_nonce=?6)"
    );
    let mut stmt = db.prepare(&sql).map_err(|_| Refusal::Ledger)?;
    let p = params![
        q.installation,
        q.subject.operation,
        q.boot.vm.vm_id,
        q.boot.vm.generation,
        q.boot.boot_id,
        q.subject.boot_nonce
    ];
    let rows = stmt.query_map(p, decode_row).map_err(|_| Refusal::Ledger)?;
    let mut found = None;
    for row in rows {
        let rec = row.map_err(|_| Refusal::Ledger)??;
        if found.is_some() {
            return Err(Refusal::Binding);
        }
        found = Some(rec);
    }
    found.map_or(Ok(None), |r| {
        r.matches_query(q)
            .then_some(Some(r))
            .ok_or(Refusal::Binding)
    })
}

/// Read the closed attempt for an exact recorded run, using the same decoder
/// as the guest ledger. Ambiguous rows and all open phases refuse.
pub(in crate::vm) fn closed_run(
    db: &Connection,
    preparation: Id,
    boot: crate::store::vm::linux_test::BootEpoch,
) -> anyhow::Result<()> {
    use anyhow::ensure;
    let request = boot.request;
    let sql = format!("{SELECT_SQL} WHERE operation_id=?1 AND boot_id=?2 LIMIT 2");
    let mut statement = db.prepare(&sql)?;
    let mut rows = statement.query(params![request.operation, request.boot])?;
    let reason = anyhow::anyhow!("Linux TEST worker closure unconfirmed");
    let row = rows.next()?.ok_or(reason)?;
    let record =
        decode_row(row)?.map_err(|_| anyhow::anyhow!("invalid Linux TEST attempt record"))?;
    ensure!(
        rows.next()?.is_none()
            && matches!(
                record.phase,
                AttemptPhase::Closed | AttemptPhase::SettledReleased | AttemptPhase::SettledDirty
            )
            && record.closure.is_some()
            && record.reap_consistent()
            && record.run_meta
                == (
                    preparation,
                    boot.epoch,
                    request.activity,
                    request.worker,
                    request.transport
                ),
        "Linux TEST worker closure unconfirmed"
    );
    Ok(())
}

fn load_op(db: &Connection, inst: Id, op: Id) -> rusqlite::Result<Option<AttemptRecord>> {
    let sql = format!("{SELECT_SQL} WHERE installation=?1 AND operation_id=?2");
    db.query_row(&sql, params![inst, op], decode_row)
        .optional()?
        .transpose()
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

fn decode_row(r: &Row<'_>) -> rusqlite::Result<Result<AttemptRecord>> {
    let c: (Id, String, Id, Id, Id, Id, Id) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    );
    let m: (i64, i64, Option<i64>, i64, i64, i64) = (
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
    );
    let raw: Vec<u8> = r.get(13)?;
    Ok((|| {
        let rec: AttemptRecord = serde_json::from_slice(&raw).map_err(|_| Refusal::Ledger)?;
        let settled = matches!(
            rec.phase,
            AttemptPhase::SettledReleased | AttemptPhase::SettledDirty
        );
        let slot = (!settled).then_some(1);
        let ids_ok = (
            rec.installation,
            &rec.principal,
            rec.boot.vm.vm_id,
            rec.boot.vm.generation,
            rec.boot.boot_id,
            rec.operation_id(),
            rec.subject_meta.4,
        ) == (c.0, &c.1, c.2, c.3, c.4, c.5, c.6);
        let meta_ok = rec.revision == m.0
            && rec.revision >= 1
            && (
                i64::from(rec.phase as u8),
                slot,
                i64::from(rec.disposition_code),
                i64::from(rec.sticky_charge),
                i64::from(rec.foreign_member_evidence.is_some()),
            ) == (m.1, m.2, m.3, m.4, m.5);
        let rel_ok = rec.phase != AttemptPhase::SettledReleased
            || (rec.foreign_member_evidence.is_none()
                && !rec.sticky_charge
                && !rec.has_flag(FLAG_BIRTH_UNCERTAIN)
                && rec.reap_consistent());
        if rec.v != 1
            || !ids_ok
            || !meta_ok
            || rec.flags & !ALL_KNOWN_FLAGS != 0
            || rec.storage_writer_epoch <= 0
            || !rel_ok
        {
            return Err(Refusal::Ledger);
        }
        rec.disposition()?;
        Ok(rec)
    })())
}

fn encode_json(rec: &AttemptRecord) -> rusqlite::Result<Vec<u8>> {
    let raw = serde_json::to_vec(rec).map_err(|_| rusqlite::Error::InvalidQuery)?;
    (raw.len() <= MAX_RECORD_BYTES)
        .then_some(raw)
        .ok_or(rusqlite::Error::InvalidQuery)
}
