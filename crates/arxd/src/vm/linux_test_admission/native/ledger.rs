//! Private versioned service-side guest operation ledger.
//!
//! Creates `linux_test_guest_attempt_v1` only when explicitly constructing the
//! private backend, leaving ordinary installed service DBs untouched.
#![forbid(unsafe_code)]

use rusqlite::{Connection, OptionalExtension, Row, params};

use super::super::{AdmissionError, Disposition, Id, Refusal, Result};
use super::encode_action;
pub(in crate::vm) use super::{
    AttemptPhase, AttemptRecord, AttemptTransition, FLAG_BIRTH_UNCERTAIN, FLAG_EXEC_INTENT,
    FLAG_GO_CONFIRMED, FLAG_PAUSED_OBSERVED, FLAG_RESUME_INTENT, FLAG_RUNNING_CONFIRMED,
    FLAG_STOP_INTENT, ReapEvidenceKind, ReleaseRouteKind, ReplayQuery, ReserveAttempt,
    TransitionScope,
};
use crate::store::vm::VmStore;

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

const SELECT_SQL: &str =
    "SELECT revision,phase,disposition,sticky_charge,record FROM linux_test_guest_attempt_v1";

/// Service-side private guest-attempt ledger backed by `VmStore`.
pub(in crate::vm) struct GuestLedger<'a>(&'a VmStore);

impl<'a> GuestLedger<'a> {
    pub(in crate::vm) fn open_private(store: &'a VmStore) -> Result<Self> {
        store
            .transact(|db| {
                db.execute_batch(CREATE_SQL)?;
                let bad: i64 = db.query_row(
                    "SELECT count(*) FROM linux_test_guest_attempt_v1 WHERE schema_version<>1",
                    [],
                    |r| r.get(0),
                )?;
                anyhow::ensure!(bad == 0, "unsupported guest ledger schema");
                Ok(())
            })
            .map_err(|_| Refusal::Ledger)?;
        Ok(Self(store))
    }

    pub(in crate::vm) fn authenticate_replay(
        &self,
        q: &ReplayQuery,
    ) -> Result<Option<Disposition>> {
        self.read_attempt(q)?.map(|r| r.disposition()).transpose()
    }

    pub(in crate::vm) fn read_attempt(&self, q: &ReplayQuery) -> Result<Option<AttemptRecord>> {
        validate_query(q)?;
        self.0
            .read_only(|db| Ok(lookup_exact(db, q)))
            .map_err(|_| Refusal::Ledger)?
    }

    pub(in crate::vm) fn active_charge(&self, inst: Id) -> Result<Option<AttemptRecord>> {
        nonzero(&[inst])?;
        let sql = format!("{SELECT_SQL} WHERE installation=?1 AND active_slot=1");
        self.0
            .read_only(|db| Ok(db.query_row(&sql, [inst], decode_row).optional()?))
            .map_err(|_| Refusal::Ledger)?
            .transpose()
    }

    pub(in crate::vm) fn reserve(
        &self,
        req: &ReserveAttempt,
    ) -> std::result::Result<AttemptRecord, AdmissionError> {
        validate_reserve(req).map_err(AdmissionError::Refused)?;
        self.0
            .transact(|db| run_reserve(db, req))
            .map_err(|_| AdmissionError::Refused(Refusal::Ledger))?
    }

    pub(in crate::vm) fn transition(
        &self,
        inst: Id,
        op: Id,
        rev: i64,
        scope: TransitionScope,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        self.apply(inst, op, rev, Some(scope), tr)
    }

    pub(in crate::vm) fn reconcile(
        &self,
        inst: Id,
        op: Id,
        rev: i64,
        auth: TransitionScope,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        nonzero(&[auth.enrollment, auth.issuer_epoch, auth.writer_epoch])?;
        if auth.policy_generation == 0 {
            return Err(Refusal::Binding);
        }
        let ok = matches!(
            &tr,
            AttemptTransition::MarkClosed(r, p, _)
                if *r != ReleaseRouteKind::Graceful && *p != ReapEvidenceKind::Uncertain
        ) || matches!(tr, AttemptTransition::SettleRuntime(Disposition::Dirty));
        if !ok {
            return Err(Refusal::CleanupUnconfirmed);
        }
        self.apply(inst, op, rev, None, tr)
    }

    fn apply(
        &self,
        inst: Id,
        op: Id,
        rev: i64,
        scope: Option<TransitionScope>,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        if nonzero(&[inst, op]).is_err() || rev < 1 {
            return Err(Refusal::Binding);
        }
        self.0
            .transact(|db| run_apply(db, inst, op, rev, scope, tr))
            .map_err(|_| Refusal::Ledger)?
    }
}

fn run_reserve(
    db: &Connection,
    req: &ReserveAttempt,
) -> anyhow::Result<std::result::Result<AttemptRecord, AdmissionError>> {
    match lookup_exact(db, &req.query) {
        Ok(Some(ex)) => {
            return Ok(ex.disposition().map_or_else(
                |e| Err(AdmissionError::Refused(e)),
                |d| Err(AdmissionError::Replay(d)),
            ));
        }
        Err(e) => return Ok(Err(AdmissionError::Refused(e))),
        Ok(None) => {}
    }
    let busy: i64 = db.query_row(
        "SELECT count(*) FROM linux_test_guest_attempt_v1 WHERE installation=?1 AND active_slot=1",
        [req.query.installation],
        |r| r.get(0),
    )?;
    if busy > 0 {
        return Ok(Err(AdmissionError::Refused(Refusal::Ledger)));
    }
    let q = &req.query;
    let Ok(act) = encode_action(q.subject.action) else {
        return Ok(Err(AdmissionError::Refused(Refusal::Binding)));
    };
    let rec = AttemptRecord {
        v: 1,
        installation: q.installation,
        principal: q.principal.clone(),
        owner: (
            q.owner.uid,
            q.owner.primary_gid,
            q.owner.peer,
            q.owner.session,
        ),
        boot: q.boot,
        subject_meta: (
            q.subject.store,
            q.subject.operation,
            act,
            q.subject.phase,
            q.subject.boot_nonce,
        ),
        run_meta: (
            req.prep_operation,
            req.run_epoch.epoch,
            req.run_epoch.request.activity,
            req.run_epoch.request.worker,
            req.run_epoch.request.transport,
        ),
        scope: TransitionScope::from_scope(&req.scope),
        host_actor_leaf: (
            req.scope.boot,
            req.scope.actor.id,
            req.leaf.volume,
            req.leaf.file,
        ),
        charge: req.charge,
        endpoints: (req.endpoints.monitor, req.endpoints.guest),
        revision: 1,
        phase: AttemptPhase::Reserved,
        disposition_code: 0,
        child_birth: None,
        flags: 0,
        foreign_member_evidence: None,
        sticky_charge: false,
        release_route: None,
        reap_evidence: None,
        terminal_evidence: None,
    };
    let raw = encode_json(&rec)?;
    db.execute(
        "INSERT INTO linux_test_guest_attempt_v1 (schema_version,installation,principal,vm_id,generation,boot_id,operation_id,boot_nonce,revision,phase,active_slot,disposition,sticky_charge,foreign_present,record) VALUES (1,?1,?2,?3,?4,?5,?6,?7,1,0,1,0,0,0,?8)",
        params![rec.installation, rec.principal, rec.boot.vm.vm_id, rec.boot.vm.generation, rec.boot.boot_id, rec.operation_id(), rec.subject_meta.4, raw],
    )?;
    Ok(load_op(db, rec.installation, rec.operation_id())?
        .ok_or(AdmissionError::Refused(Refusal::Ledger)))
}

fn run_apply(
    db: &Connection,
    inst: Id,
    op: Id,
    rev: i64,
    scope: Option<TransitionScope>,
    tr: AttemptTransition,
) -> anyhow::Result<Result<AttemptRecord>> {
    let Some(mut rec) = load_op(db, inst, op)? else {
        return Ok(Err(Refusal::Ledger));
    };
    if rec.revision != rev {
        return Ok(Err(Refusal::Ledger));
    }
    if scope.is_some_and(|s| rec.scope != s) {
        return Ok(Err(Refusal::Binding));
    }
    let slot = match advance(&mut rec, tr, scope.is_none()) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    let raw = encode_json(&rec)?;
    let n = db.execute(
        "UPDATE linux_test_guest_attempt_v1 SET revision=revision+1,phase=?4,active_slot=?5,disposition=?6,sticky_charge=?7,foreign_present=?8,record=?9 WHERE installation=?1 AND operation_id=?2 AND revision=?3",
        params![
            rec.installation,
            rec.operation_id(),
            rec.revision,
            i64::from(rec.phase as u8),
            slot,
            i64::from(rec.disposition_code),
            i64::from(rec.sticky_charge),
            i64::from(rec.foreign_member_evidence.is_some()),
            raw,
        ],
    )?;
    if n != 1 {
        return Ok(Err(Refusal::Ledger));
    }
    Ok(load_op(db, inst, op)?.ok_or(Refusal::Ledger))
}

fn advance(
    rec: &mut AttemptRecord,
    tr: AttemptTransition,
    reconciling: bool,
) -> Result<Option<i64>> {
    if matches!(
        rec.phase,
        AttemptPhase::SettledReleased | AttemptPhase::SettledDirty
    ) {
        return Err(Refusal::Spent);
    }
    let linear = match tr {
        AttemptTransition::LeafConfigured => {
            Some((AttemptPhase::Reserved, AttemptPhase::LeafConfigured, 0))
        }
        AttemptTransition::SpawnIntent => {
            Some((AttemptPhase::LeafConfigured, AttemptPhase::SpawnIntent, 0))
        }
        AttemptTransition::Ready => Some((AttemptPhase::BirthRecorded, AttemptPhase::Ready, 0)),
        AttemptTransition::ExecIntent => Some((
            AttemptPhase::Ready,
            AttemptPhase::ExecIntent,
            FLAG_EXEC_INTENT,
        )),
        AttemptTransition::GoConfirmed => Some((
            AttemptPhase::ExecIntent,
            AttemptPhase::GoConfirmed,
            FLAG_GO_CONFIRMED,
        )),
        AttemptTransition::PausedObserved => Some((
            AttemptPhase::GoConfirmed,
            AttemptPhase::PausedObserved,
            FLAG_PAUSED_OBSERVED,
        )),
        AttemptTransition::ResumeIntent => Some((
            AttemptPhase::PausedObserved,
            AttemptPhase::ResumeIntent,
            FLAG_RESUME_INTENT,
        )),
        AttemptTransition::RunningConfirmed => Some((
            AttemptPhase::ResumeIntent,
            AttemptPhase::RunningConfirmed,
            FLAG_RUNNING_CONFIRMED,
        )),
        _ => None,
    };
    if let Some((need, to, flag)) = linear {
        if rec.phase != need {
            return Err(Refusal::Ledger);
        }
        if flag != 0 && rec.has_flag(flag) {
            return Err(Refusal::Spent);
        }
        (rec.flags, rec.phase) = (rec.flags | flag, to);
        return Ok(Some(1));
    }
    advance_branch(rec, tr, reconciling)
}

fn advance_branch(
    rec: &mut AttemptRecord,
    tr: AttemptTransition,
    reconciling: bool,
) -> Result<Option<i64>> {
    let sf = rec.sticky_charge
        || matches!(
            rec.release_route,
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
            (rec.release_route, rec.phase) = (Some(route), AttemptPhase::StopIntent);
        }
        AttemptTransition::RecordForeignMember(_)
        | AttemptTransition::Quarantine(_)
        | AttemptTransition::MarkClosed(..)
        | AttemptTransition::SettleRuntime(_) => return advance_terminal(rec, tr, reconciling, sf),
        _ => return Err(Refusal::Ledger),
    }
    Ok(Some(1))
}

fn advance_terminal(
    rec: &mut AttemptRecord,
    tr: AttemptTransition,
    reconciling: bool,
    sticky_foreign: bool,
) -> Result<Option<i64>> {
    match tr {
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
        AttemptTransition::MarkClosed(route, reap, ev) => {
            if ev.is_empty()
                || ev.len() > MAX_EVIDENCE
                || reap == ReapEvidenceKind::Uncertain
                || (!reconciling && (rec.phase != AttemptPhase::StopIntent || rec.sticky_charge))
                || (route == ReleaseRouteKind::Graceful && sticky_foreign)
            {
                return Err(Refusal::CleanupUnconfirmed);
            }
            (
                rec.release_route,
                rec.reap_evidence,
                rec.terminal_evidence,
                rec.sticky_charge,
                rec.phase,
            ) = (
                Some(route),
                Some(reap),
                Some(ev),
                false,
                AttemptPhase::Closed,
            );
        }
        AttemptTransition::SettleRuntime(d) => {
            if rec.phase != AttemptPhase::Closed
                || rec.sticky_charge
                || !matches!(
                    rec.reap_evidence,
                    Some(ReapEvidenceKind::NeverPlaced | ReapEvidenceKind::Reaped)
                )
            {
                return Err(Refusal::CleanupUnconfirmed);
            }
            (rec.phase, rec.disposition_code) = match d {
                Disposition::Released
                    if rec.release_route == Some(ReleaseRouteKind::Graceful)
                        && rec.foreign_member_evidence.is_none()
                        && !rec.has_flag(FLAG_BIRTH_UNCERTAIN) =>
                {
                    (AttemptPhase::SettledReleased, 1)
                }
                Disposition::Dirty => (AttemptPhase::SettledDirty, 2),
                _ => return Err(Refusal::CleanupUnconfirmed),
            };
            return Ok(None);
        }
        _ => return Err(Refusal::Ledger),
    }
    Ok(Some(1))
}

fn nonzero(ids: &[Id]) -> Result<()> {
    ids.iter()
        .all(|id| *id != [0; 16])
        .then_some(())
        .ok_or(Refusal::Binding)
}

fn validate_query(q: &ReplayQuery) -> Result<()> {
    if q.principal.is_empty()
        || q.principal.len() > 256
        || !q.owner.eligible()
        || q.subject.vm != q.boot.vm.vm_id
        || q.subject.generation != q.boot.vm.generation
    {
        return Err(Refusal::Binding);
    }
    nonzero(&[
        q.installation,
        q.owner.peer,
        q.owner.session,
        q.boot.vm.owner,
        q.boot.vm.vm_id,
        q.boot.vm.generation,
        q.boot.vm.claim,
        q.boot.boot_id,
        q.subject.store,
        q.subject.operation,
        q.subject.phase,
        q.subject.boot_nonce,
    ])?;
    encode_action(q.subject.action).map(|_| ())
}

fn validate_reserve(req: &ReserveAttempt) -> Result<()> {
    validate_query(&req.query)?;
    let c = req.charge;
    if req.scope.owner != req.query.owner
        || c.vcpus == 0
        || c.memory_bytes == 0
        || c.tasks == 0
        || c.disk_bytes == 0
        || c.inodes == 0
        || req.run_epoch.epoch <= 0
        || req.run_epoch.request.activity <= 0
        || req.scope.policy_generation == 0
        || req.endpoints.monitor == req.endpoints.guest
        || req.run_epoch.request.operation != req.query.subject.operation
        || req.run_epoch.request.boot != req.query.boot.boot_id
    {
        return Err(Refusal::Binding);
    }
    nonzero(&[
        req.prep_operation,
        req.run_epoch.request.worker,
        req.run_epoch.request.transport,
        req.scope.boot,
        req.scope.enrollment,
        req.scope.actor.id,
        req.scope.issuer_epoch,
        req.scope.writer_epoch,
        req.leaf.file,
        req.endpoints.monitor,
        req.endpoints.guest,
    ])
}

fn lookup_exact(db: &Connection, q: &ReplayQuery) -> Result<Option<AttemptRecord>> {
    let sql = format!(
        "{SELECT_SQL} WHERE installation=?1 AND (operation_id=?2 OR (vm_id=?3 AND generation=?4 AND boot_id=?5) OR boot_nonce=?6)"
    );
    let mut stmt = db.prepare(&sql).map_err(|_| Refusal::Ledger)?;
    let rows = stmt
        .query_map(
            params![
                q.installation,
                q.subject.operation,
                q.boot.vm.vm_id,
                q.boot.vm.generation,
                q.boot.boot_id,
                q.subject.boot_nonce
            ],
            decode_row,
        )
        .map_err(|_| Refusal::Ledger)?;
    let mut found = None;
    for row in rows {
        let rec = row.map_err(|_| Refusal::Ledger)??;
        if found.is_some() {
            return Err(Refusal::Binding);
        }
        found = Some(rec);
    }
    found.map_or(Ok(None), |rec| {
        rec.matches_query(q)
            .then_some(Some(rec))
            .ok_or(Refusal::Binding)
    })
}

fn load_op(db: &Connection, inst: Id, op: Id) -> rusqlite::Result<Option<AttemptRecord>> {
    let sql = format!("{SELECT_SQL} WHERE installation=?1 AND operation_id=?2");
    db.query_row(&sql, params![inst, op], decode_row)
        .optional()?
        .transpose()
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

fn decode_row(r: &Row<'_>) -> rusqlite::Result<Result<AttemptRecord>> {
    let (rev, p, d, s, raw): (i64, i64, i64, i64, Vec<u8>) =
        (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
    Ok((|| {
        let mut rec: AttemptRecord = serde_json::from_slice(&raw).map_err(|_| Refusal::Ledger)?;
        rec.revision = rev;
        if rec.v != 1
            || i64::from(rec.phase as u8) != p
            || i64::from(rec.disposition_code) != d
            || i64::from(rec.sticky_charge) != s
        {
            return Err(Refusal::Ledger);
        }
        rec.disposition()?;
        Ok(rec)
    })())
}

fn encode_json(rec: &AttemptRecord) -> rusqlite::Result<Vec<u8>> {
    let raw = serde_json::to_vec(rec).map_err(|_| rusqlite::Error::InvalidQuery)?;
    if raw.len() > MAX_RECORD_BYTES {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(raw)
}
