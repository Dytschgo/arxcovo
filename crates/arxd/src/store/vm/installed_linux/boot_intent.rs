//! Frozen v1 crash-recovery `boot_intent` codec and in-transaction Start reconciliation.
#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", test))]
#![cfg_attr(not(test), allow(dead_code, reason = "consumed by F-2b Part 2"))]

use super::{InstalledScope, OutboxKind, OutboxRecord, OutboxState, prune_outbox, scoped};
use crate::{
    store::vm::{
        self as store,
        linux_test::{BootEpoch, BootRequest, current_boot_with_release, rollback_unstarted_boot},
    },
    vm::{FailureReason, Id, Status},
};
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};

const VERSION_V1: u8 = 1;
const TAG_ABSENT: u8 = 0;
const TAG_RELEASED: u8 = 1;
const TUPLE_LEN: usize = 80;
pub(crate) const FIRST_INTENT_LEN: usize = 2 + TUPLE_LEN;
pub(crate) const RESTART_INTENT_LEN: usize = FIRST_INTENT_LEN + TUPLE_LEN + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BootIntent {
    pub(crate) tentative: BootEpoch,
    pub(crate) prior: Option<(BootEpoch, i64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartReconciliationStatus {
    ConfirmedNonDelivery,
    AcceptedInFlight { intent: BootIntent },
    Completed { status: Status },
    Uncertain { intent: Option<BootIntent> },
}

impl BootIntent {
    fn checked(self) -> Result<Self> {
        self.validate()?;
        Ok(self)
    }
    pub(crate) fn first(tentative: BootEpoch) -> Result<Self> {
        Self {
            tentative,
            prior: None,
        }
        .checked()
    }
    pub(crate) fn restart(tentative: BootEpoch, prior: BootEpoch, owner: i64) -> Result<Self> {
        Self {
            tentative,
            prior: Some((prior, owner)),
        }
        .checked()
    }
    pub(crate) fn validate(self) -> Result<()> {
        validate_epoch(self.tentative)?;
        let Some((prior, owner)) = self.prior else {
            ensure!(self.tentative.epoch == 1, "first intent requires epoch 1");
            return Ok(());
        };
        validate_epoch(prior)?;
        ensure!(
            owner > 0 && prior.epoch.checked_add(1) == Some(self.tentative.epoch),
            "bad epoch"
        );
        let (p, n) = (prior.request, self.tentative.request);
        ensure!(
            n.operation != p.operation
                && n.activity > p.activity
                && n.activity != owner
                && n.boot != p.boot
                && n.worker != p.worker
                && n.transport != p.transport,
            "restart identity progression invalid"
        );
        Ok(())
    }
    pub(crate) fn encode(self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(if self.prior.is_some() {
            RESTART_INTENT_LEN
        } else {
            FIRST_INTENT_LEN
        });
        out.extend_from_slice(&[VERSION_V1, u8::from(self.prior.is_some())]);
        encode_epoch(&mut out, self.tentative);
        if let Some((prior, owner)) = self.prior {
            encode_epoch(&mut out, prior);
            out.extend_from_slice(&owner.to_be_bytes());
        }
        Ok(out)
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() >= 2 && bytes[0] == VERSION_V1,
            "invalid boot intent header"
        );
        let intent = match bytes[1] {
            TAG_ABSENT => {
                ensure!(bytes.len() == FIRST_INTENT_LEN, "first intent len");
                Self {
                    tentative: decode_epoch(&bytes[2..FIRST_INTENT_LEN])?,
                    prior: None,
                }
            }
            TAG_RELEASED => {
                ensure!(bytes.len() == RESTART_INTENT_LEN, "restart intent len");
                let mid = FIRST_INTENT_LEN + TUPLE_LEN;
                let tentative = decode_epoch(&bytes[2..FIRST_INTENT_LEN])?;
                let prior = decode_epoch(&bytes[FIRST_INTENT_LEN..mid])?;
                let owner = i64::from_be_bytes(bytes[mid..RESTART_INTENT_LEN].try_into()?);
                Self {
                    tentative,
                    prior: Some((prior, owner)),
                }
            }
            _ => bail!("unknown boot intent tag"),
        };
        intent.checked()
    }
    pub(crate) fn validate_for_outbox(self, row: &OutboxRecord) -> Result<()> {
        self.validate()?;
        ensure!(
            row.kind == OutboxKind::Start
                && self.tentative.request.operation == row.operation_id
                && self.tentative.request.activity == row.activity_id,
            "boot intent outbox mismatch"
        );
        Ok(())
    }
}

fn validate_epoch(e: BootEpoch) -> Result<()> {
    let r = e.request;
    let ids = [r.operation, r.boot, r.worker, r.transport];
    ensure!(
        e.epoch > 0 && r.activity > 0 && ids.iter().all(|x| x != &[0; 16]),
        "bad tuple"
    );
    Ok(())
}

fn encode_epoch(out: &mut Vec<u8>, e: BootEpoch) {
    let r = e.request;
    for b in [
        &e.epoch.to_be_bytes()[..],
        &r.operation,
        &r.activity.to_be_bytes(),
        &r.boot,
        &r.worker,
        &r.transport,
    ] {
        out.extend_from_slice(b);
    }
}

fn decode_epoch(s: &[u8]) -> Result<BootEpoch> {
    ensure!(s.len() == TUPLE_LEN, "tuple len");
    Ok(BootEpoch {
        epoch: i64::from_be_bytes(s[0..8].try_into()?),
        request: BootRequest {
            operation: s[8..24].try_into()?,
            activity: i64::from_be_bytes(s[24..32].try_into()?),
            boot: s[32..48].try_into()?,
            worker: s[48..64].try_into()?,
            transport: s[64..80].try_into()?,
        },
    })
}

pub(crate) fn has_other_unresolved_handoff(db: &Connection, claim: Id, op: Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM installed_linux_outbox WHERE claim_scope=?1
         AND operation_id<>?2 AND (boot_intent IS NOT NULL OR state IN ('pending','dispatched')))",
        params![claim, op],
        |r| r.get(0),
    )?)
}

pub(crate) fn load_start_outbox(
    db: &Connection,
    scope: &InstalledScope,
    op: Id,
) -> Result<Option<(OutboxRecord, Option<BootIntent>)>> {
    let raw = db
        .query_row(
            "SELECT operation_id,enrollment_id,owner_id,vm_id,generation,claim_scope,
                    activity_id,kind,live_key,expires_ms,state,created_ms,boot_intent
             FROM installed_linux_outbox
             WHERE operation_id=?1 AND enrollment_id=?2 AND owner_id=?3 AND kind='start'",
            params![op, scope.enrollment_id, scope.owner_id],
            scoped::parse_outbox_row,
        )
        .optional()?;
    let Some((mut row, blob)) = raw else {
        return Ok(None);
    };
    let intent = blob
        .map(|b| {
            let d = BootIntent::decode(&b)?;
            d.validate_for_outbox(&row)?;
            Ok::<_, anyhow::Error>(d)
        })
        .transpose()?;
    row.boot_intent = intent;
    Ok(Some((row, intent)))
}

fn require_start(
    db: &Connection,
    sc: &InstalledScope,
    op: Id,
) -> Result<(OutboxRecord, Option<BootIntent>)> {
    load_start_outbox(db, sc, op)?.ok_or_else(|| anyhow::anyhow!("Start outbox row missing"))
}

fn activity_status(db: &Connection, id: i64) -> Result<i64> {
    let q = "SELECT status FROM activity WHERE id=?1";
    Ok(db.query_row(q, [id], |r| r.get(0))?)
}

fn update_exact_start(
    db: &Connection,
    r: &OutboxRecord,
    set: &str,
    cond: &str,
    blob: Option<&[u8]>,
) -> Result<()> {
    let sql = format!(
        "UPDATE installed_linux_outbox SET {set} WHERE operation_id=?1 AND enrollment_id=?2 \
         AND owner_id=?3 AND vm_id=?4 AND generation=?5 AND claim_scope=?6 AND activity_id=?7 \
         AND kind='start' AND live_key=?8 AND {cond}"
    );
    let p = params![
        r.operation_id,
        r.enrollment_id,
        r.owner_id,
        r.vm_id,
        r.generation,
        r.claim_scope,
        r.activity_id,
        r.live_key,
        blob
    ];
    ensure!(db.execute(&sql, p)? == 1, "Start outbox update mismatch");
    Ok(())
}

pub(crate) fn write_boot_intent(
    db: &Connection,
    r: &OutboxRecord,
    intent: BootIntent,
) -> Result<()> {
    intent.validate_for_outbox(r)?;
    let enc = intent.encode()?;
    let cond = "state='pending' AND boot_intent IS NULL";
    update_exact_start(db, r, "boot_intent=?9", cond, Some(&enc))
}

pub(crate) fn reconcile_start_non_delivery_in_tx(
    db: &Connection,
    scope: &InstalledScope,
    op: Id,
    cause: Option<FailureReason>,
    now: i64,
) -> Result<Status> {
    let (row, intent) = require_start(db, scope, op)?;
    ensure!(
        row.state == OutboxState::Pending,
        "Start outbox not pending"
    );
    verify_scoped_stopped_prepared_vm(db, scope, &row)?;
    if let Some(intent) = intent {
        rollback_unstarted_boot(db, row.claim_scope, intent.prior, intent.tentative)?;
    } else if let Some((existing, rel)) = current_boot_with_release(db, row.claim_scope)? {
        let r = existing.request;
        let ok = rel.is_some() && r.operation != row.operation_id && r.activity != row.activity_id;
        ensure!(ok, "unreleased epoch");
    }
    store::finish_with_script(
        db,
        row.activity_id,
        Status::Interrupted,
        now,
        None,
        None,
        cause,
    )?;
    let set = "state='settled', boot_intent=?9";
    update_exact_start(db, &row, set, "state='pending'", None)?;
    prune_outbox(db, row.enrollment_id, row.owner_id)?;
    store::require_headroom(db)?;
    Ok(Status::Interrupted)
}

pub(crate) fn reconcile_start_accepted_in_tx(
    db: &Connection,
    scope: &InstalledScope,
    op: Id,
    boot_id: Id,
) -> Result<BootIntent> {
    let (row, intent) = require_start(db, scope, op)?;
    let intent = intent.ok_or_else(|| anyhow::anyhow!("in-flight Start lacks boot_intent"))?;
    ensure!(
        matches!(row.state, OutboxState::Pending | OutboxState::Dispatched)
            && intent.tentative.request.boot == boot_id
            && current_boot_with_release(db, row.claim_scope)? == Some((intent.tentative, None)),
        "Start acceptance identity mismatch"
    );
    ensure!(
        activity_status(db, row.activity_id)? == 0,
        "activity not pending"
    );
    if row.state == OutboxState::Pending {
        let cond = "?9 IS NULL AND state='pending' AND boot_intent IS NOT NULL";
        update_exact_start(db, &row, "state='dispatched'", cond, None)?;
    }
    Ok(intent)
}

pub(crate) fn reconcile_start_uncertain_in_tx(
    db: &Connection,
    scope: &InstalledScope,
    op: Id,
) -> Result<StartReconciliationStatus> {
    let (row, intent) = require_start(db, scope, op)?;
    ensure!(
        matches!(row.state, OutboxState::Pending | OutboxState::Dispatched),
        "row terminal"
    );
    ensure!(
        activity_status(db, row.activity_id)? == 0,
        "activity not pending"
    );
    Ok(StartReconciliationStatus::Uncertain { intent })
}

pub(crate) fn read_start_reconciliation(
    db: &Connection,
    scope: &InstalledScope,
    op: Id,
) -> Result<Option<StartReconciliationStatus>> {
    use StartReconciliationStatus as S;
    let Some((row, intent)) = load_start_outbox(db, scope, op)? else {
        return Ok(None);
    };
    let status = Status::from_code(activity_status(db, row.activity_id)?)?;
    Ok(Some(match (row.state, status, intent) {
        (OutboxState::Settled, Status::Interrupted, None) => S::ConfirmedNonDelivery,
        (OutboxState::Settled, st @ Status::Succeeded, None)
        | (OutboxState::Failed, st @ (Status::Failed | Status::Interrupted), None) => {
            S::Completed { status: st }
        }
        (OutboxState::Dispatched, Status::Pending, Some(intent)) => S::AcceptedInFlight { intent },
        (OutboxState::Pending, Status::Pending, intent) => S::Uncertain { intent },
        _ => bail!("inconsistent Start outbox/activity state"),
    }))
}

fn verify_scoped_stopped_prepared_vm(
    db: &Connection,
    s: &InstalledScope,
    r: &OutboxRecord,
) -> Result<()> {
    let ok: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM installed_linux_vms v
         JOIN vm_instances i ON i.id=v.vm_id AND i.principal=v.principal
         JOIN linux_test_allocation_v1 a ON a.vm=v.vm_id AND a.scope_id=v.claim_scope
         WHERE v.enrollment_id=?1 AND v.owner_id=?2 AND v.principal=?3
           AND v.vm_id=?4 AND v.generation=?5 AND v.claim_scope=?6
           AND i.state=1 AND i.cleanup_id IS NULL
           AND a.state='prepared' AND a.held_generation=v.generation AND a.recovering=0)",
        params![
            s.enrollment_id,
            s.owner_id,
            s.principal,
            r.vm_id,
            r.generation,
            r.claim_scope
        ],
        |row| row.get(0),
    )?;
    ensure!(ok, "Start non-delivery requires stopped prepared VM");
    Ok(())
}
