//! Scoped VM controller transactions and cross-journal outbox for installed Linux TEST VMs.
#![forbid(unsafe_code)]

#[cfg(test)]
pub(crate) mod tests;

use super::super::{
    model::{
        Action, ArtifactEvidence, Clock, Completion, DEFAULT_LEASE_SECONDS, DiskClaim, ExpiryClaim,
        FailureReason, Id, Operation, OperationRef, OperationStatus, PairSlots, Refusal, Request,
        RequestId, Status, Subject, VmStatus,
    },
    paths::ArtifactPin,
    policy::{HostObservation, Resources, lease},
};
use super::{Target, VmController, map_full, target, utc};
use crate::{
    mcp::vm::linux_test_run::OwnedTestVm,
    store::{
        validate_principal,
        vm::{
            self as store,
            installed_linux::{
                self, BootIntent, EnrollmentInput, InstalledScope, InstalledStorageAdmission,
                OutboxKind, OutboxRecord, OutboxState, PreparedCloneCustody, PublishCloneInput,
                RestartMediaProof, ScopedVmRecord, StartReconciliationStatus, StorageAllocation,
                boot_intent,
            },
            linux_committed::proof::CommittedClone,
            linux_test::{
                BootEpoch, ReleaseOwner, ReleaseRoute, current_boot, current_boot_with_release,
                disposal_owner, pin_disposal_release, record_boot, record_release, record_restart,
                release_boot, require_released_boot, settle_released_scoped, start_permit,
            },
        },
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
};

type CreateReceipt = (Id, Option<i64>);

/// Grouped request inputs for `installed_admit_create`.
pub(crate) struct InstalledCreateRequest {
    pub(crate) vm_id: Id,
    pub(crate) request_id: RequestId,
    pub(crate) template_id: Id,
    pub(crate) ttl_seconds: u64,
    pub(crate) disk: DiskClaim,
    pub(crate) host: HostObservation,
    pub(crate) resources: Resources,
    pub(crate) golden: (PairSlots, [ArtifactEvidence; 2]),
}

/// Grouped request inputs for `installed_admit_start_stop`.
pub(crate) struct InstalledRunRequest {
    pub(crate) action: Action,
    pub(crate) vm_id: Id,
    pub(crate) request_id: RequestId,
    pub(crate) host: HostObservation,
    pub(crate) resources: Resources,
}

#[derive(Clone, Debug)]
pub(crate) struct InstalledCreatePlan {
    pub(crate) owned_vm: OwnedTestVm,
    pub(crate) operation: OperationRef,
    pub(crate) slots: PairSlots,
    pub(crate) disk: DiskClaim,
    pub(crate) expires_ms: i64,
}

#[derive(Clone, Debug)]
pub(crate) enum InstalledCreateAdmission {
    Existing(OperationRef, Option<i64>),
    Fresh(InstalledCreatePlan),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct InstalledRunPlan {
    pub(crate) owned_vm: OwnedTestVm,
    pub(crate) operation: OperationRef,
    pub(crate) live_key: Id,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum InstalledRunAdmission {
    Existing(OperationRef),
    Fresh(InstalledRunPlan),
}

fn clone_ttl_digest(ttl_seconds: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"arxcovo.clone.ttl.v1\0")
        .chain_update(ttl_seconds.to_be_bytes())
        .finalize()
        .into()
}

fn nonzero_id() -> Result<Id> {
    loop {
        let id = store::new_id()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

/// Grouped inputs for settling a Start/Stop run in the VM store.
#[derive(Clone, Copy)]
pub(crate) struct RunSettlement {
    pub(crate) vm_id: Id,
    pub(crate) activity_id: i64,
    pub(crate) operation_id: Id,
    pub(crate) kind: OutboxKind,
    pub(crate) boot_id: Option<Id>,
    pub(crate) completion: Completion,
    pub(crate) cause: Option<FailureReason>,
}

/// Project a durable F-1 Start/Stop completion directly into the VM DB inside
/// `open_with_pre_recovery` BEFORE generic `store::recover` marks pending activities interrupted.
pub(crate) fn pre_recover_run_in_tx(
    db: &Connection,
    settlement: RunSettlement,
    now: i64,
) -> Result<Status> {
    settle_run_in_tx(db, settlement, now)
}

fn settle_run_in_tx(db: &Connection, s: RunSettlement, now: i64) -> Result<Status> {
    let row = installed_linux::load_outbox_row(db, s.operation_id)?
        .ok_or_else(|| anyhow::anyhow!("installed run outbox row missing"))?;
    let action = if s.kind == OutboxKind::Start {
        Action::Start
    } else {
        Action::Stop
    };
    let receipt_ok: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM vm_operations o
         JOIN installed_linux_operations i ON i.operation_id=o.operation_id AND i.principal=o.principal
         WHERE o.operation_id=?1 AND o.activity_id=?2 AND o.action=?3 AND o.vm=?4 AND i.vm_id=?4
           AND i.enrollment_id=?5 AND i.owner_id=?6 AND i.live_key=?7)",
        params![
            s.operation_id,
            s.activity_id,
            action as i64,
            s.vm_id,
            row.enrollment_id,
            row.owner_id,
            row.live_key
        ],
        |r| r.get(0),
    )?;
    ensure!(
        matches!(s.kind, OutboxKind::Start | OutboxKind::Stop)
            && (row.kind, row.vm_id, row.activity_id) == (s.kind, s.vm_id, s.activity_id)
            && receipt_ok,
        "installed run receipt does not match its durable operation"
    );
    let q = "SELECT status FROM activity WHERE id=?1";
    let current: i64 = db.query_row(q, [s.activity_id], |r| r.get(0))?;
    if current != 0 {
        let status = Status::from_code(current)?;
        if expiry_settled_refused_start(db, &row, &s, status)? {
            // Expiry disposal overtook this refused Start's projection and already settled its
            // activity and outbox row. Nothing is left to project, and nothing is written.
            return Ok(status);
        }
        // Replay preserves a matching terminal projection unchanged and refuses any other.
        let possible = match s.completion {
            Completion::Succeeded => matches!(status, Status::Succeeded | Status::Interrupted),
            Completion::Failed => matches!(status, Status::Failed | Status::Interrupted),
            Completion::CleanupUnconfirmed => status == Status::Interrupted,
        };
        let projected = if status == Status::Succeeded {
            OutboxState::Settled
        } else {
            OutboxState::Failed
        };
        ensure!(
            possible && row.state == projected && row.boot_intent.is_none(),
            "conflicting installed run completion replay"
        );
        return Ok(status);
    }
    if let Some(intent) = row.boot_intent {
        ensure!(
            s.boot_id == Some(intent.tentative.request.boot),
            "Start completion does not match its durable boot intent"
        );
        if s.completion == Completion::CleanupUnconfirmed {
            require_unlaunched_refused_start(db, &s, intent.tentative)?;
        }
    }
    let status = settle_pending_run_activity(db, s, now)?;
    let to = if status == Status::Succeeded {
        OutboxState::Settled
    } else {
        OutboxState::Failed
    };
    installed_linux::transition_outbox(db, &row, to, true)?;
    installed_linux::prune_outbox(db, row.enrollment_id, row.owner_id)?;
    Ok(status)
}

fn settle_pending_run_activity(db: &Connection, s: RunSettlement, now: i64) -> Result<Status> {
    let start_failed = s.kind == OutboxKind::Start && s.completion == Completion::Failed;
    if !(s.completion == Completion::Succeeded || (start_failed && s.boot_id.is_some())) {
        return store::settle_with_script(db, s.activity_id, now, s.completion, None, s.cause);
    }
    ensure!(
        installed_linux::has_prepared_allocation(db, s.vm_id)?,
        "installed run completion missing prepared storage allocation"
    );
    let (create_op, claim_scope, _) = installed_linux::load_vm_storage_meta(db, s.vm_id)?
        .ok_or_else(|| anyhow::anyhow!("installed run completion missing VM storage metadata"))?;
    let bid = s
        .boot_id
        .ok_or_else(|| anyhow::anyhow!("run completion missing verified F-1 boot identity"))?;
    let existing = current_boot(db, claim_scope)?
        .ok_or_else(|| anyhow::anyhow!("run completion lacks a durable storage epoch"))?;
    let key = existing.request;
    ensure!(
        key.boot == bid
            && (s.kind == OutboxKind::Stop
                || (key.operation, key.activity) == (s.operation_id, s.activity_id)),
        "F-1 run completion boot identity mismatches durable storage epoch"
    );
    if s.kind == OutboxKind::Stop {
        let owner = ReleaseOwner {
            activity: s.activity_id,
            route: ReleaseRoute::Stop,
            boot: Some(existing),
        };
        release_boot(db, create_op, claim_scope, owner, now)?;
        return Ok(Status::Succeeded);
    }
    if start_failed && !expiry_pinned_release(db, create_op, claim_scope, existing, s.activity_id)?
    {
        record_release(db, claim_scope, existing, s.activity_id)?;
    }
    store::settle_with_script(db, s.activity_id, now, s.completion, None, s.cause)
}

/// A refused Start that kept its boot ID without release evidence (ADR 0096 addition) settles
/// as cleanup unconfirmed, with no release recorded, only while durable rows show the boot never
/// launched: the boot intent names this Start, and its stored permission is unspent with no
/// attempt naming the boot or its operation. Expiry later proves the release. Anything else
/// refuses, so the caller fences as before.
fn require_unlaunched_refused_start(
    db: &Connection,
    s: &RunSettlement,
    boot: BootEpoch,
) -> Result<()> {
    ensure!(
        s.kind == OutboxKind::Start
            && (boot.request.operation, boot.request.activity) == (s.operation_id, s.activity_id),
        "refused Start does not own its boot intent"
    );
    let (create_op, claim_scope, _) = installed_linux::load_vm_storage_meta(db, s.vm_id)?
        .ok_or_else(|| anyhow::anyhow!("refused Start missing VM storage metadata"))?;
    start_permit::require_unspent(db, claim_scope, create_op, boot)
}

/// A refused Start whose expiry disposal finished before its projection ran (ADR 0096
/// addition). Accepted only on durable proof that daemon expiry settled this exact VM row: the
/// scoped tombstone of this enrollment, owner and generation names a succeeded, cleanup-confirmed
/// expiry activity whose tombstone and disposal receipt match, the VM row is gone, and this
/// Start activity was interrupted with confirmed cleanup by that same settlement (same instant,
/// earlier terminal order). The outbox row is then either already settled by expiry, or still
/// in flight for expiry's own outbox completion. Anything else is a real conflict.
fn expiry_settled_refused_start(
    db: &Connection,
    row: &OutboxRecord,
    s: &RunSettlement,
    status: Status,
) -> Result<bool> {
    let row_open = match row.state {
        OutboxState::Settled => row.boot_intent.is_none(),
        OutboxState::Pending | OutboxState::Dispatched => row
            .boot_intent
            .as_ref()
            .is_none_or(|i| s.boot_id == Some(i.tentative.request.boot)),
        OutboxState::Failed => false,
    };
    if !(s.kind == OutboxKind::Start
        && s.completion == Completion::Failed
        && s.boot_id.is_some()
        && status == Status::Interrupted
        && row_open)
    {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM installed_linux_tombstones t
           JOIN vm_tombstones x ON x.id=t.vm_id AND x.principal=t.principal
             AND x.activity_id=t.cleanup_activity_id
           JOIN activity k ON k.id=x.activity_id AND k.vm=x.id
             AND k.action=7 AND k.status=1 AND k.cleanup_confirmed=1
           JOIN activity s ON s.id=?5 AND s.vm=t.vm_id AND s.action=?6 AND s.status=?7
             AND s.cleanup_confirmed=1 AND s.finished_ms=k.finished_ms
             AND s.terminal_order<k.terminal_order
           JOIN linux_test_disposal_v1 d ON d.vm=t.vm_id AND d.generation=t.generation
             AND d.principal=t.principal AND d.scope_id=?8
           JOIN vm_operations o ON o.operation_id=d.operation AND o.vm=d.vm
             AND o.activity_id=d.activity_id AND o.principal=d.principal
           WHERE t.vm_id=?1 AND t.enrollment_id=?2 AND t.owner_id=?3 AND t.generation=?4
             AND NOT EXISTS(SELECT 1 FROM vm_instances WHERE id=t.vm_id))",
        params![
            row.vm_id,
            row.enrollment_id,
            row.owner_id,
            row.generation,
            s.activity_id,
            Action::Start as i64,
            Status::Interrupted.code(),
            row.claim_scope
        ],
        |r| r.get(0),
    )?)
}

/// Expiry custody already pinned this exact run's release under its live disposal owner before
/// the refused Start's projection ran (ADR 0096 addition). Then the run is released and the
/// Start records no second owner. Only the exact designated Expiry owner, pinned on the
/// preparation, for this boot epoch counts; any other recorded owner still refuses in
/// [`record_release`].
fn expiry_pinned_release(
    db: &Connection,
    create_op: Id,
    claim_scope: Id,
    boot: BootEpoch,
    start: i64,
) -> Result<bool> {
    let Some((run, Some(owner))) = current_boot_with_release(db, claim_scope)? else {
        return Ok(false);
    };
    if run != boot || owner == start {
        return Ok(false);
    }
    let pinned: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_preparation_v1
           WHERE scope_id=?1 AND cleanup_owner=?2)",
        params![claim_scope, owner],
        |r| r.get(0),
    )?;
    let expected = ReleaseOwner {
        activity: owner,
        route: ReleaseRoute::Expiry,
        boot: Some(boot),
    };
    Ok(pinned && disposal_owner(db, create_op, claim_scope)? == Some(expected))
}

/// The exact Enroll outbox row admitted with `plan`.
fn plan_enroll_row(db: &Connection, plan: &InstalledCreatePlan) -> Result<OutboxRecord> {
    let row = installed_linux::load_outbox_row(db, plan.operation.id)?;
    row.filter(|r| {
        let v = &plan.owned_vm;
        r.kind == OutboxKind::Enroll
            && (r.owner_id, r.vm_id, r.claim_scope) == (v.owner, v.vm_id, v.claim)
            && r.activity_id == plan.operation.receipt.activity_id
    })
    .ok_or_else(|| anyhow::anyhow!("installed create outbox row missing"))
}

impl<C: Clock> VmController<C> {
    /// Ensure a stable, nonzero opaque installed-scope enrollment record exists.
    pub(crate) fn installed_ensure_enrollment(
        &self,
        input: &EnrollmentInput<'_>,
    ) -> Result<InstalledScope> {
        self.store
            .transact(|db| installed_linux::ensure_enrollment(db, input))
    }

    /// Scoped live + tombstone VM list joined BEFORE `ORDER BY`, cursor predicate, and `LIMIT`.
    pub(crate) fn installed_list(
        &self,
        scope: &InstalledScope,
        after: Option<Id>,
        limit: u32,
    ) -> Result<Result<Vec<VmStatus>, Refusal>> {
        if validate_principal(&scope.principal).is_err() || !(1..=21).contains(&limit) {
            return Ok(Err(Refusal::Invalid));
        }
        self.store.read_only(|db| {
            let now = utc(self.clock.now())?;
            Ok(Ok(installed_linux::scoped_list(
                db, scope, after, limit, now,
            )?))
        })
    }

    /// Scoped exact VM lookup (live or tombstone). Foreign scope and unknown ID return identical `NotFound`.
    pub(crate) fn installed_get(
        &self,
        scope: &InstalledScope,
        vm_id: Id,
    ) -> Result<Result<VmStatus, Refusal>> {
        if validate_principal(&scope.principal).is_err() {
            return Ok(Err(Refusal::NotFound));
        }
        self.store.read_only(|db| {
            let now = utc(self.clock.now())?;
            Ok(installed_linux::scoped_get(db, scope, vm_id, now)?.ok_or(Refusal::NotFound))
        })
    }

    /// Scoped exact operation lookup. Advances the retry high-water mark ONLY under the
    /// caller's held release commit guard so an ended release never mutates `activity.sqlite3`.
    pub(crate) fn installed_operation<G>(
        &self,
        scope: &InstalledScope,
        operation_id: Id,
        hold_commit: impl FnOnce(&Connection) -> Result<G, Refusal>,
    ) -> Result<Result<OperationStatus, Refusal>> {
        if validate_principal(&scope.principal).is_err() {
            return Ok(Err(Refusal::NotFound));
        }
        let (status, advance_to) = self.store.read_only(|db| {
            let now = utc(self.clock.now())?;
            let status = installed_linux::scoped_operation(db, scope, operation_id, now)?;
            let advance_to = if status.is_none()
                && installed_linux::scoped_operation_expiry_needs_clock_advance(
                    db,
                    scope,
                    operation_id,
                    now,
                )? {
                Some(now)
            } else {
                None
            };
            Ok((status, advance_to))
        })?;
        if let Some(now) = advance_to {
            match self
                .store
                .transact_guarded(
                    |db| {
                        store::retry_time(db, now)?;
                        Ok(Ok(()))
                    },
                    |db| hold_commit(db).map_err(|reason| InstalledAuthAbort(reason).into()),
                )
                .or_else(map_auth_abort)?
            {
                Ok(()) => {}
                Err(reason) => return Ok(Err(reason)),
            }
        }
        Ok(status.ok_or(Refusal::NotFound))
    }

    /// Look up the live `OwnedTestVm` handle for a scoped active VM.
    pub(crate) fn installed_owned_vm(
        &self,
        scope: &InstalledScope,
        vm_id: Id,
    ) -> Result<Option<OwnedTestVm>> {
        self.store.read_only(|db| {
            Ok(
                installed_linux::load_scoped_vm(db, scope, vm_id)?.map(|record| OwnedTestVm {
                    owner: record.owner_id,
                    vm_id: record.vm_id,
                    generation: record.generation,
                    claim: record.claim_scope,
                }),
            )
        })
    }

    /// Look up the sealed golden `(PairSlots, [ArtifactEvidence; 2])` for the enrolled scope.
    pub(crate) fn installed_sealed_golden(
        &self,
        scope: &InstalledScope,
    ) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
        self.store.read_only(|db| {
            let row = db
                .query_row(
                    "SELECT d.object_key, f.object_key,
                            d.volume_id, d.directory_id, d.file_id, d.bytes, d.content_digest,
                            f.volume_id, f.directory_id, f.file_id, f.bytes, f.content_digest
                     FROM vm_templates t
                     JOIN vm_build_intents b ON b.template_id=t.id AND b.state='sealed'
                     JOIN vm_generations g ON g.id=?2 AND g.build_id=b.id AND g.active=1
                     JOIN vm_artifacts d ON d.generation_id=g.id AND d.role='disk' AND d.state='sealed'
                     JOIN vm_artifacts f ON f.generation_id=g.id AND f.role='vars' AND f.state='sealed'
                     WHERE t.id=?1 AND t.guest=1
                       AND t.disk_digest=d.content_digest AND t.vars_digest=f.content_digest",
                    params![scope.template_id, scope.golden_generation],
                    |row| {
                        let evidence = |start: usize| -> rusqlite::Result<ArtifactEvidence> {
                            Ok(ArtifactEvidence {
                                identity: crate::vm::paths::FileIdentity {
                                    volume: u64::from_be_bytes(row.get(start)?),
                                    file: row.get(start + 2)?,
                                },
                                directory: row.get(start + 1)?,
                                pin: ArtifactPin {
                                    size: row.get(start + 3)?,
                                    sha256: row.get(start + 4)?,
                                },
                            })
                        };
                        Ok((
                            PairSlots {
                                disk: crate::vm::ArtifactSlot {
                                    generation: scope.golden_generation,
                                    role: "disk",
                                    key: row.get(0)?,
                                },
                                vars: crate::vm::ArtifactSlot {
                                    generation: scope.golden_generation,
                                    role: "vars",
                                    key: row.get(1)?,
                                },
                            },
                            [evidence(2)?, evidence(7)?],
                        ))
                    },
                )
                .optional()?;
            Ok(row)
        })
    }

    /// Paired-clock failure hook: fence fresh admission without keeping the controller alive.
    pub(crate) fn installed_fence_hook(this: &Arc<Self>) -> Box<dyn Fn() + Send + Sync>
    where
        C: Send + Sync + 'static,
    {
        let weak = Arc::downgrade(this);
        Box::new(move || weak.upgrade().iter().for_each(|c| c.fence_admission()))
    }

    #[cfg(test)]
    pub(crate) fn installed_admission_fenced(&self) -> bool {
        self.admission_closed.load(Ordering::SeqCst)
    }

    /// Preflight only. A replay must not queue custody or disturb the current writer.
    /// Tx 1 repeats every check after unlocked writer selection.
    pub(crate) fn installed_create_preflight<G>(
        &self,
        scope: &InstalledScope,
        req: &InstalledCreateRequest,
        hold: impl FnOnce(&Connection) -> Result<G, Refusal>,
    ) -> Result<Result<Option<CreateReceipt>, Refusal>> {
        if self.admission_closed.load(Ordering::SeqCst) {
            return Ok(Err(Refusal::Shutdown));
        }
        let seconds = if req.ttl_seconds == 0 {
            DEFAULT_LEASE_SECONDS
        } else {
            req.ttl_seconds
        };
        if validate_principal(&scope.principal).is_err() || lease(0, Some(seconds)).is_err() {
            return Ok(Err(Refusal::Invalid));
        }
        self.store.read_only(|db| {
            let _guard = match hold(db) {
                Ok(guard) => guard,
                Err(reason) => return Ok(Err(reason)),
            };
            let now = utc(self.clock.now())?;
            match installed_linux::scoped_replay(
                db,
                scope,
                req.request_id,
                Subject::Template(req.template_id, clone_ttl_digest(seconds)),
                Action::Clone as i64,
                now,
            )? {
                Ok(Some(prior)) => Ok(Ok(Some((prior.operation.id, prior.lease_end)))),
                Err(reason) => Ok(Err(reason)),
                Ok(None) => Ok(self
                    .check_installed_create_capacity(db, scope, req)?
                    .map(|()| None)),
            }
        })
    }

    /// Admit an installed Linux TEST clone inside the write fence and single VM DB
    /// transaction, holding the caller's release-gate commit guard ACROSS `tx.commit()`.
    /// `storage` borrows the writer epoch and selects a scope only after replay and capacity.
    pub(crate) fn installed_admit_create<G>(
        &self,
        scope: &InstalledScope,
        req: &InstalledCreateRequest,
        storage: &dyn InstalledStorageAdmission,
        hold_commit: impl Fn(&Connection) -> Result<G, Refusal>,
    ) -> Result<Result<InstalledCreateAdmission, Refusal>> {
        if self.admission_closed.load(Ordering::SeqCst) {
            return Ok(Err(Refusal::Shutdown));
        }
        let seconds = if req.ttl_seconds == 0 {
            DEFAULT_LEASE_SECONDS
        } else {
            req.ttl_seconds
        };
        if validate_principal(&scope.principal).is_err() || lease(0, Some(seconds)).is_err() {
            return Ok(Err(Refusal::Invalid));
        }
        let digest = clone_ttl_digest(seconds);
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        map_full(self.store.transact_guarded(
            |db| {
                let entry_guard = match hold_commit(db) {
                    Ok(guard) => guard,
                    Err(reason) => return Ok(Err(reason)),
                };
                drop(entry_guard);
                let now = utc(self.clock.now())?;
                let subject = Subject::Template(req.template_id, digest);
                match installed_linux::scoped_replay(
                    db,
                    scope,
                    req.request_id,
                    subject,
                    Action::Clone as i64,
                    now,
                )? {
                    Ok(Some(prior)) => {
                        let _replay_guard = match hold_commit(db) {
                            Ok(guard) => guard,
                            Err(reason) => return Ok(Err(reason)),
                        };
                        return Ok(Ok(InstalledCreateAdmission::Existing(
                            prior.operation,
                            prior.lease_end,
                        )));
                    }
                    Err(reason) => return Ok(Err(reason)),
                    Ok(None) => {}
                }
                if self.admission_closed.load(Ordering::SeqCst)
                    || gate.rejects_fresh()
                    || store::has_failed_clone_cleanup(db)?
                {
                    return Ok(Err(Refusal::Shutdown));
                }
                if let Err(reason) = self.check_installed_create_capacity(db, scope, req)? {
                    return Ok(Err(reason));
                }
                record_installed_create(db, (scope, storage), req, seconds, subject, now)
            },
            |db| {
                if self.admission_closed.load(Ordering::SeqCst) {
                    return Err(InstalledAuthAbort(Refusal::Shutdown).into());
                }
                hold_commit(db).map_err(|reason| InstalledAuthAbort(reason).into())
            },
        ))
        .or_else(map_auth_abort)
    }

    fn check_installed_create_capacity(
        &self,
        db: &Connection,
        scope: &InstalledScope,
        req: &InstalledCreateRequest,
    ) -> Result<Result<(), Refusal>> {
        if req.template_id != scope.template_id {
            return Ok(Err(Refusal::NotFound));
        }
        let (golden, proof) = req.golden;
        if golden.disk.generation != golden.vars.generation
            || golden.disk.generation != scope.golden_generation
            || store::count(
                db,
                "SELECT count(*) FROM vm_build_intents b JOIN vm_generations g ON g.build_id=b.id
                 WHERE b.template_id=?1 AND b.state='sealed' AND g.active=1 AND g.id=?2",
                params![req.template_id, golden.disk.generation],
            )? != 1
            || !store::evidence_matches(db, golden.disk, proof[0], "sealed")?
            || !store::evidence_matches(db, golden.vars, proof[1], "sealed")?
        {
            return Ok(Err(Refusal::NotFound));
        }
        if store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
            >= store::MAX_CALLER_PENDING
        {
            return Ok(Err(Refusal::PendingFull));
        }
        if store::count(
            db,
            "SELECT EXISTS(SELECT 1 FROM vm_build_intents WHERE state<>'sealed')
             OR EXISTS(SELECT 1 FROM vm_static_instances WHERE state IN (0,2,3))
             OR EXISTS(SELECT 1 FROM vm_operations WHERE status=0 AND binding_kind='template')",
            [],
        )? != 0
        {
            return Ok(Err(Refusal::Busy));
        }
        let capacity = match self.policy.host(req.host, req.resources) {
            Ok(capacity) => capacity,
            Err(reason) => return Ok(Err(reason)),
        };
        if let Err(reason) = self.validate_disk(db, capacity, req.disk)? {
            return Ok(Err(reason));
        }
        Ok(Ok(()))
    }

    /// Publish an admitted installed clone through the F-2a storage custody chain,
    /// holding `hold_commit` ACROSS `tx.commit()`.
    pub(crate) fn installed_publish_create_guarded<G>(
        &self,
        scope: &InstalledScope,
        plan: &InstalledCreatePlan,
        custody: &PreparedCloneCustody,
        session: &dyn installed_linux::CreateSession,
        hold_commit: impl FnOnce(&Connection) -> Result<G, Refusal>,
    ) -> Result<Result<(Status, CommittedClone), Refusal>> {
        self.store
            .transact_guarded(
                |db| {
                    let now = utc(self.clock.now())?;
                    let input = PublishCloneInput {
                        operation: plan.operation.id,
                        activity_id: plan.operation.receipt.activity_id,
                        vm_id: plan.owned_vm.vm_id,
                        claim_scope: plan.owned_vm.claim,
                        slots: plan.slots,
                        custody: *custody,
                        disk: plan.disk,
                    };
                    let row = plan_enroll_row(db, plan)?;
                    ensure!(
                        row.enrollment_id == scope.enrollment_id
                            && row.generation == plan.owned_vm.generation
                            && row.state == OutboxState::Pending
                            && row.expires_ms == Some(plan.expires_ms)
                            && row.live_key == plan.operation.id
                            && now < plan.expires_ms,
                        "create outside scope or expired"
                    );
                    session.verify_prepared(db, plan, custody)?;
                    let committed = installed_linux::publish_storage_clone(db, scope, &input, now)?;
                    installed_linux::transition_outbox(db, &row, OutboxState::Dispatched, false)?;
                    Ok(Ok((Status::Succeeded, committed)))
                },
                |db| hold_commit(db).map_err(|reason| InstalledAuthAbort(reason).into()),
            )
            .or_else(map_auth_abort)
    }

    /// Settle a failed clone preparation privately. Preserves member identities and
    /// `held_generation` (`recovering=1`) when cleanup is unconfirmed.
    pub(crate) fn installed_fail_create(
        &self,
        plan: &InstalledCreatePlan,
        unconfirmed_custody: Option<&PreparedCloneCustody>,
        cleanup_confirmed: bool,
        cause: Option<FailureReason>,
    ) -> Result<Status> {
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            let row = plan_enroll_row(db, plan)?;
            // A lost publication reply must never demote a committed clone to recovery.
            if row.state != OutboxState::Pending {
                let principal: String = db.query_row(
                    "SELECT principal FROM installed_linux_vms
                     WHERE vm_id=?1 AND enrollment_id=?2 AND create_operation=?3",
                    params![row.vm_id, row.enrollment_id, row.operation_id],
                    |r| r.get(0),
                )?;
                let committed = CommittedClone::read(
                    db,
                    &principal,
                    row.vm_id,
                    row.generation,
                    row.operation_id,
                    now,
                )?;
                ensure!(
                    matches!(row.state, OutboxState::Dispatched | OutboxState::Settled)
                        && committed.is_some_and(|clone| {
                            clone.scope == row.claim_scope
                                && clone.activity == row.activity_id
                                && clone.slots == plan.slots
                                && clone.disk == plan.disk
                        }),
                    "create no longer pending"
                );
                return Ok(Status::Succeeded);
            }
            let status = if let Some(custody) = unconfirmed_custody {
                installed_linux::preserve_unconfirmed_preparation(
                    db,
                    plan.owned_vm.claim,
                    plan.operation.id,
                    custody,
                )?;
                store::abandon_inactive(db, Some(plan.slots.disk.generation))?;
                let status = store::settle_with_script(
                    db,
                    plan.operation.receipt.activity_id,
                    now,
                    Completion::CleanupUnconfirmed,
                    None,
                    cause,
                )?;
                store::require_headroom(db)?;
                status
            } else if !cleanup_confirmed {
                installed_linux::settle_failed_storage_allocation(db, plan.operation.id, false)?;
                store::abandon_inactive(db, Some(plan.slots.disk.generation))?;
                let status = store::settle_with_script(
                    db,
                    plan.operation.receipt.activity_id,
                    now,
                    Completion::CleanupUnconfirmed,
                    None,
                    cause,
                )?;
                store::require_headroom(db)?;
                status
            } else {
                installed_linux::settle_failed_storage_allocation(db, plan.operation.id, true)?;
                store::settle_clone(
                    db,
                    plan.operation.receipt.activity_id,
                    plan.slots,
                    None,
                    true,
                    now,
                    cause,
                )?
            };
            installed_linux::transition_outbox(db, &row, OutboxState::Failed, false)?;
            Ok(status)
        })
    }

    /// Record the affirmative durable fact that F-1 enrollment is being attempted (`state=1`).
    pub(crate) fn installed_mark_enrolling(&self, vm_id: Id) -> Result<()> {
        self.store
            .transact(|db| installed_linux::advance_boot_delivery_state(db, vm_id, 1))
    }

    /// Admit an installed Linux TEST Start or Stop inside the write fence and single VM DB
    /// transaction, holding the caller's release-gate commit guard ACROSS `tx.commit()`.
    pub(crate) fn installed_admit_start_stop<G>(
        &self,
        scope: &InstalledScope,
        req: &InstalledRunRequest,
        hold_commit: impl Fn(&Connection) -> Result<G, Refusal>,
    ) -> Result<Result<InstalledRunAdmission, Refusal>> {
        ensure!(
            matches!(req.action, Action::Start | Action::Stop),
            "installed_admit_start_stop requires Start or Stop"
        );
        if self.admission_closed.load(Ordering::SeqCst) {
            return Ok(Err(Refusal::Shutdown));
        }
        if validate_principal(&scope.principal).is_err() {
            return Ok(Err(Refusal::NotFound));
        }
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        map_full(self.store.transact_guarded(
            |db| {
                let entry_guard = match hold_commit(db) {
                    Ok(guard) => guard,
                    Err(reason) => return Ok(Err(reason)),
                };
                drop(entry_guard);
                let now = utc(self.clock.now())?;
                let subject = Subject::Vm(req.vm_id);
                match installed_linux::scoped_replay(
                    db,
                    scope,
                    req.request_id,
                    subject,
                    req.action as i64,
                    now,
                )? {
                    Ok(Some(prior)) => {
                        let _replay_guard = match hold_commit(db) {
                            Ok(guard) => guard,
                            Err(reason) => return Ok(Err(reason)),
                        };
                        return Ok(Ok(InstalledRunAdmission::Existing(prior.operation)));
                    }
                    Err(reason) => return Ok(Err(reason)),
                    Ok(None) => {}
                }
                if self.admission_closed.load(Ordering::SeqCst) || gate.rejects_fresh() {
                    return Ok(Err(Refusal::Shutdown));
                }
                let Some(scoped_vm) = installed_linux::load_scoped_vm(db, scope, req.vm_id)? else {
                    if installed_linux::scoped_get(db, scope, req.vm_id, now)?.is_some() {
                        return Ok(Err(Refusal::Expired));
                    }
                    return Ok(Err(Refusal::NotFound));
                };
                if store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
                    >= store::MAX_CALLER_PENDING
                {
                    return Ok(Err(Refusal::PendingFull));
                }
                if req.action == Action::Start
                    && let Err(reason) = self.policy.host(req.host, req.resources)
                {
                    return Ok(Err(reason));
                }
                let request = Request {
                    principal: &scope.principal,
                    request_id: req.request_id,
                    vm: req.vm_id,
                    disk: DiskClaim::default(),
                    operation: if req.action == Action::Start {
                        Operation::Start
                    } else {
                        Operation::Stop
                    },
                };
                match target(db, &request, now)? {
                    Ok(Target::Existing) => {}
                    Ok(Target::Clone { .. } | Target::Static) => {
                        anyhow::bail!("unexpected non-TEST target");
                    }
                    Err(reason) => return Ok(Err(reason)),
                }
                let binding = store::Binding {
                    principal: &scope.principal,
                    key: req.request_id,
                    subject,
                    action: req.action as i64,
                };
                record_installed_run(db, scope, &scoped_vm, req, &binding, now)
            },
            |db| {
                if self.admission_closed.load(Ordering::SeqCst) {
                    return Err(InstalledAuthAbort(Refusal::Shutdown).into());
                }
                hold_commit(db).map_err(|reason| InstalledAuthAbort(reason).into())
            },
        ))
        .or_else(map_auth_abort)
    }

    /// Record a Start or Restart boot epoch in `linux_test_run_v1` AND persist its durable
    /// `BootIntent` on the exact pending Start outbox row in ONE guarded VM transaction.
    /// Keeps both `hold_commit` and any `RestartMediaProof` alive across `tx.commit()`.
    /// Replaying the identical intent returns the same `BootIntent` without advancing the epoch;
    /// changed tuples, occupied scopes, or unconfirmed earlier handoffs refuse.
    pub(crate) fn installed_record_boot_epoch<G>(
        &self,
        scope: &InstalledScope,
        plan: &InstalledRunPlan,
        boot_id: Id,
        checkpoint_restart: impl FnOnce(&CommittedClone, BootEpoch) -> Result<RestartMediaProof>,
        hold_commit: impl FnOnce(&Connection) -> Result<G, Refusal>,
    ) -> Result<Result<BootIntent, Refusal>> {
        if self.admission_closed.load(Ordering::SeqCst) {
            return Ok(Err(Refusal::Shutdown));
        }
        ensure!(boot_id != [0; 16], "boot identity must be nonzero");
        // Read the exact restart tuple, then reopen media while the store
        // is unlocked. The transaction below checks the same tuple again.
        let restart = self.store.read_only(|db| {
            let (vm, _, existing) = boot_source(db, scope, plan)?;
            if existing.is_some() {
                return Ok(None);
            }
            current_boot_with_release(db, vm.claim_scope)?
                .map(|(prior, owner)| {
                    ensure!(owner.is_some(), "previous boot epoch unreleased");
                    let now = utc(self.clock.now())?;
                    let committed = boot_clone(db, scope, &vm, now)?;
                    require_released_boot(db, vm.claim_scope, prior)?;
                    committed.restart_charge(db, prior, now)?;
                    Ok((committed, prior))
                })
                .transpose()
        })?;
        // Exclude writer turnover, disposal and guest reservation through the
        // last transferred descriptor's close, including on rollback. This is
        // a separate, nonblocking admission gate, never the SQLite mutex.
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        ))]
        let _restart_admission = restart
            .as_ref()
            .map(|_| self.store.storage_admission())
            .transpose()?;
        let checkpoint = restart
            .map(|(committed, prior)| {
                let proof = checkpoint_restart(&committed, prior)?;
                Ok::<_, anyhow::Error>((committed, prior, proof))
            })
            .transpose()?;
        let outcome = map_full(self.store.transact_guarded(
            |db| {
                let now = utc(self.clock.now())?;
                record_boot_epoch_in_tx(db, scope, plan, boot_id, now, checkpoint)
            },
            |db| {
                if self.admission_closed.load(Ordering::SeqCst) {
                    return Err(InstalledAuthAbort(Refusal::Shutdown).into());
                }
                hold_commit(db).map_err(|reason| InstalledAuthAbort(reason).into())
            },
        ))
        .or_else(map_auth_abort)?;
        match outcome {
            Ok((intent, held_proof)) => {
                // Release reopened restart custody handles strictly AFTER `tx.commit()` and guard drop.
                drop(held_proof);
                Ok(Ok(intent))
            }
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// (a) Reconcile confirmed Start non-delivery in one transaction (shared by synchronous
    /// submit failure and crash reopen): undoes/restores the exact tentative epoch, marks the
    /// activity `Interrupted`, keeps the VM stopped & prepared, and marks the outbox `settled`.
    pub(crate) fn installed_reconcile_start_non_delivery(
        &self,
        scope: &InstalledScope,
        operation_id: Id,
        cause: Option<FailureReason>,
    ) -> Result<Status> {
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            boot_intent::reconcile_start_non_delivery_in_tx(db, scope, operation_id, cause, now)
        })
    }

    /// (b) Reconcile exact F-1 acceptance for an in-flight Start operation.
    pub(crate) fn installed_reconcile_start_accepted(
        &self,
        scope: &InstalledScope,
        operation_id: Id,
        boot_id: Id,
    ) -> Result<BootIntent> {
        self.store.transact(|db| {
            boot_intent::reconcile_start_accepted_in_tx(db, scope, operation_id, boot_id)
        })
    }

    /// (c) Record uncertain Start delivery without compensating storage or settling the outbox.
    pub(crate) fn installed_reconcile_start_uncertain(
        &self,
        scope: &InstalledScope,
        operation_id: Id,
    ) -> Result<StartReconciliationStatus> {
        self.store
            .transact(|db| boot_intent::reconcile_start_uncertain_in_tx(db, scope, operation_id))
    }

    /// Read API distinguishing (a) confirmed non-delivery, (b) exact F-1 acceptance/completion,
    /// and (c) unreconciled uncertainty.
    #[cfg(test)]
    pub(crate) fn installed_start_reconciliation_status(
        &self,
        scope: &InstalledScope,
        operation_id: Id,
    ) -> Result<Option<StartReconciliationStatus>> {
        self.store
            .read_only(|db| boot_intent::read_start_reconciliation(db, scope, operation_id))
    }

    /// Verify a Stop targets the exact live storage boot epoch before F-1 submission commits.
    pub(crate) fn installed_verify_stop_boot(&self, vm_id: Id, boot_id: Id) -> Result<BootEpoch> {
        self.store.read_only(|db| {
            let (_, claim_scope, _) = installed_linux::load_vm_storage_meta(db, vm_id)?
                .ok_or_else(|| anyhow::anyhow!("installed VM storage metadata missing"))?;
            let boot = current_boot(db, claim_scope)?
                .ok_or_else(|| anyhow::anyhow!("no active storage boot epoch to stop"))?;
            ensure!(
                boot.request.boot == boot_id,
                "stop boot identity mismatch with storage epoch"
            );
            Ok(boot)
        })
    }

    /// Project a Start/Stop completion from the F-1 live journal into `activity.sqlite3`.
    pub(crate) fn installed_settle_run(&self, settlement: RunSettlement) -> Result<Status> {
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            settle_run_in_tx(db, settlement, now)
        })
    }

    /// Move the exact existing scoped outbox `row` along an allowed edge and prune within
    /// `scope`. Never consumes a durable Start boot intent; reconciliation APIs own that.
    pub(crate) fn installed_mark_outbox(
        &self,
        scope: &InstalledScope,
        row: &OutboxRecord,
        state: OutboxState,
    ) -> Result<()> {
        ensure!(
            (row.enrollment_id, row.owner_id) == (scope.enrollment_id, scope.owner_id),
            "outbox row outside installed scope"
        );
        self.store.transact(|db| {
            installed_linux::transition_outbox(db, row, state, false)?;
            if matches!(state, OutboxState::Settled | OutboxState::Failed) {
                installed_linux::prune_outbox(db, scope.enrollment_id, scope.owner_id)?;
            }
            Ok(())
        })
    }

    /// Load pending/dispatched/unreconciled outbox intents for startup reconciliation.
    pub(crate) fn installed_pending_outbox(
        &self,
        scope: &InstalledScope,
    ) -> Result<Vec<OutboxRecord>> {
        self.store
            .read_only(|db| installed_linux::pending_outbox(db, scope))
    }

    /// List all live scoped VMs (used by the internal expiry scheduler and recovery).
    pub(crate) fn installed_live_vms(&self, scope: &InstalledScope) -> Result<Vec<ScopedVmRecord>> {
        self.store
            .read_only(|db| installed_linux::list_live_scoped_vms(db, scope))
    }

    /// Claim due leases STRICTLY within `scope` (`ReleaseRoute::Expiry` path).
    pub(crate) fn installed_begin_expiry(
        &self,
        scope: &InstalledScope,
        now_ms: i64,
    ) -> Result<Vec<(OwnedTestVm, ExpiryClaim)>> {
        self.store.transact(|db| {
            let claimed = installed_linux::scoped_expiry_claims(db, scope, now_ms)?;
            Ok(claimed
                .into_iter()
                .map(|(record, claim)| {
                    (
                        OwnedTestVm {
                            owner: record.owner_id,
                            vm_id: record.vm_id,
                            generation: record.generation,
                            claim: record.claim_scope,
                        },
                        claim,
                    )
                })
                .collect())
        })
    }

    /// Affirmative durable check for confirmed-absent F-1 expiry disposal:
    /// returns `true` ONLY when `boot_delivery_state == 0` AND zero epochs or Start/Stop activities exist.
    pub(crate) fn installed_vm_is_unstarted_for_expiry(&self, vm_id: Id) -> Result<bool> {
        self.store.read_only(|db| {
            Ok(db.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM installed_linux_vms s
                     WHERE s.vm_id=?1 AND s.boot_delivery_state=0
                       AND NOT EXISTS(SELECT 1 FROM linux_test_run_v1 r WHERE r.scope_id=s.claim_scope)
                       AND NOT EXISTS(SELECT 1 FROM activity a WHERE a.vm=?1 AND a.action IN (3,4))
                 )",
                [vm_id],
                |r| r.get(0),
            )?)
        })
    }

    /// Commit tombstone and release charge ONLY AFTER verified release and exact disposal-owner proof.
    /// Both branches first require the installed VM to belong to `scope` and `claim` to be its
    /// actual current cleanup owner. Prepared clones also prove `disposal_owner == claim` and an
    /// exact released boot; without a prepared hold, any attributable allocation work is retained.
    pub(crate) fn installed_complete_expiry(
        &self,
        scope: &InstalledScope,
        claim: ExpiryClaim,
        verified_released_boot: Option<Id>,
        now_ms: i64,
    ) -> Result<()> {
        self.store.transact(|db| {
            let Some(vm) = installed_linux::load_scoped_vm(db, scope, claim.vm)? else {
                // Storage custody may have committed the exact disposal,
                // cleanup activity and scoped tombstone before the reply.
                ensure!(
                    installed_linux::storage_expiry_receipt(
                        db,
                        scope,
                        claim.vm,
                        claim.activity_id
                    )?,
                    "expiry VM has no installed origin in scope"
                );
                return installed_linux::complete_expiry_outbox(db, scope, claim.vm);
            };
            let (create_op, claim_scope) = (vm.create_operation, vm.claim_scope);
            let owns: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM vm_instances WHERE id=?1 AND principal=?2
                 AND state=4 AND cleanup_route='lease' AND cleanup_id=?3)",
                params![claim.vm, scope.principal, claim.activity_id],
                |r| r.get(0),
            )?;
            ensure!(owns, "expiry claim is not the VM's current cleanup owner");
            if installed_linux::has_prepared_allocation(db, claim.vm)? {
                let boot = current_boot_with_release(db, claim_scope)?;
                let proven = match (boot, verified_released_boot) {
                    (Some((b, _)), Some(v)) => b.request.boot == v,
                    (Some((_, released)), None) => released.is_some(),
                    (None, v) => v.is_none(),
                };
                ensure!(proven, "expiry disposal lacks exact boot release proof");
                let owner = disposal_owner(db, create_op, claim_scope)?.ok_or_else(|| {
                    anyhow::anyhow!("expiry disposal lacks verified release owner proof")
                })?;
                ensure!(
                    owner.activity == claim.activity_id,
                    "expiry disposal release owner does not match cleanup claim"
                );
                pin_disposal_release(db, create_op, claim_scope, owner)?;
                db.execute(
                    "UPDATE linux_test_allocation_v1 SET recovering=1 WHERE operation=?1",
                    [create_op],
                )?;
                settle_released_scoped(db, create_op, owner, scope, now_ms)?;
            } else {
                let ambiguous: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1
                     WHERE (vm=?1 OR scope_id=?2 OR operation=?3)
                       AND (state<>'settled' OR held_generation IS NOT NULL))",
                    params![claim.vm, claim_scope, create_op],
                    |r| r.get(0),
                )?;
                ensure!(!ambiguous, "expiry retains ambiguous allocation work");
                store::record_expired_scoped(db, claim, scope, now_ms)?;
            }
            installed_linux::complete_expiry_outbox(db, scope, claim.vm)
        })
    }

    /// Reconcile a recovered VM back to stopped state after F-1 proves release on startup,
    /// requiring an exact `released_boot_id` match when an active storage boot epoch exists.
    pub(crate) fn installed_complete_recovery(
        &self,
        vm_id: Id,
        released_boot_id: Option<Id>,
        now_ms: i64,
    ) -> Result<()> {
        self.store.transact(|db| {
            let cleanup_id: Option<i64> = db
                .query_row(
                    "SELECT cleanup_id FROM vm_instances WHERE id=?1 AND state=3",
                    [vm_id],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            if let Some(activity_id) = cleanup_id {
                ensure!(
                    installed_linux::has_prepared_allocation(db, vm_id)?,
                    "startup recovery missing prepared Linux storage allocation"
                );
                let (create_op, claim_scope, _) = installed_linux::load_vm_storage_meta(db, vm_id)?
                    .ok_or_else(|| anyhow::anyhow!("startup recovery missing VM storage metadata"))?;
                if let Some(boot) = current_boot(db, claim_scope)? {
                    let verified_boot = released_boot_id.ok_or_else(|| {
                        anyhow::anyhow!(
                            "startup Stopped observation lacks F-1 boot release receipt"
                        )
                    })?;
                    ensure!(
                        boot.request.boot == verified_boot,
                        "startup Stopped release boot identity mismatches storage boot epoch"
                    );
                    let owner = ReleaseOwner {
                        activity: activity_id,
                        route: ReleaseRoute::Recovery,
                        boot: Some(boot),
                    };
                    release_boot(db, create_op, claim_scope, owner, now_ms)?;
                } else {
                    ensure!(
                        released_boot_id.is_none(),
                        "startup Stopped observation supplied boot release for missing storage epoch"
                    );
                    store::record_recovered(
                        db,
                        crate::vm::RecoveryClaim {
                            vm: vm_id,
                            activity_id,
                        },
                        now_ms,
                    )?;
                }
            }
            Ok(())
        })
    }

    /// Re-verify held `activity.sqlite3` and `activity.lock` identities on disk.
    pub(crate) fn installed_verify_store_custody(&self, vm_dir: &Path) -> Result<()> {
        self.store.verify_custody(vm_dir)
    }

    /// Record a bounded refusal for an installed Linux VM call while holding the caller's
    /// live release-gate commit guard ACROSS `tx.commit()`.
    pub(crate) fn installed_refusal<G>(
        &self,
        scope: &InstalledScope,
        action: i64,
        vm_id: Option<Id>,
        reason: Refusal,
        hold_commit: impl FnOnce(&Connection) -> Result<G, Refusal>,
    ) -> Result<Result<(), Refusal>> {
        map_full(self.store.transact_guarded(
            |db| {
                store::require_headroom(db)?;
                let now = utc(self.clock.now())?;
                let scoped_vm = match vm_id {
                    Some(id) if installed_linux::scoped_get(db, scope, id, now)?.is_some() => {
                        Some(id)
                    }
                    _ => None,
                };
                store::refusal_for(db, &scope.principal, scoped_vm, action, now, reason)?;
                Ok(Ok(()))
            },
            |db| hold_commit(db).map_err(|r| InstalledAuthAbort(r).into()),
        ))
        .or_else(map_auth_abort)
    }

    /// Check whether a sealed Ubuntu `x86_64` template matches the enrolled scope.
    pub(crate) fn installed_catalog_template(
        &self,
        scope: &InstalledScope,
    ) -> Result<Option<String>> {
        self.store.read_only(|db| {
            Ok(db
                .query_row(
                    "SELECT b.recipe_id
                     FROM vm_build_intents b
                     JOIN vm_templates t ON t.id=b.template_id
                     JOIN vm_generations g ON g.build_id=b.id
                     WHERE b.template_id=?1 AND b.state='sealed' AND t.guest=1
                       AND g.id=?2 AND g.active=1",
                    params![scope.template_id, scope.golden_generation],
                    |row| row.get(0),
                )
                .optional()?)
        })
    }

    /// Seed a sealed Ubuntu template into the VM store (for isolated installed tests/rehearsal).
    #[cfg(test)]
    pub(crate) fn installed_seed_template(
        &self,
        template_id: Id,
        golden_generation: Id,
        recipe_id: &str,
        recipe_digest: [u8; 32],
    ) -> Result<()> {
        self.store.transact(|db| {
            let build_id = nonzero_id()?;
            let disk_key = nonzero_id()?;
            let vars_key = nonzero_id()?;
            db.execute(
                "INSERT OR IGNORE INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
                 VALUES(?1,1,?2,?3,?4,4096)",
                params![template_id, recipe_digest, [0x11u8; 32], [0x22u8; 32]],
            )?;
            db.execute(
                "INSERT OR IGNORE INTO vm_build_intents(
                    id,operation_id,recipe_id,recipe_digest,staging_bytes,template_id,health_verified,state
                 ) VALUES(?1,NULL,?2,?3,0,?4,1,'sealed')",
                params![build_id, recipe_id, recipe_digest, template_id],
            )?;
            let actual_build: Id = db.query_row(
                "SELECT id FROM vm_build_intents WHERE template_id=?1",
                [template_id],
                |row| row.get(0),
            )?;
            db.execute(
                "INSERT OR IGNORE INTO vm_generations(id,build_id,vm_id,generation,active)
                 VALUES(?1,?2,NULL,1,1)",
                params![golden_generation, actual_build],
            )?;
            db.execute(
                "INSERT OR IGNORE INTO vm_artifacts(
                    generation_id,role,object_key,state,volume_id,directory_id,file_id,content_digest,bytes
                 ) VALUES(?1,'disk',?2,'sealed',?3,?4,?5,?6,2048)",
                params![
                    golden_generation,
                    disk_key,
                    7u64.to_be_bytes(),
                    [2u8; 16],
                    [3u8; 16],
                    [0x11u8; 32]
                ],
            )?;
            db.execute(
                "INSERT OR IGNORE INTO vm_artifacts(
                    generation_id,role,object_key,state,volume_id,directory_id,file_id,content_digest,bytes
                 ) VALUES(?1,'vars',?2,'sealed',?3,?4,?5,?6,2048)",
                params![
                    golden_generation,
                    vars_key,
                    7u64.to_be_bytes(),
                    [2u8; 16],
                    [4u8; 16],
                    [0x22u8; 32]
                ],
            )?;
            Ok(())
        })
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl<C: Clock> VmController<C> {
    /// Record the verified installed golden: its template, sealed build, active golden
    /// generation and both sealed artifacts, in one transaction under the normal gate,
    /// headroom, disk policy and template limit. An existing template answers `Busy` and
    /// writes nothing; the caller then accepts only an exactly identical record
    /// ([`Self::installed_golden_is_recorded`]).
    pub(crate) fn record_installed_sealed_golden(
        &self,
        golden: &crate::vm::linux_installed::GoldenPublication,
    ) -> Result<Result<(), Refusal>> {
        let Some(rows) = installed_golden_rows(golden) else {
            return Ok(Err(Refusal::Invalid));
        };
        let template = &golden.template;
        let closed = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        if closed.rejects_fresh() {
            return Ok(Err(Refusal::Shutdown));
        }
        let result = self.store.transact(|db| {
            if store::has_failed_clone_cleanup(db)? {
                return Ok(Err(Refusal::Shutdown));
            }
            store::require_headroom(db)?;
            let now = utc(self.clock.now())?;
            if let Err(reason) = self.validate_disk(db, golden.capacity, template.disk)? {
                return Ok(Err(reason));
            }
            if store::count(
                db,
                "SELECT (SELECT count(*) FROM vm_templates)
                + (SELECT count(*) FROM vm_build_intents WHERE state<>'sealed')",
                [],
            )? >= 4
            {
                return Ok(Err(Refusal::TemplateLimit));
            }
            let written = db.execute(
                "INSERT INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
                 VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
                params![
                    template.id,
                    template.guest as i64,
                    template.recipe_digest,
                    template.disk_digest,
                    template.vars_digest,
                    template.disk.persistent()
                ],
            )?;
            if written == 0 {
                return Ok(Err(Refusal::Busy));
            }
            let build = nonzero_id()?;
            db.execute(
                "INSERT INTO vm_build_intents(
                    id,operation_id,recipe_id,recipe_digest,staging_bytes,template_id,
                    health_verified,state
                 ) VALUES(?1,NULL,?2,?3,0,?4,1,'sealed')",
                params![build, golden.recipe_id, template.recipe_digest, template.id],
            )?;
            db.execute(
                "INSERT INTO vm_generations(id,build_id,vm_id,generation,active)
                 VALUES(?1,?2,NULL,?3,1)",
                params![golden.generation, build, rows.media_generation],
            )?;
            for ((slot, evidence), bytes) in [golden.slots.disk, golden.slots.vars]
                .into_iter()
                .zip(golden.evidence)
                .zip(rows.bytes)
            {
                db.execute(
                    "INSERT INTO vm_artifacts(
                        generation_id,role,object_key,state,volume_id,directory_id,file_id,
                        content_digest,bytes
                     ) VALUES(?1,?2,?3,'sealed',?4,?5,?6,?7,?8)",
                    params![
                        golden.generation,
                        slot.role,
                        slot.key,
                        evidence.identity.volume.to_be_bytes(),
                        evidence.directory,
                        evidence.identity.file,
                        evidence.pin.sha256,
                        bytes
                    ],
                )?;
            }
            let id = store::activity(db, "arxd", template.id, Action::SealTemplate, now)?;
            store::finish(db, id, Status::Succeeded, now, None)?;
            store::require_headroom(db)?;
            Ok(Ok(()))
        });
        map_full(result)
    }

    /// Whether the sealed record equals `golden` in every column that
    /// [`Self::record_installed_sealed_golden`] writes from it, in all four tables.
    pub(crate) fn installed_golden_is_recorded(
        &self,
        golden: &crate::vm::linux_installed::GoldenPublication,
    ) -> Result<bool> {
        let Some(rows) = installed_golden_rows(golden) else {
            return Ok(false);
        };
        let template = &golden.template;
        self.store.read_only(|db| {
            let record: bool = db.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM vm_templates t
                    JOIN vm_build_intents b ON b.template_id=t.id
                    JOIN vm_generations g ON g.build_id=b.id
                    WHERE t.id=?1 AND t.guest=?2 AND t.recipe_digest=?3
                      AND t.disk_digest=?4 AND t.vars_digest=?5 AND t.bytes=?6
                      AND b.recipe_id=?7 AND b.recipe_digest=?3 AND b.staging_bytes=0
                      AND b.health_verified=1 AND b.state='sealed'
                      AND g.id=?8 AND g.generation=?9 AND g.active=1)",
                params![
                    template.id,
                    template.guest as i64,
                    template.recipe_digest,
                    template.disk_digest,
                    template.vars_digest,
                    template.disk.persistent(),
                    golden.recipe_id,
                    golden.generation,
                    rows.media_generation
                ],
                |row| row.get(0),
            )?;
            let mut artifacts = 0;
            for ((slot, evidence), bytes) in [golden.slots.disk, golden.slots.vars]
                .into_iter()
                .zip(golden.evidence)
                .zip(rows.bytes)
            {
                artifacts += store::count(
                    db,
                    "SELECT count(*) FROM vm_artifacts
                     WHERE generation_id=?1 AND role=?2 AND object_key=?3 AND state='sealed'
                       AND volume_id=?4 AND directory_id=?5 AND file_id=?6
                       AND content_digest=?7 AND bytes=?8",
                    params![
                        golden.generation,
                        slot.role,
                        slot.key,
                        evidence.identity.volume.to_be_bytes(),
                        evidence.directory,
                        evidence.identity.file,
                        evidence.pin.sha256,
                        bytes
                    ],
                )?;
            }
            Ok(record && artifacts == 2)
        })
    }
}

/// Checked column values of one installed golden, or `None` when any field is
/// empty, inconsistent or out of range.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
struct GoldenRows {
    media_generation: i64,
    bytes: [i64; 2],
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn installed_golden_rows(g: &crate::vm::linux_installed::GoldenPublication) -> Option<GoldenRows> {
    let t = &g.template;
    let [disk, vars] = g.evidence;
    let recipe = g.recipe_id.as_bytes();
    let valid = t.guest == crate::vm::Guest::UbuntuX86_64
        && t.id != [0; 16]
        && t.recipe_digest != [0; 32]
        && t.disk.images > 0
        && t.disk.staging == 0
        && g.generation != [0; 16]
        && (1..=64).contains(&recipe.len())
        && recipe
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && (g.slots.disk.role, g.slots.vars.role) == ("disk", "vars")
        && g.slots.disk.generation == g.generation
        && g.slots.vars.generation == g.generation
        && g.slots.disk.key != [0; 16]
        && g.slots.vars.key != [0; 16]
        && g.slots.disk.key != g.slots.vars.key
        && disk.pin.sha256 == t.disk_digest
        && vars.pin.sha256 == t.vars_digest
        && [disk, vars].iter().all(|e| {
            e.pin.size > 0
                && e.pin.sha256 != [0; 32]
                && e.identity.file != [0; 16]
                && e.directory != [0; 16]
        })
        && disk.identity != vars.identity;
    if !valid {
        return None;
    }
    Some(GoldenRows {
        media_generation: i64::try_from(g.media_generation).ok().filter(|n| *n > 0)?,
        bytes: [
            i64::try_from(disk.pin.size).ok()?,
            i64::try_from(vars.pin.size).ok()?,
        ],
    })
}

#[derive(Debug)]
struct InstalledAuthAbort(Refusal);

impl std::fmt::Display for InstalledAuthAbort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "installed release authorization lost before commit")
    }
}

impl std::error::Error for InstalledAuthAbort {}

fn map_auth_abort<T>(error: anyhow::Error) -> Result<Result<T, Refusal>> {
    match error.downcast::<InstalledAuthAbort>() {
        Ok(aborted) => Ok(Err(aborted.0)),
        Err(other) => Err(other),
    }
}

fn create_allocation(
    vm_id: Id,
    operation: &OperationRef,
    slots: PairSlots,
) -> Result<StorageAllocation> {
    let generation = slots.disk.generation;
    ensure!(
        slots.vars.generation == generation
            && slots.disk.key != slots.vars.key
            && slots.disk.key != [0; 16]
            && slots.vars.key != [0; 16],
        "invalid installed clone slots"
    );
    Ok(StorageAllocation {
        vm: vm_id,
        operation: operation.id,
        generation,
        activity: operation.receipt.activity_id,
        disk_key: slots.disk.key,
        vars_key: slots.vars.key,
    })
}

fn record_installed_create(
    db: &Connection,
    (scope, storage): (&InstalledScope, &dyn InstalledStorageAdmission),
    req: &InstalledCreateRequest,
    seconds: u64,
    subject: Subject<'_>,
    now: i64,
) -> Result<Result<InstalledCreateAdmission, Refusal>> {
    let vm_id = if req.vm_id == [0; 16] {
        nonzero_id()?
    } else {
        req.vm_id
    };
    let request = Request {
        principal: &scope.principal,
        request_id: req.request_id,
        vm: vm_id,
        disk: req.disk,
        operation: Operation::Clone {
            template: req.template_id,
            lease_seconds: Some(seconds),
        },
    };
    let target = match target(db, &request, now)? {
        Ok(target) => target,
        Err(reason) => return Ok(Err(reason)),
    };
    let Target::Clone { expires, .. } = target else {
        anyhow::bail!("invalid installed clone target");
    };
    let binding = store::Binding {
        principal: &scope.principal,
        key: req.request_id,
        subject,
        action: Action::Clone as i64,
    };
    if let Err(reason) = installed_linux::scoped_fresh_admission(db, scope, now)? {
        return Ok(Err(reason));
    }
    let operation = binding.record(db, now, Some(vm_id), Some(expires))?;
    target.insert(db, &request, operation.receipt.activity_id, req.resources)?;
    let slots = store::plan_clone(db, vm_id)?;
    let allocation = create_allocation(vm_id, &operation, slots)?;
    let generation = allocation.generation;
    let (held, storage_scope) = match storage.reserve(db, allocation)? {
        Ok(reserved) => reserved,
        Err(reason) => return Err(InstalledAuthAbort(reason).into()),
    };
    let claim_scope = storage_scope.id;
    let scoped = ScopedVmRecord {
        vm_id,
        enrollment_id: scope.enrollment_id,
        owner_id: scope.owner_id,
        generation,
        claim_scope,
        create_operation: operation.id,
        create_activity_id: operation.receipt.activity_id,
        expires_ms: expires,
    };
    if let Err(reason) =
        installed_linux::bind_storage_allocation(db, scope, &scoped, slots, held, storage_scope)?
    {
        return Err(InstalledAuthAbort(reason).into());
    }
    installed_linux::bind_vm(db, scope, scoped)?;
    installed_linux::bind_operation(db, scope, operation.id, vm_id, req.request_id, operation.id)?;
    installed_linux::insert_outbox(
        db,
        &OutboxRecord {
            operation_id: operation.id,
            enrollment_id: scope.enrollment_id,
            owner_id: scope.owner_id,
            vm_id,
            generation,
            claim_scope,
            activity_id: operation.receipt.activity_id,
            kind: OutboxKind::Enroll,
            live_key: operation.id,
            expires_ms: Some(expires),
            state: OutboxState::Pending,
            created_ms: now,
            boot_intent: None,
        },
    )?;
    store::require_headroom(db)?;
    Ok(Ok(InstalledCreateAdmission::Fresh(InstalledCreatePlan {
        owned_vm: OwnedTestVm {
            owner: scope.owner_id,
            vm_id,
            generation,
            claim: claim_scope,
        },
        operation,
        slots,
        disk: req.disk,
        expires_ms: expires,
    })))
}

fn record_installed_run(
    db: &Connection,
    scope: &InstalledScope,
    scoped_vm: &ScopedVmRecord,
    req: &InstalledRunRequest,
    binding: &store::Binding<'_>,
    now: i64,
) -> Result<Result<InstalledRunAdmission, Refusal>> {
    let vm_id = scoped_vm.vm_id;
    if let Err(reason) = installed_linux::scoped_fresh_admission(db, scope, now)? {
        return Ok(Err(reason));
    }
    let operation = binding.record(db, now, Some(vm_id), None)?;
    let live_key = operation.id;
    if req.action == Action::Start {
        installed_linux::advance_boot_delivery_state(db, vm_id, 2)?;
    }
    installed_linux::bind_operation(db, scope, operation.id, vm_id, req.request_id, live_key)?;
    installed_linux::insert_outbox(
        db,
        &OutboxRecord {
            operation_id: operation.id,
            enrollment_id: scope.enrollment_id,
            owner_id: scope.owner_id,
            vm_id,
            generation: scoped_vm.generation,
            claim_scope: scoped_vm.claim_scope,
            activity_id: operation.receipt.activity_id,
            kind: if req.action == Action::Start {
                OutboxKind::Start
            } else {
                OutboxKind::Stop
            },
            live_key,
            expires_ms: None,
            state: OutboxState::Pending,
            created_ms: now,
            boot_intent: None,
        },
    )?;
    store::require_headroom(db)?;
    Ok(Ok(InstalledRunAdmission::Fresh(InstalledRunPlan {
        owned_vm: OwnedTestVm {
            owner: scoped_vm.owner_id,
            vm_id: scoped_vm.vm_id,
            generation: scoped_vm.generation,
            claim: scoped_vm.claim_scope,
        },
        operation,
        live_key,
    })))
}

fn boot_source(
    db: &Connection,
    scope: &InstalledScope,
    plan: &InstalledRunPlan,
) -> Result<(ScopedVmRecord, OutboxRecord, Option<BootIntent>)> {
    let vm = installed_linux::load_scoped_vm(db, scope, plan.owned_vm.vm_id)?
        .ok_or_else(|| anyhow::anyhow!("installed VM missing for scope"))?;
    ensure!(
        vm.owner_id == plan.owned_vm.owner
            && vm.generation == plan.owned_vm.generation
            && vm.claim_scope == plan.owned_vm.claim,
        "installed Start plan mismatches scoped VM ownership"
    );
    let (outbox, existing) = boot_intent::load_start_outbox(db, scope, plan.operation.id)?
        .ok_or_else(|| anyhow::anyhow!("pending Start outbox row missing"))?;
    ensure!(
        outbox.vm_id == plan.owned_vm.vm_id
            && outbox.generation == plan.owned_vm.generation
            && outbox.claim_scope == plan.owned_vm.claim
            && outbox.activity_id == plan.operation.receipt.activity_id
            && outbox.live_key == plan.live_key
            && outbox.state == OutboxState::Pending
            && !boot_intent::has_other_unresolved_handoff(db, vm.claim_scope, plan.operation.id)?,
        "Start outbox row identity, state, or handoff conflict"
    );
    Ok((vm, outbox, existing))
}

fn boot_clone(
    db: &Connection,
    scope: &InstalledScope,
    vm: &ScopedVmRecord,
    now: i64,
) -> Result<CommittedClone> {
    crate::vm::linux_storage::verify_recorded_preparation(db, vm.claim_scope)?;
    CommittedClone::read(
        db,
        &scope.principal,
        vm.vm_id,
        vm.generation,
        vm.create_operation,
        now,
    )?
    .ok_or_else(|| anyhow::anyhow!("CommittedClone proof unavailable for boot"))
}

fn record_boot_epoch_in_tx(
    db: &Connection,
    scope: &InstalledScope,
    plan: &InstalledRunPlan,
    boot_id: Id,
    now: i64,
    checkpoint: Option<(CommittedClone, BootEpoch, RestartMediaProof)>,
) -> Result<Result<(BootIntent, Option<RestartMediaProof>), Refusal>> {
    let (vm, outbox, existing) = boot_source(db, scope, plan)?;
    let req = installed_linux::derive_boot_request(
        plan.operation.id,
        plan.operation.receipt.activity_id,
        boot_id,
    );
    if let Some(intent) = existing {
        ensure!(
            intent.tentative.request == req
                && current_boot_with_release(db, vm.claim_scope)? == Some((intent.tentative, None)),
            "Start boot_intent replay tuple or storage epoch mismatch"
        );
        return Ok(Ok((intent, None)));
    }
    let committed = boot_clone(db, scope, &vm, now)?;
    let (intent, held_proof) =
        if let Some((prior, rel)) = current_boot_with_release(db, vm.claim_scope)? {
            let owner = rel.ok_or_else(|| anyhow::anyhow!("previous boot epoch unreleased"))?;
            require_released_boot(db, vm.claim_scope, prior)?;
            let _ = committed.restart_charge(db, prior, now)?;
            let (observed, prior_seen, proof) =
                checkpoint.ok_or_else(|| anyhow::anyhow!("restart media checkpoint is missing"))?;
            ensure!(
                observed == committed && prior_seen == prior && proof.proves(vm.claim_scope, prior),
                "restart media checkpoint proof does not match the released epoch"
            );
            let next = record_restart(db, vm.create_operation, vm.claim_scope, prior, req)?;
            (BootIntent::restart(next, prior, owner)?, Some(proof))
        } else {
            ensure!(checkpoint.is_none(), "restart source changed before commit");
            let _ = committed.boot_charge(db, now)?;
            let first = record_boot(db, vm.create_operation, vm.claim_scope, req)?;
            (BootIntent::first(first)?, None)
        };
    boot_intent::write_boot_intent(db, &outbox, intent)?;
    store::require_headroom(db)?;
    Ok(Ok((intent, held_proof)))
}
