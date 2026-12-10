//! Dual-journal reopen: reconcile pending Start/Stop outbox rows against the held F-1 live
//! journal BEFORE generic VM recovery, then finish enrollment/live-row recovery after open.
//! Only an intact, pre-existing journal holding the exact enrolled VM can prove non-delivery.
#![forbid(unsafe_code)]

use super::{
    DynLiveBackend, InstalledTestRuntime,
    delivery::{RunKey, extract_verified_completion},
};
use crate::{
    mcp::vm::linux_test_run::{
        Action as LiveAction, Completion as LiveCompletion, Observation as LiveObservation,
        OwnedTestVm, Receipt as LiveReceipt, SessionController,
    },
    store::vm::installed_linux::{
        self, EnrollmentInput, InstalledScope, OutboxKind, OutboxRecord, OutboxState,
        ScopedVmRecord, boot_intent,
    },
    vm::{Completion, FailureReason, pre_recover_run_in_tx},
};
use anyhow::Result;
use rusqlite::Connection;
use std::{
    cell::{Cell, RefCell},
    sync::Arc,
};

/// What the held live journal proves about one durable run row.
enum LiveEvidence {
    /// Pre-existing journal, exact enrolled VM present, operation absent.
    Absent,
    InFlight(LiveReceipt),
    Done(LiveReceipt, LiveCompletion),
    /// Missing, freshly created, mismatched or unreadable: never proves absence.
    Unknown,
}

/// Runs inside `VmController::open_with_pre_recovery`'s transaction, under exclusive startup
/// ownership of both journals and before any worker, observer or submission exists.
pub(super) struct StartupReconciler<'a> {
    sessions: &'a Arc<SessionController<DynLiveBackend>>,
    live_existed: bool,
    input: &'a EnrollmentInput<'a>,
    unresolved: Cell<bool>,
    resume: RefCell<Vec<RunKey>>,
}

/// Apply `f` atomically inside the enclosing transaction; a refusal rolls back only its writes.
fn savepoint<T>(db: &Connection, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    db.execute_batch("SAVEPOINT arx_installed_reopen")?;
    match f(db) {
        Ok(value) => {
            db.execute_batch("RELEASE arx_installed_reopen")?;
            Ok(value)
        }
        Err(error) => {
            db.execute_batch("ROLLBACK TO arx_installed_reopen; RELEASE arx_installed_reopen")?;
            Err(error)
        }
    }
}

impl<'a> StartupReconciler<'a> {
    pub(super) fn new(
        sessions: &'a Arc<SessionController<DynLiveBackend>>,
        live_existed: bool,
        input: &'a EnrollmentInput<'a>,
    ) -> Self {
        Self {
            sessions,
            live_existed,
            input,
            unresolved: Cell::new(false),
            resume: RefCell::new(Vec::new()),
        }
    }

    /// Whether any row stayed unreconciled (custody must latch after open).
    pub(super) fn unresolved(&self) -> bool {
        self.unresolved.get()
    }

    /// Exact accepted runs whose completion projection resumes after ownership registers.
    pub(super) fn take_resume(&self) -> Vec<RunKey> {
        self.resume.take()
    }

    pub(super) fn reconcile(&self, db: &Connection, now: i64) -> Result<()> {
        let rows = installed_linux::pending_run_outbox_for_pre_recovery(db)?;
        if rows.is_empty() {
            return Ok(());
        }
        let Ok(scope) = installed_linux::ensure_enrollment(db, self.input) else {
            self.unresolved.set(true);
            return Ok(());
        };
        for row in rows {
            if (row.enrollment_id, row.owner_id) != (scope.enrollment_id, scope.owner_id) {
                // Another enrollment's work is never attributable to this runtime.
                continue;
            }
            let resolved = savepoint(db, |db| self.reconcile_row(db, &scope, &row, now));
            if !resolved.unwrap_or(false) {
                self.unresolved.set(true);
            }
        }
        Ok(())
    }

    fn reconcile_row(
        &self,
        db: &Connection,
        scope: &InstalledScope,
        row: &OutboxRecord,
        now: i64,
    ) -> Result<bool> {
        if !matches!(row.state, OutboxState::Pending | OutboxState::Dispatched) {
            return Ok(false);
        }
        let key = RunKey::from_row(row);
        if row.kind == OutboxKind::Start
            && row.state == OutboxState::Pending
            && row.boot_intent.is_none()
        {
            // Admission alone committed: the epoch and intent commit before any F-1 commit can
            // authorize a worker, so Part 1 proves no epoch was recorded and settles once.
            boot_intent::reconcile_start_non_delivery_in_tx(
                db,
                scope,
                row.operation_id,
                None,
                now,
            )?;
            return Ok(true);
        }
        let evidence = if self.live_existed {
            self.live_evidence(row)
        } else {
            LiveEvidence::Unknown
        };
        match (evidence, row.kind) {
            (LiveEvidence::Absent, OutboxKind::Start) => {
                // Undo the exact tentative epoch (or prove none was recorded) and settle once.
                boot_intent::reconcile_start_non_delivery_in_tx(
                    db,
                    scope,
                    row.operation_id,
                    None,
                    now,
                )?;
                Ok(true)
            }
            (LiveEvidence::Absent, _) => {
                let settlement = key.settlement(
                    None,
                    Completion::CleanupUnconfirmed,
                    Some(FailureReason::CleanupUnconfirmed),
                );
                pre_recover_run_in_tx(db, settlement, now)?;
                Ok(true)
            }
            (LiveEvidence::Done(receipt, done), kind) => {
                let (completion, cause, boot) = extract_verified_completion(kind, receipt, done);
                pre_recover_run_in_tx(db, key.settlement(boot, completion, cause), now)?;
                Ok(true)
            }
            (LiveEvidence::InFlight(receipt), OutboxKind::Start) => {
                boot_intent::reconcile_start_accepted_in_tx(
                    db,
                    scope,
                    row.operation_id,
                    receipt.boot.boot_id,
                )?;
                self.resume.borrow_mut().push(key);
                Ok(true)
            }
            (LiveEvidence::InFlight(_), _) => {
                if row.state == OutboxState::Pending {
                    installed_linux::transition_outbox(db, row, OutboxState::Dispatched, false)?;
                }
                self.resume.borrow_mut().push(key);
                Ok(true)
            }
            (LiveEvidence::Unknown, OutboxKind::Start) => {
                // Retain intent, epoch, charge and boot evidence; never fabricate absence.
                boot_intent::reconcile_start_uncertain_in_tx(db, scope, row.operation_id)?;
                Ok(false)
            }
            (LiveEvidence::Unknown, _) => Ok(false),
        }
    }

    fn live_evidence(&self, row: &OutboxRecord) -> LiveEvidence {
        let key = RunKey::from_row(row);
        let action = if row.kind == OutboxKind::Start {
            LiveAction::Start
        } else {
            LiveAction::Stop
        };
        if !matches!(self.sessions.observe_optional(key.owned), Ok(Some(_))) {
            return LiveEvidence::Unknown;
        }
        match self.sessions.operation_optional(key.owned, row.live_key) {
            Ok(None) => LiveEvidence::Absent,
            Ok(Some((receipt, _)))
                if receipt.action != action
                    || receipt.boot.vm != key.owned
                    || receipt.operation != row.live_key =>
            {
                LiveEvidence::Unknown
            }
            Ok(Some((receipt, Some(done)))) => LiveEvidence::Done(receipt, done),
            Ok(Some((receipt, None))) => LiveEvidence::InFlight(receipt),
            Err(_) => LiveEvidence::Unknown,
        }
    }
}

fn owned_of(record: &ScopedVmRecord) -> OwnedTestVm {
    OwnedTestVm {
        owner: record.owner_id,
        vm_id: record.vm_id,
        generation: record.generation,
        claim: record.claim_scope,
    }
}

impl InstalledTestRuntime {
    /// Post-open reconciliation of Enroll/Expire rows, still-unresolved runs and live VM rows.
    /// Returns whether any custody stays unresolved; spawns nothing.
    pub(super) fn reconcile_startup(&self) -> Result<(bool, Vec<OwnedTestVm>)> {
        let now_ms = self.now_ms();
        let mut unresolved = false;
        let mut reap = Vec::new();
        let resumed: Vec<_> = self
            .resume
            .lock()
            .map_err(|_| anyhow::anyhow!("resume set unavailable"))?
            .iter()
            .map(|key| key.operation)
            .collect();
        for entry in self.controller.installed_pending_outbox(&self.scope)? {
            let owned = RunKey::owned_of_row(&entry);
            match entry.kind {
                OutboxKind::Enroll => unresolved |= !self.finish_enroll(&entry)?,
                OutboxKind::Start | OutboxKind::Stop if resumed.contains(&entry.operation_id) => {}
                OutboxKind::Start | OutboxKind::Stop | OutboxKind::Expire => {
                    unresolved = true;
                    reap.push(owned);
                }
            }
        }
        for record in self.controller.installed_live_vms(&self.scope)? {
            unresolved |= self.reconcile_live_vm_row(&record, now_ms, &mut reap)?;
        }
        Ok((unresolved, reap))
    }

    /// Re-enroll a published clone whose Enroll intent survived a crash; `false` if unresolved.
    fn finish_enroll(&self, entry: &OutboxRecord) -> Result<bool> {
        let owned = RunKey::owned_of_row(entry);
        let ready = matches!(
            self.controller.installed_get(&self.scope, entry.vm_id),
            Ok(Ok(ref status)) if matches!(status.state, "stopped" | "recovering")
        );
        let Some(expires_ms) = entry.expires_ms.filter(|_| ready) else {
            self.controller
                .installed_mark_outbox(&self.scope, entry, OutboxState::Failed)?;
            return Ok(true);
        };
        if self
            .controller
            .installed_mark_enrolling(owned.vm_id)
            .is_ok()
            && self.sessions.enroll(owned, expires_ms).is_ok()
        {
            self.controller
                .installed_mark_outbox(&self.scope, entry, OutboxState::Settled)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn reconcile_live_vm_row(
        &self,
        record: &ScopedVmRecord,
        now_ms: i64,
        reap: &mut Vec<OwnedTestVm>,
    ) -> Result<bool> {
        let owned = owned_of(record);
        match self.sessions.observe_optional(owned) {
            Ok(Some(LiveObservation::Stopped(release))) => {
                let released = release
                    .filter(|rel| rel.boot().vm == owned)
                    .map(|rel| rel.boot().boot_id);
                Ok(self
                    .controller
                    .installed_complete_recovery(record.vm_id, released, now_ms)
                    .is_err())
            }
            Ok(Some(
                LiveObservation::Quarantined(_)
                | LiveObservation::Starting(_)
                | LiveObservation::Stopping(_),
            )) => {
                reap.push(owned);
                Ok(true)
            }
            Ok(Some(LiveObservation::Cleaned(receipt)))
                if receipt.released.vm() == owned && receipt.storage.vm() == owned =>
            {
                let released = receipt.released.release().map(|r| r.boot().boot_id);
                for (vm, claim) in self
                    .controller
                    .installed_begin_expiry(&self.scope, now_ms)?
                {
                    if vm == owned {
                        self.controller.installed_complete_expiry(
                            &self.scope,
                            claim,
                            released,
                            now_ms,
                        )?;
                    }
                }
                Ok(false)
            }
            Ok(
                Some(
                    LiveObservation::Running(..)
                    | LiveObservation::Cleaning
                    | LiveObservation::Cleaned(_),
                )
                | None,
            ) => Ok(false),
            Err(_) => Ok(true),
        }
    }

    /// Resume completion projection for runs F-1 accepted before the restart. Never re-submits.
    pub(super) fn resume_dispatched_runs(self: &Arc<Self>) {
        let keys = self
            .resume
            .lock()
            .map(|mut keys| std::mem::take(&mut *keys))
            .unwrap_or_default();
        for key in keys {
            self.spawn_run_projector(key);
        }
    }
}
