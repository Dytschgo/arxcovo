//! Public Start/Stop delivery: per-request reply lifecycle, the installed `DeliveryFence`
//! spent at backend transfer and `GuestReady` commit, guarded F-1 submission, the shared
//! settlement seam for submission errors, and completion projection.
#![forbid(unsafe_code)]

use super::{InstalledTestRuntime, IntakeBinding};
use crate::{
    mcp::vm::linux_test_run::{
        Action as LiveAction, BootIdentity, Completion as LiveCompletion, DeliveryFence,
        DeliveryGuard, OwnedTestVm, Receipt as LiveReceipt,
    },
    store::vm::installed_linux::{OutboxKind, OutboxRecord, OutboxState},
    vm::{
        Action, Completion, FailureReason, Id, InstalledRunAdmission, InstalledRunPlan,
        InstalledRunRequest, Refusal, RequestId, RunSettlement,
    },
};
use anyhow::{Result, anyhow, ensure};
use std::{
    sync::{Arc, Mutex, OnceLock, Weak, atomic::Ordering},
    time::Duration,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyState {
    Pending,
    Cancelled,
    Built,
}

/// One MCP request's reply decision, allocated by the outer handler before `spawn_blocking`.
/// The context token is level-triggered evidence: any observation of it while still pending
/// latches `Cancelled`, and only the handler may move `Pending` to `Built` after constructing
/// the complete response. A transfer begins only after a check under this lock still sees no
/// cancellation; the lock is never held across the transfer, so neither `finalize` nor
/// `cancel` waits on backend work. A cancellation latched after that check orders after the
/// already-begun transfer, and every later check refuses.
pub(crate) struct ReplyLifecycle {
    state: Mutex<ReplyState>,
    token: CancellationToken,
}

impl ReplyLifecycle {
    pub(crate) fn new(token: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ReplyState::Pending),
            token,
        })
    }

    fn observe(&self, state: &mut ReplyState) -> ReplyState {
        if *state == ReplyState::Pending && self.token.is_cancelled() {
            *state = ReplyState::Cancelled;
        }
        *state
    }

    /// Whether the request was cancelled (or its handler dropped) before its reply was built.
    pub(crate) fn cancelled_before_reply(&self) -> bool {
        self.state
            .lock()
            .map_or(true, |mut s| self.observe(&mut s) == ReplyState::Cancelled)
    }

    /// Whether a public transfer may begin now; `false` once cancelled pre-reply.
    fn admits_transfer(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|mut s| self.observe(&mut s) != ReplyState::Cancelled)
    }

    /// Called by the handler after constructing the complete response, with no await before
    /// returning it. Re-reads the token under the lock; an observed cancellation wins.
    pub(crate) fn finalize(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if self.observe(&mut state) == ReplyState::Pending {
            *state = ReplyState::Built;
            return true;
        }
        false
    }

    /// Handler drop before finalization latches cancellation for every worker.
    pub(crate) fn cancel(&self) {
        if let Ok(mut state) = self.state.lock()
            && *state == ReplyState::Pending
        {
            *state = ReplyState::Cancelled;
        }
    }
}

/// Spent at the backend's final transfer and at the `GuestReady` commit. Each use reacquires the
/// reply decision, then the exact release and selection guards, re-samples clocks, deadline,
/// shutdown and boot, and keeps every guard held while the transfer runs.
struct InstalledDeliveryFence {
    runtime: Weak<InstalledTestRuntime>,
    binding: IntakeBinding,
    digest: [u8; 32],
    reply: Arc<ReplyLifecycle>,
    boot: OnceLock<BootIdentity>,
}

impl InstalledDeliveryFence {
    fn guarded(
        &self,
        boot: BootIdentity,
        by: Option<Instant>,
        effect: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        ensure!(self.boot.get() == Some(&boot), "delivery boot mismatch");
        let runtime = self
            .runtime
            .upgrade()
            .ok_or_else(|| anyhow!("runtime closed"))?;
        let in_time = || by.is_none_or(|by| Instant::now() < by);
        ensure!(in_time(), "delivery deadline passed");
        ensure!(
            self.reply.admits_transfer(),
            "request cancelled before reply"
        );
        let release = runtime
            .hold_release(&self.binding, self.digest, None)
            .map_err(|_| anyhow!("public release lost before delivery"))?;
        // Last checks immediately before the transfer, with the release guards held.
        ensure!(
            in_time() && !runtime.stopped.load(Ordering::SeqCst) && self.reply.admits_transfer(),
            "delivery fenced"
        );
        let now = super::mono_ms(&*runtime.effects).ok_or_else(|| anyhow!("paired clock"))?;
        // One operation-scoped grant may be minted from the held guards during the transfer.
        let result = super::super::grants::armed(&release, &runtime.release.grants, now, effect);
        drop(release);
        result
    }
}

impl DeliveryFence for InstalledDeliveryFence {
    fn activation(&self) -> [u8; 32] {
        self.digest
    }

    fn deliver(
        &self,
        boot: BootIdentity,
        by: Instant,
        transfer: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        self.guarded(boot, Some(by), transfer)
    }

    fn commit(&self, boot: BootIdentity, commit: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        self.guarded(boot, None, commit)
    }
}

/// Exact durable identity of one admitted Start/Stop run.
#[derive(Clone, Copy, Debug)]
pub(super) struct RunKey {
    pub(super) owned: OwnedTestVm,
    pub(super) operation: Id,
    activity: i64,
    live_key: Id,
    kind: OutboxKind,
}

impl RunKey {
    fn of_plan(plan: &InstalledRunPlan, kind: OutboxKind) -> Self {
        Self {
            owned: plan.owned_vm,
            operation: plan.operation.id,
            activity: plan.operation.receipt.activity_id,
            live_key: plan.live_key,
            kind,
        }
    }

    pub(super) fn owned_of_row(row: &OutboxRecord) -> OwnedTestVm {
        OwnedTestVm {
            owner: row.owner_id,
            vm_id: row.vm_id,
            generation: row.generation,
            claim: row.claim_scope,
        }
    }

    pub(super) fn from_row(row: &OutboxRecord) -> Self {
        Self {
            owned: Self::owned_of_row(row),
            operation: row.operation_id,
            activity: row.activity_id,
            live_key: row.live_key,
            kind: row.kind,
        }
    }

    pub(super) fn settlement(
        self,
        boot_id: Option<Id>,
        completion: Completion,
        cause: Option<FailureReason>,
    ) -> RunSettlement {
        RunSettlement {
            vm_id: self.owned.vm_id,
            activity_id: self.activity,
            operation_id: self.operation,
            kind: self.kind,
            boot_id,
            completion,
            cause,
        }
    }
}

/// Map an exact F-1 completion to the VM ledger. A Start that released its own boot without
/// readiness fails with that boot so its epoch is released; anything unproven is unconfirmed.
pub(super) fn extract_verified_completion(
    kind: OutboxKind,
    receipt: LiveReceipt,
    completion: LiveCompletion,
) -> (Completion, Option<FailureReason>, Option<Id>) {
    match completion {
        LiveCompletion::GuestReady(witness) if witness.boot() == receipt.boot => {
            (Completion::Succeeded, None, Some(receipt.boot.boot_id))
        }
        LiveCompletion::Stopped(rel) if rel.boot() == receipt.boot => {
            (Completion::Succeeded, None, Some(receipt.boot.boot_id))
        }
        LiveCompletion::StartFailed(Some(rel)) | LiveCompletion::Interrupted(Some(rel))
            if kind == OutboxKind::Start && rel.boot() == receipt.boot =>
        {
            (
                Completion::Failed,
                Some(FailureReason::BootFailed),
                Some(receipt.boot.boot_id),
            )
        }
        LiveCompletion::GuestReady(_)
        | LiveCompletion::Stopped(_)
        | LiveCompletion::StartFailed(_)
        | LiveCompletion::Interrupted(_)
        | LiveCompletion::UncertainCustody => (
            Completion::CleanupUnconfirmed,
            Some(FailureReason::CleanupUnconfirmed),
            None,
        ),
    }
}

impl InstalledTestRuntime {
    /// Carry an admitted transfer and its actual guest tokens across a withdrawal.
    #[cfg(test)]
    pub(crate) fn arm_delivery_probe(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        digest: [u8; 32],
    ) -> impl FnOnce() + use<> {
        use super::super::grants::{GrantKind, issue_armed};
        let boot = BootIdentity {
            vm: OwnedTestVm {
                owner: [1; 16],
                vm_id: [2; 16],
                generation: [3; 16],
                claim: [4; 16],
            },
            boot_id: [5; 16],
        };
        let fence = InstalledDeliveryFence {
            runtime: Arc::downgrade(self),
            binding: binding.clone_for_dispatch(),
            digest,
            reply: ReplyLifecycle::new(CancellationToken::new()),
            boot: OnceLock::from(boot),
        };
        let registry = self.release.grants.clone();
        let now = super::mono_ms(&*self.effects).unwrap();
        let deadline = || Instant::now() + Duration::from_secs(5);
        let tokens = [GrantKind::Start, GrantKind::Stop].map(|kind| {
            let mut token = None;
            fence
                .deliver(boot, deadline(), &mut || {
                    token = issue_armed(boot.boot_id, kind, u64::MAX);
                    Ok(())
                })
                .unwrap();
            let grant = token.unwrap();
            assert!(registry.admits(&grant, now));
            grant
        });
        move || {
            for grant in tokens {
                assert!(!registry.admits(&grant, now));
                assert!(registry.renew(grant.grant_id(), now).is_none());
            }
            let mut rejected =
                || -> Result<()> { panic!("withdrawn transfer or GuestReady commit") };
            assert!(fence.deliver(boot, deadline(), &mut rejected).is_err());
            assert!(fence.commit(boot, &mut rejected).is_err());
        }
    }

    /// Admit and drive `vm_start` / `vm_stop` through F-1 `submit_guarded` bound to
    /// `admitted_digest`. The exact boot intent and tentative epoch commit before the F-1
    /// commit can authorize any worker; the worker spends the fence at backend transfer.
    pub(crate) fn admit_start_stop(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        admitted_digest: [u8; 32],
        (action, vm_id, request_id): (Action, Id, RequestId),
        reply: &Arc<ReplyLifecycle>,
    ) -> Result<std::result::Result<Id, Refusal>> {
        let (host, resources) = self.effects.host_observation();
        let req = InstalledRunRequest {
            action,
            vm_id,
            request_id,
            host,
            resources,
        };
        let admission = self
            .controller
            .installed_admit_start_stop(&self.scope, &req, |db| {
                self.hold_live_release_for(binding, admitted_digest, reply, Some(db))
            })?;
        let plan = match admission {
            Err(reason) => return Ok(Err(reason)),
            Ok(InstalledRunAdmission::Existing(op)) => return Ok(Ok(op.id)),
            Ok(InstalledRunAdmission::Fresh(plan)) => plan,
        };
        #[cfg(test)]
        self.effects.barrier("after_admission");
        self.ensure_enrolled_for_dispatch(plan.owned_vm);
        let (kind, live_action) = if action == Action::Start {
            (OutboxKind::Start, LiveAction::Start)
        } else {
            (OutboxKind::Stop, LiveAction::Stop)
        };
        let run = RunKey::of_plan(&plan, kind);
        let fence = Arc::new(InstalledDeliveryFence {
            runtime: Arc::downgrade(self),
            binding: binding.clone_for_dispatch(),
            digest: admitted_digest,
            reply: reply.clone(),
            boot: OnceLock::new(),
        });
        let guard: DeliveryGuard = fence.clone();
        let live_request = RequestId {
            key: plan.live_key,
            issued_at_ms: request_id.issued_at_ms,
        };
        let submitted = self.sessions.submit_guarded(
            plan.owned_vm,
            live_request,
            live_action,
            self.now_ms(),
            |receipt, fresh| {
                ensure!(
                    receipt.boot.vm == plan.owned_vm
                        && fence.boot.get_or_init(|| receipt.boot) == &receipt.boot,
                    "F-1 receipt does not match the admitted VM"
                );
                if fresh && action == Action::Start {
                    self.controller
                        .installed_record_boot_epoch(
                            &self.scope,
                            &plan,
                            receipt.boot.boot_id,
                            |committed, prior| self.checkpoint_restart(committed, prior),
                            |db| {
                                self.hold_live_release_for(
                                    binding,
                                    admitted_digest,
                                    reply,
                                    Some(db),
                                )
                            },
                        )?
                        .map_err(|reason| anyhow!("boot epoch refused: {reason:?}"))?;
                    #[cfg(test)]
                    self.effects.barrier("after_storage_commit");
                } else if action == Action::Stop {
                    self.controller
                        .installed_verify_stop_boot(plan.owned_vm.vm_id, receipt.boot.boot_id)?;
                }
                self.hold_live_release_for(binding, admitted_digest, reply, None)
                    .map_err(|_| anyhow!("release lost before F-1 journal commit"))
            },
            &guard,
        );
        if submitted.is_err() {
            self.settle_submit_failure(run);
            return Ok(Ok(plan.operation.id));
        }
        #[cfg(test)]
        self.effects.barrier("after_live_commit");
        let marked = match (kind, fence.boot.get()) {
            (OutboxKind::Start, Some(boot)) => self
                .controller
                .installed_reconcile_start_accepted(&self.scope, run.operation, boot.boot_id)
                .map(drop),
            _ => self.mark_dispatched(run.operation),
        };
        if marked.is_err() {
            self.latch_unresolved_and_fence();
        }
        self.spawn_run_projector(run);
        Ok(Ok(plan.operation.id))
    }

    /// The create operation reads `Succeeded` once publication commits, before its worker has
    /// enrolled the clone in F-1 and settled its `Enroll` row. A Start/Stop admitted inside that
    /// window first completes the exact published enrollment and settles that row, so F-1 never
    /// refuses a published clone as unknown and the boot-epoch guard never sees the clone's own
    /// `Enroll` handoff as unresolved. Acts only when the held journal is readable and the publish
    /// transaction already moved the clone's `Enroll` row to `Dispatched`: never for an
    /// unpublished, foreign or unreadable VM. When the journal already holds the clone, the
    /// worker's `installed_mark_enrolling` preceded that insert, so only the row remains.
    fn ensure_enrolled_for_dispatch(&self, owned: OwnedTestVm) {
        let Ok(observed) = self.sessions.observe_optional(owned) else {
            return;
        };
        let Ok(rows) = self.controller.installed_pending_outbox(&self.scope) else {
            return;
        };
        let Some(row) = rows.into_iter().find(|row| {
            row.kind == OutboxKind::Enroll
                && row.state == OutboxState::Dispatched
                && RunKey::owned_of_row(row) == owned
        }) else {
            return;
        };
        let enrolled = observed.is_some()
            || row
                .expires_ms
                .is_some_and(|expires_ms| self.enroll_owned(owned, expires_ms));
        if enrolled {
            // The create worker may settle the same row first; its exact-row edge then refuses.
            let _ = self
                .controller
                .installed_mark_outbox(&self.scope, &row, OutboxState::Settled);
        }
    }

    fn mark_dispatched(&self, operation: Id) -> Result<()> {
        let row = self
            .outbox_row(operation)?
            .ok_or_else(|| anyhow!("Stop outbox row missing"))?;
        if row.state == OutboxState::Pending {
            self.controller
                .installed_mark_outbox(&self.scope, &row, OutboxState::Dispatched)?;
        }
        Ok(())
    }

    /// The settlement seam shared with crash recovery: only confirmed absence of the operation
    /// for the exact enrolled VM in the held journal proves non-delivery.
    fn settle_submit_failure(self: &Arc<Self>, run: RunKey) {
        let enrolled = matches!(self.sessions.observe_optional(run.owned), Ok(Some(_)));
        let settled = match self.sessions.operation_optional(run.owned, run.live_key) {
            Ok(None) if enrolled => match run.kind {
                OutboxKind::Start => self
                    .controller
                    .installed_reconcile_start_non_delivery(
                        &self.scope,
                        run.operation,
                        Some(FailureReason::BootFailed),
                    )
                    .map(drop),
                _ => self
                    .controller
                    .installed_settle_run(run.settlement(
                        None,
                        Completion::Failed,
                        Some(FailureReason::DirtyStop),
                    ))
                    .map(drop),
            },
            Ok(Some(_)) => {
                self.spawn_run_projector(run);
                Ok(())
            }
            Ok(None) | Err(_) => Err(anyhow!("submission outcome uncertain")),
        };
        if settled.is_err() {
            if run.kind == OutboxKind::Start {
                let _ = self
                    .controller
                    .installed_reconcile_start_uncertain(&self.scope, run.operation);
            }
            self.latch_unresolved_and_fence();
        }
    }

    /// Project the exact F-1 completion once. Shutdown leaves an in-flight run dispatched for
    /// the next start's reconciliation.
    pub(super) fn spawn_run_projector(self: &Arc<Self>, run: RunKey) {
        let runtime = self.clone();
        let stop = self.shutdown.clone();
        let _ = self.spawn_tracked(async move {
            loop {
                let last = stop.is_cancelled();
                match runtime.sessions.operation_optional(run.owned, run.live_key) {
                    Ok(Some((receipt, Some(done)))) => {
                        // ADR 0096 addition: a refused Start keeps its boot ID; the settlement
                        // accepts it only while that boot's stored permission is unspent.
                        let refused = (run.kind == OutboxKind::Start
                            && matches!(done, LiveCompletion::StartFailed(None)))
                        .then_some(receipt.boot.boot_id);
                        let (completion, cause, boot) =
                            extract_verified_completion(run.kind, receipt, done);
                        let boot = boot.or(refused);
                        #[cfg(test)]
                        {
                            // A blocking test barrier must not stall the runtime's other tasks.
                            let effects = runtime.effects.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                effects.barrier("before_run_projection");
                            })
                            .await;
                        }
                        let settled = runtime
                            .controller
                            .installed_settle_run(run.settlement(boot, completion, cause));
                        if settled.is_err() {
                            runtime.latch_unresolved_and_fence();
                        }
                        break;
                    }
                    Ok(Some((_, None))) if last => break,
                    Ok(Some((_, None))) => {}
                    Ok(None) | Err(_) => {
                        runtime.latch_unresolved_and_fence();
                        break;
                    }
                }
                tokio::select! {
                    biased;
                    () = stop.cancelled() => {}
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        });
    }
}
