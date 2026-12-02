use super::super::{
    model::{
        Action, Admission, ArtifactEvidence, ArtifactSlot, Clock, ClockReading, Completion,
        FailureReason, Id, Operation, PairSlots, Refusal, Request, RequestId, ScriptResult, Status,
        Subject,
    },
    policy::{HostObservation, Resources},
};
use super::{AdmittedEffect, PendingOperation, VmController, utc};
use crate::store::{
    validate_principal,
    vm::{self as store, VmStore},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) enum OwnedStop {
    Replay,
    Pending(store::native::release::StopReceipt),
    Recovery,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl<C: Clock> VmController<C> {
    pub(crate) fn native_store(&self) -> &VmStore {
        &self.store
    }

    pub(crate) fn selected_golden(
        &self,
        recipe: super::super::qualification_record::RecipeIdentity,
    ) -> Result<Option<SealedGolden>> {
        self.store.try_native_transaction(|db| {
            let Some((template, expected)) =
                store::sealed_pair(db, &hex::encode(recipe.recipe_id), recipe.recipe_sha256)?
            else {
                return Ok(None);
            };
            let generation = expected.disk.generation;
            Self::bound_native_workspace(db, generation)?;
            Ok(store::native_golden_pair(db, generation)?
                .filter(|(slots, _)| *slots == expected)
                .map(|(slots, evidence)| SealedGolden {
                    template,
                    slots,
                    evidence,
                    retained: 0,
                }))
        })
    }

    /// Whether the VM's active TEST generation is bound to a native
    /// workspace from one of the selected recipes, whether it is running or
    /// stopped. Lease extension changes no artifacts, so no released pair
    /// is required.
    pub(crate) fn selected_test_vm(
        &self,
        vm: Id,
        recipes: super::super::qualification_record::TestRecipes,
    ) -> Result<bool> {
        self.store.read_only(|db| {
            let active = db
                .query_row(
                    "SELECT g.id,t.recipe_digest FROM vm_generations g
                     JOIN vm_instances v ON v.id=g.vm_id
                     JOIN vm_templates t ON t.id=v.template
                     WHERE v.id=?1 AND g.active=1 AND g.static_id IS NULL",
                    [vm],
                    |row| Ok((row.get::<_, Id>(0)?, row.get::<_, [u8; 32]>(1)?)),
                )
                .optional()?;
            Ok(active.is_some_and(|(generation, recipe)| {
                [recipes.ubuntu.recipe_sha256, recipes.windows.recipe_sha256].contains(&recipe)
                    && Self::bound_native_workspace(db, generation).is_ok()
            }))
        })
    }

    pub(crate) fn share_native_store(&self) -> Arc<VmStore> {
        self.store.clone()
    }

    /// Read-only replay lookup for occupied-slot or already-known replay
    /// checks. Preserves exact binding, key-collision and stale-key checks
    /// without advancing `vm_retry_clock` or pruning expired terminal rows.
    pub(crate) fn foreground_replay_readonly(
        &self,
        principal: &str,
        key: RequestId,
        subject: Subject<'_>,
        action: i64,
    ) -> Result<Result<Option<store::Replay>, Refusal>> {
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        let closed = gate.closed;
        let binding = store::Binding {
            principal,
            key,
            subject,
            action,
        };
        self.store
            .read_only(|db| binding.replay_readonly(db, utc(self.clock.now())?, closed))
    }

    /// Capture the sealed source and exact stopped pair in the same transaction
    /// that invalidates its release and installs the start's writer epoch.
    pub(crate) fn admit_native_start(
        &self,
        _installation: &super::super::test_issuer::Installation,
        request: &Request<'_>,
        host: HostObservation,
        resources: Resources,
    ) -> Result<(Admission, Option<store::snapshot::Active>)> {
        ensure!(
            matches!(request.operation, Operation::Start),
            "invalid TEST start"
        );
        validate_principal(request.principal)?;
        let gate = self
            .gate
            .try_lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        self.store.try_native_transaction(|db| {
            let clock = self.clock.now();
            let active = store::snapshot::active(db, request.vm, false)?;
            let mut decision = self.admit_inner(db, request, host, resources, clock, &gate)?;
            if let Admission::Admitted(worker) = &mut decision {
                let (slots, pins) = active
                    .ok_or_else(|| anyhow::anyhow!("TEST start has no released pair"))?
                    .pair;
                let scope = Self::bound_native_workspace(db, slots.disk.generation)?;
                ensure!(
                    store::native::pair_matches(db, scope, [slots.disk, slots.vars], pins)?,
                    "TEST start has no bound released pair"
                );
                // Record the exact never-created writer epoch, so a restart
                // before the creation checkpoint still reaches recovery.
                let epoch = worker
                    .admitted()
                    .ok_or_else(|| anyhow::anyhow!("invalid TEST start"))?
                    .operation;
                store::native::recovery::admit_epoch(db, scope, epoch)?;
                worker.deadline = clock.monotonic + Duration::from_secs(360);
                return Ok((decision, active));
            }
            Ok((decision, None))
        })
    }

    /// Admit one guest script for the exact running epoch of a current TEST
    /// run owner. The run check and the durable receipt share one
    /// transaction; a receipt for any other run rolls back as busy. The
    /// worker deadline covers the guest's own timeout plus the channel's
    /// exchange slack, so a typed guest timeout still settles as a result.
    ///
    /// `_installation` is a capability token and is never read. Outside tests
    /// only `Installation::selected` mints one, from the verified TEST
    /// selection, so requiring it proves that selection was installed before
    /// any script is admitted.
    pub(crate) fn admit_native_script(
        &self,
        _installation: &super::super::test_issuer::Installation,
        request: &Request<'_>,
        target: store::native::release::Target,
        host: HostObservation,
        resources: Resources,
    ) -> Result<Admission> {
        let Operation::Script {
            timeout_seconds, ..
        } = request.operation
        else {
            anyhow::bail!("invalid TEST script");
        };
        ensure!(request.vm == target.vm, "invalid TEST script");
        validate_principal(request.principal)?;
        let gate = self
            .gate
            .try_lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        let stale = std::cell::Cell::new(false);
        let result = self.store.try_native_transaction(|db| {
            let clock = self.clock.now();
            let mut decision = self.admit_inner(db, request, host, resources, clock, &gate)?;
            if let Admission::Admitted(worker) = &mut decision {
                if !Self::native_run_matches(db, request.principal, target, true, utc(clock)?)? {
                    stale.set(true);
                    anyhow::bail!("TEST script has no current run");
                }
                worker.deadline = clock.monotonic
                    + Duration::from_secs(timeout_seconds)
                    + super::super::guest::SCRIPT_EXCHANGE_SLACK;
            }
            Ok(decision)
        });
        if stale.get() {
            return Ok(Admission::Refused(Refusal::Busy));
        }
        result
    }

    /// One nonblocking settlement of the exact script receipt. The live
    /// owner withdraws before any transaction can move its VM into recovery.
    pub(crate) fn settle_native_script(
        &self,
        worker: &PendingOperation,
        target: store::native::release::Target,
        mut completion: Completion,
        mut script: Option<ScriptResult>,
        mut cause: Option<FailureReason>,
        withdraw: impl FnOnce(),
    ) -> Result<()> {
        self.check_worker(worker)?;
        let admitted = worker
            .admitted()
            .ok_or_else(|| anyhow::anyhow!("invalid script worker"))?;
        ensure!(
            admitted.action == Action::Script as i64,
            "invalid script worker"
        );
        self.store.try_native_transaction(|db| {
            if store::count(
                db,
                "SELECT count(*) FROM vm_operations
                 WHERE activity_id=?1 AND operation_id=?2 AND vm=?3 AND status=0",
                params![worker.activity_id, admitted.operation, target.vm],
            )? == 0
            {
                // Stop, recovery or a previous attempt already settled it.
                return Ok(());
            }
            let clock = self.clock.now();
            let now = utc(clock)?;
            if clock.monotonic >= worker.deadline
                || (script.is_some()
                    && !Self::native_run_matches(db, &admitted.principal, target, true, now)?)
            {
                completion = Completion::CleanupUnconfirmed;
                if script.take().is_some() {
                    cause = Some(FailureReason::ExecutionUnknown);
                }
            }
            if completion == Completion::CleanupUnconfirmed {
                withdraw();
                if store::count(
                    db,
                    "SELECT count(*) FROM vm_generations g JOIN vm_instances v ON v.id=g.vm_id
                     JOIN vm_snapshot_release r ON r.generation=g.id AND r.disposition IS NULL
                     WHERE g.vm_id=?1 AND g.id=?2 AND r.epoch=?3 AND g.active=1
                       AND g.static_id IS NULL AND v.state IN (1,2)",
                    params![target.vm, target.generation, target.epoch],
                )? == 0
                {
                    // This receipt is still ours, but the old run cannot
                    // change the state of a replacement or released writer.
                    return store::finish_with_script(
                        db,
                        worker.activity_id,
                        Status::Interrupted,
                        now,
                        Some(false),
                        None,
                        cause,
                    );
                }
            }
            store::settle_with_script(db, worker.activity_id, now, completion, script, cause)?;
            Ok(())
        })
    }

    pub(crate) fn native_workspace_scope(&self, generation: Id) -> Result<store::native::Scope> {
        let db = self.store.try_live_connection()?;
        Self::bound_native_workspace(&db, generation)
    }

    fn bound_native_workspace(db: &Connection, generation: Id) -> Result<store::native::Scope> {
        use store::native::disposal::{GenerationDisposal, GenerationState, generation_state};
        match generation_state(db, generation)? {
            GenerationState::Bound {
                scope,
                disposal: GenerationDisposal::None,
            } => Ok(scope),
            _ => anyhow::bail!("TEST workspace is unbound"),
        }
    }

    pub(crate) fn native_clock(&self) -> ClockReading {
        self.clock.now()
    }

    /// Nonblocking monitor/projection read. An already admitted stop, an
    /// expired lease or replacement of either durable identity closes the run.
    pub(crate) fn native_run_current(
        &self,
        principal: &str,
        target: store::native::release::Target,
        running: bool,
    ) -> Result<bool> {
        let db = self.store.try_live_connection()?;
        Self::native_run_matches(&db, principal, target, running, utc(self.clock.now())?)
    }

    fn native_run_matches(
        db: &Connection,
        principal: &str,
        target: store::native::release::Target,
        running: bool,
        now: i64,
    ) -> Result<bool> {
        Ok(store::count(db,
            "SELECT count(*) FROM vm_instances v
             JOIN vm_generations g ON g.vm_id=v.id AND g.active=1 AND g.static_id IS NULL
             JOIN vm_native_generations n ON n.generation=g.id AND n.state='bound'
             JOIN vm_snapshot_release r ON r.generation=g.id AND r.disposition IS NULL
             JOIN vm_operations o ON o.operation_id=r.epoch AND o.vm=v.id AND o.action=3
             WHERE v.id=?1 AND g.id=?2 AND r.epoch=?3 AND v.principal=?4 AND o.principal=?4
               AND v.expires_ms>?5 AND v.state=?6 AND o.status=?7
               AND (?6<>2 OR EXISTS(SELECT 1 FROM vm_native_writer w
                   WHERE w.generation=g.id AND w.epoch=r.epoch AND w.boot IS NOT NULL))
               AND NOT EXISTS(SELECT 1 FROM vm_operations s WHERE s.vm=v.id AND s.action=4 AND s.status=0)",
            params![target.vm, target.generation, target.epoch, principal, now,
                if running { 2 } else { 1 }, if running { 1 } else { 0 }],
        )? == 1)
    }

    pub(crate) fn finish_native_start(
        &self,
        worker: &PendingOperation,
        principal: &str,
        target: store::native::release::Target,
        cancelled: impl Fn() -> bool,
    ) -> Result<bool> {
        self.check_worker(worker)?;
        self.store.try_native_transaction(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            if worker
                .admitted()
                .is_none_or(|admitted| admitted.operation != target.epoch)
                || !Self::native_run_matches(db, principal, target, false, now)?
                || store::count(
                    db,
                    "SELECT count(*) FROM vm_native_writer
                    WHERE generation=?1 AND epoch=?2 AND boot IS NOT NULL",
                    params![target.generation, target.epoch],
                )? != 1
                || clock.monotonic >= worker.deadline
                || cancelled()
            {
                return Ok(false);
            }
            let status =
                store::settle_operation(db, worker.activity_id, now, Completion::Succeeded)?;
            let clock = self.clock.now();
            ensure!(
                clock.monotonic < worker.deadline
                    && Self::native_run_matches(db, principal, target, true, utc(clock)?)?
                    && !cancelled(),
                "TEST start lost custody during commit"
            );
            Ok(status == Status::Succeeded)
        })
    }

    /// Only an extant run owner can supply the exact target. The stop receipt
    /// and interruption of an in-progress start are atomic. The ledger admits
    /// one pending operation per VM. A pending script normally settles
    /// as failed with `script` in the same transaction, while the owner
    /// cancels its exchange. A script write fault records an interrupted
    /// stop and fences the exact run into recovery with its script intact.
    pub(crate) fn admit_owned_native_stop(
        &self,
        principal: &str,
        key: RequestId,
        target: store::native::release::Target,
        script: FailureReason,
        stop_requested: bool,
    ) -> Result<Result<(Id, OwnedStop), Refusal>> {
        validate_principal(principal)?;
        self.store.try_native_transaction(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            let binding = store::Binding {
                principal,
                key,
                subject: Subject::Vm(target.vm),
                action: Action::Stop as i64,
            };
            match binding.replay(db, now, false)? {
                Ok(Some(replay)) => return Ok(Ok((replay.operation.id, OwnedStop::Replay))),
                Err(reason) => return Ok(Err(reason)),
                Ok(None) if stop_requested => return Ok(Err(Refusal::Busy)),
                Ok(None) => {}
            }
            let start = db
                .query_row(
                    "SELECT o.activity_id,o.status,v.state FROM vm_instances v
                 JOIN vm_generations g ON g.vm_id=v.id AND g.active=1 AND g.static_id IS NULL
                 JOIN vm_native_generations n ON n.generation=g.id AND n.state='bound'
                 JOIN vm_snapshot_release r ON r.generation=g.id AND r.disposition IS NULL
                 JOIN vm_operations o ON o.vm=v.id AND o.operation_id=r.epoch AND o.action=3
                 WHERE v.id=?1 AND g.id=?2 AND r.epoch=?3 AND v.principal=?4 AND o.principal=?4
                   AND v.state IN (1,2,3) AND NOT EXISTS(SELECT 1 FROM vm_operations s
                       WHERE s.vm=v.id AND s.action=4 AND s.status=0)",
                    params![target.vm, target.generation, target.epoch, principal],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((activity, status, state)) = start else {
                return Ok(Err(Refusal::Busy));
            };
            let pending_start = status == Status::Pending.code();
            let pending_script = db
                .query_row(
                    "SELECT id FROM activity WHERE vm=?1 AND action=2 AND status=0",
                    [target.vm],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            if !pending_start
                && pending_script.is_none()
                && store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
                    >= store::MAX_CALLER_PENDING
            {
                return Ok(Err(Refusal::PendingFull));
            }
            if pending_start {
                store::finish(db, activity, Status::Interrupted, now, Some(false))?;
            }
            if let Some(pending_script) = pending_script {
                db.execute_batch("SAVEPOINT native_stop_script")?;
                if store::settle_with_script(
                    db,
                    pending_script,
                    now,
                    Completion::Failed,
                    None,
                    Some(script),
                )
                .is_err()
                {
                    db.execute_batch("ROLLBACK TO native_stop_script; RELEASE native_stop_script")?;
                    if state != 3 {
                        store::begin_recovery(db, target.vm, now)?;
                    }
                    let stop = binding.record_interrupted_stop(db, now, target.vm)?;
                    // Keep the terminal stop this transaction just wrote in the
                    // audit log, even when the window is already full of
                    // cleanup-linked receipts.
                    store::prune_retaining(db, Some(stop.receipt.activity_id))?;
                    store::require_headroom(db)?;
                    return Ok(Ok((stop.id, OwnedStop::Recovery)));
                }
                db.execute_batch("RELEASE native_stop_script")?;
            }
            let operation = binding.record(db, now, Some(target.vm), None)?;
            let stamp = store::native::release::StopReceipt::at_admission(
                db,
                target.vm,
                operation.receipt.activity_id,
                clock.monotonic + Duration::from_secs(120),
            )?;
            store::require_headroom(db)?;
            Ok(Ok((operation.id, OwnedStop::Pending(stamp))))
        })
    }

    /// Fence the exact unresolved writer even if no operation receipt is
    /// pending. An already owned expiry/recovery claim keeps its identity.
    pub(crate) fn fence_native_run(&self, target: store::native::release::Target) -> Result<()> {
        self.store.try_native_transaction(|db| {
            let state = db
                .query_row(
                    "SELECT v.state FROM vm_instances v JOIN vm_generations g
                 ON g.vm_id=v.id AND g.active=1 AND g.static_id IS NULL
                 JOIN vm_snapshot_release r ON r.generation=g.id AND r.disposition IS NULL
                 WHERE v.id=?1 AND g.id=?2 AND r.epoch=?3",
                    params![target.vm, target.generation, target.epoch],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            let Some(state) = state else { return Ok(()) };
            let now = utc(self.clock.now())?;
            if matches!(state, 1 | 2) {
                let id = store::activity(db, "arxd", target.vm, Action::Recover, now)?;
                db.execute(
                    "UPDATE vm_instances SET state=3,cleanup_id=?2 WHERE id=?1",
                    params![target.vm, id],
                )?;
            }
            store::interrupt_pending(db, target.vm, now, false)
        })
    }

    /// The durable admission one native TEST effect requires, read without
    /// waiting on the store. The worker's admitted claim, fixed by the
    /// controller at admission, names the principal, request, action and
    /// operation; the row must still be pending, before the worker deadline.
    /// The non-static target generation must belong to that operation: a
    /// pending build, a creating clone, or an active generation whose
    /// unresolved writer epoch is the named one. Every named slot must be
    /// live in that generation.
    pub(crate) fn native_effect_admitted(
        &self,
        worker: &PendingOperation,
        target: super::super::test_issuer::NativeTarget,
        slots: &[ArtifactSlot],
        inspection: Option<super::super::runtime::InspectionBinding>,
    ) -> Result<bool> {
        self.check_worker(worker)?;
        let Some(admitted) = worker.admitted() else {
            return Ok(false);
        };
        let mut db = self.store.try_live_connection()?;
        let tx = db.transaction()?;
        let reading = self.clock.now();
        if reading.monotonic >= worker.deadline || target.generation == [0; 16] {
            return Ok(false);
        }
        let owned = store::count(
            &tx,
            "SELECT count(*) FROM vm_operations o JOIN vm_generations g ON g.id=?6
             WHERE o.activity_id=?1 AND o.operation_id=?2 AND o.principal=?3
               AND o.request_key=?4 AND o.action=?5 AND o.status=0 AND g.static_id IS NULL
               AND CASE WHEN ?8 IS NULL THEN
                   (g.active=0 AND g.build_id IS NOT NULL AND EXISTS(SELECT 1 FROM vm_build_intents b
                       WHERE b.id=g.build_id AND b.operation_id=o.operation_id AND b.state='pending'))
                   OR (g.active=0 AND g.vm_id=o.vm AND o.action=1 AND EXISTS(SELECT 1 FROM vm_instances i
                       WHERE i.id=o.vm AND i.principal=o.principal AND i.state=0 AND i.expires_ms>?7))
                   OR (g.active=0 AND g.vm_id=o.vm AND o.action IN (5,6) AND o.binding_kind='snapshot'
                       AND EXISTS(SELECT 1 FROM vm_snapshot_work w
                           WHERE w.activity=o.activity_id AND w.vm=o.vm AND w.static_vm IS NULL
                             AND w.action=o.action AND w.candidate=g.id AND w.phase='copy'
                             AND EXISTS(SELECT 1 FROM vm_snapshot_release r
                                 JOIN vm_generations a ON a.id=r.generation
                                 WHERE r.generation=w.expected AND r.epoch=w.epoch
                                   AND a.vm_id=w.vm AND a.active=1
                                   AND r.disposition IS NOT NULL
                                   AND (w.action=6 OR r.disposition='clean')))
                       AND EXISTS(SELECT 1 FROM vm_instances i
                           WHERE i.id=o.vm AND i.principal=o.principal AND i.state=1 AND i.expires_ms>?7))
               ELSE g.active=1 AND g.vm_id=o.vm AND EXISTS(SELECT 1 FROM vm_instances i
                       WHERE i.id=o.vm AND i.principal=o.principal AND i.expires_ms>?7)
                   AND EXISTS(SELECT 1 FROM vm_snapshot_release r
                       WHERE r.generation=g.id AND r.epoch=?8 AND r.disposition IS NULL) END",
            params![
                worker.activity_id,
                admitted.operation,
                admitted.principal,
                admitted.request.key,
                admitted.action,
                target.generation,
                utc(reading)?,
                target.writer_epoch,
            ],
        )? == 1;
        if !owned {
            return Ok(false);
        }
        if let Some(inspection) = inspection {
            let workspace = inspection.workspace;
            let slot = inspection.slot;
            if admitted.effect != AdmittedEffect::Snapshot
                || slot.role != "disk"
                || slot.generation != workspace.generation
                || inspection.identity.volume != workspace.workspace.volume
                || !store::native::bound(
                    &tx,
                    store::native::Scope {
                        generation: workspace.generation,
                        production: workspace.production,
                        workspace: workspace.workspace,
                        lease: workspace.lease,
                    },
                )?
                || store::count(
                    &tx,
                    "SELECT count(*) FROM vm_snapshot_work w
                     JOIN vm_generations g ON g.id=?3 AND g.vm_id=w.vm AND g.static_id IS NULL
                     JOIN vm_native_slots n ON n.generation=g.id AND n.role='disk'
                     WHERE w.activity=?1 AND w.candidate=?2 AND w.phase='copy'
                       AND n.object_key=?4 AND n.file=?5 AND n.disposal IS NULL
                       AND ((g.id=w.source AND n.state='verified')
                           OR (g.id=w.candidate AND n.state='identified'))",
                    params![
                        worker.activity_id,
                        target.generation,
                        slot.generation,
                        slot.key,
                        inspection.identity.file,
                    ],
                )? != 1
            {
                return Ok(false);
            }
        }
        for slot in slots {
            if slot.generation != target.generation
                || store::count(
                    &tx,
                    "SELECT count(*) FROM vm_artifacts WHERE generation_id=?1 AND role=?2
                       AND object_key=?3 AND state IN ('planned','created','identified','active')",
                    params![slot.generation, slot.role, slot.key],
                )? != 1
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The exact sealed golden this clone worker was admitted for (7c 11),
    /// re-read from the active sealed ledger with both native slots
    /// verified. Only this method produces a [`SealedGolden`].
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
    )]
    pub(crate) fn admitted_sealed_golden(
        &self,
        worker: &PendingOperation,
    ) -> Result<Option<SealedGolden>> {
        self.check_worker(worker)?;
        let Some(AdmittedEffect::Clone { template, golden }) =
            worker.admitted().map(|admitted| admitted.effect)
        else {
            return Ok(None);
        };
        self.store.transact(|db| {
            Ok(
                store::sealed_golden(db, template, golden, worker.activity_id)?.map(
                    |(slots, evidence, retained)| SealedGolden {
                        template,
                        slots,
                        evidence,
                        retained,
                    },
                ),
            )
        })
    }

    /// Settles a native TEST clone (7c 11). The pair publishes only when,
    /// inside this transaction, the worker is neither cancelled nor past its
    /// effect cutoff, its admitted golden is still exactly the active sealed
    /// one, and its ledger custody is a bound clone workspace holding both
    /// slots verified as exactly these objects and contents within the
    /// retained claim. The existing timeliness and TTL rules still apply.
    /// Anything else abandons the staging generation to the shared disposal
    /// route with its claim retained.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
    )]
    pub(crate) fn finish_native_clone(
        &self,
        worker: &PendingOperation,
        slots: PairSlots,
        outcome: Result<[ArtifactEvidence; 2], FailureReason>,
        gate: ClonePublication<'_>,
    ) -> Result<Status> {
        self.check_worker(worker)?;
        let admitted = worker.admitted().map(|admitted| admitted.effect);
        self.store.transact(|db| {
            let clock = self.clock.now();
            let golden = match (admitted, gate.golden) {
                (Some(AdmittedEffect::Clone { template, golden }), Some(held))
                    if held.template == template && held.slots.disk.generation == golden =>
                {
                    store::sealed_golden(db, template, golden, worker.activity_id)?.is_some_and(
                        |(slots, evidence, _)| (slots, evidence) == (held.slots, held.evidence),
                    )
                }
                _ => false,
            };
            let cancelled = (gate.cancelled)();
            let (proof, cause) = match outcome {
                Ok(_) if cancelled => (None, Some(FailureReason::Cancelled)),
                Ok(pair)
                    if golden
                        && clock.monotonic < gate.effect_cutoff
                        && store::native_clone_verified(db, slots, pair)? =>
                {
                    (Some(pair), None)
                }
                Ok(_) => (None, Some(FailureReason::CloneFailed)),
                Err(cause) => (None, Some(cause)),
            };
            store::settle_clone(
                db,
                worker.activity_id,
                slots,
                proof,
                clock.monotonic < worker.deadline,
                utc(clock)?,
                cause,
            )
        })
    }

    /// Recovery needs exact durable TEST custody, not a fresh selection: the
    /// bound native workspace scope of a non-static generation. A generation
    /// with writer history needs its exact writer epoch: an unresolved
    /// release epoch, or for staged work the generation's own epoch once the
    /// checked creation edge recorded its boot and file pins. Only positive
    /// proof of an untouched reservation (the v17 reservation row with no
    /// recorded origin, and no release row) recovers without an epoch; a
    /// missing reservation row proves nothing.
    pub(crate) fn native_recovery_bound(
        &self,
        scope: store::native::Scope,
        writer_epoch: Option<Id>,
    ) -> Result<bool> {
        self.store.transact(|db| {
            Ok(store::native::bound(db, scope)?
                && store::count(
                    db,
                    "SELECT count(*) FROM vm_generations g
                     LEFT JOIN vm_native_writer w ON w.generation=g.id
                     WHERE g.id=?1 AND g.static_id IS NULL AND CASE WHEN ?2 IS NULL THEN
                         g.active=0 AND NOT EXISTS(SELECT 1 FROM vm_snapshot_release r
                             WHERE r.generation=g.id)
                         AND w.epoch=g.id AND w.boot IS NULL AND w.database_file IS NULL
                         AND w.lock_file IS NULL
                     ELSE EXISTS(SELECT 1 FROM vm_snapshot_release r
                         WHERE r.generation=g.id AND r.epoch=?2 AND r.disposition IS NULL)
                         OR (g.active=0 AND ?2=g.id AND NOT EXISTS(SELECT 1
                             FROM vm_snapshot_release r WHERE r.generation=g.id)
                             AND w.epoch=?2 AND w.protocol=1 AND w.boot IS NOT NULL
                             AND w.database_file IS NOT NULL AND w.lock_file IS NOT NULL) END",
                    params![scope.generation, writer_epoch],
                )? == 1)
        })
    }
}

/// The sealed golden a clone worker was admitted for, read from the active
/// sealed ledger: exact slots, verified evidence and the clone's retained
/// claim. Only [`VmController::admitted_sealed_golden`] constructs one.
#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SealedGolden {
    template: Id,
    slots: PairSlots,
    evidence: [ArtifactEvidence; 2],
    retained: u64,
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
)]
impl SealedGolden {
    pub(crate) fn template(&self) -> Id {
        self.template
    }

    pub(crate) fn slots(&self) -> PairSlots {
        self.slots
    }

    pub(crate) fn evidence(&self) -> [ArtifactEvidence; 2] {
        self.evidence
    }

    /// The clone's retained claim, which bounds its staged pair.
    pub(crate) fn retained(&self) -> u64 {
        self.retained
    }
}

/// What the clone publication decides on inside its transaction.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) struct ClonePublication<'a> {
    pub golden: Option<&'a SealedGolden>,
    /// The monotonic effect cutoff, on the controller clock.
    pub effect_cutoff: Instant,
    pub cancelled: &'a dyn Fn() -> bool,
}
