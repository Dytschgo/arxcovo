//! Physical operations and shared live observations for status and reconciliation.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use super::super::engine::{
    self, CommandRunner, HEALTH_ATTEMPTS, HEALTH_INTERVAL, NetworkObservation, ObservedContainer,
    RunResult, VolumeObservation, parse_container_mounts, parse_network_inventory,
    parse_ps_attributed, parse_volume_inventory, to_service_views,
};
use super::super::layout::{
    self, loopback_port, secret_file, secret_instance, volume_name, volume_token,
};
use super::super::manifest::{MAX_VOLUMES, Project, VolumeSpec};
use super::super::render::render;
use super::super::wire::{
    ComposeResponse, Desired, FailureCode, HealthState, LogEvent, Observation, OperationKind,
    OperationStage, OperationState, ProjectView, RejectCode, ServiceState,
};
use super::{
    BackupStagingRecord, ComposeService, Inner, OperationPhase, OperationRecord, Plan, Revision,
    SecretBinding, SecretFileWitness, Settlement, Shared, StoreError, VolumeRecord, binding_key,
    collect_container_ids, commit_settlement, commit_state, find, lock, mark_uncertain,
    operation_state, push_log, reject, reload_uncertain, secrets::SecretPublication,
};
use crate::compose_backup::BackupHelperError;

enum ReconcileOutcome {
    Unavailable,
    Settled(Box<Settlement>),
}

fn expected_reconcile_bindings(
    inner: &Inner,
    operation: &OperationRecord,
    project: &Project,
    target_rev: &Revision,
) -> BTreeMap<String, SecretBinding> {
    let project_id = &operation.project_id;
    match operation.kind {
        OperationKind::Recreate => {
            let mut map = target_rev.secret_bindings.clone();
            if let (
                Some(secret_slot),
                Some(digest),
                Some(epoch),
                Some(owner),
                Some(instance),
                Some(witness),
            ) = (
                operation.slot.clone(),
                operation.digest.clone(),
                operation.epoch,
                operation.owner,
                operation.secret_instance.clone(),
                operation.file_witness,
            ) {
                map.insert(
                    secret_slot.clone(),
                    SecretBinding {
                        project_id: project_id.clone(),
                        release_digest: digest,
                        slot: secret_slot,
                        epoch,
                        generation: operation.generation,
                        uid: owner.0,
                        gid: owner.1,
                        instance,
                        witness,
                    },
                );
            }
            map
        }
        OperationKind::Start => {
            // Start may have targeted refreshed bindings (e.g. new generation).
            let mut map = target_rev.secret_bindings.clone();
            for s in &project.manifest().secrets {
                let key = binding_key(project_id, &target_rev.digest, s);
                if let Some(binding) = inner.state.secret_bindings.get(&key) {
                    map.insert(s.clone(), binding.clone());
                }
            }
            map
        }
        _ => target_rev.secret_bindings.clone(),
    }
}

impl ComposeService {
    fn observe_reconcile_outcome(
        &self,
        operation: &OperationRecord,
        project: &Project,
        slot: u8,
        expected_bindings: &BTreeMap<String, SecretBinding>,
    ) -> ReconcileOutcome {
        let project_id = &operation.project_id;
        let revision = operation.revision;
        let mut runner = lock(&self.shared.runner);
        let mut steps = Steps {
            shared: &self.shared,
            operation_id: &operation.operation_id,
            runner: &mut **runner,
            last_observed: Vec::new(),
        };
        match operation.kind {
            OperationKind::Deploy | OperationKind::Start => {
                match steps.verify_live_services(project, revision, slot, expected_bindings) {
                    LiveEvidence::Unavailable => ReconcileOutcome::Unavailable,
                    LiveEvidence::Satisfied(containers) => {
                        let mut s =
                            Settlement::succeeded(LogEvent::Reconciled, Some(Desired::Started))
                                .observed_containers(&containers);
                        s.promote = operation.kind == OperationKind::Deploy;
                        if operation.kind == OperationKind::Start {
                            s.committed_bindings = Some(expected_bindings.clone());
                        }
                        ReconcileOutcome::Settled(Box::new(s))
                    }
                    LiveEvidence::NotSatisfied(containers) => {
                        let mut s = Settlement::failed(FailureCode::NotApplied)
                            .observed_containers(&containers);
                        s.event = LogEvent::Reconciled;
                        s.clear_pending = operation.kind == OperationKind::Deploy;
                        s.recovery_required = Some(!containers.is_empty());
                        ReconcileOutcome::Settled(Box::new(s))
                    }
                }
            }
            OperationKind::Recreate => match steps.verify_live_recreate(
                project,
                revision,
                slot,
                expected_bindings,
                &operation.services,
                &operation.prior_container_ids,
            ) {
                LiveEvidence::Unavailable => ReconcileOutcome::Unavailable,
                LiveEvidence::Satisfied(containers) => {
                    let mut s = Settlement::succeeded(LogEvent::Reconciled, Some(Desired::Started))
                        .observed_containers(&containers);
                    s.committed_bindings = Some(expected_bindings.clone());
                    if let Some(secret_slot) = &operation.slot
                        && let Some(binding) = expected_bindings.get(secret_slot)
                    {
                        s.upsert_secret = Some(binding.clone());
                    }
                    ReconcileOutcome::Settled(Box::new(s))
                }
                LiveEvidence::NotSatisfied(containers) => {
                    let mut s = Settlement::failed(FailureCode::NotApplied)
                        .observed_containers(&containers);
                    s.event = LogEvent::Reconciled;
                    s.recovery_required = Some(true);
                    ReconcileOutcome::Settled(Box::new(s))
                }
            },
            OperationKind::Stop => match steps.ps_attributed_strict(project_id, revision) {
                None => ReconcileOutcome::Unavailable,
                Some(containers) => {
                    let all_stopped = containers.iter().all(|c| !is_active_state(c.view.state));
                    if all_stopped {
                        ReconcileOutcome::Settled(Box::new(
                            Settlement::succeeded(LogEvent::Reconciled, Some(Desired::Stopped))
                                .observed_containers(&containers),
                        ))
                    } else {
                        let mut s = Settlement::failed(FailureCode::NotApplied)
                            .observed_containers(&containers);
                        s.event = LogEvent::Reconciled;
                        s.recovery_required = Some(true);
                        ReconcileOutcome::Settled(Box::new(s))
                    }
                }
            },
            OperationKind::Down => match steps.observe_down(project_id, revision) {
                DownEvidence::Unavailable => ReconcileOutcome::Unavailable,
                DownEvidence::CompleteAbsent => ReconcileOutcome::Settled(Box::new(
                    Settlement::succeeded(LogEvent::Reconciled, Some(Desired::Down))
                        .observed_containers(&[]),
                )),
                DownEvidence::Partial { containers, .. }
                | DownEvidence::ForeignConflict { containers } => {
                    let mut s = Settlement::failed(FailureCode::NotApplied)
                        .observed_containers(&containers);
                    s.event = LogEvent::Reconciled;
                    s.recovery_required = Some(true);
                    ReconcileOutcome::Settled(Box::new(s))
                }
            },
            OperationKind::SecretPut | OperationKind::Backup => unreachable!("handled above"),
        }
    }

    pub(super) fn reconcile(&self, id: u32, operation_id: &str) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        let recovering = inner.store_uncertain;
        if recovering {
            if inner.running.is_some() {
                return reject(id, RejectCode::Busy);
            }
            if let Err(code) = reload_uncertain(&self.shared, &mut inner) {
                return reject(id, code);
            }
        }
        let Some(operation) = find(&inner, operation_id).cloned() else {
            return reject(id, RejectCode::UnknownOperation);
        };
        if operation.state != OperationState::Ambiguous {
            if recovering {
                return operation_state(id, &operation);
            }
            return reject(id, RejectCode::NotAmbiguous);
        }
        if inner.running.is_some() {
            return reject(id, RejectCode::Busy);
        }

        // Standalone SecretPut reconciliation (read-only).
        if operation.kind == OperationKind::SecretPut {
            return self.reconcile_secret_put(&mut inner, id, &operation);
        }
        // Backup reconciliation: verify staged output or settle Failed(NotApplied).
        if operation.kind == OperationKind::Backup {
            return self.reconcile_backup(&mut inner, id, &operation);
        }

        let Some(record) = inner.state.projects.get(&operation.project_id) else {
            return reject(id, RejectCode::UnknownProject);
        };
        let slot = record.slot;

        // Exact requested manifest only — never fall back to a different
        // revision or digest.
        let matched_revision = [&record.pending, &record.committed, &record.previous]
            .into_iter()
            .flatten()
            .find(|candidate| {
                candidate.revision == operation.revision
                    && operation
                        .digest
                        .as_deref()
                        .is_none_or(|d| candidate.digest == d)
            })
            .cloned();

        // Down and Stop still require an exact revision anchor if a digest was
        // recorded; if the exact requested manifest is missing, refuse.
        let Some(target_rev) = matched_revision else {
            return reject(id, RejectCode::UnknownRelease);
        };
        let project =
            Project::validate(target_rev.manifest.clone()).expect("state manifests are validated");

        // If the operation crashed at `Phase::Intent` (before EffectStarted),
        // no live container mutation was launched; settle Failed(NotApplied)
        // cleanly without running Docker.
        if operation.phase == OperationPhase::Intent
            || (operation.kind == OperationKind::Recreate
                && (!operation.baseline_complete || operation.file_witness.is_none()))
        {
            let mut settlement = Settlement::failed(FailureCode::NotApplied);
            settlement.event = LogEvent::Reconciled;
            settlement.clear_pending = operation.kind == OperationKind::Deploy;
            let _ = commit_settlement(&self.shared, &mut inner, operation_id, settlement);
            return operation_state(id, find(&inner, operation_id).expect("journaled"));
        }

        let expected_bindings =
            expected_reconcile_bindings(&inner, &operation, &project, &target_rev);

        // Hold the VM exclusively while running read-only observation.
        inner.running = Some(operation_id.to_owned());
        drop(inner);

        let outcome =
            self.observe_reconcile_outcome(&operation, &project, slot, &expected_bindings);

        let mut inner = lock(&self.shared.inner);
        inner.running = None;
        let response = match outcome {
            ReconcileOutcome::Unavailable => reject(id, RejectCode::EngineUnavailable),
            ReconcileOutcome::Settled(settlement) => {
                let _ = commit_settlement(&self.shared, &mut inner, operation_id, *settlement);
                operation_state(id, find(&inner, operation_id).expect("journaled"))
            }
        };
        self.shared.idle.notify_all();
        response
    }

    pub(super) fn status(&self, id: u32, project_id: &str) -> ComposeResponse {
        let inner = lock(&self.shared.inner);
        let Some(record) = inner.state.projects.get(project_id) else {
            return reject(id, RejectCode::UnknownProject);
        };
        let revision = record
            .committed
            .as_ref()
            .map(|committed| committed.revision)
            .or(record.last_rendered);
        let idle = inner.running.is_none();
        drop(inner);

        // Query live only when idle and the engine is free; otherwise report
        // the last recorded observation.
        let live = match (idle, revision) {
            (true, Some(revision)) => match self.shared.runner.try_lock() {
                Ok(mut runner) => match runner.run(&engine::compose_ps(project_id, revision)) {
                    RunResult::Exited { code: 0, stdout } => {
                        parse_ps_attributed(&stdout, project_id)
                    }
                    _ => None,
                },
                Err(_) => None,
            },
            _ => None,
        };

        let mut inner = lock(&self.shared.inner);
        let running = inner.running.clone();
        let Some(record) = inner.state.projects.get_mut(project_id) else {
            return reject(id, RejectCode::UnknownProject);
        };
        let observation = match live {
            Some(containers) => {
                record.observed = to_service_views(&containers);
                record.observed_ids = collect_container_ids(&containers);
                Observation::Live
            }
            None => Observation::Recorded,
        };
        ComposeResponse::ComposeProjectStatus {
            id,
            project: ProjectView {
                project_id: project_id.to_owned(),
                desired: record.desired,
                committed_revision: record.committed.as_ref().map(|c| c.revision),
                previous_revision: record.previous.as_ref().map(|p| p.revision),
                recovery_required: record.recovery_required,
                running_operation: running,
                observation,
                services: record.observed.clone(),
            },
        }
    }
}

enum Step {
    Failed(FailureCode),
    Ambiguous,
}

impl From<Step> for Settlement {
    fn from(step: Step) -> Self {
        match step {
            Step::Failed(code) => Settlement::failed(code),
            Step::Ambiguous => Settlement::ambiguous(),
        }
    }
}

enum DownEvidence {
    CompleteAbsent,
    Partial {
        containers: Vec<ObservedContainer>,
        owned_networks: Vec<String>,
    },
    ForeignConflict {
        containers: Vec<ObservedContainer>,
    },
    Unavailable,
}

enum LiveEvidence {
    Satisfied(Vec<ObservedContainer>),
    NotSatisfied(Vec<ObservedContainer>),
    Unavailable,
}

pub(super) fn run_worker(shared: &Arc<Shared>, operation_id: &str, plan: Plan) {
    let settlement = catch_unwind(AssertUnwindSafe(|| {
        let mut runner = lock(&shared.runner);
        let mut steps = Steps {
            shared,
            operation_id,
            runner: &mut **runner,
            last_observed: Vec::new(),
        };
        steps.execute(plan)
    }))
    // An unexpected panic leaves the effect unknown.
    .unwrap_or_else(|_| Settlement::ambiguous());
    let mut inner = lock(&shared.inner);
    // A worker may be finishing after a failed pre-effect checkpoint. Resolve
    // that save before committing its failure against the actual durable state.
    if reload_uncertain(shared, &mut inner).is_ok() {
        let _ = commit_settlement(shared, &mut inner, operation_id, settlement);
    } else {
        mark_uncertain(&mut inner, operation_id);
    }
    inner.running = None;
    drop(inner);
    shared.idle.notify_all();
}

struct Steps<'a> {
    shared: &'a Shared,
    operation_id: &'a str,
    runner: &'a mut dyn CommandRunner,
    last_observed: Vec<ObservedContainer>,
}

impl Steps<'_> {
    fn stage(&self, stage: OperationStage) {
        let mut inner = lock(&self.shared.inner);
        if let Some(operation) = inner
            .state
            .operations
            .iter_mut()
            .find(|operation| operation.operation_id == self.operation_id)
        {
            operation.stage = stage;
        }
    }

    fn checkpoint_effect_started(&self) -> Result<(), Step> {
        let mut inner = lock(&self.shared.inner);
        commit_state(self.shared, &mut inner, |state| {
            if let Some(operation) = state
                .operations
                .iter_mut()
                .find(|operation| operation.operation_id == self.operation_id)
            {
                operation.phase = OperationPhase::EffectStarted;
            }
            Ok(())
        })
        .map_err(|_| Step::Failed(FailureCode::StoreFailed))
    }

    fn log(&self, project: &str, event: LogEvent, service: Option<&str>) {
        let mut inner = lock(&self.shared.inner);
        push_log(self.shared, &mut inner.state, project, event, service, None);
    }

    fn execute(&mut self, plan: Plan) -> Settlement {
        match plan {
            Plan::Deploy {
                project,
                slot,
                revision,
                bindings,
                prior,
            } => self.deploy(&project, slot, revision, &bindings, prior),
            Plan::Start {
                project,
                slot,
                revision,
                bindings,
            } => self.start(&project, slot, revision, &bindings),
            Plan::Stop { project, revision } => self.stop(&project, revision),
            Plan::Down { project, revision } => self.down(&project, revision),
            Plan::Recreate {
                project,
                slot,
                revision,
                secret_slot,
                digest,
                epoch,
                generation,
                owner,
                instance,
                bytes,
                base_bindings,
                services,
            } => self.recreate(
                &project,
                slot,
                revision,
                &secret_slot,
                &digest,
                epoch,
                generation,
                owner,
                &instance,
                bytes,
                base_bindings,
                &services,
            ),
            Plan::Backup {
                project_id,
                revision,
                generation,
                volume_name,
                owner,
                database,
                max_bytes,
                deadline,
            } => self.backup(
                &project_id,
                revision,
                generation,
                &volume_name,
                owner,
                &database,
                max_bytes,
                deadline,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn backup(
        &mut self,
        project_id: &str,
        revision: u64,
        generation: u64,
        volume_name: &str,
        owner: (u32, u32),
        database: &str,
        max_bytes: u64,
        deadline: Duration,
    ) -> Settlement {
        if let Err(step) = self.checkpoint_effect_started() {
            return step.into();
        }
        self.stage(OperationStage::BackingUp);
        let outcome = lock(&self.shared.store).run_sqlite_backup(
            self.operation_id,
            volume_name,
            owner,
            database,
            max_bytes,
            deadline,
        );
        match outcome {
            Ok(meta) => {
                let mut s = Settlement::succeeded(LogEvent::BackupStaged, None);
                s.recovery_required = None;
                s.staged_backup = Some(BackupStagingRecord {
                    operation_id: self.operation_id.to_owned(),
                    project_id: project_id.to_owned(),
                    revision,
                    generation,
                    total_bytes: meta.total_bytes,
                    chunks: meta.chunks,
                    digest: meta.digest,
                });
                s
            }
            Err(err) => {
                let _ = lock(&self.shared.store).remove_backup_staging(self.operation_id);
                let code = match err {
                    BackupHelperError::NotFound => FailureCode::BackupNotFound,
                    BackupHelperError::TooLarge => FailureCode::BackupTooLarge,
                    BackupHelperError::TimedOut => FailureCode::BackupTimedOut,
                    BackupHelperError::Corrupt => FailureCode::BackupCorrupt,
                    BackupHelperError::StoreFailed => FailureCode::StoreFailed,
                    BackupHelperError::Unavailable
                    | BackupHelperError::InvalidInput
                    | BackupHelperError::PathViolation
                    | BackupHelperError::BackupFailed => FailureCode::BackupFailed,
                };
                Settlement::failed(code)
            }
        }
    }

    fn stop(&mut self, project: &str, revision: u64) -> Settlement {
        if let Err(step) = self.checkpoint_effect_started() {
            return step.into();
        }
        self.stage(OperationStage::Stopping);
        if let Err(step) = self.apply(
            &engine::compose_stop(project, revision),
            FailureCode::StopFailed,
        ) {
            return step.into();
        }
        match self.stop_remaining_attributed(project, revision) {
            Ok(containers) => Settlement::succeeded(LogEvent::Stopped, Some(Desired::Stopped))
                .observed_containers(&containers),
            Err(step) => {
                let mut settlement = Settlement::from(step);
                if settlement.state == OperationState::Failed {
                    settlement.recovery_required = Some(true);
                }
                let observed = std::mem::take(&mut self.last_observed);
                settlement.observed_containers(&observed)
            }
        }
    }

    fn down(&mut self, project: &str, revision: u64) -> Settlement {
        if let Err(step) = self.checkpoint_effect_started() {
            return step.into();
        }
        self.stage(OperationStage::Removing);
        match self.execute_down_with_proof(project, revision) {
            Ok(()) => Settlement::succeeded(LogEvent::Removed, Some(Desired::Down))
                .observed_containers(&[]),
            Err(step) => {
                let mut settlement = Settlement::from(step);
                if settlement.state == OperationState::Failed {
                    settlement.recovery_required = Some(true);
                }
                let observed = std::mem::take(&mut self.last_observed);
                settlement.observed_containers(&observed)
            }
        }
    }

    fn capture_recreate_baseline(
        &mut self,
        project_id: &str,
        revision: u64,
        services: &[String],
    ) -> Result<BTreeMap<String, Vec<String>>, FailureCode> {
        let Some(before) = self.ps_attributed_strict(project_id, revision) else {
            return Err(FailureCode::EngineTimedOut);
        };
        let mut fresh_prior: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for service in services {
            let ids: Vec<String> = before
                .iter()
                .filter(|c| c.view.name == *service)
                .filter_map(|c| c.id.clone())
                .collect();
            if ids.is_empty() {
                return Err(FailureCode::UpFailed);
            }
            fresh_prior.insert(service.clone(), ids);
        }
        let mut inner = lock(&self.shared.inner);
        commit_state(self.shared, &mut inner, |state| {
            if let Some(op) = state
                .operations
                .iter_mut()
                .find(|op| op.operation_id == self.operation_id)
            {
                op.prior_container_ids = fresh_prior.clone();
                op.baseline_complete = true;
            }
            Ok(())
        })
        .map_err(|_| FailureCode::StoreFailed)?;
        Ok(fresh_prior)
    }

    fn checkpoint_recreate_effect(
        &self,
        project_id: &str,
        witness: SecretFileWitness,
    ) -> Result<(), FailureCode> {
        let mut inner = lock(&self.shared.inner);
        commit_state(self.shared, &mut inner, |state| {
            if let Some(op) = state
                .operations
                .iter_mut()
                .find(|op| op.operation_id == self.operation_id)
            {
                op.phase = OperationPhase::EffectStarted;
                op.file_witness = Some(witness);
            }
            push_log(
                self.shared,
                state,
                project_id,
                LogEvent::SecretDelivered,
                None,
                None,
            );
            Ok(())
        })
        .map_err(|_| FailureCode::StoreFailed)
    }

    #[allow(clippy::too_many_arguments)]
    fn recreate(
        &mut self,
        project: &Project,
        slot: u8,
        revision: u64,
        secret_slot: &str,
        digest: &str,
        epoch: u64,
        generation: u64,
        owner: (u32, u32),
        instance: &str,
        bytes: SecretPublication,
        base_bindings: BTreeMap<String, SecretBinding>,
        services: &[String],
    ) -> Settlement {
        self.stage(OperationStage::Recreating);
        // 1. Capture a FRESH, complete pre-effect container inventory. Never
        // fall back to cached container IDs when the fresh baseline fails.
        let fresh_prior = match self.capture_recreate_baseline(project.id(), revision, services) {
            Ok(prior) => prior,
            Err(code) => {
                drop(bytes);
                return Settlement::failed(code);
            }
        };

        // 2. Publish the new immutable tmpfs secret file and render the
        // rotation-scoped compose file (keeping `compose.yaml` untouched until
        // durable settlement).
        let written = bytes.publish(
            lock(&self.shared.store).as_mut(),
            project.id(),
            instance,
            owner,
        );
        let Ok(witness) = written else {
            return Settlement::failed(FailureCode::StoreFailed);
        };
        let new_binding = SecretBinding {
            project_id: project.id().to_owned(),
            release_digest: digest.to_owned(),
            slot: secret_slot.to_owned(),
            epoch,
            generation,
            uid: owner.0,
            gid: owner.1,
            instance: instance.to_owned(),
            witness,
        };
        let mut new_bindings = base_bindings;
        new_bindings.insert(secret_slot.to_owned(), new_binding.clone());
        let Ok(rot_yaml) = self.render_pinned(project, revision, slot, &new_bindings) else {
            return Settlement::failed(FailureCode::StoreFailed);
        };
        if lock(&self.shared.store)
            .write_rotation(project.id(), revision, self.operation_id, &rot_yaml)
            .is_err()
        {
            return Settlement::failed(FailureCode::StoreFailed);
        }

        // 3. Persist `EffectStarted` + `file_witness` BEFORE `--force-recreate`.
        if let Err(code) = self.checkpoint_recreate_effect(project.id(), witness) {
            return Settlement::failed(code);
        }

        // 4. Execute `--force-recreate` ONLY on the affected services.
        let rot_file = layout::rotation_compose_file(project.id(), revision, self.operation_id);
        let invocation = engine::compose_recreate_file(project.id(), revision, &rot_file, services);
        if let Err(step) = self.apply(&invocation, FailureCode::UpFailed) {
            let mut settlement = Settlement::from(step);
            if settlement.state == OperationState::Failed {
                settlement.recovery_required = Some(true);
            }
            return settlement;
        }

        // 5. Verify fresh container IDs AND exact read-only mount witness of
        // the new immutable secret file AND health of all services.
        self.stage(OperationStage::HealthCheck);
        match self.prove_health_recreate(
            project,
            revision,
            slot,
            &new_bindings,
            services,
            &fresh_prior,
        ) {
            Ok(containers) => {
                // Refresh `compose.yaml` to match the promoted live binding.
                let _ = lock(&self.shared.store).write_revision(project.id(), revision, &rot_yaml);
                let mut s = Settlement::succeeded(LogEvent::Recreated, Some(Desired::Started))
                    .observed_containers(&containers);
                s.file_witness = Some(witness);
                s.upsert_secret = Some(new_binding);
                s.committed_bindings = Some(new_bindings);
                s
            }
            Err(step) => {
                let mut settlement = Settlement::from(step);
                if settlement.state == OperationState::Failed {
                    settlement.recovery_required = Some(true);
                }
                let observed = std::mem::take(&mut self.last_observed);
                settlement.observed_containers(&observed)
            }
        }
    }

    /// Render only from verified instance names and pinned file witnesses.
    /// Every launching path writes this projection to its selected Compose file.
    fn render_pinned(
        &self,
        project: &Project,
        revision: u64,
        slot: u8,
        bindings: &BTreeMap<String, SecretBinding>,
    ) -> Result<String, StoreError> {
        let mut store = lock(&self.shared.store);
        for name in &project.manifest().secrets {
            let binding = bindings.get(name).ok_or(StoreError)?;
            let owner = project.slot_owner(name).ok_or(StoreError)?;
            if binding.project_id != project.id()
                || binding.slot != *name
                || (binding.uid, binding.gid) != owner
                || binding.instance
                    != secret_instance(
                        name,
                        &binding.release_digest,
                        binding.epoch,
                        binding.generation,
                    )
                || store.stat_secret(project.id(), &binding.instance, owner)
                    != Some(binding.witness)
            {
                return Err(StoreError);
            }
        }
        Ok(render(
            project,
            revision,
            slot,
            &secret_instance_map(bindings),
        ))
    }

    fn write_pinned_revision(
        &self,
        project: &Project,
        revision: u64,
        slot: u8,
        bindings: &BTreeMap<String, SecretBinding>,
    ) -> Result<(), StoreError> {
        let yaml = self.render_pinned(project, revision, slot, bindings)?;
        lock(&self.shared.store).write_revision(project.id(), revision, &yaml)
    }

    fn deploy(
        &mut self,
        project: &Project,
        slot: u8,
        revision: u64,
        bindings: &BTreeMap<String, SecretBinding>,
        prior: Option<(Project, u64, Desired, BTreeMap<String, SecretBinding>)>,
    ) -> Settlement {
        let id = project.id();
        self.stage(OperationStage::Rendering);
        if self
            .write_pinned_revision(project, revision, slot, bindings)
            .is_err()
        {
            return Settlement::failed(FailureCode::StoreFailed);
        }
        {
            let mut inner = lock(&self.shared.inner);
            if commit_state(self.shared, &mut inner, |state| {
                if let Some(record) = state.projects.get_mut(id) {
                    record.last_rendered = Some(revision);
                }
                Ok(())
            })
            .is_err()
            {
                return Settlement::failed(FailureCode::StoreFailed);
            }
        }
        if let Err(step) = self.prepare(project) {
            return step.into();
        }
        if let Err(step) = self.checkpoint_effect_started() {
            return step.into();
        }
        self.stage(OperationStage::Applying);
        match self.apply(&engine::compose_up(id, revision), FailureCode::UpFailed) {
            Ok(()) => self.log(id, LogEvent::Applied, None),
            Err(Step::Ambiguous) => return Settlement::ambiguous(),
            Err(Step::Failed(code)) => return self.restore(code, project, slot, revision, prior),
        }
        self.stage(OperationStage::HealthCheck);
        match self.prove_health(project, revision, slot, bindings, true) {
            Ok(containers) => {
                self.log(id, LogEvent::HealthPassed, None);
                let mut settlement =
                    Settlement::succeeded(LogEvent::Promoted, Some(Desired::Started))
                        .observed_containers(&containers);
                settlement.promote = true;
                settlement
            }
            Err(Step::Ambiguous) => Settlement::ambiguous(),
            Err(Step::Failed(code)) => {
                self.log(id, LogEvent::HealthFailed, None);
                self.restore(code, project, slot, revision, prior)
            }
        }
    }

    /// After a failed apply or health proof: preserve the prior lifecycle
    /// state and bindings. A previously started compatible revision is restored
    /// with its own pinned bindings; a deliberately stopped or down release
    /// stays stopped or down (using the shared Down proof). Data is kept.
    fn restore(
        &mut self,
        code: FailureCode,
        project: &Project,
        slot: u8,
        revision: u64,
        prior: Option<(Project, u64, Desired, BTreeMap<String, SecretBinding>)>,
    ) -> Settlement {
        let id = project.id();
        let failed_views = std::mem::take(&mut self.last_observed);
        let mut settlement = Settlement::failed(code);
        settlement.clear_pending = true;
        match prior {
            Some((previous, previous_revision, Desired::Started, previous_bindings))
                if compatible_layout(&previous, project) =>
            {
                self.stage(OperationStage::Restoring);
                let restored = self
                    .write_pinned_revision(&previous, previous_revision, slot, &previous_bindings)
                    .is_ok()
                    && self
                        .apply(
                            &engine::compose_up(id, previous_revision),
                            FailureCode::UpFailed,
                        )
                        .is_ok()
                    && match self.prove_health(
                        &previous,
                        previous_revision,
                        slot,
                        &previous_bindings,
                        true,
                    ) {
                        Ok(containers) => {
                            settlement = settlement.observed_containers(&containers);
                            true
                        }
                        Err(_) => false,
                    };
                if restored {
                    self.log(id, LogEvent::Restored, None);
                }
                settlement.restored = restored;
                settlement.desired = Some(Desired::Started);
                settlement.recovery_required = Some(!restored);
                if !restored {
                    let observed = std::mem::take(&mut self.last_observed);
                    settlement = settlement.observed_containers(&observed);
                }
                settlement
            }
            Some((_, _, Desired::Stopped, _)) => {
                self.stage(OperationStage::Stopping);
                let stopped = self
                    .apply(&engine::compose_stop(id, revision), FailureCode::StopFailed)
                    .and_then(|()| self.stop_remaining_attributed(id, revision));
                if let Ok(containers) = stopped {
                    self.log(id, LogEvent::Restored, None);
                    settlement.restored = true;
                    settlement.desired = Some(Desired::Stopped);
                    settlement.recovery_required = Some(false);
                    settlement.observed_containers(&containers)
                } else {
                    settlement.restored = false;
                    settlement.desired = Some(Desired::Stopped);
                    settlement.recovery_required = Some(true);
                    let observed = std::mem::take(&mut self.last_observed);
                    if observed.is_empty() {
                        settlement.observed_containers(&failed_views)
                    } else {
                        settlement.observed_containers(&observed)
                    }
                }
            }
            Some((_, _, Desired::Down, _)) => {
                self.restore_down(id, revision, settlement, &failed_views)
            }
            other => self.restore_without_compatible_start(
                id,
                revision,
                settlement,
                &failed_views,
                matches!(other, Some((_, _, Desired::Started, _))),
            ),
        }
    }

    fn restore_down(
        &mut self,
        id: &str,
        revision: u64,
        mut settlement: Settlement,
        failed_views: &[ObservedContainer],
    ) -> Settlement {
        self.stage(OperationStage::Removing);
        if let Ok(()) = self.execute_down_with_proof(id, revision) {
            self.log(id, LogEvent::Restored, None);
            settlement.restored = true;
            settlement.desired = Some(Desired::Down);
            settlement.recovery_required = Some(false);
            settlement.observed_containers(&[])
        } else {
            settlement.restored = false;
            settlement.desired = Some(Desired::Down);
            settlement.recovery_required = Some(true);
            let observed = std::mem::take(&mut self.last_observed);
            if observed.is_empty() {
                settlement.observed_containers(failed_views)
            } else {
                settlement.observed_containers(&observed)
            }
        }
    }

    fn restore_without_compatible_start(
        &mut self,
        id: &str,
        revision: u64,
        mut settlement: Settlement,
        failed_views: &[ObservedContainer],
        had_started: bool,
    ) -> Settlement {
        self.stage(OperationStage::Stopping);
        let stopped = self
            .apply(&engine::compose_stop(id, revision), FailureCode::StopFailed)
            .and_then(|()| self.stop_remaining_attributed(id, revision));
        if let Ok(containers) = stopped {
            settlement.recovery_required = Some(had_started);
            settlement.observed_containers(&containers)
        } else {
            settlement.recovery_required = Some(true);
            settlement.observed_containers(failed_views)
        }
    }

    fn start(
        &mut self,
        project: &Project,
        slot: u8,
        revision: u64,
        bindings: &BTreeMap<String, SecretBinding>,
    ) -> Settlement {
        // Re-render from the current pinned bindings so post-reboot
        // new-generation secret instances are mounted on Start.
        if self
            .write_pinned_revision(project, revision, slot, bindings)
            .is_err()
        {
            return Settlement::failed(FailureCode::StoreFailed);
        }
        if let Err(step) = self.prepare(project) {
            return step.into();
        }
        if let Err(step) = self.checkpoint_effect_started() {
            return step.into();
        }
        self.stage(OperationStage::Applying);
        if let Err(step) = self.apply(
            &engine::compose_up(project.id(), revision),
            FailureCode::UpFailed,
        ) {
            return step.into();
        }
        self.stage(OperationStage::HealthCheck);
        match self.prove_health(project, revision, slot, bindings, true) {
            Ok(containers) => {
                let mut s = Settlement::succeeded(LogEvent::HealthPassed, Some(Desired::Started))
                    .observed_containers(&containers);
                s.committed_bindings = Some(bindings.clone());
                s
            }
            Err(step) => {
                let observed = std::mem::take(&mut self.last_observed);
                Settlement::from(step).observed_containers(&observed)
            }
        }
    }

    fn prepare(&mut self, project: &Project) -> Result<(), Step> {
        self.stage(OperationStage::Pulling);
        for image in project.images() {
            self.ensure_image(project.id(), image)?;
        }
        self.stage(OperationStage::Volumes);
        for volume in &project.manifest().volumes {
            self.ensure_volume(project.id(), volume)?;
        }
        Ok(())
    }

    fn ensure_image(&mut self, project: &str, image: &str) -> Result<(), Step> {
        const PLATFORM_LINE: &[u8] = b"linux/amd64\n";
        match self.runner.run(&engine::image_inspect(image)) {
            RunResult::Exited { code: 0, stdout } if stdout == PLATFORM_LINE => {
                self.log(project, LogEvent::ImageReady, None);
                return Ok(());
            }
            RunResult::Exited { code: 0, .. } => {
                return Err(Step::Failed(FailureCode::ImageIdentity));
            }
            RunResult::Exited { .. } => {}
            RunResult::OutputIncomplete { .. } | RunResult::TimedOut | RunResult::Signaled => {
                return Err(Step::Failed(FailureCode::EngineTimedOut));
            }
            RunResult::LaunchFailed => return Err(Step::Failed(FailureCode::EngineLaunchFailed)),
        }
        match self.runner.run(&engine::image_pull(image)) {
            RunResult::Exited { code: 0, .. } => {}
            RunResult::TimedOut => return Err(Step::Failed(FailureCode::PullTimedOut)),
            RunResult::Exited { .. } | RunResult::OutputIncomplete { .. } | RunResult::Signaled => {
                return Err(Step::Failed(FailureCode::PullFailed));
            }
            RunResult::LaunchFailed => return Err(Step::Failed(FailureCode::EngineLaunchFailed)),
        }
        match self.runner.run(&engine::image_inspect(image)) {
            RunResult::Exited { code: 0, stdout } if stdout == PLATFORM_LINE => {
                self.log(project, LogEvent::ImagePulled, None);
                Ok(())
            }
            _ => Err(Step::Failed(FailureCode::ImageIdentity)),
        }
    }

    fn volume_observation(&mut self, name: &str, expected_token: &str) -> VolumeObservation {
        match self.runner.run(&engine::volume_list()) {
            RunResult::Exited { code: 0, stdout } => {
                parse_volume_inventory(&stdout, name, expected_token)
            }
            _ => VolumeObservation::Unavailable,
        }
    }

    /// Durably charges a volume before creation so subsequent failures can
    /// never leave an uncharged volume past the eight-slot cap.
    fn charge_volume(&self, project: &str, name: &str, volume: &VolumeSpec) -> Result<bool, Step> {
        let mut inner = lock(&self.shared.inner);
        if let Some(existing) = inner.state.volumes.get(name) {
            if existing.project != project
                || (existing.uid, existing.gid) != (volume.uid, volume.gid)
            {
                return Err(Step::Failed(FailureCode::VolumeCollision));
            }
            return Ok(false);
        }
        let result = commit_state(self.shared, &mut inner, |state| {
            if state.volumes.len() >= MAX_VOLUMES {
                return Err(RejectCode::VolumeLimit);
            }
            state.volumes.insert(
                name.to_owned(),
                VolumeRecord {
                    project: project.to_owned(),
                    volume: volume.name.clone(),
                    uid: volume.uid,
                    gid: volume.gid,
                },
            );
            Ok(())
        });
        match result {
            Ok(()) => Ok(true),
            Err(RejectCode::VolumeLimit) => Err(Step::Failed(FailureCode::VolumeFailed)),
            Err(_) => Err(Step::Failed(FailureCode::StoreFailed)),
        }
    }

    /// Releases a newly created volume charge ONLY with durable persistence.
    /// If persistence fails, the charge stays in place and freezes dependent
    /// budget work (`store_uncertain`).
    fn release_volume_charge(&self, name: &str) {
        let mut inner = lock(&self.shared.inner);
        if !inner.state.volumes.contains_key(name) {
            return;
        }
        if commit_state(self.shared, &mut inner, |state| {
            state.volumes.remove(name);
            Ok(())
        })
        .is_err()
        {
            inner.store_uncertain = true;
        }
    }

    /// Conservative volume provisioning: uses a complete `volume ls` inventory
    /// to distinguish Absence, `OwnedPresent`, Collision, and Unavailable. A
    /// failed or truncated query never authorizes create, reuse, preparation,
    /// or uncharging.
    fn ensure_volume(&mut self, project: &str, volume: &VolumeSpec) -> Result<(), Step> {
        let name = volume_name(project, &volume.name);
        let token = volume_token(project, &volume.name, volume.uid, volume.gid);
        match self.volume_observation(&name, &token) {
            VolumeObservation::Unavailable => return Err(Step::Failed(FailureCode::VolumeFailed)),
            VolumeObservation::Collision => return Err(Step::Failed(FailureCode::VolumeCollision)),
            VolumeObservation::OwnedPresent => {
                self.charge_volume(project, &name, volume)?;
            }
            VolumeObservation::Absent => {
                let newly_charged = self.charge_volume(project, &name, volume)?;
                match self.runner.run(&engine::volume_create(&name, &token)) {
                    RunResult::Exited { code: 0, .. } => {
                        match self.volume_observation(&name, &token) {
                            VolumeObservation::OwnedPresent => {}
                            VolumeObservation::Collision => {
                                return Err(Step::Failed(FailureCode::VolumeCollision));
                            }
                            VolumeObservation::Absent | VolumeObservation::Unavailable => {
                                return Err(Step::Failed(FailureCode::VolumeFailed));
                            }
                        }
                    }
                    RunResult::LaunchFailed => {
                        // Process never started; release ONLY after a fresh
                        // complete absence proof from `volume ls`.
                        if newly_charged
                            && self.volume_observation(&name, &token) == VolumeObservation::Absent
                        {
                            self.release_volume_charge(&name);
                        }
                        return Err(Step::Failed(FailureCode::EngineLaunchFailed));
                    }
                    RunResult::Exited { .. }
                    | RunResult::OutputIncomplete { .. }
                    | RunResult::TimedOut
                    | RunResult::Signaled => {
                        // Creation may have had effects; keep the reservation.
                        return Err(Step::Failed(FailureCode::VolumeFailed));
                    }
                }
            }
        }
        let expected = format!("{}\n", layout::volume_mountpoint(&name));
        match self.runner.run(&engine::volume_mountpoint(&name)) {
            RunResult::Exited { code: 0, stdout } if stdout == expected.as_bytes() => {}
            _ => return Err(Step::Failed(FailureCode::VolumeFailed)),
        }
        if lock(&self.shared.store)
            .prepare_volume(&name, (volume.uid, volume.gid))
            .is_err()
        {
            return Err(Step::Failed(FailureCode::VolumeFailed));
        }
        self.log(project, LogEvent::VolumeReady, None);
        Ok(())
    }

    /// A deadline kill or foreign signal leaves the effect unknown.
    fn apply(&mut self, invocation: &engine::Invocation, failure: FailureCode) -> Result<(), Step> {
        match self.runner.run(invocation) {
            RunResult::Exited { code: 0, .. } => Ok(()),
            RunResult::Exited { .. } | RunResult::OutputIncomplete { .. } => {
                Err(Step::Failed(failure))
            }
            RunResult::LaunchFailed => Err(Step::Failed(FailureCode::EngineLaunchFailed)),
            RunResult::TimedOut | RunResult::Signaled => Err(Step::Ambiguous),
        }
    }

    fn ps_attributed_strict(
        &mut self,
        project: &str,
        revision: u64,
    ) -> Option<Vec<ObservedContainer>> {
        match self.runner.run(&engine::compose_ps(project, revision)) {
            RunResult::Exited { code: 0, stdout } => parse_ps_attributed(&stdout, project),
            _ => None,
        }
    }

    fn observe_network_strict(&mut self, project: &str) -> NetworkObservation {
        match self.runner.run(&engine::network_list()) {
            RunResult::Exited { code: 0, stdout } => parse_network_inventory(&stdout, project),
            _ => NetworkObservation::Unavailable,
        }
    }

    /// Shared read-only Down proof used across execution, rollback to Down,
    /// and read-only reconciliation: requires BOTH zero broker-attributed
    /// containers (including retired/stopped) AND absence of the generated
    /// project network.
    fn observe_down(&mut self, project: &str, revision: u64) -> DownEvidence {
        let Some(containers) = self.ps_attributed_strict(project, revision) else {
            return DownEvidence::Unavailable;
        };
        match self.observe_network_strict(project) {
            NetworkObservation::Unavailable => DownEvidence::Unavailable,
            NetworkObservation::ForeignConflict => DownEvidence::ForeignConflict { containers },
            NetworkObservation::Absent => {
                if containers.is_empty() {
                    DownEvidence::CompleteAbsent
                } else {
                    DownEvidence::Partial {
                        containers,
                        owned_networks: Vec::new(),
                    }
                }
            }
            NetworkObservation::OwnedPresent(owned_networks) => DownEvidence::Partial {
                containers,
                owned_networks,
            },
        }
    }

    fn execute_down_with_proof(&mut self, project: &str, revision: u64) -> Result<(), Step> {
        self.apply(
            &engine::compose_down(project, revision),
            FailureCode::DownFailed,
        )?;
        match self.observe_down(project, revision) {
            DownEvidence::CompleteAbsent => return Ok(()),
            DownEvidence::Unavailable => return Err(Step::Failed(FailureCode::DownFailed)),
            DownEvidence::ForeignConflict { containers } => {
                // Never remove a foreign exact-name network and never succeed.
                self.last_observed = containers;
                return Err(Step::Failed(FailureCode::DownFailed));
            }
            DownEvidence::Partial {
                containers,
                owned_networks,
            } => {
                for container in &containers {
                    let Some(cid) = container.id.as_deref() else {
                        self.last_observed = containers;
                        return Err(Step::Failed(FailureCode::DownFailed));
                    };
                    if is_active_state(container.view.state) {
                        self.apply(&engine::container_stop(cid), FailureCode::DownFailed)?;
                    }
                    self.apply(&engine::container_rm(cid), FailureCode::DownFailed)?;
                }
                if !containers.is_empty() {
                    // Re-run fixed down once retired containers detach.
                    self.apply(
                        &engine::compose_down(project, revision),
                        FailureCode::DownFailed,
                    )?;
                }
                // Remove any remaining verified broker-owned network by ID.
                match self.observe_down(project, revision) {
                    DownEvidence::CompleteAbsent => return Ok(()),
                    DownEvidence::Partial {
                        containers: remaining,
                        owned_networks: remaining_nets,
                    } if remaining.is_empty() && !remaining_nets.is_empty() => {
                        for net_id in remaining_nets {
                            self.apply(&engine::network_rm(&net_id), FailureCode::DownFailed)?;
                        }
                    }
                    DownEvidence::Partial { containers: c, .. }
                    | DownEvidence::ForeignConflict { containers: c } => {
                        self.last_observed = c;
                        return Err(Step::Failed(FailureCode::DownFailed));
                    }
                    DownEvidence::Unavailable => {
                        return Err(Step::Failed(FailureCode::DownFailed));
                    }
                }
                let _ = owned_networks;
            }
        }
        match self.observe_down(project, revision) {
            DownEvidence::CompleteAbsent => Ok(()),
            DownEvidence::Partial { containers, .. }
            | DownEvidence::ForeignConflict { containers } => {
                self.last_observed = containers;
                Err(Step::Failed(FailureCode::DownFailed))
            }
            DownEvidence::Unavailable => Err(Step::Failed(FailureCode::DownFailed)),
        }
    }

    fn stop_retired_containers(
        &mut self,
        project: &Project,
        containers: &[ObservedContainer],
    ) -> Result<bool, Step> {
        let retired: Vec<&ObservedContainer> = containers
            .iter()
            .filter(|container| {
                !project
                    .manifest()
                    .services
                    .iter()
                    .any(|service| service.name == container.view.name)
            })
            .collect();
        if retired.is_empty() {
            return Ok(false);
        }
        for container in retired {
            let Some(cid) = container.id.as_deref() else {
                return Err(Step::Failed(FailureCode::DownFailed));
            };
            if is_active_state(container.view.state) {
                self.apply(&engine::container_stop(cid), FailureCode::StopFailed)?;
            }
            self.apply(&engine::container_rm(cid), FailureCode::DownFailed)?;
        }
        Ok(true)
    }

    fn stop_remaining_attributed(
        &mut self,
        project: &str,
        revision: u64,
    ) -> Result<Vec<ObservedContainer>, Step> {
        let Some(mut containers) = self.ps_attributed_strict(project, revision) else {
            return Err(Step::Failed(FailureCode::StopFailed));
        };
        let active: Vec<ObservedContainer> = containers
            .iter()
            .filter(|container| is_active_state(container.view.state))
            .cloned()
            .collect();
        if !active.is_empty() {
            for container in &active {
                let Some(cid) = container.id.as_deref() else {
                    self.last_observed = containers;
                    return Err(Step::Failed(FailureCode::StopFailed));
                };
                self.apply(&engine::container_stop(cid), FailureCode::StopFailed)?;
            }
            let Some(rechecked) = self.ps_attributed_strict(project, revision) else {
                self.last_observed = containers;
                return Err(Step::Failed(FailureCode::StopFailed));
            };
            containers = rechecked;
        }
        if containers
            .iter()
            .any(|container| is_active_state(container.view.state))
        {
            self.last_observed = containers;
            return Err(Step::Failed(FailureCode::StopFailed));
        }
        Ok(containers)
    }

    /// Verifies every secret-bearing service mounts its exact pinned immutable
    /// tmpfs source file read-only at `/run/secrets/<slot>`, and that the
    /// immutable tmpfs file still matches its non-secret inode witness.
    fn verify_secret_mounts(
        &mut self,
        project: &Project,
        containers: &[ObservedContainer],
        bindings: &BTreeMap<String, SecretBinding>,
    ) -> Option<bool> {
        for service in &project.manifest().services {
            if service.secrets.is_empty() {
                continue;
            }
            let matching: Vec<&ObservedContainer> = containers
                .iter()
                .filter(|c| c.view.name == service.name)
                .collect();
            if matching.len() != 1 {
                return Some(false);
            }
            let Some(cid) = matching[0].id.as_deref() else {
                return Some(false);
            };
            let mounts = match self.runner.run(&engine::container_inspect_mounts(cid)) {
                RunResult::Exited { code: 0, stdout } => parse_container_mounts(&stdout, cid)?,
                RunResult::OutputIncomplete { .. }
                | RunResult::TimedOut
                | RunResult::Signaled
                | RunResult::LaunchFailed
                | RunResult::Exited { .. } => return None,
            };
            let mut store = lock(&self.shared.store);
            for slot in &service.secrets {
                let Some(binding) = bindings.get(slot) else {
                    return Some(false);
                };
                let expected_owner = (service.uid, service.gid);
                if (binding.uid, binding.gid) != expected_owner {
                    return Some(false);
                }
                if store.stat_secret(project.id(), &binding.instance, expected_owner)
                    != Some(binding.witness)
                {
                    return Some(false);
                }
                let expected_source = secret_file(project.id(), &binding.instance);
                let expected_dest = format!("/run/secrets/{slot}");
                let mounted = mounts.iter().any(|m| {
                    m.mount_type == "bind"
                        && m.source == expected_source
                        && m.destination == expected_dest
                        && !m.rw
                });
                if !mounted {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    fn ready(
        &mut self,
        project: &Project,
        revision: u64,
        slot: u8,
        containers: &[ObservedContainer],
        bindings: &BTreeMap<String, SecretBinding>,
    ) -> Option<bool> {
        let has_retired = containers.iter().any(|container| {
            !project
                .manifest()
                .services
                .iter()
                .any(|service| service.name == container.view.name)
        });
        if has_retired {
            return Some(false);
        }
        let views = to_service_views(containers);
        let running = project.manifest().services.iter().all(|service| {
            views.iter().any(|view| {
                view.name == service.name
                    && view.state == ServiceState::Running
                    && view.revision == Some(revision)
                    && matches!(view.health, HealthState::None | HealthState::Healthy)
            })
        });
        if !running {
            return Some(false);
        }
        if !self.verify_secret_mounts(project, containers, bindings)? {
            return Some(false);
        }
        let probed = project
            .manifest()
            .services
            .iter()
            .enumerate()
            .all(
                |(index, service)| match (service.http_port, &service.health_path) {
                    (Some(_), Some(path)) => {
                        self.runner.probe_http(loopback_port(slot, index), path)
                    }
                    _ => true,
                },
            );
        Some(probed)
    }

    fn verify_live_services(
        &mut self,
        project: &Project,
        revision: u64,
        slot: u8,
        bindings: &BTreeMap<String, SecretBinding>,
    ) -> LiveEvidence {
        let Some(containers) = self.ps_attributed_strict(project.id(), revision) else {
            return LiveEvidence::Unavailable;
        };
        match self.ready(project, revision, slot, &containers, bindings) {
            None => LiveEvidence::Unavailable,
            Some(true) => LiveEvidence::Satisfied(containers),
            Some(false) => LiveEvidence::NotSatisfied(containers),
        }
    }

    fn verify_live_recreate(
        &mut self,
        project: &Project,
        revision: u64,
        slot: u8,
        bindings: &BTreeMap<String, SecretBinding>,
        services: &[String],
        prior_ids: &BTreeMap<String, Vec<String>>,
    ) -> LiveEvidence {
        let Some(containers) = self.ps_attributed_strict(project.id(), revision) else {
            return LiveEvidence::Unavailable;
        };
        if !containers_replaced(&containers, services, prior_ids) {
            return LiveEvidence::NotSatisfied(containers);
        }
        match self.ready(project, revision, slot, &containers, bindings) {
            None => LiveEvidence::Unavailable,
            Some(true) => LiveEvidence::Satisfied(containers),
            Some(false) => LiveEvidence::NotSatisfied(containers),
        }
    }

    /// Health proof before promotion: every declared service runs `revision`,
    /// retired attributed containers are stopped and removed, every secret
    /// mount matches its pinned immutable tmpfs source read-only, and every
    /// HTTP service answers 2xx on its loopback port.
    fn prove_health(
        &mut self,
        project: &Project,
        revision: u64,
        slot: u8,
        bindings: &BTreeMap<String, SecretBinding>,
        cleanup_retired: bool,
    ) -> Result<Vec<ObservedContainer>, Step> {
        let mut cleaned_retired = false;
        for attempt in 0..HEALTH_ATTEMPTS {
            if attempt > 0 {
                self.runner.pause(HEALTH_INTERVAL);
            }
            let Some(mut containers) = self.ps_attributed_strict(project.id(), revision) else {
                continue;
            };
            if cleanup_retired && !cleaned_retired {
                cleaned_retired = true;
                if self.stop_retired_containers(project, &containers)? {
                    let Some(rechecked) = self.ps_attributed_strict(project.id(), revision) else {
                        continue;
                    };
                    containers = rechecked;
                }
            }
            if self.ready(project, revision, slot, &containers, bindings) == Some(true) {
                return Ok(containers);
            }
            self.last_observed = containers;
        }
        Err(Step::Failed(FailureCode::HealthFailed))
    }

    fn prove_health_recreate(
        &mut self,
        project: &Project,
        revision: u64,
        slot: u8,
        bindings: &BTreeMap<String, SecretBinding>,
        services: &[String],
        prior_container_ids: &BTreeMap<String, Vec<String>>,
    ) -> Result<Vec<ObservedContainer>, Step> {
        for attempt in 0..HEALTH_ATTEMPTS {
            if attempt > 0 {
                self.runner.pause(HEALTH_INTERVAL);
            }
            match self.verify_live_recreate(
                project,
                revision,
                slot,
                bindings,
                services,
                prior_container_ids,
            ) {
                LiveEvidence::Satisfied(containers) => return Ok(containers),
                LiveEvidence::NotSatisfied(containers) => self.last_observed = containers,
                LiveEvidence::Unavailable => {}
            }
        }
        Err(Step::Failed(FailureCode::HealthFailed))
    }
}

fn secret_instance_map(bindings: &BTreeMap<String, SecretBinding>) -> BTreeMap<String, String> {
    bindings
        .iter()
        .map(|(slot, binding)| (slot.clone(), binding.instance.clone()))
        .collect()
}

fn compatible_layout(previous: &Project, next: &Project) -> bool {
    previous.manifest().volumes == next.manifest().volumes
        && previous.manifest().secrets == next.manifest().secrets
        && previous
            .manifest()
            .secrets
            .iter()
            .all(|slot| previous.slot_owner(slot) == next.slot_owner(slot))
}

fn is_active_state(state: ServiceState) -> bool {
    matches!(
        state,
        ServiceState::Running
            | ServiceState::Restarting
            | ServiceState::Paused
            | ServiceState::Unknown
    )
}

/// Proves that every affected service is running a single container with a
/// verified ID distinct from every container ID observed before `--force-recreate`.
fn containers_replaced(
    containers: &[ObservedContainer],
    services: &[String],
    prior_ids: &BTreeMap<String, Vec<String>>,
) -> bool {
    !services.is_empty()
        && services.iter().all(|service| {
            let Some(prior) = prior_ids.get(service) else {
                return false;
            };
            if prior.is_empty() {
                return false;
            }
            let matching: Vec<&ObservedContainer> = containers
                .iter()
                .filter(|container| container.view.name == *service)
                .collect();
            if matching.len() != 1 {
                return false;
            }
            matching[0]
                .id
                .as_ref()
                .is_some_and(|new_id| !prior.contains(new_id))
        })
}
