//! Secret epoch admission, pinned binding resolution, and publication.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, MutexGuard};
use std::thread;

use super::super::codec::{SecretBytes, SecretText, decode_secret};
use super::super::layout::secret_instance;
use super::super::manifest::Project;
use super::super::wire::{
    ComposeResponse, Desired, FailureCode, LogEvent, MAX_SECRET, OperationKind, OperationStage,
    OperationState, OperationView, RejectCode,
};
use super::{
    ComposeService, ComposeStore, Inner, MAX_JOURNAL, MAX_SECRET_BINDINGS, OperationPhase,
    OperationRecord, Plan, SecretBinding, SecretFileWitness, SecretMatch, Settlement,
    SettlementCommit, State, StoreError, binding_key, commit_settlement, commit_state, find, gate,
    is_tombstoned, lock, operation_state, push_log, reject, trim_journal, view, worker::run_worker,
};

/// A retry may reuse an already published file only after private byte
/// comparison at admission and verification of the same inode at use.
pub(super) enum SecretPublication {
    Create(SecretBytes),
    Reuse(SecretFileWitness),
}

struct SecretPutRequest<'a> {
    id: u32,
    operation_id: &'a str,
    generation: u64,
    project_id: String,
    digest: String,
    slot: String,
    epoch: u64,
}

struct SecretPublishContext {
    bkey: String,
    owner: (u32, u32),
    instance: String,
    bytes: SecretPublication,
}

impl SecretPublication {
    pub(super) fn publish(
        self,
        store: &mut dyn ComposeStore,
        project: &str,
        instance: &str,
        owner: (u32, u32),
    ) -> Result<SecretFileWitness, StoreError> {
        match self {
            Self::Create(bytes) => store.write_secret(project, instance, owner, bytes.as_slice()),
            Self::Reuse(witness) => store
                .stat_secret(project, instance, owner)
                .filter(|current| *current == witness)
                .ok_or(StoreError),
        }
    }
}

impl ComposeService {
    /// Resolves and verifies every secret slot declared by `project` against
    /// `digest`'s pinned bindings and live tmpfs file witnesses.
    pub(super) fn collect_ready_secrets(
        &self,
        state: &State,
        project: &Project,
        digest: &str,
    ) -> Result<BTreeMap<String, SecretBinding>, RejectCode> {
        let mut store = lock(&self.shared.store);
        let mut resolved = BTreeMap::new();
        for slot in &project.manifest().secrets {
            let Some(owner) = project.slot_owner(slot) else {
                return Err(RejectCode::UnknownSlot);
            };
            let key = binding_key(project.id(), digest, slot);
            let Some(binding) = state.secret_bindings.get(&key) else {
                return Err(RejectCode::SecretMissing);
            };
            if (binding.uid, binding.gid) != owner {
                return Err(RejectCode::SecretOwnerMismatch);
            }
            if store.stat_secret(project.id(), &binding.instance, owner) != Some(binding.witness) {
                return Err(RejectCode::SecretMissing);
            }
            resolved.insert(slot.clone(), binding.clone());
        }
        Ok(resolved)
    }

    pub(super) fn reconcile_secret_put(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        id: u32,
        operation: &OperationRecord,
    ) -> ComposeResponse {
        let (Some(instance), Some(owner)) = (operation.secret_instance.as_deref(), operation.owner)
        else {
            let mut s = Settlement::failed(FailureCode::NotApplied);
            s.event = LogEvent::Reconciled;
            let _ = commit_settlement(&self.shared, inner, &operation.operation_id, s);
            return operation_state(id, find(inner, &operation.operation_id).expect("journaled"));
        };
        let stat = lock(&self.shared.store).stat_secret(&operation.project_id, instance, owner);
        match stat {
            None => {
                // Positively absent on tmpfs: settle Failed(NotApplied).
                let mut s = Settlement::failed(FailureCode::NotApplied);
                s.event = LogEvent::Reconciled;
                let _ = commit_settlement(&self.shared, inner, &operation.operation_id, s);
                operation_state(id, find(inner, &operation.operation_id).expect("journaled"))
            }
            Some(witness)
                if operation.phase == OperationPhase::Observed
                    && operation.file_witness == Some(witness) =>
            {
                // Exact inode was already observed after write before final save failed.
                let Some(binding) = build_binding_from_op(operation, witness) else {
                    return operation_state(
                        id,
                        find(inner, &operation.operation_id).expect("journaled"),
                    );
                };
                let mut s = Settlement::succeeded(LogEvent::Reconciled, None);
                s.recovery_required = None;
                s.file_witness = Some(witness);
                s.upsert_secret = Some(binding.clone());
                s.committed_bindings = updated_committed_bindings_if_matching(inner, &binding);
                let _ = commit_settlement(&self.shared, inner, &operation.operation_id, s);
                operation_state(id, find(inner, &operation.operation_id).expect("journaled"))
            }
            Some(_) => {
                // File exists on tmpfs, but without private byte verification
                // (supplied only on exact-ID retry) we cannot prove content match:
                // keep Ambiguous so unknown stays typed.
                operation_state(id, find(inner, &operation.operation_id).expect("journaled"))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn secret_put(
        &self,
        id: u32,
        operation_id: &str,
        generation: u64,
        project_id: String,
        digest: String,
        slot: String,
        epoch: u64,
        data: SecretText,
    ) -> ComposeResponse {
        let req = SecretPutRequest {
            id,
            operation_id,
            generation,
            project_id,
            digest,
            slot,
            epoch,
        };
        let mut inner = lock(&self.shared.inner);
        if inner.generation != Some(req.generation) {
            return reject(id, RejectCode::GenerationMismatch);
        }
        if is_tombstoned(&inner, req.operation_id) {
            return reject(id, RejectCode::OperationConflict);
        }

        // Exact-ID replay or conflict in the unified operation journal.
        if let Some(known) = find(&inner, req.operation_id).cloned() {
            return self.handle_secret_replay(&mut inner, &req, &known, data);
        }

        // New mutating secret intake is serialized behind any active or
        // unresolved project/store work so in-flight inputs stay pinned.
        if let Some(code) = gate(&inner, &req.project_id) {
            return reject(id, code);
        }

        // Resolve ONLY the explicitly supplied release digest (staged or
        // persisted for this project); never guess from staging recency.
        let target_project = match resolve_release_manifest(&inner, &req.project_id, &req.digest) {
            Ok(project) => project,
            Err(code) => return reject(id, code),
        };
        let Some(owner) = target_project.slot_owner(&req.slot) else {
            return reject(id, RejectCode::UnknownSlot);
        };
        let Some(bytes) = decode_secret(&data, MAX_SECRET) else {
            return reject(id, RejectCode::SecretSize);
        };
        drop(data);

        let record = inner.state.projects.get(&req.project_id);
        let committed_rev = record
            .and_then(|r| r.committed.as_ref())
            .filter(|c| c.digest == req.digest)
            .map(|c| c.number);
        let is_live_committed = record.is_some_and(|r| {
            r.desired == Desired::Started
                && r.committed.as_ref().is_some_and(|c| c.digest == req.digest)
        });
        let bkey = binding_key(&req.project_id, &req.digest, &req.slot);
        let existing_binding = inner.state.secret_bindings.get(&bkey).cloned().or_else(|| {
            record
                .and_then(|r| r.committed.as_ref())
                .filter(|c| c.digest == req.digest)
                .and_then(|c| c.secret_bindings.get(&req.slot).cloned())
        });

        let instance = secret_instance(&req.slot, &req.digest, req.epoch, req.generation);
        let reuse =
            match self.check_reserved_secret_epoch(&inner, &req, &bkey, &instance, owner, &bytes) {
                Ok(witness) => witness,
                Err(code) => return reject(id, code),
            };

        if let Some(existing) = &existing_binding
            && let Some(response) = self.check_existing_secret_binding(
                &mut inner,
                &req,
                existing,
                owner,
                committed_rev,
                &bytes,
            )
        {
            return response;
        }

        let ctx = SecretPublishContext {
            bkey,
            owner,
            instance,
            bytes: match reuse {
                Some(witness) => SecretPublication::Reuse(witness),
                None => SecretPublication::Create(bytes),
            },
        };
        let rotation = is_live_committed
            && existing_binding
                .as_ref()
                .is_some_and(|b| req.epoch > b.epoch);
        if rotation {
            self.launch_secret_rotation(&mut inner, req, target_project, ctx)
        } else {
            self.deliver_standalone_secret(&mut inner, req, committed_rev.unwrap_or(0), ctx)
        }
    }

    fn handle_secret_replay(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        req: &SecretPutRequest<'_>,
        known: &OperationRecord,
        data: SecretText,
    ) -> ComposeResponse {
        let metadata_matches = matches!(
            known.kind,
            OperationKind::SecretPut | OperationKind::Recreate
        ) && known.project_id == req.project_id
            && known.generation == req.generation
            && known.digest.as_deref() == Some(req.digest.as_str())
            && known.slot.as_deref() == Some(req.slot.as_str())
            && known.epoch == Some(req.epoch);
        if !metadata_matches {
            return reject(req.id, RejectCode::OperationConflict);
        }
        let Some(bytes) = decode_secret(&data, MAX_SECRET) else {
            return reject(req.id, RejectCode::OperationConflict);
        };
        drop(data);
        self.replay_secret_operation(inner, req.id, known, bytes)
    }

    fn check_reserved_secret_epoch(
        &self,
        inner: &Inner,
        req: &SecretPutRequest<'_>,
        bkey: &str,
        instance: &str,
        owner: (u32, u32),
        bytes: &SecretBytes,
    ) -> Result<Option<SecretFileWitness>, RejectCode> {
        let Some(&(reserved_generation, reserved_epoch)) = inner.state.pending_epochs.get(bkey)
        else {
            return Ok(None);
        };
        if req.epoch < reserved_epoch {
            return Err(RejectCode::StaleEpoch);
        }
        if req.generation == reserved_generation && req.epoch == reserved_epoch {
            return match lock(&self.shared.store).compare_secret(
                &req.project_id,
                instance,
                owner,
                bytes.as_slice(),
            ) {
                SecretMatch::Match(witness) => Ok(Some(witness)),
                SecretMatch::Error => Err(RejectCode::StoreFailure),
                _ => Err(RejectCode::SecretConflict),
            };
        }
        Ok(None)
    }

    fn check_existing_secret_binding(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        req: &SecretPutRequest<'_>,
        existing: &SecretBinding,
        owner: (u32, u32),
        committed_rev: Option<u64>,
        bytes: &SecretBytes,
    ) -> Option<ComposeResponse> {
        // Epoch immutability: decreasing epochs fail; equal epochs reuse only
        // for identical bytes and valid live file witness, or allow new-generation
        // redelivery after tmpfs loss.
        if req.epoch < existing.epoch {
            return Some(reject(req.id, RejectCode::StaleEpoch));
        }
        if req.epoch != existing.epoch {
            return None;
        }
        let cmp = lock(&self.shared.store).compare_secret(
            &req.project_id,
            &existing.instance,
            owner,
            bytes.as_slice(),
        );
        match cmp {
            SecretMatch::Match(witness) if witness == existing.witness => {
                let op_record = OperationRecord {
                    operation_id: req.operation_id.to_owned(),
                    kind: OperationKind::SecretPut,
                    project_id: req.project_id.clone(),
                    revision: committed_rev.unwrap_or(0),
                    generation: req.generation,
                    phase: OperationPhase::Settled,
                    state: OperationState::Succeeded,
                    stage: OperationStage::Settled,
                    failure: None,
                    restored_previous: false,
                    digest: Some(req.digest.clone()),
                    slot: Some(req.slot.clone()),
                    epoch: Some(req.epoch),
                    owner: Some(owner),
                    secret_instance: Some(existing.instance.clone()),
                    file_witness: Some(witness),
                    services: Vec::new(),
                    baseline_complete: false,
                    prior_container_ids: BTreeMap::new(),
                    backup_volume: None,
                    backup_database: None,
                };
                let saved = commit_settlement(
                    &self.shared,
                    inner,
                    req.operation_id,
                    SettlementCommit::Receipt(op_record),
                );
                Some(match saved {
                    Ok(()) => ComposeResponse::ComposeSecretAccepted {
                        id: req.id,
                        project_id: req.project_id.clone(),
                        digest: req.digest.clone(),
                        slot: req.slot.clone(),
                        epoch: req.epoch,
                        recreate: None,
                    },
                    Err(code) => reject(req.id, code),
                })
            }
            SecretMatch::Match(_) | SecretMatch::Mismatch => {
                Some(reject(req.id, RejectCode::SecretConflict))
            }
            SecretMatch::Missing => {
                // A missing file has no evidence for same-generation reuse.
                if existing.generation == req.generation {
                    return Some(reject(req.id, RejectCode::SecretConflict));
                }
                // After a generation change, fall through to publish a fresh
                // immutable instance for this generation.
                None
            }
            SecretMatch::Error => Some(reject(req.id, RejectCode::StoreFailure)),
        }
    }

    fn launch_secret_rotation(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        req: SecretPutRequest<'_>,
        target_project: Project,
        ctx: SecretPublishContext,
    ) -> ComposeResponse {
        let record = inner
            .state
            .projects
            .get(&req.project_id)
            .expect("live committed project");
        let committed = record.committed.as_ref().expect("live committed revision");
        let project_slot = record.slot;
        let revision = committed.number;
        let base_bindings = committed.secret_bindings.clone();
        let affected_services = target_project.services_using(&req.slot);
        let op_record = OperationRecord {
            operation_id: req.operation_id.to_owned(),
            kind: OperationKind::Recreate,
            project_id: req.project_id.clone(),
            revision,
            generation: req.generation,
            phase: OperationPhase::Intent,
            state: OperationState::Running,
            stage: OperationStage::Queued,
            failure: None,
            restored_previous: false,
            digest: Some(req.digest.clone()),
            slot: Some(req.slot.clone()),
            epoch: Some(req.epoch),
            owner: Some(ctx.owner),
            secret_instance: Some(ctx.instance.clone()),
            file_witness: None,
            services: affected_services.clone(),
            baseline_complete: false,
            prior_container_ids: BTreeMap::new(),
            backup_volume: None,
            backup_database: None,
        };
        let queued_view = view(&op_record);
        let staged_digests: BTreeSet<String> =
            inner.staged.iter().map(|s| s.digest.clone()).collect();
        let persisted = commit_state(&self.shared, inner, |state| {
            trim_journal(state)?;
            if state.operations.len() >= MAX_JOURNAL {
                return Err(RejectCode::JournalFull);
            }
            reserve_secret_epoch(state, &staged_digests, &ctx.bkey, req.generation, req.epoch)?;
            state.operations.push(op_record);
            push_log(
                &self.shared,
                state,
                &req.project_id,
                LogEvent::OperationStarted,
                None,
                None,
            );
            Ok(())
        });
        if let Err(code) = persisted {
            return reject(req.id, code);
        }
        let plan = Plan::Recreate {
            project: target_project,
            slot: project_slot,
            revision,
            secret_slot: req.slot.clone(),
            digest: req.digest.clone(),
            epoch: req.epoch,
            generation: req.generation,
            owner: ctx.owner,
            instance: ctx.instance,
            bytes: ctx.bytes,
            base_bindings,
            services: affected_services,
        };
        let recreate = Some(self.spawn_recreate_worker(inner, req.operation_id, plan, queued_view));
        ComposeResponse::ComposeSecretAccepted {
            id: req.id,
            project_id: req.project_id,
            digest: req.digest,
            slot: req.slot,
            epoch: req.epoch,
            recreate,
        }
    }

    fn spawn_recreate_worker(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        operation_id: &str,
        plan: Plan,
        queued_view: OperationView,
    ) -> OperationView {
        inner.running = Some(operation_id.to_owned());
        let shared = Arc::clone(&self.shared);
        let worker_id = operation_id.to_owned();
        let spawned = thread::Builder::new()
            .name("arx-compose-op".to_owned())
            .spawn(move || run_worker(&shared, &worker_id, plan));
        if spawned.is_err() {
            inner.running = None;
            let _ = commit_settlement(
                &self.shared,
                inner,
                operation_id,
                Settlement::failed(FailureCode::WorkerUnavailable),
            );
            view(find(inner, operation_id).expect("journaled"))
        } else {
            queued_view
        }
    }

    fn deliver_standalone_secret(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        req: SecretPutRequest<'_>,
        target_revision: u64,
        ctx: SecretPublishContext,
    ) -> ComposeResponse {
        // Standalone delivery (`OperationKind::SecretPut`):
        // 1. Durably persist `EffectStarted` before touching tmpfs.
        let op_record = OperationRecord {
            operation_id: req.operation_id.to_owned(),
            kind: OperationKind::SecretPut,
            project_id: req.project_id.clone(),
            revision: target_revision,
            generation: req.generation,
            phase: OperationPhase::EffectStarted,
            state: OperationState::Running,
            stage: OperationStage::Applying,
            failure: None,
            restored_previous: false,
            digest: Some(req.digest.clone()),
            slot: Some(req.slot.clone()),
            epoch: Some(req.epoch),
            owner: Some(ctx.owner),
            secret_instance: Some(ctx.instance.clone()),
            file_witness: None,
            services: Vec::new(),
            baseline_complete: false,
            prior_container_ids: BTreeMap::new(),
            backup_volume: None,
            backup_database: None,
        };
        let staged_digests: BTreeSet<String> =
            inner.staged.iter().map(|s| s.digest.clone()).collect();
        let persisted = commit_state(&self.shared, inner, |state| {
            trim_journal(state)?;
            if state.operations.len() >= MAX_JOURNAL {
                return Err(RejectCode::JournalFull);
            }
            reserve_secret_epoch(state, &staged_digests, &ctx.bkey, req.generation, req.epoch)?;
            state.operations.push(op_record);
            Ok(())
        });
        if let Err(code) = persisted {
            return reject(req.id, code);
        }

        // 2. Publish immutable tmpfs file. An error may follow rename, so an
        // uncertain publish leaves the operation Ambiguous (never Accepted).
        let written = ctx.bytes.publish(
            lock(&self.shared.store).as_mut(),
            &req.project_id,
            &ctx.instance,
            ctx.owner,
        );
        let Ok(witness) = written else {
            let _ = commit_settlement(
                &self.shared,
                inner,
                req.operation_id,
                Settlement::ambiguous(),
            );
            return operation_state(req.id, find(inner, req.operation_id).expect("journaled"));
        };

        // 3. Record `Observed` witness and atomically commit `Settled(Succeeded)`
        // + binding update in one durable transaction. Only durable settlement
        // may return `ComposeSecretAccepted`.
        let binding = SecretBinding {
            project_id: req.project_id.clone(),
            release_digest: req.digest.clone(),
            slot: req.slot.clone(),
            epoch: req.epoch,
            generation: req.generation,
            uid: ctx.owner.0,
            gid: ctx.owner.1,
            instance: ctx.instance,
            witness,
        };
        let mut settlement = Settlement::succeeded(LogEvent::SecretDelivered, None);
        settlement.recovery_required = None;
        settlement.file_witness = Some(witness);
        settlement.upsert_secret = Some(binding.clone());
        settlement.committed_bindings = updated_committed_bindings_if_matching(inner, &binding);
        if commit_settlement(&self.shared, inner, req.operation_id, settlement).is_err() {
            return operation_state(req.id, find(inner, req.operation_id).expect("journaled"));
        }
        ComposeResponse::ComposeSecretAccepted {
            id: req.id,
            project_id: req.project_id,
            digest: req.digest,
            slot: req.slot,
            epoch: req.epoch,
            recreate: None,
        }
    }

    fn replay_secret_operation(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        id: u32,
        known: &OperationRecord,
        bytes: SecretBytes,
    ) -> ComposeResponse {
        let (Some(instance), Some(owner)) = (known.secret_instance.as_deref(), known.owner) else {
            return reject(id, RejectCode::OperationConflict);
        };
        match (known.kind, known.phase, known.state) {
            (OperationKind::Recreate, OperationPhase::Settled, OperationState::Succeeded) => {
                self.replay_settled_secret(id, known, instance, owner, bytes, Some(view(known)))
            }
            (OperationKind::Recreate, _, _) => {
                if known.file_witness.is_some()
                    && lock(&self.shared.store).compare_secret(
                        &known.project_id,
                        instance,
                        owner,
                        bytes.as_slice(),
                    ) == SecretMatch::Mismatch
                {
                    return reject(id, RejectCode::OperationConflict);
                }
                drop(bytes);
                operation_state(id, known)
            }
            (OperationKind::SecretPut, OperationPhase::Settled, OperationState::Succeeded) => {
                self.replay_settled_secret(id, known, instance, owner, bytes, None)
            }
            (OperationKind::SecretPut, _, OperationState::Ambiguous) => {
                self.replay_ambiguous_secret_put(inner, id, known, instance, owner, bytes)
            }
            _ => {
                drop(bytes);
                operation_state(id, known)
            }
        }
    }

    fn replay_settled_secret(
        &self,
        id: u32,
        known: &OperationRecord,
        instance: &str,
        owner: (u32, u32),
        bytes: SecretBytes,
        recreate: Option<OperationView>,
    ) -> ComposeResponse {
        let cmp = lock(&self.shared.store).compare_secret(
            &known.project_id,
            instance,
            owner,
            bytes.as_slice(),
        );
        drop(bytes);
        match cmp {
            SecretMatch::Match(w) if known.file_witness == Some(w) => {
                ComposeResponse::ComposeSecretAccepted {
                    id,
                    project_id: known.project_id.clone(),
                    digest: known.digest.clone().unwrap_or_default(),
                    slot: known.slot.clone().unwrap_or_default(),
                    epoch: known.epoch.unwrap_or(0),
                    recreate,
                }
            }
            SecretMatch::Match(_) | SecretMatch::Mismatch => {
                reject(id, RejectCode::OperationConflict)
            }
            SecretMatch::Missing => reject(id, RejectCode::SecretMissing),
            SecretMatch::Error => reject(id, RejectCode::StoreFailure),
        }
    }

    fn replay_ambiguous_secret_put(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        id: u32,
        known: &OperationRecord,
        instance: &str,
        owner: (u32, u32),
        bytes: SecretBytes,
    ) -> ComposeResponse {
        if inner.running.is_some() {
            return reject(id, RejectCode::Busy);
        }
        // Read-only resolution from actual tmpfs evidence; never writes.
        let cmp = lock(&self.shared.store).compare_secret(
            &known.project_id,
            instance,
            owner,
            bytes.as_slice(),
        );
        drop(bytes);
        match cmp {
            SecretMatch::Match(witness) => {
                let Some(binding) = build_binding_from_op(known, witness) else {
                    return operation_state(id, known);
                };
                let mut s = Settlement::succeeded(LogEvent::Reconciled, None);
                s.recovery_required = None;
                s.file_witness = Some(witness);
                s.upsert_secret = Some(binding.clone());
                s.committed_bindings = updated_committed_bindings_if_matching(inner, &binding);
                if commit_settlement(&self.shared, inner, &known.operation_id, s).is_err() {
                    return operation_state(
                        id,
                        find(inner, &known.operation_id).expect("journaled"),
                    );
                }
                ComposeResponse::ComposeSecretAccepted {
                    id,
                    project_id: known.project_id.clone(),
                    digest: known.digest.clone().unwrap_or_default(),
                    slot: known.slot.clone().unwrap_or_default(),
                    epoch: known.epoch.unwrap_or(0),
                    recreate: None,
                }
            }
            SecretMatch::Missing => {
                let mut s = Settlement::failed(FailureCode::NotApplied);
                s.event = LogEvent::Reconciled;
                let _ = commit_settlement(&self.shared, inner, &known.operation_id, s);
                operation_state(id, find(inner, &known.operation_id).expect("journaled"))
            }
            SecretMatch::Mismatch => {
                let mut s = Settlement::failed(FailureCode::NotApplied);
                s.event = LogEvent::Reconciled;
                if inner.state.projects.contains_key(&known.project_id) {
                    s.recovery_required = Some(true);
                }
                let _ = commit_settlement(&self.shared, inner, &known.operation_id, s);
                operation_state(id, find(inner, &known.operation_id).expect("journaled"))
            }
            SecretMatch::Error => operation_state(id, known),
        }
    }
}

fn build_binding_from_op(
    operation: &OperationRecord,
    witness: SecretFileWitness,
) -> Option<SecretBinding> {
    Some(SecretBinding {
        project_id: operation.project_id.clone(),
        release_digest: operation.digest.clone()?,
        slot: operation.slot.clone()?,
        epoch: operation.epoch?,
        generation: operation.generation,
        uid: operation.owner?.0,
        gid: operation.owner?.1,
        instance: operation.secret_instance.clone()?,
        witness,
    })
}

fn updated_committed_bindings_if_matching(
    inner: &Inner,
    binding: &SecretBinding,
) -> Option<BTreeMap<String, SecretBinding>> {
    let record = inner.state.projects.get(&binding.project_id)?;
    let committed = record.committed.as_ref()?;
    if committed.digest != binding.release_digest {
        return None;
    }
    let mut updated = committed.secret_bindings.clone();
    updated.insert(binding.slot.clone(), binding.clone());
    Some(updated)
}

fn resolve_release_manifest(
    inner: &Inner,
    project_id: &str,
    digest: &str,
) -> Result<Project, RejectCode> {
    if let Some(staged) = inner.staged.iter().find(|s| s.digest == digest) {
        if staged.project.id() != project_id {
            return Err(RejectCode::ProjectMismatch);
        }
        return Ok(staged.project.clone());
    }
    if let Some(record) = inner.state.projects.get(project_id) {
        for rev in [&record.committed, &record.pending, &record.previous]
            .into_iter()
            .flatten()
        {
            if rev.digest == digest {
                return Ok(
                    Project::validate(rev.manifest.clone()).expect("state manifests are validated")
                );
            }
        }
        return Err(RejectCode::UnknownRelease);
    }
    // Check if the digest belongs to another project in persisted state.
    for (other_id, record) in &inner.state.projects {
        if other_id != project_id
            && [&record.committed, &record.pending, &record.previous]
                .into_iter()
                .flatten()
                .any(|rev| rev.digest == digest)
        {
            return Err(RejectCode::ProjectMismatch);
        }
    }
    if inner.staged.iter().any(|s| s.project.id() == project_id) {
        Err(RejectCode::UnknownRelease)
    } else {
        Err(RejectCode::UnknownProject)
    }
}

fn reserve_secret_epoch(
    state: &mut State,
    staged_digests: &BTreeSet<String>,
    key: &str,
    generation: u64,
    epoch: u64,
) -> Result<(), RejectCode> {
    ensure_secret_binding_capacity(state, staged_digests, key)?;
    if !state.pending_epochs.contains_key(key) && state.pending_epochs.len() >= MAX_SECRET_BINDINGS
    {
        return Err(RejectCode::StoreFailure);
    }
    state
        .pending_epochs
        .insert(key.to_owned(), (generation, epoch));
    Ok(())
}

fn ensure_secret_binding_capacity(
    state: &mut State,
    staged_digests: &BTreeSet<String>,
    incoming_key: &str,
) -> Result<(), RejectCode> {
    if state.secret_bindings.contains_key(incoming_key)
        || state.secret_bindings.len() < MAX_SECRET_BINDINGS
    {
        return Ok(());
    }
    // Preserve every binding referenced by committed, previous, pending, or
    // currently cached staged manifests before reclaiming expired entries.
    let mut pinned = BTreeSet::new();
    for (project_id, record) in &state.projects {
        for rev in [&record.committed, &record.previous, &record.pending]
            .into_iter()
            .flatten()
        {
            for slot in &rev.manifest.secrets {
                pinned.insert(binding_key(project_id, &rev.digest, slot));
            }
            for binding in rev.secret_bindings.values() {
                pinned.insert(binding_key(
                    &binding.project_id,
                    &binding.release_digest,
                    &binding.slot,
                ));
            }
        }
    }
    let mut removable: Vec<String> = state
        .secret_bindings
        .iter()
        .filter(|(k, v)| !pinned.contains(*k) && !staged_digests.contains(&v.release_digest))
        .map(|(k, _)| k.clone())
        .collect();
    removable.sort();
    for key in removable {
        state.secret_bindings.remove(&key);
        if state.secret_bindings.len() < MAX_SECRET_BINDINGS {
            return Ok(());
        }
    }
    Err(RejectCode::StoreFailure)
}

#[cfg(test)]
mod tests;
