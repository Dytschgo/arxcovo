//! Secret epoch admission, pinned binding resolution, and publication.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, MutexGuard};
use std::thread;

use super::super::codec::{SecretBytes, SecretText, decode_secret};
use super::super::layout::secret_instance;
use super::super::manifest::Project;
use super::super::wire::{
    ComposeResponse, Desired, FailureCode, LogEvent, MAX_SECRET, OperationKind, OperationStage,
    OperationState, RejectCode,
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
        operation_id: String,
        generation: u64,
        project_id: String,
        digest: String,
        slot: String,
        epoch: u64,
        data: SecretText,
    ) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        if inner.generation != Some(generation) {
            return reject(id, RejectCode::GenerationMismatch);
        }
        if is_tombstoned(&inner, &operation_id) {
            return reject(id, RejectCode::OperationConflict);
        }

        // Exact-ID replay or conflict in the unified operation journal.
        if let Some(known) = find(&inner, &operation_id).cloned() {
            let metadata_matches = matches!(
                known.kind,
                OperationKind::SecretPut | OperationKind::Recreate
            ) && known.project_id == project_id
                && known.generation == generation
                && known.digest.as_deref() == Some(digest.as_str())
                && known.slot.as_deref() == Some(slot.as_str())
                && known.epoch == Some(epoch);
            if !metadata_matches {
                return reject(id, RejectCode::OperationConflict);
            }
            let Some(bytes) = decode_secret(&data, MAX_SECRET) else {
                return reject(id, RejectCode::OperationConflict);
            };
            drop(data);
            return self.replay_secret_operation(&mut inner, id, &known, bytes);
        }

        // New mutating secret intake is serialized behind any active or
        // unresolved project/store work so in-flight inputs stay pinned.
        if let Some(code) = gate(&inner, &project_id) {
            return reject(id, code);
        }

        // Resolve ONLY the explicitly supplied release digest (staged or
        // persisted for this project); never guess from staging recency.
        let target_project = match resolve_release_manifest(&inner, &project_id, &digest) {
            Ok(project) => project,
            Err(code) => return reject(id, code),
        };
        let Some(owner) = target_project.slot_owner(&slot) else {
            return reject(id, RejectCode::UnknownSlot);
        };
        let Some(bytes) = decode_secret(&data, MAX_SECRET) else {
            return reject(id, RejectCode::SecretSize);
        };
        drop(data);

        let record = inner.state.projects.get(&project_id);
        let committed_rev = record.and_then(|r| r.committed.as_ref());
        let is_live_committed = record.is_some_and(|r| {
            r.desired == Desired::Started
                && r.committed.as_ref().is_some_and(|c| c.digest == digest)
        });
        let bkey = binding_key(&project_id, &digest, &slot);
        let existing_binding = inner.state.secret_bindings.get(&bkey).cloned().or_else(|| {
            committed_rev
                .filter(|c| c.digest == digest)
                .and_then(|c| c.secret_bindings.get(&slot).cloned())
        });

        let instance = secret_instance(&slot, &digest, epoch, generation);
        let mut reuse = None;
        if let Some(&(reserved_generation, reserved_epoch)) = inner.state.pending_epochs.get(&bkey)
        {
            if epoch < reserved_epoch {
                return reject(id, RejectCode::StaleEpoch);
            }
            if generation == reserved_generation && epoch == reserved_epoch {
                match lock(&self.shared.store).compare_secret(
                    &project_id,
                    &instance,
                    owner,
                    bytes.as_slice(),
                ) {
                    SecretMatch::Match(witness) => reuse = Some(witness),
                    SecretMatch::Error => return reject(id, RejectCode::StoreFailure),
                    _ => return reject(id, RejectCode::SecretConflict),
                }
            }
        }

        // Epoch immutability: decreasing epochs fail; equal epochs reuse only
        // for identical bytes and valid live file witness, or allow new-generation
        // redelivery after tmpfs loss.
        if let Some(existing) = &existing_binding {
            if epoch < existing.epoch {
                return reject(id, RejectCode::StaleEpoch);
            }
            if epoch == existing.epoch {
                let cmp = lock(&self.shared.store).compare_secret(
                    &project_id,
                    &existing.instance,
                    owner,
                    bytes.as_slice(),
                );
                match cmp {
                    SecretMatch::Match(witness) if witness == existing.witness => {
                        drop(bytes);
                        let op_record = OperationRecord {
                            operation_id: operation_id.clone(),
                            kind: OperationKind::SecretPut,
                            project_id: project_id.clone(),
                            revision: committed_rev
                                .filter(|c| c.digest == digest)
                                .map_or(0, |c| c.revision),
                            generation,
                            phase: OperationPhase::Settled,
                            state: OperationState::Succeeded,
                            stage: OperationStage::Settled,
                            failure: None,
                            restored_previous: false,
                            digest: Some(digest.clone()),
                            slot: Some(slot.clone()),
                            epoch: Some(epoch),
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
                            &mut inner,
                            &operation_id,
                            SettlementCommit::Receipt(op_record),
                        );
                        return match saved {
                            Ok(()) => ComposeResponse::ComposeSecretAccepted {
                                id,
                                project_id,
                                digest,
                                slot,
                                epoch,
                                recreate: None,
                            },
                            Err(code) => reject(id, code),
                        };
                    }
                    SecretMatch::Match(_) | SecretMatch::Mismatch => {
                        return reject(id, RejectCode::SecretConflict);
                    }
                    SecretMatch::Missing => {
                        // A missing file has no evidence for same-generation reuse.
                        if existing.generation == generation {
                            return reject(id, RejectCode::SecretConflict);
                        }
                        // After a generation change, fall through to publish a fresh
                        // immutable instance for this generation.
                    }
                    SecretMatch::Error => return reject(id, RejectCode::StoreFailure),
                }
            }
        }

        let bytes = match reuse {
            Some(witness) => SecretPublication::Reuse(witness),
            None => SecretPublication::Create(bytes),
        };
        let rotation =
            is_live_committed && existing_binding.as_ref().is_some_and(|b| epoch > b.epoch);

        if rotation {
            let record = inner
                .state
                .projects
                .get(&project_id)
                .expect("live committed project");
            let committed = record.committed.as_ref().expect("live committed revision");
            let project_slot = record.slot;
            let revision = committed.revision;
            let base_bindings = committed.secret_bindings.clone();
            let affected_services = target_project.services_using(&slot);
            let op_record = OperationRecord {
                operation_id: operation_id.clone(),
                kind: OperationKind::Recreate,
                project_id: project_id.clone(),
                revision,
                generation,
                phase: OperationPhase::Intent,
                state: OperationState::Running,
                stage: OperationStage::Queued,
                failure: None,
                restored_previous: false,
                digest: Some(digest.clone()),
                slot: Some(slot.clone()),
                epoch: Some(epoch),
                owner: Some(owner),
                secret_instance: Some(instance.clone()),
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
            let persisted = commit_state(&self.shared, &mut inner, |state| {
                trim_journal(state)?;
                if state.operations.len() >= MAX_JOURNAL {
                    return Err(RejectCode::JournalFull);
                }
                reserve_secret_epoch(state, &staged_digests, &bkey, generation, epoch)?;
                state.operations.push(op_record);
                push_log(
                    &self.shared,
                    state,
                    &project_id,
                    LogEvent::OperationStarted,
                    None,
                    None,
                );
                Ok(())
            });
            if let Err(code) = persisted {
                return reject(id, code);
            }
            let plan = Plan::Recreate {
                project: target_project,
                slot: project_slot,
                revision,
                secret_slot: slot.clone(),
                digest: digest.clone(),
                epoch,
                generation,
                owner,
                instance,
                bytes,
                base_bindings,
                services: affected_services,
            };
            inner.running = Some(operation_id.clone());
            let shared = Arc::clone(&self.shared);
            let worker_id = operation_id.clone();
            let spawned = thread::Builder::new()
                .name("arx-compose-op".to_owned())
                .spawn(move || run_worker(shared, worker_id, plan));
            let recreate = if spawned.is_err() {
                inner.running = None;
                let _ = commit_settlement(
                    &self.shared,
                    &mut inner,
                    &operation_id,
                    Settlement::failed(FailureCode::WorkerUnavailable),
                );
                Some(view(find(&inner, &operation_id).expect("journaled")))
            } else {
                Some(queued_view)
            };
            return ComposeResponse::ComposeSecretAccepted {
                id,
                project_id,
                digest,
                slot,
                epoch,
                recreate,
            };
        }

        // Standalone delivery (`OperationKind::SecretPut`):
        // 1. Durably persist `EffectStarted` before touching tmpfs.
        let target_revision = committed_rev
            .filter(|c| c.digest == digest)
            .map_or(0, |c| c.revision);
        let op_record = OperationRecord {
            operation_id: operation_id.clone(),
            kind: OperationKind::SecretPut,
            project_id: project_id.clone(),
            revision: target_revision,
            generation,
            phase: OperationPhase::EffectStarted,
            state: OperationState::Running,
            stage: OperationStage::Applying,
            failure: None,
            restored_previous: false,
            digest: Some(digest.clone()),
            slot: Some(slot.clone()),
            epoch: Some(epoch),
            owner: Some(owner),
            secret_instance: Some(instance.clone()),
            file_witness: None,
            services: Vec::new(),
            baseline_complete: false,
            prior_container_ids: BTreeMap::new(),
            backup_volume: None,
            backup_database: None,
        };
        let staged_digests: BTreeSet<String> =
            inner.staged.iter().map(|s| s.digest.clone()).collect();
        let persisted = commit_state(&self.shared, &mut inner, |state| {
            trim_journal(state)?;
            if state.operations.len() >= MAX_JOURNAL {
                return Err(RejectCode::JournalFull);
            }
            reserve_secret_epoch(state, &staged_digests, &bkey, generation, epoch)?;
            state.operations.push(op_record);
            Ok(())
        });
        if let Err(code) = persisted {
            return reject(id, code);
        }

        // 2. Publish immutable tmpfs file. An error may follow rename, so an
        // uncertain publish leaves the operation Ambiguous (never Accepted).
        let written = bytes.publish(
            lock(&self.shared.store).as_mut(),
            &project_id,
            &instance,
            owner,
        );
        let witness = match written {
            Ok(witness) => witness,
            Err(StoreError) => {
                let _ = commit_settlement(
                    &self.shared,
                    &mut inner,
                    &operation_id,
                    Settlement::ambiguous(),
                );
                return operation_state(id, find(&inner, &operation_id).expect("journaled"));
            }
        };

        // 3. Record `Observed` witness and atomically commit `Settled(Succeeded)`
        // + binding update in one durable transaction. Only durable settlement
        // may return `ComposeSecretAccepted`.
        let binding = SecretBinding {
            project_id: project_id.clone(),
            release_digest: digest.clone(),
            slot: slot.clone(),
            epoch,
            generation,
            uid: owner.0,
            gid: owner.1,
            instance,
            witness,
        };
        let mut settlement = Settlement::succeeded(LogEvent::SecretDelivered, None);
        settlement.recovery_required = None;
        settlement.file_witness = Some(witness);
        settlement.upsert_secret = Some(binding.clone());
        settlement.committed_bindings = updated_committed_bindings_if_matching(&inner, &binding);
        if commit_settlement(&self.shared, &mut inner, &operation_id, settlement).is_err() {
            return operation_state(id, find(&inner, &operation_id).expect("journaled"));
        }
        ComposeResponse::ComposeSecretAccepted {
            id,
            project_id,
            digest,
            slot,
            epoch,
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
        let project_id = known.project_id.clone();
        let digest = known.digest.clone().unwrap_or_default();
        let slot = known.slot.clone().unwrap_or_default();
        let epoch = known.epoch.unwrap_or(0);
        let (Some(instance), Some(owner)) = (known.secret_instance.as_deref(), known.owner) else {
            return reject(id, RejectCode::OperationConflict);
        };
        match (known.kind, known.phase, known.state) {
            (OperationKind::Recreate, OperationPhase::Settled, OperationState::Succeeded) => {
                let cmp = lock(&self.shared.store).compare_secret(
                    &project_id,
                    instance,
                    owner,
                    bytes.as_slice(),
                );
                drop(bytes);
                match cmp {
                    SecretMatch::Match(w) if known.file_witness == Some(w) => {
                        ComposeResponse::ComposeSecretAccepted {
                            id,
                            project_id,
                            digest,
                            slot,
                            epoch,
                            recreate: Some(view(known)),
                        }
                    }
                    SecretMatch::Match(_) | SecretMatch::Mismatch => {
                        reject(id, RejectCode::OperationConflict)
                    }
                    SecretMatch::Missing => reject(id, RejectCode::SecretMissing),
                    SecretMatch::Error => reject(id, RejectCode::StoreFailure),
                }
            }
            (OperationKind::Recreate, _, _) => {
                if known.file_witness.is_some()
                    && lock(&self.shared.store).compare_secret(
                        &project_id,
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
                let cmp = lock(&self.shared.store).compare_secret(
                    &project_id,
                    instance,
                    owner,
                    bytes.as_slice(),
                );
                drop(bytes);
                match cmp {
                    SecretMatch::Match(w) if known.file_witness == Some(w) => {
                        ComposeResponse::ComposeSecretAccepted {
                            id,
                            project_id,
                            digest,
                            slot,
                            epoch,
                            recreate: None,
                        }
                    }
                    SecretMatch::Match(_) | SecretMatch::Mismatch => {
                        reject(id, RejectCode::OperationConflict)
                    }
                    SecretMatch::Missing => reject(id, RejectCode::SecretMissing),
                    SecretMatch::Error => reject(id, RejectCode::StoreFailure),
                }
            }
            (OperationKind::SecretPut, OperationPhase::Settled, OperationState::Failed) => {
                drop(bytes);
                operation_state(id, known)
            }
            (OperationKind::SecretPut, _, OperationState::Ambiguous) => {
                if inner.running.is_some() {
                    return reject(id, RejectCode::Busy);
                }
                // Read-only resolution from actual tmpfs evidence; never writes.
                let cmp = lock(&self.shared.store).compare_secret(
                    &project_id,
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
                        s.committed_bindings =
                            updated_committed_bindings_if_matching(inner, &binding);
                        if commit_settlement(&self.shared, inner, &known.operation_id, s).is_err() {
                            return operation_state(
                                id,
                                find(inner, &known.operation_id).expect("journaled"),
                            );
                        }
                        ComposeResponse::ComposeSecretAccepted {
                            id,
                            project_id,
                            digest,
                            slot,
                            epoch,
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
                        if inner.state.projects.contains_key(&project_id) {
                            s.recovery_required = Some(true);
                        }
                        let _ = commit_settlement(&self.shared, inner, &known.operation_id, s);
                        operation_state(id, find(inner, &known.operation_id).expect("journaled"))
                    }
                    SecretMatch::Error => operation_state(id, known),
                }
            }
            _ => {
                drop(bytes);
                operation_state(id, known)
            }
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
