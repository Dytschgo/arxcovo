//! Backup admission, staged transfer, release, and reconciliation.

use std::collections::BTreeMap;
use std::sync::MutexGuard;
use std::time::Duration;

use super::super::codec::encode_base64;
use super::super::layout::volume_name;
use super::super::wire::{
    ComposeResponse, FailureCode, LogEvent, OperationKind, OperationStage, OperationState,
    RejectCode,
};
use super::{
    ComposeService, Inner, MAX_JOURNAL, OperationPhase, OperationRecord, Plan, Settlement,
    StoreError, commit_settlement, commit_state, find, gate, is_tombstoned, lock, operation_state,
    push_log, reject, trim_journal,
};
use crate::compose_backup::{
    BACKUP_CHUNK_BYTES, expected_chunk_len, is_db_basename, is_volume_slot,
};

struct BackupTargetRequest<'a> {
    id: u32,
    operation_id: &'a str,
    generation: u64,
    project_id: &'a str,
    volume: &'a str,
    database: &'a str,
}

impl ComposeService {
    fn resolve_backup_target(
        &self,
        inner: &mut Inner,
        request: &BackupTargetRequest<'_>,
    ) -> Result<(u64, String, (u32, u32)), Box<ComposeResponse>> {
        let id = request.id;
        if inner.generation != Some(request.generation) {
            return Err(Box::new(reject(id, RejectCode::GenerationMismatch)));
        }
        if is_tombstoned(inner, request.operation_id) {
            return Err(Box::new(reject(id, RejectCode::OperationConflict)));
        }
        if let Some(known) = find(inner, request.operation_id) {
            if known.kind == OperationKind::Backup
                && known.project_id == request.project_id
                && known.generation == request.generation
                && known.backup_volume.as_deref() == Some(request.volume)
                && known.backup_database.as_deref() == Some(request.database)
            {
                return Err(Box::new(operation_state(id, known)));
            }
            return Err(Box::new(reject(id, RejectCode::OperationConflict)));
        }
        if let Some(code) = gate(inner, request.project_id) {
            return Err(Box::new(reject(id, code)));
        }
        if !is_volume_slot(request.volume) {
            return Err(Box::new(reject(id, RejectCode::UnknownVolume)));
        }
        if !is_db_basename(request.database) {
            return Err(Box::new(reject(id, RejectCode::InvalidDatabase)));
        }
        if let Some(staged) = &inner.state.staged_backup {
            if staged.generation == request.generation
                && staged.operation_id != request.operation_id
            {
                return Err(Box::new(ComposeResponse::ComposeBackupOccupied {
                    id,
                    operation_id: staged.operation_id.clone(),
                }));
            }
            // Stale staging from a prior boot generation is cleaned before a new backup.
            let stale_op = staged.operation_id.clone();
            let _ = lock(&self.shared.store).remove_backup_staging(&stale_op);
            let _ = commit_state(&self.shared, inner, |state| {
                state.staged_backup = None;
                Ok(())
            });
        }
        let Some(record) = inner.state.projects.get(request.project_id) else {
            return Err(Box::new(reject(id, RejectCode::UnknownProject)));
        };
        if record.recovery_required || record.pending.is_some() {
            return Err(Box::new(reject(id, RejectCode::ReconcileRequired)));
        }
        let Some(committed) = &record.committed else {
            return Err(Box::new(reject(id, RejectCode::NotCommitted)));
        };
        let revision = committed.revision;
        let full_volume_name = volume_name(request.project_id, request.volume);
        let Some(vol_record) = inner.state.volumes.get(&full_volume_name) else {
            return Err(Box::new(reject(id, RejectCode::UnknownVolume)));
        };
        if vol_record.project != request.project_id || vol_record.volume != request.volume {
            return Err(Box::new(reject(id, RejectCode::VolumeCollision)));
        }
        Ok((revision, full_volume_name, (vol_record.uid, vol_record.gid)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn backup_begin(
        &self,
        id: u32,
        operation_id: String,
        generation: u64,
        project_id: String,
        volume: String,
        database: String,
        max_bytes: u64,
        deadline_s: u32,
    ) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        let request = BackupTargetRequest {
            id,
            operation_id: &operation_id,
            generation,
            project_id: &project_id,
            volume: &volume,
            database: &database,
        };
        let (revision, full_volume_name, owner) =
            match self.resolve_backup_target(&mut inner, &request) {
                Ok(target) => target,
                Err(response) => return *response,
            };
        let op_record = OperationRecord {
            operation_id: operation_id.clone(),
            kind: OperationKind::Backup,
            project_id: project_id.clone(),
            revision,
            generation,
            phase: OperationPhase::Intent,
            state: OperationState::Running,
            stage: OperationStage::BackingUp,
            failure: None,
            restored_previous: false,
            digest: None,
            slot: None,
            epoch: None,
            owner: Some(owner),
            secret_instance: None,
            file_witness: None,
            services: Vec::new(),
            baseline_complete: false,
            prior_container_ids: BTreeMap::new(),
            backup_volume: Some(volume),
            backup_database: Some(database.clone()),
        };
        let queued = operation_state(id, &op_record);
        let persisted = commit_state(&self.shared, &mut inner, |state| {
            trim_journal(state)?;
            if state.operations.len() >= MAX_JOURNAL {
                return Err(RejectCode::JournalFull);
            }
            state.operations.push(op_record);
            push_log(
                &self.shared,
                state,
                &project_id,
                LogEvent::BackupStarted,
                None,
                None,
            );
            Ok(())
        });
        let plan = Plan::Backup {
            project_id,
            revision,
            generation,
            volume_name: full_volume_name,
            owner,
            database,
            max_bytes,
            deadline: Duration::from_secs(u64::from(deadline_s)),
        };
        match persisted {
            Ok(()) => self.spawn_worker(&mut inner, id, &operation_id, plan, queued),
            Err(code) => reject(id, code),
        }
    }

    pub(super) fn backup_meta(&self, id: u32, operation_id: &str) -> ComposeResponse {
        let inner = lock(&self.shared.inner);
        let Some(staged) = inner
            .state
            .staged_backup
            .as_ref()
            .filter(|s| s.operation_id == operation_id)
        else {
            return reject(id, RejectCode::BackupNotReady);
        };
        if inner.generation != Some(staged.generation) {
            return reject(id, RejectCode::GenerationMismatch);
        }
        ComposeResponse::ComposeBackupReady {
            id,
            operation_id: staged.operation_id.clone(),
            project_id: staged.project_id.clone(),
            revision: staged.revision,
            total_bytes: staged.total_bytes,
            chunks: staged.chunks,
            digest: staged.digest.clone(),
        }
    }

    pub(super) fn backup_chunk(&self, id: u32, operation_id: &str, index: u32) -> ComposeResponse {
        let (total_bytes, generation) = {
            let inner = lock(&self.shared.inner);
            let Some(staged) = inner
                .state
                .staged_backup
                .as_ref()
                .filter(|s| s.operation_id == operation_id)
            else {
                return reject(id, RejectCode::BackupNotReady);
            };
            if inner.generation != Some(staged.generation) {
                return reject(id, RejectCode::GenerationMismatch);
            }
            if index >= staged.chunks {
                return reject(id, RejectCode::BackupChunkOutOfRange);
            }
            (staged.total_bytes, staged.generation)
        };
        let Some(expected_len) = expected_chunk_len(total_bytes, index) else {
            return reject(id, RejectCode::BackupChunkOutOfRange);
        };
        let offset = u64::from(index) * BACKUP_CHUNK_BYTES as u64;
        let bytes =
            match lock(&self.shared.store).read_backup_chunk(operation_id, offset, expected_len) {
                Ok(bytes) if bytes.len() == expected_len => bytes,
                _ => return reject(id, RejectCode::StoreFailure),
            };
        // Re-check generation still matches before returning chunk bytes.
        let inner = lock(&self.shared.inner);
        if inner.generation != Some(generation) {
            return reject(id, RejectCode::GenerationMismatch);
        }
        ComposeResponse::ComposeBackupData {
            id,
            operation_id: operation_id.to_owned(),
            index,
            data: encode_base64(&bytes),
        }
    }

    pub(super) fn backup_release(&self, id: u32, operation_id: &str) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        if inner.running.as_deref() == Some(operation_id) {
            return reject(id, RejectCode::Busy);
        }
        let project_id = inner
            .state
            .staged_backup
            .as_ref()
            .filter(|s| s.operation_id == operation_id)
            .map(|s| s.project_id.clone())
            .or_else(|| {
                find(&inner, operation_id)
                    .filter(|op| op.kind == OperationKind::Backup)
                    .map(|op| op.project_id.clone())
            });
        let removed = match lock(&self.shared.store).remove_backup_staging(operation_id) {
            Ok(removed) => removed,
            Err(StoreError) => return reject(id, RejectCode::StoreFailure),
        };
        if inner
            .state
            .staged_backup
            .as_ref()
            .is_some_and(|s| s.operation_id == operation_id)
            && let Err(code) = commit_state(&self.shared, &mut inner, |state| {
                state.staged_backup = None;
                if let Some(project) = &project_id {
                    push_log(
                        &self.shared,
                        state,
                        project,
                        LogEvent::BackupReleased,
                        None,
                        None,
                    );
                }
                Ok(())
            })
        {
            return reject(id, code);
        }
        ComposeResponse::ComposeBackupReleased {
            id,
            operation_id: operation_id.to_owned(),
            removed,
        }
    }

    pub(super) fn reconcile_backup(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        id: u32,
        operation: &OperationRecord,
    ) -> ComposeResponse {
        let verified = inner
            .state
            .staged_backup
            .as_ref()
            .filter(|s| s.operation_id == operation.operation_id)
            .is_some_and(|staged| {
                lock(&self.shared.store).verify_backup_staging(
                    &staged.operation_id,
                    staged.total_bytes,
                    &staged.digest,
                )
            });
        if verified {
            let mut s = Settlement::succeeded(LogEvent::Reconciled, None);
            s.recovery_required = None;
            let _ = commit_settlement(&self.shared, inner, &operation.operation_id, s);
        } else {
            let _ = lock(&self.shared.store).remove_backup_staging(&operation.operation_id);
            let mut s = Settlement::failed(FailureCode::NotApplied);
            s.event = LogEvent::Reconciled;
            let _ = commit_settlement(&self.shared, inner, &operation.operation_id, s);
        }
        operation_state(id, find(inner, &operation.operation_id).expect("journaled"))
    }
}
