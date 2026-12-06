//! Serial guest exchange for a single admitted backup.

use std::time::Duration;

use anyhow::{Result, ensure};
use arx_guest::compose::{
    ComposeRequest as Req, ComposeResponse as Resp, OperationStage, OperationState, OperationView,
    RejectCode, decode_base64_bounded,
};
use arx_guest::compose_backup::{BACKUP_CHUNK_BYTES, expected_chunk_len};
use tokio::time::{Instant, sleep};

use super::{BackupIntent, BackupTimeouts, StagingWriter};
use crate::service::Shutdown;
use crate::store::vm::{VmStore, compose as store};
use crate::vm::{compose::Target, guest::ComposeChannel, qmp::ChannelError};

pub(super) struct BackupExchange<'a> {
    pub(super) channel: &'a mut ComposeChannel,
    pub(super) intent: &'a BackupIntent,
    pub(super) op_hex: String,
    pub(super) cancel: &'a Shutdown,
    pub(super) timeouts: BackupTimeouts,
    pub(super) abs_deadline: Instant,
    pub(super) min_budget: Duration,
    pub(super) settle_fail: &'a (dyn Fn(&str, bool, bool) -> Result<()> + Sync),
}

pub(super) struct BackupMetadata {
    pub(super) total_bytes: u64,
    pub(super) chunks: u32,
    pub(super) expected_sha: [u8; 32],
}

impl BackupExchange<'_> {
    fn next_timeout(&self) -> Option<Instant> {
        let left = self.abs_deadline.saturating_duration_since(Instant::now());
        if left < self.min_budget || left.is_zero() {
            None
        } else {
            Some(self.abs_deadline.min(Instant::now() + self.timeouts.idle))
        }
    }

    fn fail<T>(&self, reason: &str, interrupted: bool, cleaned: bool) -> Result<Option<T>> {
        (self.settle_fail)(reason, interrupted, cleaned).map(|()| None)
    }

    pub(super) async fn query_before_submit(
        &mut self,
        db: &VmStore,
        target: &Target,
        capacity_available: impl FnOnce() -> bool,
    ) -> Result<Option<OperationView>> {
        // 1. Query before submit: never blind-retry an operation after a lost reply.
        let Some(t) = self.next_timeout() else {
            return self.fail("deadline_exceeded", true, true);
        };
        let query = match self
            .channel
            .exchange_until(self.cancel, t, |id| Req::ComposeOperation {
                id,
                operation_id: self.op_hex.clone(),
            })
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let interrupted = matches!(err, ChannelError::Cancelled | ChannelError::Timeout);
                return self.fail("guest_channel_error", interrupted, true);
            }
        };

        match query {
            Resp::ComposeOperationState { operation, .. } if self.intent.sent => {
                Ok(Some(operation))
            }
            Resp::ComposeRejected {
                code: RejectCode::UnknownOperation,
                ..
            } if !self.intent.sent => self.submit(db, target, capacity_available).await,
            Resp::ComposeRejected {
                code: RejectCode::UnknownOperation,
                ..
            } => {
                // Already marked sent, yet guest reports UnknownOperation: do not blindly resubmit.
                self.fail("lost_operation_unknown", true, true)
            }
            _ => self.fail("unexpected_guest_reply", false, true),
        }
    }

    async fn submit(
        &mut self,
        db: &VmStore,
        target: &Target,
        capacity_available: impl FnOnce() -> bool,
    ) -> Result<Option<OperationView>> {
        let intent = self.intent;
        if !capacity_available() {
            return self.fail("backup_capacity_unavailable", false, true);
        }
        // Persist submission boundary BEFORE transmitting ComposeBackupBegin.
        if db
            .transact(|tx| {
                ensure!(
                    store::live_boot(tx, target.vm, intent.generation, intent.boot)?,
                    "Compose backup boot changed"
                );
                store::mark_backup_sent(tx, intent.id)
            })
            .is_err()
        {
            return self.fail("retired_boot", true, true);
        }
        let mut retried_stale_staging = false;
        loop {
            let Some(t) = self.next_timeout() else {
                return self.fail("deadline_exceeded", true, true);
            };
            match self
                .channel
                .exchange_until(self.cancel, t, |id| Req::ComposeBackupBegin {
                    id,
                    operation_id: self.op_hex.clone(),
                    generation: intent.boot,
                    project_id: intent.target.project.clone(),
                    volume: intent.volume.clone(),
                    database: intent.database.clone(),
                    max_bytes: intent.max_bytes,
                    deadline_s: self.timeouts.guest_deadline_s,
                })
                .await
            {
                Ok(Resp::ComposeOperationState { operation, .. }) => return Ok(Some(operation)),
                Ok(Resp::ComposeBackupOccupied {
                    operation_id: stale_hex,
                    ..
                }) if !retried_stale_staging => {
                    retried_stale_staging = true;
                    let mut stale_id = [0; 16];
                    if hex::decode_to_slice(&stale_hex, &mut stale_id).is_err()
                        || !db.transact(|tx| {
                            store::terminal_backup_on_boot(
                                tx,
                                target,
                                intent.generation,
                                intent.boot,
                                stale_id,
                            )
                        })?
                    {
                        return self.fail("backup_staging_occupied", false, true);
                    }
                    let Some(rel_t) = self.next_timeout() else {
                        return self.fail("deadline_exceeded", true, true);
                    };

                    match self
                        .channel
                        .exchange_until(self.cancel, rel_t, |id| Req::ComposeBackupRelease {
                            id,
                            operation_id: stale_hex.clone(),
                        })
                        .await
                    {
                        Ok(Resp::ComposeBackupReleased {
                            operation_id,
                            removed: true,
                            ..
                        }) if operation_id == stale_hex => {}
                        _ => {
                            return self.fail(
                                reject_label(RejectCode::BackupStagingOccupied),
                                false,
                                true,
                            );
                        }
                    }
                }
                Ok(Resp::ComposeRejected { code, .. }) => {
                    return self.fail(reject_label(code), false, true);
                }
                Ok(_) => return self.fail("unexpected_guest_reply", false, true),
                Err(err) => {
                    let interrupted =
                        matches!(err, ChannelError::Cancelled | ChannelError::Timeout);
                    // Submission crossed wire; guest staging may exist, host staging untouched.
                    return self.fail("guest_channel_error", interrupted, true);
                }
            }
        }
    }

    pub(super) async fn wait_for_guest(&mut self, view: &mut OperationView) -> Result<Option<()>> {
        // 2. Poll until the guest SQLite Online Backup helper settles.
        let mut reconciled = false;
        loop {
            if self.cancel.is_cancelled() {
                self.release().await;
                return self.fail("cancelled", true, true);
            }
            if !self.intent.accepts(view) {
                self.release().await;
                return self.fail("attribution_mismatch", false, true);
            }
            match view.state {
                OperationState::Succeeded | OperationState::Failed => break,
                OperationState::Ambiguous if !reconciled => {
                    reconciled = true;
                    let Some(t) = self.next_timeout() else {
                        self.release().await;
                        return self.fail("deadline_exceeded", true, true);
                    };
                    let reply = self
                        .channel
                        .exchange_until(self.cancel, t, |id| Req::ComposeReconcile {
                            id,
                            operation_id: self.op_hex.clone(),
                        })
                        .await;
                    let Ok(Resp::ComposeOperationState { operation, .. }) = reply else {
                        self.release().await;
                        return self.fail("reconcile_failed", true, true);
                    };
                    *view = operation;
                }
                OperationState::Running => {
                    let left = self.abs_deadline.saturating_duration_since(Instant::now());
                    if left < self.min_budget || left.is_zero() {
                        self.release().await;
                        return self.fail("deadline_exceeded", true, true);
                    }
                    tokio::select! {
                        () = self.cancel.cancelled() => {
                            self.release().await;
                            return self.fail("cancelled", true, true);
                        }
                        () = sleep(left.min(self.timeouts.poll)) => {}
                    }
                    let Some(t) = self.next_timeout() else {
                        self.release().await;
                        return self.fail("deadline_exceeded", true, true);
                    };
                    let reply = self
                        .channel
                        .exchange_until(self.cancel, t, |id| Req::ComposeOperation {
                            id,
                            operation_id: self.op_hex.clone(),
                        })
                        .await;
                    let Ok(Resp::ComposeOperationState { operation, .. }) = reply else {
                        self.release().await;
                        return self.fail("poll_failed", true, true);
                    };
                    *view = operation;
                }
                OperationState::Ambiguous => {
                    self.release().await;
                    return self.fail("ambiguous_backup", true, true);
                }
            }
        }

        if view.stage != OperationStage::Settled || view.state != OperationState::Succeeded {
            let reason = view.failure.map_or("guest_backup_failed", failure_label);
            self.release().await;
            return self.fail(reason, false, true);
        }

        Ok(Some(()))
    }

    pub(super) async fn metadata(&mut self) -> Result<Option<BackupMetadata>> {
        // 3. Fetch and strictly validate backup metadata (size, chunk count, digest).
        let Some(t) = self.next_timeout() else {
            self.release().await;
            return self.fail("deadline_exceeded", true, true);
        };
        let (total_bytes, chunks, digest_hex) = match self
            .channel
            .exchange_until(self.cancel, t, |id| Req::ComposeBackupMeta {
                id,
                operation_id: self.op_hex.clone(),
            })
            .await
        {
            Ok(Resp::ComposeBackupReady {
                operation_id,
                project_id,
                revision,
                total_bytes,
                chunks,
                digest,
                ..
            }) => {
                if operation_id != self.op_hex
                    || project_id != self.intent.target.project
                    || revision != self.intent.revision
                    || self.intent.rejects_extent(total_bytes, chunks)
                    || digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    self.release().await;
                    return self.fail("invalid_backup_metadata", false, true);
                }
                (total_bytes, chunks, digest)
            }
            Ok(Resp::ComposeRejected { code, .. }) => {
                self.release().await;
                return self.fail(reject_label(code), false, true);
            }
            _ => {
                self.release().await;
                return self.fail("backup_meta_failed", true, true);
            }
        };
        let mut expected_sha = [0u8; 32];
        if hex::decode_to_slice(&digest_hex, &mut expected_sha).is_err() {
            self.release().await;
            return self.fail("invalid_backup_digest", false, true);
        }

        Ok(Some(BackupMetadata {
            total_bytes,
            chunks,
            expected_sha,
        }))
    }

    pub(super) async fn stream(
        &mut self,
        mut writer: Box<dyn StagingWriter>,
        total_bytes: u64,
        chunks: u32,
    ) -> Result<Option<Box<dyn StagingWriter>>> {
        // 5. Stream exact-sequence 16 KiB chunks under idle + absolute deadlines.
        let mut received_bytes = 0u64;
        for index in 0..chunks {
            if self.cancel.is_cancelled() {
                return self.abort_transfer(writer, "cancelled", true).await;
            }
            let Some(t) = self.next_timeout() else {
                return self.abort_transfer(writer, "deadline_exceeded", true).await;
            };
            let Some(want_len) = expected_chunk_len(total_bytes, index) else {
                return self
                    .abort_transfer(writer, "chunk_bounds_error", false)
                    .await;
            };
            let reply = self
                .channel
                .exchange_until(self.cancel, t, |id| Req::ComposeBackupChunk {
                    id,
                    operation_id: self.op_hex.clone(),
                    index,
                })
                .await;
            let data_b64 = match reply {
                Ok(Resp::ComposeBackupData {
                    operation_id,
                    index: got_idx,
                    data,
                    ..
                }) if operation_id == self.op_hex && got_idx == index => data,
                Ok(Resp::ComposeBackupData { .. }) => {
                    return self
                        .abort_transfer(writer, "chunk_sequence_mismatch", false)
                        .await;
                }
                Ok(Resp::ComposeRejected { code, .. }) => {
                    return self.abort_transfer(writer, reject_label(code), false).await;
                }
                Err(ChannelError::Cancelled) => {
                    return self.abort_transfer(writer, "cancelled", true).await;
                }
                Err(ChannelError::Timeout) => {
                    return self
                        .abort_transfer(writer, "idle_deadline_exceeded", true)
                        .await;
                }
                _ => {
                    return self
                        .abort_transfer(writer, "chunk_transfer_failed", true)
                        .await;
                }
            };
            let Some(decoded) = decode_base64_bounded(&data_b64, BACKUP_CHUNK_BYTES) else {
                return self
                    .abort_transfer(writer, "chunk_decode_failed", false)
                    .await;
            };
            if decoded.len() != want_len {
                return self
                    .abort_transfer(writer, "chunk_size_mismatch", false)
                    .await;
            }
            let Some(next_total) = received_bytes.checked_add(decoded.len() as u64) else {
                return self
                    .abort_transfer(writer, "backup_size_overflow", false)
                    .await;
            };
            if next_total > total_bytes || next_total > self.intent.max_bytes {
                return self
                    .abort_transfer(writer, "backup_size_exceeded", false)
                    .await;
            }
            if writer.write_chunk(&decoded).is_err() {
                return self
                    .abort_transfer(writer, "host_write_failed", false)
                    .await;
            }
            received_bytes = next_total;
        }

        if received_bytes != total_bytes {
            return self
                .abort_transfer(writer, "backup_size_mismatch", false)
                .await;
        }

        Ok(Some(writer))
    }

    async fn abort_transfer(
        &mut self,
        writer: Box<dyn StagingWriter>,
        reason: &str,
        interrupted: bool,
    ) -> Result<Option<Box<dyn StagingWriter>>> {
        let cleaned = writer.abort_and_cleanup().unwrap_or(false);
        self.release().await;
        self.fail(reason, interrupted, cleaned)
    }

    pub(super) async fn release(&mut self) {
        let channel = &mut *self.channel;
        if !channel.is_open() {
            return;
        }
        // Use a fresh local shutdown token with a short bound so release is still
        // attempted when the caller's shutdown token was cancelled mid-transfer.
        let local = Shutdown::default();
        let _ = channel
            .exchange_until(
                &local,
                Instant::now() + self.timeouts.idle.min(Duration::from_secs(2)),
                |id| Req::ComposeBackupRelease {
                    id,
                    operation_id: self.op_hex.clone(),
                },
            )
            .await;
    }
}

fn reject_label(code: RejectCode) -> &'static str {
    match code {
        RejectCode::Busy => "guest_busy",
        RejectCode::ReconcileRequired => "compose_recovery_required",
        RejectCode::UnknownProject => "unknown_project",
        RejectCode::NotCommitted => "not_committed",
        RejectCode::UnknownVolume => "unknown_volume",
        RejectCode::InvalidDatabase => "invalid_database",
        RejectCode::BackupNotReady => "backup_not_ready",
        RejectCode::BackupChunkOutOfRange => "backup_chunk_out_of_range",
        RejectCode::BackupStagingOccupied => "backup_staging_occupied",
        RejectCode::GenerationMismatch => "generation_mismatch",
        RejectCode::OperationConflict => "operation_conflict",
        RejectCode::StoreFailure => "guest_store_failure",
        _ => "guest_rejected",
    }
}

fn failure_label(code: arx_guest::compose::FailureCode) -> &'static str {
    use arx_guest::compose::FailureCode as F;
    match code {
        F::BackupNotFound => "backup_not_found",
        F::BackupTimedOut => "backup_timed_out",
        F::BackupTooLarge => "backup_too_large",
        F::BackupCorrupt => "backup_corrupt",
        F::StoreFailed => "guest_store_failed",
        _ => "guest_backup_failed",
    }
}
