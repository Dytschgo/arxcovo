//! Release journal helpers split from the gate (F-3f): the durable one-use preparation
//! reservation that runs before any qualifier birth or storage probe, the recovery-owner
//! readback, and the revoke nonce and binding checks. Child of `release`, so it shares the
//! gate's private state.
#![forbid(unsafe_code)]

use super::{super::release_store, Bindings, ClockReading, LiveWitnesses, ReleaseGate};
use crate::service::owner_cli::linux_test::{Readback, ReadbackRequest};
use anyhow::{Result, anyhow, ensure};
use rusqlite::{Connection, TransactionBehavior, params};
use std::sync::atomic::Ordering;

impl ReleaseGate {
    /// Spends the staged one-use preparation in its own IMMEDIATE transaction *before* any
    /// qualifier birth or storage probe. A crash, timeout, lost reply or concurrent attempt
    /// afterwards leaves it spent, so no replay can qualify through it; an active release or
    /// an owed inverse refuses before anything is spent.
    pub(crate) fn reserve_preparation(
        &self,
        p: &release_store::Preparation,
        now: ClockReading,
    ) -> Result<()> {
        ensure!(!self.closed.load(Ordering::SeqCst), "release gate closed");
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("release gate unavailable"))?;
        ensure!(
            state.active.is_none() && state.pending_inverse.is_none(),
            "preparation refused while a release is active or an inverse is owed"
        );
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (utc, mono) = (now.utc_ms.try_into()?, now.monotonic_ms.try_into()?);
        release_store::reserve_preparation(&tx, p, utc, mono)?;
        tx.commit()?;
        Ok(())
    }

    /// Answers one recovery-owner readback for the live current transaction (spec §3
    /// "Recovery owner"). The request must verify against the live pinned recovery key inside a
    /// short window on both clocks, and each challenge answers at most once per lifetime (at
    /// most [`READBACK_PENDING_MAX`] unexpired). The rows come from fixed bounded read-only
    /// queries in one read transaction; nothing is mutated. Public admission may be closed.
    pub(crate) fn readback(
        &self,
        request: &ReadbackRequest,
        witnesses: &LiveWitnesses,
        now: ClockReading,
    ) -> Result<Readback> {
        request
            .verify(&witnesses.recovery_public_key, now)
            .map_err(|_| anyhow!("readback request refused"))?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("release gate unavailable"))?;
        let challenge = *request.challenge().as_bytes();
        let seen = &mut state.readback_seen;
        seen.retain(|(_, expires)| *expires > now.monotonic_ms);
        ensure!(
            seen.len() < READBACK_PENDING_MAX && seen.iter().all(|(used, _)| *used != challenge),
            "readback challenge replayed or over its bound"
        );
        seen.push((challenge, request.expires().monotonic_ms));
        let tx = state.db.transaction()?;
        super::super::reconcile::readback(&tx, request.challenge(), witnesses.transaction_id)
    }
}

/// Unexpired recovery readback challenges remembered at once.
const READBACK_PENDING_MAX: usize = 32;

/// Spends a revoke's own nonce for its target; a same-target replay is the same terminal
/// transaction, any other prior use refuses.
pub(super) fn spend_revoke_nonce(
    db: &mut Connection,
    bindings: &Bindings,
    digest: [u8; 32],
    now_utc_ms: u64,
) -> Result<bool> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (nonce, tx_id) = (
        *bindings.release_nonce.as_bytes(),
        *bindings.transaction_id.as_bytes(),
    );
    let fresh = release_store::spend_nonce(
        &tx,
        nonce,
        "revoke",
        tx_id,
        Some(digest),
        i64::try_from(now_utc_ms)?,
    )? == release_store::Consumed::Fresh;
    let same: bool = fresh
        || tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM release_nonce_use_v2 WHERE nonce=?1 AND purpose='revoke'
               AND transaction_id=?2 AND activation_digest=?3)",
            params![nonce.as_slice(), tx_id.as_slice(), digest.as_slice()],
            |r| r.get(0),
        )?;
    tx.commit()?;
    Ok(same)
}

pub(super) fn revoke_bindings_match(bindings: &Bindings, witnesses: &LiveWitnesses) -> bool {
    bindings.transaction_id == witnesses.transaction_id
        && bindings.deployment_id == witnesses.deployment_id
        && bindings.service_invocation_id == witnesses.service_invocation_id
        && bindings.host_boot_id == witnesses.host_boot_id
        && bindings.running_elf_digest == witnesses.running_elf_digest
        && bindings.principal == witnesses.principal
        && bindings.uid == witnesses.uid
        && bindings.gid == witnesses.gid
}
