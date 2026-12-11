//! Release journal helpers split from the gate (F-3f): the durable one-use preparation
//! reservation that runs before any qualifier birth or storage probe, the recovery-owner
//! readback, and the revoke nonce and binding checks. Child of `release`, so it shares the
//! gate's private state.
#![forbid(unsafe_code)]

use super::{
    super::{InstalledLinuxSelection, SelectionWriteGuard, release_store},
    Bindings, ClockReading, GateState, LiveWitnesses, ReleaseGate,
};
use crate::service::owner_cli::linux_test::{Readback, ReadbackRequest};
use anyhow::{Result, anyhow, ensure};
use rusqlite::{Connection, TransactionBehavior, params};
use std::sync::{Arc, Mutex, MutexGuard, atomic::Ordering};

/// The only live authority to start the private probe. It leaves the release
/// journal with the call that confirmed the spend and is never reconstructed.
pub(crate) struct QualificationRun {
    gate: Arc<ReleaseGate>,
    selection: Arc<InstalledLinuxSelection>,
    preparation: release_store::Preparation,
    stage: [u8; 32],
    incarnation: u64,
    live: Arc<Mutex<bool>>,
}

pub(crate) struct QualificationLifetime(Arc<Mutex<bool>>);

impl Drop for QualificationLifetime {
    fn drop(&mut self) {
        if let Ok(mut live) = self.0.lock() {
            *live = false;
        }
    }
}

pub(crate) struct QualificationGuard<'a> {
    _live: MutexGuard<'a, bool>,
    _selection: SelectionWriteGuard<'a>,
    _gate: MutexGuard<'a, GateState>,
}

impl QualificationRun {
    pub(crate) fn lifetime(&self) -> QualificationLifetime {
        QualificationLifetime(self.live.clone())
    }

    pub(crate) fn check(
        &self,
        preparation: release_store::Preparation,
        stage: [u8; 32],
        now: ClockReading,
    ) -> Result<()> {
        ensure!(
            *self
                .live
                .lock()
                .map_err(|_| anyhow!("qualification run unavailable"))?
                && self.preparation == preparation
                && self.stage == stage,
            "qualification preparation or stage changed"
        );
        ensure!(
            now.utc_ms < u64::try_from(preparation.deadline_utc_ms)?
                && now.monotonic_ms < u64::try_from(preparation.deadline_monotonic_ms)?,
            "qualification preparation expired"
        );
        Ok(())
    }

    pub(crate) fn hold(&self, now: ClockReading) -> Result<QualificationGuard<'_>> {
        self.check(self.preparation, self.stage, now)?;
        let gate = self
            .gate
            .state
            .lock()
            .map_err(|_| anyhow!("release gate unavailable"))?;
        let selection = self.selection.lock_writer()?;
        let live = self
            .live
            .lock()
            .map_err(|_| anyhow!("qualification run unavailable"))?;
        let current = selection.snapshot();
        ensure!(
            !self.gate.is_fenced(&self.selection)
                && *live
                && !current.stopped
                && current.incarnation == self.incarnation
                && gate.active.is_none()
                && gate.pending_inverse.is_none(),
            "qualification admission closed"
        );
        Ok(QualificationGuard {
            _live: live,
            _selection: selection,
            _gate: gate,
        })
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(crate) fn pin(
        &self,
    ) -> Result<crate::store::vm::linux_test::qualification::PreparationPin> {
        use crate::store::vm::linux_test::qualification::PreparationPin;
        let p = self.preparation;
        Ok(PreparationPin {
            id: p.transaction_id,
            nonce: p.nonce,
            stage: self.stage,
            deployment: p.deployment_id,
            release: p.release_digest,
            candidate: p.candidate_digest,
            invocation: p.invocation_id,
            boot: p.boot_id,
            selection: i64::try_from(self.incarnation)?,
            deadline_utc_ms: p.deadline_utc_ms,
            deadline_monotonic_ms: p.deadline_monotonic_ms,
        })
    }
}

impl ReleaseGate {
    /// Spends the staged one-use preparation in its own IMMEDIATE transaction *before* any
    /// qualifier birth or storage probe. A crash, timeout, lost reply or concurrent attempt
    /// afterwards leaves it spent, so no replay can qualify through it; an active release or
    /// an owed inverse refuses before anything is spent.
    pub(crate) fn reserve_preparation(
        self: &Arc<Self>,
        selection: &Arc<InstalledLinuxSelection>,
        p: release_store::Preparation,
        stage: [u8; 32],
        incarnation: u64,
        now: ClockReading,
    ) -> Result<QualificationRun> {
        ensure!(!self.closed.load(Ordering::SeqCst), "release gate closed");
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("release gate unavailable"))?;
        let selected = selection.lock_writer()?;
        let current = selected.snapshot();
        ensure!(
            stage != [0; 32]
                && !self.is_fenced(selection)
                && !current.stopped
                && current.incarnation == incarnation
                && guard.active.is_none()
                && guard.pending_inverse.is_none(),
            "preparation refused while a release is active or an inverse is owed"
        );
        let tx = guard
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (utc, mono) = (now.utc_ms.try_into()?, now.monotonic_ms.try_into()?);
        release_store::reserve_preparation(&tx, &p, utc, mono)?;
        tx.commit()?;
        Ok(QualificationRun {
            gate: self.clone(),
            selection: selection.clone(),
            preparation: p,
            stage,
            incarnation,
            live: Arc::new(Mutex::new(true)),
        })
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
        let published = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM release_qualification WHERE state='published')",
            [],
            |row| row.get(0),
        )?;
        super::super::reconcile::readback(
            &tx,
            request.challenge(),
            witnesses.transaction_id,
            published,
        )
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
