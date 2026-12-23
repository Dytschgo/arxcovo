//! Service-owned release receipts (`release.sqlite3`), one-use nonces, and live release predicate.
#![forbid(unsafe_code)]

mod journal;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use journal::QualificationGuard;
pub(crate) use journal::QualificationRun;
#[cfg(test)]
pub(crate) mod tests;

use super::{
    InstalledLinuxSelection, IntakeBinding, SelectionSnapshot, SelectionWriteGuard,
    grants::GrantRegistry, release_store::PublicPreimage,
};
use crate::{
    service::{
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        owner_cli::linux_test::{
            Bindings, ClockReading, NonzeroHex, Outcome, Purpose, ReleaseRecord, SignedRecord,
        },
    },
    store::vm::{CustodyHandles, open_custody_sqlite},
};
use anyhow::{Result, bail, ensure};
use journal::{revoke_bindings_match, spend_revoke_nonce};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

mod revoke_priority;

/// Pinned LH-02 seccomp filter SHA-256 digest required for installed qualification.
pub(crate) const LH02_SECCOMP_DIGEST: [u8; 32] = [
    0x6d, 0x6b, 0x71, 0xee, 0xce, 0xce, 0xfe, 0xd3, 0x4f, 0xfb, 0xa0, 0x92, 0xbc, 0x33, 0x3e, 0xf0,
    0x81, 0x5c, 0x27, 0xd9, 0xe1, 0xc4, 0x91, 0x31, 0x23, 0x72, 0xbd, 0x28, 0xc4, 0xab, 0x55, 0x1c,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptKey {
    Lh02,
    Lh03,
}

impl ReceiptKey {
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Lh02 => "lh02",
            Self::Lh03 => "lh03",
        }
    }
}

/// Live independently held supervisor witnesses checked on every public call and guarded effect.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct LiveWitnesses {
    pub(crate) transaction_id: NonzeroHex<16>,
    pub(crate) deployment_id: NonzeroHex<16>,
    pub(crate) candidate_digest: NonzeroHex<32>,
    pub(crate) policy_clearance_digest: NonzeroHex<32>,
    pub(crate) running_elf_digest: NonzeroHex<32>,
    pub(crate) source_revision: [u8; 32],
    pub(crate) host_boot_id: NonzeroHex<16>,
    pub(crate) service_invocation_id: NonzeroHex<16>,
    pub(crate) principal: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) enrollment_generation: u64,
    pub(crate) golden_generation: [u8; 16],
    pub(crate) asset_generation: [u8; 32],
    pub(crate) cgroup_identity: [u8; 32],
    pub(crate) storage_mount_identity: [u8; 32],
    pub(crate) writer_identity: [u8; 32],
    pub(crate) endpoint_identity: [u8; 32],
    pub(crate) public_preimage_digest: [u8; 32],
    pub(crate) recovery_public_key: [u8; 32],
    pub(crate) custody_intact: bool,
}

/// Durable receipt row stored under fixed keys `lh02` or `lh03` in `release.sqlite3`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReceiptRecord {
    pub(crate) key: ReceiptKey,
    pub(crate) receipt_id: NonzeroHex<16>,
    pub(crate) service_invocation_id: NonzeroHex<16>,
    pub(crate) host_boot_id: NonzeroHex<16>,
    pub(crate) running_elf_digest: NonzeroHex<32>,
    pub(crate) source_revision: [u8; 32],
    pub(crate) enrollment_generation: u64,
    pub(crate) golden_generation: [u8; 16],
    pub(crate) asset_generation: [u8; 32],
    pub(crate) cgroup_identity: [u8; 32],
    pub(crate) storage_mount_identity: [u8; 32],
    pub(crate) writer_identity: [u8; 32],
    pub(crate) endpoint_identity: [u8; 32],
    pub(crate) seccomp_digest: Option<[u8; 32]>,
    pub(crate) observed_utc_ms: u64,
    pub(crate) expires_utc_ms: u64,
    pub(crate) observed_monotonic_ms: u64,
    pub(crate) expires_monotonic_ms: u64,
}

impl ReceiptRecord {
    fn matches_live(&self, witnesses: &LiveWitnesses, now: ClockReading) -> bool {
        let seccomp_ok = match self.key {
            ReceiptKey::Lh02 => self.seccomp_digest == Some(LH02_SECCOMP_DIGEST),
            ReceiptKey::Lh03 => true,
        };
        seccomp_ok
            && self.service_invocation_id == witnesses.service_invocation_id
            && self.host_boot_id == witnesses.host_boot_id
            && self.running_elf_digest == witnesses.running_elf_digest
            && self.source_revision == witnesses.source_revision
            && self.enrollment_generation == witnesses.enrollment_generation
            && self.golden_generation == witnesses.golden_generation
            && self.asset_generation == witnesses.asset_generation
            && self.cgroup_identity == witnesses.cgroup_identity
            && self.storage_mount_identity == witnesses.storage_mount_identity
            && self.writer_identity == witnesses.writer_identity
            && self.endpoint_identity == witnesses.endpoint_identity
            && self.observed_utc_ms <= now.utc_ms
            && now.utc_ms < self.expires_utc_ms
            && self.observed_monotonic_ms <= now.monotonic_ms
            && now.monotonic_ms < self.expires_monotonic_ms
    }
}

pub(super) struct ActiveRelease {
    /// The exact inactive public preimage observed for this activation (`None`: untracked).
    pub(super) public: Option<PublicPreimage>,
    pub(super) incarnation: u64,
    pub(super) activation_digest: [u8; 32],
    pub(super) preimage_digest: [u8; 32],
    pub(super) enrollment_generation: u64,
    pub(super) bindings: Bindings,
}

impl ActiveRelease {
    fn to_pending(&self) -> PendingInverse {
        PendingInverse {
            digest: self.activation_digest,
            invocation_id: *self.bindings.service_invocation_id.as_bytes(),
            preimage_digest: self.preimage_digest,
            incarnation: Some(self.incarnation),
        }
    }

    fn matches_live(
        &self,
        incarnation: u64,
        witnesses: &LiveWitnesses,
        lh02: &ReceiptRecord,
        lh03: &ReceiptRecord,
        now: ClockReading,
    ) -> bool {
        self.incarnation == incarnation
            && self.preimage_digest == witnesses.public_preimage_digest
            && self.enrollment_generation == witnesses.enrollment_generation
            && witnesses.custody_intact
            && self.bindings.transaction_id == witnesses.transaction_id
            && self.bindings.deployment_id == witnesses.deployment_id
            && self.bindings.candidate_digest == witnesses.candidate_digest
            && self.bindings.policy_clearance_digest == witnesses.policy_clearance_digest
            && self.bindings.running_elf_digest == witnesses.running_elf_digest
            && self.bindings.host_boot_id == witnesses.host_boot_id
            && self.bindings.service_invocation_id == witnesses.service_invocation_id
            && self.bindings.principal == witnesses.principal
            && self.bindings.uid == witnesses.uid
            && self.bindings.gid == witnesses.gid
            && self.bindings.lh02_receipt_id == lh02.receipt_id
            && self.bindings.lh03_receipt_id == lh03.receipt_id
            && now.utc_ms < self.bindings.expires_utc_ms
            && now.monotonic_ms < self.bindings.expires_monotonic_ms
            && lh02.matches_live(witnesses, now)
            && lh03.matches_live(witnesses, now)
    }
}

/// Proof token returned by `ReleaseGate::check_live` for the current operation step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LiveReleaseProof {
    pub(crate) incarnation: u64,
    pub(crate) activation_digest: [u8; 32],
}

/// Held gate + selection-writer guards keeping the exact proof, binding and enrollment live
/// across a `SQLite` commit; field order drops `selection` before `gate`.
pub(crate) struct ReleaseCommitGuard<'a> {
    _selection_guard: SelectionWriteGuard<'a>,
    _gate_guard: MutexGuard<'a, GateState>,
    pub(crate) proof: LiveReleaseProof,
    enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
    /// `min(lh02, lh03, activation).expires_monotonic_ms` under the held gate.
    expires_mono_ms: u64,
}

impl ReleaseCommitGuard<'_> {
    pub(crate) fn enrollment(&self) -> &Arc<ValidatedLinuxTestVmEnrollment> {
        &self.enrollment
    }
    /// The held release's monotonic expiry capped at `cap`.
    pub(crate) fn receipts_expire_mono_ms(&self, cap: u64) -> u64 {
        self.expires_mono_ms.min(cap)
    }
}

/// Durable inverse obligation blocking activation until drain, readback and closed restoration
/// commit. `invocation_id` binds resumed work; `incarnation` is `None` across restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingInverse {
    pub(crate) digest: [u8; 32],
    pub(crate) invocation_id: [u8; 16],
    pub(crate) preimage_digest: [u8; 32],
    pub(crate) incarnation: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseDenial {
    Closed,
    WitnessLost([u8; 32], u64),
}

/// Result of a signed `Revoke` control operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RevokeResult {
    pub(crate) outcome: Outcome,
    pub(crate) needs_inverse: Option<PendingInverse>,
}

/// Witnesses, clock, scope and custody sampled INSIDE `ReleaseGate.state` + `selection.writer`.
pub(crate) struct WitnessSample {
    pub(crate) witnesses: LiveWitnesses,
    pub(crate) now: ClockReading,
    pub(crate) scope_ok: bool,
    pub(crate) local_custody_ok: bool,
}

/// Grouped inputs for committing verified qualification receipts and conditional selection update.
pub(crate) struct QualificationCommit {
    pub(crate) expected_incarnation: u64,
    pub(crate) candidate: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    pub(crate) lh02: ReceiptRecord,
    pub(crate) lh03: ReceiptRecord,
    pub(crate) provenance: Option<super::release_store::Provenance>,
}

/// Grouped inputs proving drain, private restoration, and preimage readback for inverse completion.
#[derive(Clone, Debug)]
pub(crate) struct InverseConfirmation {
    pub(crate) digest: [u8; 32],
    pub(crate) observed_preimage_digest: [u8; 32],
    /// The live public file, re-observed through the held-parent reader after the drain.
    pub(crate) observed_public: Option<PublicPreimage>,
    pub(crate) drain_confirmed: bool,
    pub(crate) restoration_confirmed: bool,
    pub(crate) now_utc_ms: u64,
}

struct GateState {
    db: Connection,
    lh02: Option<ReceiptRecord>,
    lh03: Option<ReceiptRecord>,
    active: Option<ActiveRelease>,
    pending_inverse: Option<PendingInverse>,
    /// A witness-loss inverse owed in memory whose journal transaction has yet to commit.
    witness_inverse_retry: Option<WitnessInverseRetry>,
    /// Recovery readback challenges answered this lifetime, with their monotonic expiry.
    readback_seen: Vec<([u8; 32], u64)>,
}

const WITNESS_INVERSE_RETRIES: u8 = 3;

#[derive(Clone, Copy)]
struct WitnessInverseRetry {
    recorded_utc_ms: u64,
    observer_attempts_left: u8,
}

impl GateState {
    fn runnable_inverse(&self) -> Option<PendingInverse> {
        self.pending_inverse
            .filter(|_| self.witness_inverse_retry.is_none())
    }
}

/// Release gate over held-custody `release.sqlite3`; always opens closed, never auto-activates.
pub(crate) struct ReleaseGate {
    pub(super) grants: Arc<GrantRegistry>,
    closed: AtomicBool,
    unresolved_custody: AtomicBool,
    dir: PathBuf,
    custody: CustodyHandles,
    /// Queued revokes take the gate ahead of any later live-release hold.
    revokes: revoke_priority::RevokePriority,
    state: Mutex<GateState>,
    #[cfg(test)] // Signalled where qualification reaches the shared lock boundary.
    lock_arrivals: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

const RELEASE_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS release_receipts (
        key TEXT PRIMARY KEY CHECK(key IN ('lh02','lh03')),
        receipt_id BLOB NOT NULL CHECK(length(receipt_id)=16 AND receipt_id<>zeroblob(16)),
        invocation_id BLOB NOT NULL CHECK(length(invocation_id)=16),
        host_boot_id BLOB NOT NULL CHECK(length(host_boot_id)=16),
        elf_digest BLOB NOT NULL CHECK(length(elf_digest)=32),
        source_revision BLOB NOT NULL CHECK(length(source_revision)=32),
        enrollment_generation INTEGER NOT NULL CHECK(enrollment_generation>0),
        golden_generation BLOB NOT NULL CHECK(length(golden_generation)=16),
        asset_generation BLOB NOT NULL CHECK(length(asset_generation)=32),
        cgroup_identity BLOB NOT NULL CHECK(length(cgroup_identity)=32),
        storage_mount_identity BLOB NOT NULL CHECK(length(storage_mount_identity)=32),
        writer_identity BLOB NOT NULL CHECK(length(writer_identity)=32),
        endpoint_identity BLOB NOT NULL CHECK(length(endpoint_identity)=32),
        seccomp_digest BLOB CHECK(seccomp_digest IS NULL OR length(seccomp_digest)=32),
        observed_utc_ms INTEGER NOT NULL CHECK(observed_utc_ms>=0),
        expires_utc_ms INTEGER NOT NULL CHECK(expires_utc_ms>observed_utc_ms),
        observed_monotonic_ms INTEGER NOT NULL CHECK(observed_monotonic_ms>=0),
        expires_monotonic_ms INTEGER NOT NULL CHECK(expires_monotonic_ms>observed_monotonic_ms)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_qualification (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        state TEXT NOT NULL CHECK(state IN ('publishing','published'))
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_nonces (
        nonce BLOB PRIMARY KEY CHECK(length(nonce)=32 AND nonce<>zeroblob(32)),
        transaction_id BLOB NOT NULL CHECK(length(transaction_id)=16),
        used_at_utc_ms INTEGER NOT NULL CHECK(used_at_utc_ms>=0)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_activations (
        activation_digest BLOB PRIMARY KEY CHECK(length(activation_digest)=32),
        transaction_id BLOB NOT NULL CHECK(length(transaction_id)=16),
        invocation_id BLOB NOT NULL CHECK(length(invocation_id)=16),
        preimage_digest BLOB NOT NULL CHECK(length(preimage_digest)=32),
        enrollment_generation INTEGER NOT NULL CHECK(enrollment_generation>0),
        status TEXT NOT NULL CHECK(status IN ('active','revoked'))
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_pending_inverse (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        activation_digest BLOB NOT NULL CHECK(length(activation_digest)=32),
        invocation_id BLOB NOT NULL CHECK(length(invocation_id)=16),
        preimage_digest BLOB NOT NULL CHECK(length(preimage_digest)=32),
        reason TEXT NOT NULL CHECK(reason IN ('revoke','witness_loss','activate_rollback','startup_recovery')),
        recorded_utc_ms INTEGER NOT NULL CHECK(recorded_utc_ms>=0)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS release_journal (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        verb TEXT NOT NULL CHECK(verb IN ('qualify','activate','revoke','witness_loss','startup_recovery','shutdown')),
        outcome TEXT NOT NULL CHECK(outcome IN ('qualified','active','revoked','refused','unconfirmed','closed')),
        recorded_utc_ms INTEGER NOT NULL CHECK(recorded_utc_ms>=0)
    ) STRICT;";

/// Digest of the listener-relevant closed selection state that an inverse restores.
pub(crate) fn selection_preimage_digest(
    enrollment: Option<&ValidatedLinuxTestVmEnrollment>,
) -> [u8; 32] {
    let mut h = Sha256::new().chain_update(b"arxcovo.linux.test.selection.preimage.v1\0");
    h.update([u8::from(enrollment.is_some())]);
    if let Some(e) = enrollment {
        let (root, golden) = e.paths();
        h.update(e.uid().to_be_bytes());
        h.update(e.primary_gid().to_be_bytes());
        for part in [e.principal(), root, golden] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
    }
    h.finalize().into()
}

impl ReleaseGate {
    fn is_fenced(&self, selection: &InstalledLinuxSelection) -> bool {
        self.closed.load(Ordering::SeqCst)
            || selection.is_closed()
            || self.unresolved_custody.load(Ordering::SeqCst)
    }

    // Unresolved custody is sticky for the lifetime of the gate. Seal new grants
    // and wait for the registry's commit guard before publishing the failed predicate.
    fn fence_unresolved_custody(&self) {
        self.grants.close();
        self.unresolved_custody.store(true, Ordering::SeqCst);
    }

    // Called under release state, then the selection writer (if available).
    // The registry is a leaf. Its guard cannot call back into release state.
    fn withdraw_activation(
        &self,
        selection: Option<&SelectionWriteGuard<'_>>,
        digest: [u8; 32],
        incarnation: Option<u64>,
    ) {
        self.grants.retire_activation(digest);
        if let Some(guard) = selection {
            guard.clear_release_locked(incarnation);
        }
    }

    fn fail_active_witness(
        &self,
        state: &mut GateState,
        selection_guard: Option<&SelectionWriteGuard<'_>>,
        active: &ActiveRelease,
        utc_ms: u64,
    ) -> PendingInverse {
        self.withdraw_activation(
            selection_guard,
            active.activation_digest,
            Some(active.incarnation),
        );
        let pending = active.to_pending();
        if self
            .latch_inverse(state, pending, "witness_loss", "witness_loss", utc_ms)
            .is_err()
            && state.pending_inverse == Some(pending)
        {
            state.witness_inverse_retry = Some(WitnessInverseRetry {
                recorded_utc_ms: utc_ms,
                observer_attempts_left: WITNESS_INVERSE_RETRIES,
            });
        }
        pending
    }

    fn retry_witness_inverse(&self, state: &mut GateState) -> Option<PendingInverse> {
        let pending = state.pending_inverse?;
        let retry = state.witness_inverse_retry?;
        self.latch_inverse(
            state,
            pending,
            "witness_loss",
            "witness_loss",
            retry.recorded_utc_ms,
        )
        .ok()?;
        Some(pending)
    }

    /// Open `release.sqlite3` under held custody, closed, without any blanket revocation.
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        let (mut db, custody) = open_custody_sqlite(dir, "release")?;
        db.busy_timeout(Duration::from_millis(250))?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY;
             PRAGMA foreign_keys=ON; PRAGMA max_page_count=512;",
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(RELEASE_SCHEMA)?;
        // v2: every nonce (historic ones carried as 'legacy') lives in one authoritative table.
        super::release_store::migrate(&tx)?;
        super::reconcile::startup(&tx)?;
        discard_unpublished_receipts(&tx)?;
        let pending_inverse = reconcile_startup_inverse(&tx)?;
        tx.commit()?;
        let (lh02, lh03) = (
            load_receipt(&db, ReceiptKey::Lh02)?,
            load_receipt(&db, ReceiptKey::Lh03)?,
        );
        Ok(Self {
            grants: Arc::new(GrantRegistry::new(1).expect("nonzero fallback epoch")),
            closed: AtomicBool::new(false),
            unresolved_custody: AtomicBool::new(false),
            dir: dir.to_path_buf(),
            custody,
            revokes: revoke_priority::RevokePriority::default(),
            state: Mutex::new(GateState {
                db,
                lh02,
                lh03,
                active: None,
                pending_inverse,
                witness_inverse_retry: None,
                readback_seen: Vec::new(),
            }),
            #[cfg(test)]
            lock_arrivals: Mutex::new(None),
        })
    }

    pub(crate) fn pending_inverse(&self) -> Option<PendingInverse> {
        self.state.lock().ok().and_then(|s| s.pending_inverse)
    }

    pub(crate) fn runnable_inverse(&self) -> Option<PendingInverse> {
        self.state.lock().ok().and_then(|s| s.runnable_inverse())
    }

    /// Confirm an inverse ONLY AFTER drain + restoration. Under both locks the target, effective
    /// closed selection, readback and custody must match the pending preimage; one transaction
    /// then revokes the exact historical activation. Any mismatch keeps the obligation.
    pub(crate) fn confirm_inverse_complete(
        &self,
        selection: &InstalledLinuxSelection,
        preimage_enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
        c: &InverseConfirmation,
    ) -> Result<bool> {
        if !c.drain_confirmed || !c.restoration_confirmed {
            return Ok(false);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("release gate unavailable"))?;
        let selection_guard = selection.lock_writer()?;
        let Some(p) = state.runnable_inverse() else {
            return Ok(false);
        };
        let target = selection_preimage_digest(preimage_enrollment.as_deref());
        if p.digest != c.digest || p.preimage_digest != target || self.verify_custody().is_err() {
            return Ok(false);
        }
        selection_guard.restore_preimage_closed_locked(preimage_enrollment)?;
        let effective = selection_guard.snapshot();
        if effective.public_release.is_some()
            || selection_preimage_digest(effective.enrollment.as_deref()) != p.preimage_digest
            || c.observed_preimage_digest != p.preimage_digest
        {
            return Ok(false);
        }
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = params![
            p.digest.as_slice(),
            p.invocation_id.as_slice(),
            p.preimage_digest.as_slice()
        ];
        let revoked = tx.execute(
            "UPDATE release_activations SET status='revoked'
             WHERE activation_digest=?1 AND invocation_id=?2 AND preimage_digest=?3",
            key,
        )?;
        let deleted = tx.execute(
            "DELETE FROM release_pending_inverse WHERE singleton=1
             AND activation_digest=?1 AND invocation_id=?2 AND preimage_digest=?3",
            key,
        )?;
        // No exact historical activation to revoke: roll back and keep the pending evidence.
        if revoked != 1 {
            return Ok(false);
        }
        ensure!(
            deleted == 1,
            "durable pending inverse mismatch during completion"
        );
        super::inverse::restored(&tx, p.digest, c.observed_public.as_ref())?;
        record_journal(&tx, "revoke", "revoked", c.now_utc_ms)?;
        tx.commit()?;
        state.pending_inverse = None;
        Ok(true)
    }

    pub(crate) fn latch_unresolved_custody(
        &self,
        selection: &InstalledLinuxSelection,
        now_utc_ms: u64,
    ) -> Option<PendingInverse> {
        self.fence_unresolved_custody();
        let Ok(mut state) = self.state.lock() else {
            selection.fence_public_release();
            return None;
        };
        let selection_guard = selection.lock_writer().ok();
        if selection_guard.is_none() {
            selection.fence_public_release();
        }
        if let Some(active) = state.active.take() {
            self.fail_active_witness(&mut state, selection_guard.as_ref(), &active, now_utc_ms);
            return state.pending_inverse;
        }
        if let Some(guard) = selection_guard.as_ref() {
            guard.clear_release_locked(None);
        }
        state.pending_inverse
    }

    pub(crate) fn verify_custody(&self) -> Result<()> {
        self.custody.verify(&self.dir, "release")
    }

    pub(crate) fn has_other_active(&self, digest: [u8; 32]) -> bool {
        let state = self.state.lock();
        state.is_ok_and(|s| {
            s.active
                .as_ref()
                .is_some_and(|a| a.activation_digest != digest)
        })
    }

    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Fence release admission while preserving the activation's withdrawal identity.
    pub(crate) fn close_immediately(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// The clock hook has sealed and drained checkpoints. Hide the selection immediately.
    /// A sample taken inside either lock leaves the active key for witness checking or drain.
    pub(super) fn close_after_clock_failure(
        &self,
        selection: Option<&InstalledLinuxSelection>,
        now_utc_ms: u64,
    ) {
        self.close_immediately();
        if let Some(selection) = selection {
            selection.fence_public_release();
        }
        if let Ok(mut state) = self.state.try_lock()
            && let Some(selection_guard) =
                selection.and_then(InstalledLinuxSelection::try_lock_writer)
            && let Some(active) = state.active.take()
        {
            self.fail_active_witness(&mut state, Some(&selection_guard), &active, now_utc_ms);
        }
    }

    /// After shutdown has closed selection and joined the observer, attempt the remaining
    /// witness-loss write once. Startup can recover from the durable activation row.
    pub(super) fn persist_withdrawal_at_shutdown(&self, clock_failure_utc_ms: Option<u64>) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some(now) = clock_failure_utc_ms
            && let Some(active) = state.active.take()
        {
            self.fail_active_witness(&mut state, None, &active, now);
        } else {
            let _ = self.retry_witness_inverse(&mut state);
        }
    }

    /// Commit qualification receipts and replace the selection CLOSED in ONE critical section
    /// (`ReleaseGate.state -> selection.writer`); `post_publish` runs after publication. Refuses
    /// turnover while any activation is active or any pending inverse is unsettled.
    pub(crate) fn commit_qualification(
        &self,
        selection: &InstalledLinuxSelection,
        commit: QualificationCommit,
        sample: impl FnOnce(&SelectionSnapshot) -> WitnessSample,
        post_publish: impl FnOnce(u64) -> Result<()>,
    ) -> Result<u64> {
        ensure!(
            !self.closed.load(Ordering::SeqCst) && !selection.is_closed(),
            "release gate or selection closed"
        );
        ensure!(
            commit.lh02.key == ReceiptKey::Lh02 && commit.lh03.key == ReceiptKey::Lh03,
            "qualification receipt keys invalid"
        );
        #[cfg(test)]
        if let Some(arrived) = self.lock_arrivals.lock().ok().and_then(|g| g.clone()) {
            let _ = arrived.send(());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("release gate unavailable"))?;
        let selection_guard = selection.lock_writer()?;
        ensure!(
            !self.is_fenced(selection) && state.active.is_none() && state.pending_inverse.is_none(),
            "qualification refused while release is active, pending inverse, or closed"
        );
        let snap = selection_guard.snapshot();
        ensure!(
            !snap.stopped && snap.incarnation == commit.expected_incarnation,
            "qualification incarnation mismatch"
        );
        let q = sample(&snap);
        if !q.local_custody_ok {
            self.fence_unresolved_custody();
        }
        ensure!(
            q.local_custody_ok
                && q.scope_ok
                && self.verify_custody().is_ok()
                && commit.lh02.matches_live(&q.witnesses, q.now)
                && commit.lh03.matches_live(&q.witnesses, q.now),
            "qualification witnesses drifted or custody lost"
        );
        // Re-qualifying the existing enrollment still turns the incarnation over, so every
        // connection authenticated before this qualification must authenticate again.
        let target = commit.candidate.or(snap.enrollment).ok_or_else(|| {
            anyhow::anyhow!("qualification requires a candidate or existing enrollment")
        })?;
        ensure!(
            selection_guard.can_replace(commit.expected_incarnation, Some(&target)),
            "candidate cannot replace selection"
        );
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            !has_unsettled_durable_release(&tx)?,
            "qualification refused while durable release or pending inverse remains unsettled"
        );
        store_receipt(&tx, &commit.lh02)?;
        store_receipt(&tx, &commit.lh03)?;
        if let Some(p) = &commit.provenance {
            super::release_store::record_provenance(&tx, p)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO release_qualification(singleton,state) VALUES(1,'publishing')",
            [],
        )?;
        record_journal(&tx, "qualify", "qualified", q.now.utc_ms)?;
        tx.commit()?;

        // Receipts stay durably fail-closed (`publishing`) until publication is recorded.
        let publish_result = (|| -> Result<u64> {
            let inc =
                selection_guard.replace_locked(Some(commit.expected_incarnation), Some(target))?;
            post_publish(inc)?;
            let done = state.db.execute(
                "UPDATE release_qualification SET state='published'
                 WHERE singleton=1 AND state='publishing'",
                [],
            )?;
            ensure!(done == 1, "qualification publication was not recorded");
            Ok(inc)
        })();
        match publish_result {
            Ok(inc) => {
                (state.lh02, state.lh03) = (Some(commit.lh02), Some(commit.lh03));
                Ok(inc)
            }
            Err(error) => {
                selection_guard.clear_release_locked(None);
                (state.active, state.lh02, state.lh03) = (None, None, None);
                if invalidate_durable_receipts(&mut state.db, q.now.utc_ms).is_err() {
                    self.fence_unresolved_custody();
                }
                Err(error)
            }
        }
    }

    fn latch_inverse(
        &self,
        state: &mut GateState,
        pending: PendingInverse,
        verb: &str,
        reason: &str,
        now_utc_ms: u64,
    ) -> Result<()> {
        if let Some(existing) = state.pending_inverse
            && (existing.digest != pending.digest
                || existing.invocation_id != pending.invocation_id
                || existing.preimage_digest != pending.preimage_digest)
        {
            self.fence_unresolved_custody();
            bail!("cannot overwrite distinct pending inverse digest or preimage");
        }
        state.pending_inverse = Some(pending);
        if let Err(error) =
            latch_pending_inverse_tx(&mut state.db, pending, verb, reason, now_utc_ms)
        {
            self.fence_unresolved_custody();
            return Err(error);
        }
        state.witness_inverse_retry = None;
        Ok(())
    }

    /// Verify, consume the nonce and journal `active` before publishing the selection under
    /// `ReleaseGate.state -> selection.writer`; refuses while any release or inverse exists.
    pub(crate) fn activate(
        &self,
        selection: &InstalledLinuxSelection,
        (record, public): (&SignedRecord, Option<PublicPreimage>),
        selection_incarnation: u64,
        refresh: impl Fn(&SelectionSnapshot) -> (LiveWitnesses, ClockReading, bool),
        after_publish: impl FnOnce(u64) -> Result<()>,
    ) -> Outcome {
        if self.is_fenced(selection) {
            return Outcome::Refused;
        }
        let Ok(mut state) = self.state.lock() else {
            return Outcome::Unconfirmed;
        };
        let Ok(selection_guard) = selection.lock_writer() else {
            return Outcome::Unconfirmed;
        };
        let snap = selection_guard.snapshot();
        let (witnesses, now, local_custody_ok) = refresh(&snap);
        if !local_custody_ok {
            self.fence_unresolved_custody();
        }
        if self.is_fenced(selection)
            || snap.stopped
            || snap.incarnation != selection_incarnation
            || snap.enrollment.is_none()
            || state.active.is_some()
            || state.pending_inverse.is_some()
            || !local_custody_ok
            || !witnesses.custody_intact
            || self.verify_custody().is_err()
        {
            let _ = record_journal(&state.db, "activate", "refused", now.utc_ms);
            return Outcome::Refused;
        }
        let Ok(ReleaseRecord::Activate { bindings, .. }) =
            record.verify(Purpose::Activate, &witnesses.recovery_public_key, now)
        else {
            let _ = record_journal(&state.db, "activate", "refused", now.utc_ms);
            return Outcome::Refused;
        };
        let (Some(lh02), Some(lh03)) = (state.lh02.as_ref(), state.lh03.as_ref()) else {
            let _ = record_journal(&state.db, "activate", "refused", now.utc_ms);
            return Outcome::Refused;
        };
        let activation_digest: [u8; 32] = Sha256::digest(record.payload()).into();
        let candidate = ActiveRelease {
            public,
            incarnation: selection_incarnation,
            activation_digest,
            preimage_digest: witnesses.public_preimage_digest,
            enrollment_generation: witnesses.enrollment_generation,
            bindings: bindings.clone(),
        };
        if !candidate.matches_live(selection_incarnation, &witnesses, lh02, lh03, now) {
            let _ = record_journal(&state.db, "activate", "refused", now.utc_ms);
            return Outcome::Refused;
        }
        match commit_activation(&mut state.db, &candidate, now) {
            Ok(true) => {}
            Ok(false) => return Outcome::Refused,
            Err(_) => return Outcome::Unconfirmed,
        }
        let fresh_snap = selection_guard.snapshot();
        let (fresh_w, fresh_now, fresh_custody_ok) = refresh(&fresh_snap);
        if !fresh_custody_ok {
            self.fence_unresolved_custody();
        }
        let live_ok = !self.is_fenced(selection)
            && fresh_custody_ok
            && !fresh_snap.stopped
            && fresh_snap.incarnation == selection_incarnation
            && self.verify_custody().is_ok()
            && state
                .lh02
                .as_ref()
                .zip(state.lh03.as_ref())
                .is_some_and(|(r02, r03)| {
                    candidate.matches_live(selection_incarnation, &fresh_w, r02, r03, fresh_now)
                });
        let published = live_ok
            && selection_guard
                .publish_release_locked(selection_incarnation)
                .is_ok()
            && after_publish(selection_incarnation).is_ok();
        // A durable `published` phase that cannot be recorded after the commit is a possible
        // commit: withdraw the publication, latch the inverse and answer `unconfirmed`.
        let recorded = published && super::inverse::published(&state.db, &candidate).is_ok();
        if !recorded {
            selection_guard.clear_release_locked(Some(selection_incarnation));
            let res = self.latch_inverse(
                &mut state,
                candidate.to_pending(),
                "activate",
                "activate_rollback",
                fresh_now.utc_ms,
            );
            return if res.is_err() || published {
                Outcome::Unconfirmed
            } else {
                Outcome::Refused
            };
        }
        state.active = Some(candidate);
        Outcome::Active
    }

    /// Consume a signed inverse revocation record under `ReleaseGate.state -> selection.writer`.
    pub(crate) fn revoke(
        &self,
        selection: &InstalledLinuxSelection,
        record: &SignedRecord,
        sample: impl FnOnce(&SelectionSnapshot) -> (LiveWitnesses, ClockReading, bool),
    ) -> RevokeResult {
        let mk = |outcome, needs_inverse| RevokeResult {
            outcome,
            needs_inverse,
        };
        let refused = mk(Outcome::Refused, None);
        let _turn = self.revokes.enter(&self.state);
        let Ok(mut state) = self.state.lock() else {
            return mk(Outcome::Unconfirmed, None);
        };
        let Ok(selection_guard) = selection.lock_writer() else {
            return mk(Outcome::Unconfirmed, None);
        };
        let snap = selection_guard.snapshot();
        let (witnesses, now, incarnation_ok) = sample(&snap);
        let Ok(ReleaseRecord::Revoke {
            bindings,
            activation_digest,
            ..
        }) = record.verify(Purpose::Revoke, &witnesses.recovery_public_key, now)
        else {
            return refused;
        };
        if !incarnation_ok || !revoke_bindings_match(bindings, &witnesses) {
            return refused;
        }
        let digest = *activation_digest.as_bytes();
        let Ok(stored) = lookup_activation_row(&state.db, digest) else {
            self.fence_unresolved_custody();
            return mk(Outcome::Unconfirmed, None);
        };
        let Some(stored) = stored else {
            let _ = record_journal(&state.db, "revoke", "refused", now.utc_ms);
            return refused;
        };
        if stored.transaction_id != *bindings.transaction_id.as_bytes()
            || stored.invocation_id != *bindings.service_invocation_id.as_bytes()
        {
            let _ = record_journal(&state.db, "revoke", "refused", now.utc_ms);
            return refused;
        }
        // A nonce used for anything else refuses; an unrecordable use still fences (closing
        // only removes authority) and latches custody like any failed release write.
        match spend_revoke_nonce(&mut state.db, bindings, digest, now.utc_ms) {
            Ok(true) => {}
            Ok(false) => {
                let _ = record_journal(&state.db, "revoke", "refused", now.utc_ms);
                return refused;
            }
            Err(_) => self.fence_unresolved_custody(),
        }
        if stored.status == "revoked" {
            return match state.pending_inverse.filter(|p| p.digest == digest) {
                Some(pending) => mk(Outcome::Unconfirmed, Some(pending)),
                None => mk(Outcome::Revoked, None),
            };
        }
        if state
            .active
            .as_ref()
            .is_some_and(|a| a.activation_digest != digest)
            || state.pending_inverse.is_some_and(|p| p.digest != digest)
        {
            let _ = record_journal(&state.db, "revoke", "refused", now.utc_ms);
            return refused;
        }
        let fenced_incarnation = state
            .active
            .take()
            .filter(|a| a.activation_digest == digest)
            .map(|a| a.incarnation);
        self.withdraw_activation(Some(&selection_guard), digest, fenced_incarnation);
        let pending = PendingInverse {
            digest,
            invocation_id: stored.invocation_id,
            preimage_digest: stored.preimage_digest,
            incarnation: fenced_incarnation,
        };
        let _ = self.latch_inverse(&mut state, pending, "revoke", "revoke", now.utc_ms);
        mk(Outcome::Unconfirmed, Some(pending))
    }

    fn is_active_healthy(
        &self,
        selection: &InstalledLinuxSelection,
        state: &GateState,
        active: &ActiveRelease,
        snap: &SelectionSnapshot,
        s: &WitnessSample,
    ) -> bool {
        !self.is_fenced(selection)
            && s.local_custody_ok
            && s.scope_ok
            && state.pending_inverse.is_none()
            && self.verify_custody().is_ok()
            && !snap.stopped
            && snap.enrollment.is_some()
            && snap.incarnation == active.incarnation
            && snap.public_release == Some(active.incarnation)
            && state
                .lh02
                .as_ref()
                .zip(state.lh03.as_ref())
                .is_some_and(|(r02, r03)| {
                    active.matches_live(active.incarnation, &s.witnesses, r02, r03, s.now)
                })
    }

    /// Passive observer hook checking active health under `ReleaseGate.state -> selection.writer`.
    pub(crate) fn observe_active_health(
        &self,
        selection: &InstalledLinuxSelection,
        sample: impl FnOnce(&SelectionSnapshot) -> WitnessSample,
    ) -> Option<PendingInverse> {
        let Ok(mut state) = self.state.lock() else {
            self.fence_unresolved_custody();
            selection.fence_public_release();
            return None;
        };
        if let Some(retry) = state.witness_inverse_retry.as_mut() {
            retry.observer_attempts_left = retry.observer_attempts_left.checked_sub(1)?;
            return self.retry_witness_inverse(&mut state);
        }
        let (selection_guard, poisoned) = selection.lock_writer_for_withdrawal();
        if poisoned {
            self.fence_unresolved_custody();
            selection.fence_public_release();
        }
        let snap = selection_guard.snapshot();
        let s = sample(&snap);
        if !s.local_custody_ok {
            self.fence_unresolved_custody();
        }
        let active = state.active.as_ref()?;
        if self.is_active_healthy(selection, &state, active, &snap, &s) {
            return None;
        }
        let active = state.active.take()?;
        Some(self.fail_active_witness(&mut state, Some(&selection_guard), &active, s.now.utc_ms))
    }

    /// Live release predicate under both locks, returning a guard that owns them across commit.
    pub(crate) fn check_and_hold_live<'a>(
        &'a self,
        selection: &'a InstalledLinuxSelection,
        binding: &IntakeBinding,
        expected_digest: Option<[u8; 32]>,
        sample: impl FnOnce(&SelectionSnapshot) -> WitnessSample,
    ) -> std::result::Result<ReleaseCommitGuard<'a>, ReleaseDenial> {
        if self.closed.load(Ordering::SeqCst) || selection.is_closed() || !binding.is_strict() {
            return Err(ReleaseDenial::Closed);
        }
        // A queued revoke runs first; every predicate below is re-evaluated after the wait.
        let Ok(mut state) = self.state.lock().and_then(|s| self.revokes.yield_to(s)) else {
            return Err(ReleaseDenial::Closed);
        };
        let Ok(selection_guard) = selection.lock_writer() else {
            return Err(ReleaseDenial::Closed);
        };
        let snap = selection_guard.snapshot();
        let s = sample(&snap);
        if !s.local_custody_ok {
            self.fence_unresolved_custody();
        }
        if state.pending_inverse.is_some() {
            return Err(ReleaseDenial::Closed);
        }
        let Some(active) = state.active.as_ref() else {
            return Err(ReleaseDenial::Closed);
        };
        if expected_digest.is_some_and(|e| active.activation_digest != e) {
            return Err(ReleaseDenial::Closed);
        }
        if !self.is_active_healthy(selection, &state, active, &snap, &s) {
            let lost = state.active.take().expect("checked active");
            let (digest, inc) = (lost.activation_digest, lost.incarnation);
            let _ =
                self.fail_active_witness(&mut state, Some(&selection_guard), &lost, s.now.utc_ms);
            return Err(ReleaseDenial::WitnessLost(digest, inc));
        }
        let Some(enrollment) = snap.enrollment.clone() else {
            return Err(ReleaseDenial::Closed);
        };
        if !snap.matches(binding) || binding.incarnation() != active.incarnation {
            return Err(ReleaseDenial::Closed);
        }
        let proof = LiveReleaseProof {
            incarnation: active.incarnation,
            activation_digest: active.activation_digest,
        };
        let expires_mono_ms = state
            .lh02
            .as_ref()
            .zip(state.lh03.as_ref())
            .map_or(0, |(a, b)| {
                let receipts = a.expires_monotonic_ms.min(b.expires_monotonic_ms);
                receipts.min(active.bindings.expires_monotonic_ms)
            });
        Ok(ReleaseCommitGuard {
            _selection_guard: selection_guard,
            _gate_guard: state,
            proof,
            enrollment,
            expires_mono_ms,
        })
    }

    pub(crate) fn check_live(
        &self,
        selection: &InstalledLinuxSelection,
        binding: &IntakeBinding,
        expected_digest: Option<[u8; 32]>,
        sample: impl FnOnce(&SelectionSnapshot) -> WitnessSample,
    ) -> std::result::Result<LiveReleaseProof, ReleaseDenial> {
        self.check_and_hold_live(selection, binding, expected_digest, sample)
            .map(|guard| guard.proof)
    }
}

fn reconcile_startup_inverse(tx: &Connection) -> Result<Option<PendingInverse>> {
    let mut stmt = tx.prepare(
        "SELECT activation_digest,invocation_id,preimage_digest
         FROM release_activations WHERE status='active' ORDER BY activation_digest",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    let active_rows: Vec<([u8; 32], [u8; 16], [u8; 32])> = rows.collect::<Result<_, _>>()?;
    ensure!(
        active_rows.len() <= 1,
        "multiple active release rows on open"
    );
    let existing = load_pending_inverse(tx)?;
    match (active_rows.into_iter().next(), existing) {
        (None, None) => Ok(None),
        (None, Some(p)) => {
            if let Some(row) = lookup_activation_row(tx, p.digest)? {
                ensure!(
                    row.invocation_id == p.invocation_id
                        && row.preimage_digest == p.preimage_digest,
                    "pending inverse conflict"
                );
            }
            Ok(Some(p))
        }
        (Some((digest, invocation_id, preimage_digest)), None) => {
            tx.execute(
                "INSERT INTO release_pending_inverse(singleton,activation_digest,invocation_id,preimage_digest,reason,recorded_utc_ms)
                 VALUES(1,?1,?2,?3,'startup_recovery',0)",
                params![digest.as_slice(), invocation_id.as_slice(), preimage_digest.as_slice()],
            )?;
            record_journal(tx, "startup_recovery", "unconfirmed", 0)?;
            Ok(Some(PendingInverse {
                digest,
                invocation_id,
                preimage_digest,
                incarnation: None,
            }))
        }
        (Some((digest, inv, pre)), Some(p)) => {
            ensure!(
                p.digest == digest && p.invocation_id == inv && p.preimage_digest == pre,
                "active row conflicts with pending inverse"
            );
            Ok(Some(p))
        }
    }
}

fn has_unsettled_durable_release(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM release_pending_inverse)
            OR EXISTS(SELECT 1 FROM release_activations WHERE status='active')",
        [],
        |r| r.get(0),
    )?)
}

fn invalidate_durable_receipts(db: &mut Connection, utc_ms: u64) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("DELETE FROM release_receipts; DELETE FROM release_qualification;")?;
    record_journal(&tx, "qualify", "refused", utc_ms)?;
    tx.commit()?;
    Ok(())
}

/// Receipts from an unpublished (failed, interrupted, uncompensated) qualification are discarded.
fn discard_unpublished_receipts(tx: &Connection) -> Result<()> {
    let published: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM release_qualification WHERE state='published')",
        [],
        |r| r.get(0),
    )?;
    if !published && tx.execute("DELETE FROM release_receipts", [])? > 0 {
        record_journal(tx, "qualify", "refused", 0)?;
    }
    tx.execute_batch("DELETE FROM release_qualification WHERE state<>'published'")?;
    Ok(())
}

fn commit_activation(db: &mut Connection, c: &ActiveRelease, now: ClockReading) -> Result<bool> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let blocked: bool = has_unsettled_durable_release(&tx)?
        || tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM release_activations WHERE activation_digest=?1)",
            [c.activation_digest.as_slice()],
            |r| r.get(0),
        )?;
    // Spent in the v2 one-use table with the commitment and journaled `committed`.
    let spent = !blocked && super::inverse::commit_intent(&tx, c, i64::try_from(now.utc_ms)?)?;
    if !spent {
        drop(tx);
        record_journal(db, "activate", "refused", now.utc_ms)?;
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO release_activations(activation_digest,transaction_id,invocation_id,preimage_digest,enrollment_generation,status)
         VALUES(?1,?2,?3,?4,?5,'active')",
        params![
            c.activation_digest.as_slice(),
            c.bindings.transaction_id.as_bytes().as_slice(),
            c.bindings.service_invocation_id.as_bytes().as_slice(),
            c.preimage_digest.as_slice(),
            i64::try_from(c.enrollment_generation)?,
        ],
    )?;
    record_journal(&tx, "activate", "active", now.utc_ms)?;
    tx.commit()?;
    Ok(true)
}

fn latch_pending_inverse_tx(
    db: &mut Connection,
    pending: PendingInverse,
    verb: &str,
    reason: &str,
    now_utc_ms: u64,
) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(existing) = load_pending_inverse(&tx)? {
        ensure!(
            existing.digest == pending.digest
                && existing.invocation_id == pending.invocation_id
                && existing.preimage_digest == pending.preimage_digest,
            "cannot overwrite distinct pending inverse digest or preimage in release.sqlite3"
        );
    }
    tx.execute(
        "INSERT INTO release_pending_inverse(
            singleton, activation_digest, invocation_id, preimage_digest, reason, recorded_utc_ms
         ) VALUES(1, ?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(singleton) DO UPDATE SET
            reason=excluded.reason,
            recorded_utc_ms=excluded.recorded_utc_ms
         WHERE activation_digest=excluded.activation_digest
           AND invocation_id=excluded.invocation_id
           AND preimage_digest=excluded.preimage_digest",
        params![
            pending.digest.as_slice(),
            pending.invocation_id.as_slice(),
            pending.preimage_digest.as_slice(),
            reason,
            i64::try_from(now_utc_ms)?,
        ],
    )?;
    super::inverse::pending(&tx, pending.digest)?;
    record_journal(&tx, verb, "unconfirmed", now_utc_ms)?;
    tx.commit()?;
    Ok(())
}

fn load_pending_inverse(db: &Connection) -> Result<Option<PendingInverse>> {
    Ok(db
        .query_row(
            "SELECT activation_digest, invocation_id, preimage_digest
             FROM release_pending_inverse WHERE singleton=1",
            [],
            |row| {
                Ok(PendingInverse {
                    digest: row.get(0)?,
                    invocation_id: row.get(1)?,
                    preimage_digest: row.get(2)?,
                    incarnation: None,
                })
            },
        )
        .optional()?)
}

struct StoredActivationRow {
    transaction_id: [u8; 16],
    invocation_id: [u8; 16],
    preimage_digest: [u8; 32],
    status: String,
}

fn lookup_activation_row(
    db: &Connection,
    digest: [u8; 32],
) -> rusqlite::Result<Option<StoredActivationRow>> {
    db.query_row(
        "SELECT transaction_id, invocation_id, preimage_digest, status
         FROM release_activations WHERE activation_digest=?1",
        [digest.as_slice()],
        |row| {
            Ok(StoredActivationRow {
                transaction_id: row.get(0)?,
                invocation_id: row.get(1)?,
                preimage_digest: row.get(2)?,
                status: row.get(3)?,
            })
        },
    )
    .optional()
}

fn store_receipt(db: &Connection, r: &ReceiptRecord) -> Result<()> {
    let sql = "INSERT OR REPLACE INTO release_receipts(key,receipt_id,invocation_id,host_boot_id,\
        elf_digest,source_revision,enrollment_generation,golden_generation,asset_generation,\
        cgroup_identity,storage_mount_identity,writer_identity,endpoint_identity,seccomp_digest,\
        observed_utc_ms,expires_utc_ms,observed_monotonic_ms,expires_monotonic_ms) \
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)";
    let sec = r.seccomp_digest.as_ref().map(<[u8; 32]>::as_slice);
    db.execute(
        sql,
        params![
            r.key.as_str(),
            r.receipt_id.as_bytes().as_slice(),
            r.service_invocation_id.as_bytes().as_slice(),
            r.host_boot_id.as_bytes().as_slice(),
            r.running_elf_digest.as_bytes().as_slice(),
            r.source_revision.as_slice(),
            i64::try_from(r.enrollment_generation)?,
            r.golden_generation.as_slice(),
            r.asset_generation.as_slice(),
            r.cgroup_identity.as_slice(),
            r.storage_mount_identity.as_slice(),
            r.writer_identity.as_slice(),
            r.endpoint_identity.as_slice(),
            sec,
            i64::try_from(r.observed_utc_ms)?,
            i64::try_from(r.expires_utc_ms)?,
            i64::try_from(r.observed_monotonic_ms)?,
            i64::try_from(r.expires_monotonic_ms)?,
        ],
    )?;
    Ok(())
}

fn parse_u64(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    u64::try_from(row.get::<_, i64>(idx)?).map_err(|_| rusqlite::Error::InvalidQuery)
}

fn parse_hex<const N: usize>(
    row: &rusqlite::Row<'_>,
    idx: usize,
) -> rusqlite::Result<NonzeroHex<N>> {
    hex::encode(row.get::<_, [u8; N]>(idx)?)
        .parse()
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

fn load_receipt(db: &Connection, key: ReceiptKey) -> Result<Option<ReceiptRecord>> {
    let sql = "SELECT receipt_id,invocation_id,host_boot_id,elf_digest,source_revision,\
        enrollment_generation,golden_generation,asset_generation,cgroup_identity,\
        storage_mount_identity,writer_identity,endpoint_identity,seccomp_digest,\
        observed_utc_ms,expires_utc_ms,observed_monotonic_ms,expires_monotonic_ms \
        FROM release_receipts WHERE key=?1";
    Ok(db
        .query_row(sql, [key.as_str()], |r| {
            Ok(ReceiptRecord {
                key,
                receipt_id: parse_hex::<16>(r, 0)?,
                service_invocation_id: parse_hex::<16>(r, 1)?,
                host_boot_id: parse_hex::<16>(r, 2)?,
                running_elf_digest: parse_hex::<32>(r, 3)?,
                source_revision: r.get(4)?,
                enrollment_generation: parse_u64(r, 5)?,
                golden_generation: r.get(6)?,
                asset_generation: r.get(7)?,
                cgroup_identity: r.get(8)?,
                storage_mount_identity: r.get(9)?,
                writer_identity: r.get(10)?,
                endpoint_identity: r.get(11)?,
                seccomp_digest: r.get(12)?,
                observed_utc_ms: parse_u64(r, 13)?,
                expires_utc_ms: parse_u64(r, 14)?,
                observed_monotonic_ms: parse_u64(r, 15)?,
                expires_monotonic_ms: parse_u64(r, 16)?,
            })
        })
        .optional()?)
}

fn record_journal(db: &Connection, verb: &str, outcome: &str, utc_ms: u64) -> Result<()> {
    let ins = "INSERT INTO release_journal(verb,outcome,recorded_utc_ms) VALUES(?1,?2,?3)";
    db.execute(ins, params![verb, outcome, i64::try_from(utc_ms)?])?;
    let del = "DELETE FROM release_journal WHERE seq NOT IN (SELECT seq FROM release_journal ORDER BY seq DESC LIMIT 256)";
    db.execute(del, [])?;
    Ok(())
}
