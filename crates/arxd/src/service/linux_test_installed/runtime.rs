//! Installed Linux TEST runtime: VM store, F-1 session controller, release gate, private
//! control, passive release observer and internal TTL expiry. `delivery` owns backend delivery
//! and reply finalization, `drain` owns task joins, and `recovery` owns dual-journal reopen.
#![forbid(unsafe_code)]

#[cfg(test)]
mod clock_fence;
mod clone_grant;
mod create_authority;
mod delivery;
mod drain;
mod open;
mod recovery;

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) use clone_grant::CloneGrant;
pub(crate) use clone_grant::CloneGrants;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use clone_grant::edge::{CheckpointGuard, CloneGrantEdge};
pub(crate) use create_authority::CreateAuthority;
pub(crate) use delivery::ReplyLifecycle;

use super::{
    InstalledLinuxSelection, IntakeBinding, SelectedPeer, Selection,
    clock::PairedClock,
    grants::GrantRegistry,
    release::{
        InverseConfirmation, LiveReleaseProof, LiveWitnesses, PendingInverse, QualificationCommit,
        QualificationRun, ReceiptRecord, ReleaseCommitGuard, ReleaseDenial, ReleaseGate,
        WitnessSample,
    },
};
#[cfg(test)]
use crate::store::vm::installed_linux::{StorageScopeCustody, StorageWriterCustody};
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, DeliveryGuard, GracefulStop, Guarded, LiveBoot,
        Observation as LiveObservation, OfflineTestVm, OwnedTestVm, ReadinessChallenge,
        ReadinessWitness, ReleaseEvidence, SessionController, StorageRelease, TestVmLiveBackend,
    },
    service::{
        Shutdown,
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        owner_cli::linux_test::{
            ClockReading as ReleaseClockReading, Outcome as ControlOutcome, QUALIFY_CUTOFF,
            RECOVERY_ALLOWANCE, Readback, ReadbackRequest, Request as ControlRequest,
        },
    },
    store::vm::{
        CustodyHandles,
        installed_linux::{
            CreateSession, EnrollmentInput, InstalledScope, OutboxRecord, OutboxState,
            PreparedCloneCustody, RestartMediaProof,
        },
        linux_committed::proof::CommittedClone,
        linux_test::BootEpoch,
    },
    vm::{
        Clock, ClockReading, DiskClaim, FailureReason, HostObservation, Id,
        InstalledCreateAdmission, InstalledCreatePlan, InstalledCreateRequest, MAX_UTC_MS,
        OperationStatus, Refusal, RequestId, Resources, Status, VmController, VmStatus,
    },
};
use anyhow::{Result, ensure};
use ring::hmac;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    fs,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::time::Instant as TokioInstant;

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Failure metadata for a guarded F-2a clone preparation effect.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CloneEffectFailure {
    pub(crate) cleanup_confirmed: bool,
    pub(crate) cause: Option<FailureReason>,
}

/// Authenticated private `ARXQ` peer binding captured before ACK and enforced through delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ControlPeerBinding {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) principal: String,
    pub(crate) incarnation: u64,
}

impl IntakeBinding {
    /// Copy this connection's admitted binding for a blocking dispatcher or worker.
    pub(crate) fn clone_for_dispatch(&self) -> Self {
        let peer = self.peer.as_ref().map(|p| SelectedPeer {
            enrollment: p.enrollment.clone(),
            uid: p.uid,
            gid: p.gid,
            principal: p.principal.clone(),
        });
        Self {
            incarnation: self.incarnation,
            peer,
        }
    }
}

/// Object-safe port for F-1 `TestVmLiveBackend`. Native containment, QMP and storage effects
/// stay behind it; tests inject controlled evidence without replacing the installed dispatcher.
/// Public Start and graceful Stop must spend their `DeliveryGuard` at the final transfer;
/// the defaults refuse before any side effect.
pub(crate) trait LiveBackendPort: Send + Sync + 'static {
    fn start(&self, boot: BootIdentity, by: TokioInstant) -> BoxFuture<'_, Option<LiveBoot>>;
    fn start_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> BoxFuture<'_, Guarded<Option<LiveBoot>>> {
        drop((boot, by, fence));
        Box::pin(async { Guarded::Refused })
    }
    fn readiness<'a>(
        &'a self,
        challenge: &'a ReadinessChallenge,
        by: TokioInstant,
    ) -> BoxFuture<'a, Option<ReadinessWitness>>;
    fn graceful_stop(&self, boot: BootIdentity, by: TokioInstant) -> BoxFuture<'_, GracefulStop>;
    fn graceful_stop_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> BoxFuture<'_, Guarded<GracefulStop>> {
        drop((boot, by, fence));
        Box::pin(async { Guarded::Refused })
    }
    fn force_reap(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<ReleaseEvidence>>;
    fn recover(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<ReleaseEvidence>>;
    fn dispose(
        &self,
        offline: OfflineTestVm,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<StorageRelease>>;
}

pub(crate) struct DynLiveBackend(pub(crate) Arc<dyn LiveBackendPort>);

impl TestVmLiveBackend for DynLiveBackend {
    async fn start(&self, boot: BootIdentity, by: TokioInstant) -> Option<LiveBoot> {
        self.0.start(boot, by).await
    }
    async fn start_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> Guarded<Option<LiveBoot>> {
        self.0.start_guarded(boot, by, fence).await
    }
    async fn readiness(
        &self,
        challenge: &ReadinessChallenge,
        by: TokioInstant,
    ) -> Option<ReadinessWitness> {
        self.0.readiness(challenge, by).await
    }
    async fn graceful_stop(&self, boot: BootIdentity, by: TokioInstant) -> GracefulStop {
        self.0.graceful_stop(boot, by).await
    }
    async fn graceful_stop_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> Guarded<GracefulStop> {
        self.0.graceful_stop_guarded(boot, by, fence).await
    }
    async fn force_reap(&self, boot: BootIdentity, by: TokioInstant) -> Option<ReleaseEvidence> {
        self.0.force_reap(boot, by).await
    }
    async fn recover(&self, boot: BootIdentity, by: TokioInstant) -> Option<ReleaseEvidence> {
        self.0.recover(boot, by).await
    }
    async fn dispose(&self, offline: OfflineTestVm, by: TokioInstant) -> Option<StorageRelease> {
        self.0.dispose(offline, by).await
    }
}

/// Output of a private qualification job. Its v2 provenance (the reserved preparation and the
/// receipt pair) travels with the receipts of the same attempt, never through shared state.
pub(crate) struct QualificationResult {
    pub(crate) candidate: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    pub(crate) lh02: ReceiptRecord,
    pub(crate) lh03: ReceiptRecord,
    pub(crate) provenance: Option<super::release_store::Provenance>,
}

/// Typed port separating installed dispatch/lifecycle from F-2a native OS effects.
pub(crate) trait InstalledTestEffects: Send + Sync + 'static {
    fn now(&self) -> (ReleaseClockReading, Instant);
    fn witnesses(&self) -> LiveWitnesses;
    fn uses_writer_snapshot(&self) -> bool {
        false
    }
    fn witnesses_in(&self, _: Option<&Connection>) -> LiveWitnesses {
        self.witnesses()
    }
    fn revocation_witnesses(&self) -> LiveWitnesses {
        self.witnesses()
    }
    fn enrollment_binding(&self) -> (Id, Id, [u8; 32], u64);
    fn host_observation(&self) -> (HostObservation, Resources);
    fn clone_disk_claim(&self) -> DiskClaim;
    fn live_backend(&self) -> Arc<dyn LiveBackendPort>;
    /// The actor session's grant registry (its epoch is the one the actor's fence accepts);
    /// `None` for in-process fixtures, which get a local registry.
    fn grant_registry(&self) -> Option<Arc<GrantRegistry>> {
        None
    }
    /// The staged one-use preparation the next qualify reserves durably before any qualifier
    /// birth or probe; fixtures without a staged preparation have none.
    fn preparation(&self) -> Result<Option<super::release_store::Preparation>> {
        Ok(None)
    }
    /// The live public selection file through the held-parent reader; `None`: untracked fixture.
    fn public_preimage(&self) -> Result<Option<super::release_store::PublicPreimage>> {
        Ok(None)
    }
    fn create_session(
        self: Arc<Self>,
        _request: &InstalledCreateRequest,
        authority: CreateAuthority,
    ) -> Result<Arc<dyn CreateSession>> {
        // Typed fixtures have no native supervisor to consume the queued authority.
        let _held = authority.hold(None, Instant::now() + Duration::from_secs(5))?;
        #[cfg(test)]
        {
            let writer = self.clone();
            Ok(Arc::new(
                crate::vm::installed_linux_tests::TypedCustodyStorage::new(
                    move || writer.storage_writer_custody(),
                    move |vm| self.allocate_storage_scope(vm),
                ),
            ))
        }
        #[cfg(not(test))]
        anyhow::bail!("installed storage custody unavailable")
    }
    /// Typed fixture writer custody and per-clone scope. Dormant fixtures refuse both.
    #[cfg(test)]
    fn storage_writer_custody(&self) -> Result<StorageWriterCustody> {
        anyhow::bail!("native Linux TEST storage writer custody unavailable")
    }
    #[cfg(test)]
    fn allocate_storage_scope(&self, _: Id) -> Result<StorageScopeCustody> {
        anyhow::bail!("native Linux TEST storage scope allocation unavailable")
    }
    /// Paired kernel sampler; `None` only for in-process fixtures with their own clock.
    fn paired_clock(&self) -> Option<&PairedClock> {
        None
    }
    fn prepare_clone(
        &self,
        plan: &InstalledCreatePlan,
        authorize: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>>;
    /// Grant-held preparation (alignment ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§4.6): `grants` issues one exact Clone grant per
    /// guarded edge under the held release guard. Native custody checks the exact token
    /// before transmission and before committing the checkpoint.
    fn prepare_clone_granted(
        &self,
        plan: &InstalledCreatePlan,
        grants: Arc<CloneGrants>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>> {
        let authorize = move || grants.acquire().is_some_and(|grant| grant.is_live());
        self.prepare_clone(plan, Arc::new(authorize))
    }
    fn qualify(
        &self,
        witnesses: &LiveWitnesses,
        now: ReleaseClockReading,
    ) -> BoxFuture<'_, Result<QualificationResult>>;
    fn qualification_stage(&self) -> Option<[u8; 32]> {
        None
    }
    fn qualify_with_run(
        &self,
        witnesses: &LiveWitnesses,
        now: ReleaseClockReading,
        run: Option<QualificationRun>,
    ) -> BoxFuture<'_, Result<QualificationResult>> {
        if run.is_none() {
            self.qualify(witnesses, now)
        } else {
            Box::pin(async { Err(anyhow::anyhow!("qualification custody unavailable")) })
        }
    }
    fn restore_preimage(&self) -> Result<()>;
    /// Reopen the clone's writable disk and VARS through the verified clone paths held by F-2a
    /// storage custody, for `RestartMediaProof::hold` before the next epoch commits.
    /// Required (no default success): dormant native implementations fail closed.
    fn open_restart_media(&self, committed: &CommittedClone) -> Result<(fs::File, fs::File)>;
    /// Verify that a qualification candidate's `(test_root, golden_path)` match this enrollment.
    /// Defaults fail-closed (`false`).
    fn matches_candidate_paths(&self, _test_root: &str, _golden_path: &str) -> bool {
        false
    }
    /// Peer matcher for staged control candidate before active enrollment replaces the slot.
    fn matches_staged_control_peer(&self, uid: u32, gid: u32, principal: &str) -> bool {
        let w = self.witnesses();
        w.uid == uid && w.gid == gid && w.principal == principal
    }
    fn expiry_poll_interval(&self) -> Duration {
        Duration::from_secs(1)
    }
    /// Optional deterministic seed hook called only in tests after VM store opens.
    #[cfg(test)]
    fn on_store_open(&self, _controller: &VmController<InstalledClock>, _scope: &InstalledScope) {}
    /// Binds the sealed golden from the opened private VM ledger (native effects read it back
    /// against the staged pins, or publish it through the controller). Fixtures bind nothing.
    fn bind_store(&self, _: &VmController<InstalledClock>, _: &InstalledScope) -> Result<()> {
        Ok(())
    }
    /// Whether the runtime can qualify or recover live work. Fixture backends are ready on open.
    fn custody_ready(&self) -> bool {
        true
    }

    /// P2: binds the actor route after the existing VM store and storage writer are bound.
    /// `stop` is the opening's original cancellation state, shared with the route's grant
    /// responder so a stop reaches it with no relay.
    fn bind_route(
        &self,
        _: &VmController<InstalledClock>,
        _: &InstalledScope,
        _: &Arc<AtomicBool>,
    ) -> Result<()> {
        Ok(())
    }

    /// Release listener custody after admission and workload drainage.
    fn retire_route(&self) -> Result<()> {
        Ok(())
    }

    /// Deterministic test barrier inside real runtime, worker and handler paths.
    #[cfg(test)]
    fn barrier(&self, _point: &'static str) {}
}

#[derive(Clone)]
pub(crate) struct InstalledClock(pub(crate) Arc<dyn InstalledTestEffects>);

impl Clock for InstalledClock {
    fn now(&self) -> ClockReading {
        vm_now(&*self.0)
    }
}

/// The paired sample, or its last good value once a failure latched (never a sentinel). Only
/// in-process fixtures lack a paired clock; their out-of-range reading stays outside
/// `0..=MAX_UTC_MS`, which the controller's `utc` and the TTL sweep refuse.
fn vm_now(effects: &dyn InstalledTestEffects) -> ClockReading {
    if let Some(clock) = effects.paired_clock() {
        return clock.sample().unwrap_or_else(|_| clock.last_good()).vm();
    }
    let (reading, monotonic) = effects.now();
    let utc_ms = i64::try_from(reading.utc_ms).unwrap_or(i64::MAX);
    ClockReading { utc_ms, monotonic }
}

/// Current `CLOCK_MONOTONIC` ms from the paired sample, or the fixture clock; `None` when the
/// paired clock fails (no grant is issued or admitted without a live sample).
fn mono_ms(effects: &dyn InstalledTestEffects) -> Option<u64> {
    match effects.paired_clock() {
        Some(clock) => clock.sample().ok().map(|s| s.release().monotonic_ms),
        None => Some(effects.now().0.monotonic_ms),
    }
}

/// Work key of one durable inverse obligation. A delayed callback carries it so the
/// serialized inverse can prove the obligation is still pending before any effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InverseKey {
    pub(crate) digest: [u8; 32],
    pub(crate) invocation: [u8; 16],
    pub(crate) incarnation: Option<u64>,
}

impl InverseKey {
    fn of(pending: PendingInverse) -> Self {
        Self {
            digest: pending.digest,
            invocation: pending.invocation_id,
            incarnation: pending.incarnation,
        }
    }

    fn matches(self, pending: PendingInverse) -> bool {
        pending.digest == self.digest
            && pending.invocation_id == self.invocation
            && (pending.incarnation.is_none()
                || self.incarnation.is_none()
                || pending.incarnation == self.incarnation)
    }
}

/// Complete installed Linux TEST runtime coordinating VM ledger, F-1 live journal,
/// release gate, private ARXQ control, dedicated internal TTL expiry, passive release
/// observer, and deadline-aware drain.
pub(crate) struct InstalledTestRuntime {
    pub(crate) selection: Arc<InstalledLinuxSelection>,
    pub(crate) scope: InstalledScope,
    pub(crate) controller: Arc<VmController<InstalledClock>>,
    pub(crate) sessions: Arc<SessionController<DynLiveBackend>>,
    /// Holds the service-side effect grant registry (`grants`), closed with the release.
    pub(crate) release: Arc<ReleaseGate>,
    pub(crate) effects: Arc<dyn InstalledTestEffects>,
    pub(crate) host_id: Id,
    pub(crate) cursor_key: hmac::Key,
    root: PathBuf,
    vm_dir: PathBuf,
    live_custody: CustodyHandles,
    shutdown: Shutdown,
    stopped: AtomicBool,
    background_started: AtomicBool,
    jobs: drain::Jobs,
    inverse_lock: tokio::sync::Mutex<()>,
    /// One qualify at a time: held from the durable preparation reservation through the commit.
    qualify_serial: Arc<tokio::sync::Mutex<()>>,
    preimage_enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    resume: Mutex<Vec<delivery::RunKey>>,
    startup_reaps: Mutex<Vec<OwnedTestVm>>,
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        fs::create_dir(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    crate::config::checked_path(path)?;
    crate::security::private(path)?;
    ensure!(path.is_dir(), "private Linux TEST directory required");
    Ok(())
}

fn enrollment_input(
    witnesses: &LiveWitnesses,
    (template_id, golden_generation, binding_digest, cred): (Id, Id, [u8; 32], u64),
) -> EnrollmentInput<'_> {
    EnrollmentInput {
        principal: &witnesses.principal,
        uid: witnesses.uid,
        gid: witnesses.gid,
        credential_incarnation: cred,
        template_id,
        golden_generation,
        binding_digest,
    }
}

impl InstalledTestRuntime {
    /// Start the dedicated internal TTL expiry scheduler, the passive witness/expiry observer
    /// and projection of already dispatched runs. Must run ONLY AFTER the caller has
    /// registered `Arc<Self>` so cancelled startup can never leak an orphan background task.
    pub(crate) fn start_background(self: &Arc<Self>) {
        if self.stopped.load(Ordering::SeqCst)
            || !self.effects.custody_ready()
            || self.background_started.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let reap = self
            .startup_reaps
            .lock()
            .map(|mut reap| std::mem::take(&mut *reap))
            .unwrap_or_default();
        for vm in reap {
            let _ = self.sessions.reap(vm, self.now_ms());
        }
        self.resume_dispatched_runs();
        if let Some(pending) = self.release.pending_inverse() {
            self.schedule_inverse(InverseKey::of(pending));
        }
        let runtime = self.clone();
        let stop = self.shutdown.clone();
        let interval = self.effects.expiry_poll_interval();
        let _ = self.spawn_tracked(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    _ = ticker.tick() => {
                        runtime.reap_finished_jobs();
                        if let Some(now) = mono_ms(&*runtime.effects) {
                            runtime.release.grants.expire(now);
                        }
                        runtime.poll_release_health().await;
                        let _ = runtime.reap_expired_once().await;
                    }
                }
            }
        });
    }

    fn now_ms(&self) -> i64 {
        vm_now(&*self.effects).utc_ms
    }

    fn scope_matches_witnesses(&self, witnesses: &LiveWitnesses) -> bool {
        witnesses.uid == self.scope.uid
            && witnesses.gid == self.scope.gid
            && witnesses.principal == self.scope.principal
            && witnesses.golden_generation == self.scope.golden_generation
    }

    fn enrollment_in_scope(&self, e: &ValidatedLinuxTestVmEnrollment) -> bool {
        e.uid() == self.scope.uid
            && e.primary_gid() == self.scope.gid
            && e.principal() == self.scope.principal
    }

    /// Re-verify held-handle identity custody for `release.sqlite3`, `live.sqlite3` and
    /// `vm/activity.sqlite3` without taking any database mutex.
    pub(crate) fn verify_local_custody(&self) -> bool {
        self.release.verify_custody().is_ok()
            && self.live_custody.verify(&self.root, "live").is_ok()
            && self
                .controller
                .installed_verify_store_custody(&self.vm_dir)
                .is_ok()
    }

    fn live_witnesses_with_custody(
        &self,
        db: Option<&Connection>,
    ) -> (LiveWitnesses, ReleaseClockReading, bool) {
        let mut witnesses = self.effects.witnesses_in(db);
        let (now, _) = self.effects.now();
        let local_ok = self.verify_local_custody();
        if !local_ok {
            witnesses.custody_intact = false;
        }
        (witnesses, now, local_ok)
    }

    /// Witnesses, clocks, scope and custody, sampled INSIDE `ReleaseGate.state` and the
    /// selection writer against the snapshot taken under them.
    fn sample_live(&self, snap: &Selection, db: Option<&Connection>) -> WitnessSample {
        let (witnesses, now, local_custody_ok) = self.live_witnesses_with_custody(db);
        let scope_ok = self.scope_matches_witnesses(&witnesses)
            && snap
                .enrollment
                .as_deref()
                .is_some_and(|e| self.enrollment_in_scope(e));
        WitnessSample {
            witnesses,
            now,
            scope_ok,
            local_custody_ok,
        }
    }

    // Take the VM connection before the release locks. A guarded commit already
    // holds it and supplies that same connection, including its uncommitted rows.
    fn with_witness_connection<T>(
        &self,
        db: Option<&Connection>,
        run: impl FnOnce(Option<&Connection>) -> T,
    ) -> Result<T> {
        match db {
            Some(db) => Ok(run(Some(db))),
            None if self.effects.uses_writer_snapshot() => self
                .controller
                .compose_store()
                .read_only(|db| Ok(run(Some(db)))),
            None => Ok(run(None)),
        }
    }

    /// Unresolved custody fences every public submission; a latched active release becomes a
    /// keyed inverse obligation. Successor activation is refused while custody is unresolved.
    fn latch_unresolved_and_fence(self: &Arc<Self>) {
        if let Some(pending) = self.latch_unresolved() {
            self.schedule_inverse(InverseKey::of(pending));
        }
    }

    /// Latches and fences without spawning; returns the inverse obligation it latched.
    fn latch_unresolved(&self) -> Option<PendingInverse> {
        let (now, _) = self.effects.now();
        let pending = self
            .release
            .latch_unresolved_custody(&self.selection, now.utc_ms);
        self.sessions.fence_public();
        pending
    }

    /// Evaluate the full live release predicate for a public MCP request.
    pub(crate) fn check_live_release(
        self: &Arc<Self>,
        binding: &IntakeBinding,
    ) -> std::result::Result<LiveReleaseProof, ReleaseDenial> {
        self.check_live_release_for(binding, None)
    }

    /// Evaluate the live release predicate bound to an optional admitted `activation_digest`.
    pub(crate) fn check_live_release_for(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        expected_digest: Option<[u8; 32]>,
    ) -> std::result::Result<LiveReleaseProof, ReleaseDenial> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(ReleaseDenial::Closed);
        }
        let result = self
            .with_witness_connection(None, |db| {
                self.release
                    .check_live(&self.selection, binding, expected_digest, |snap| {
                        self.sample_live(snap, db)
                    })
            })
            .map_err(|_| ReleaseDenial::Closed)?;
        if let Err(ReleaseDenial::WitnessLost(digest, incarnation)) = result {
            self.on_witness_lost(digest, incarnation);
        }
        result
    }

    /// Hold the live release predicate for `expected_digest` as a `ReleaseCommitGuard` (gate +
    /// selection writer) so the caller's `tx.commit()` executes while both stay locked.
    /// Refuses once the request was cancelled before its reply was built.
    pub(crate) fn hold_live_release_for(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        expected_digest: [u8; 32],
        reply: &ReplyLifecycle,
        db: Option<&Connection>,
    ) -> std::result::Result<ReleaseCommitGuard<'_>, Refusal> {
        if reply.cancelled_before_reply() {
            return Err(Refusal::Shutdown);
        }
        let guard = self.hold_release(binding, expected_digest, db)?;
        if reply.cancelled_before_reply() {
            return Err(Refusal::Shutdown);
        }
        Ok(guard)
    }

    /// The release half of `hold_live_release_for`, for callers that check the reply decision
    /// themselves (lock order: `ReleaseGate.state`, then selection writer).
    fn hold_release(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        expected_digest: [u8; 32],
        db: Option<&Connection>,
    ) -> std::result::Result<ReleaseCommitGuard<'_>, Refusal> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Refusal::Shutdown);
        }
        let held = self
            .with_witness_connection(db, |db| {
                self.release.check_and_hold_live(
                    &self.selection,
                    binding,
                    Some(expected_digest),
                    |snap| self.sample_live(snap, db),
                )
            })
            .map_err(|_| Refusal::StateUnavailable)?;
        match held {
            Ok(guard) if self.stopped.load(Ordering::SeqCst) => {
                drop(guard);
                Err(Refusal::Shutdown)
            }
            // The exact enrollment kept live by the held guard must be this runtime's scope.
            Ok(guard) if !self.enrollment_in_scope(guard.enrollment()) => {
                drop(guard);
                Err(Refusal::QualificationMissing)
            }
            Ok(guard) => Ok(guard),
            Err(ReleaseDenial::WitnessLost(digest, incarnation)) => {
                self.on_witness_lost(digest, incarnation);
                Err(Refusal::QualificationMissing)
            }
            Err(ReleaseDenial::Closed) => Err(Refusal::QualificationMissing),
        }
    }

    /// Passive service-owned observer step: detects expiry, witness/policy loss, or local
    /// held-handle custody loss with zero public traffic, and runs or retries any durable inverse.
    pub(crate) async fn poll_release_health(self: &Arc<Self>) {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        let runtime = self.clone();
        let pending = tokio::task::spawn_blocking(move || {
            if runtime.stopped.load(Ordering::SeqCst) {
                return None;
            }
            let _ = runtime.with_witness_connection(None, |db| {
                runtime
                    .release
                    .observe_active_health(&runtime.selection, |snap| runtime.sample_live(snap, db))
            });
            runtime.release.runnable_inverse()
        })
        .await
        .expect("release observer worker failed");
        if let Some(pending) = pending {
            let _ = self.run_internal_inverse(InverseKey::of(pending)).await;
        }
    }

    /// Delayed custody-loss callback. The gate already invalidated the exact activation under
    /// both locks; this path performs no session or selection write and only schedules the
    /// keyed inverse, which proves the obligation is still pending before any effect.
    fn on_witness_lost(self: &Arc<Self>, digest: [u8; 32], incarnation: u64) {
        #[cfg(test)]
        self.effects.barrier("witness_lost");
        let pending = self
            .release
            .pending_inverse()
            .filter(|p| p.digest == digest);
        if let Some(pending) = pending {
            self.schedule_inverse(InverseKey {
                incarnation: Some(incarnation),
                ..InverseKey::of(pending)
            });
        }
    }

    fn schedule_inverse(self: &Arc<Self>, key: InverseKey) {
        let runtime = self.clone();
        let _ = self.spawn_tracked(async move {
            let _ = runtime.run_internal_inverse(key).await;
        });
    }

    /// Execute the internal inverse for `key`, serialized against `Activate`/`Revoke`/`Qualify`
    /// under `self.inverse_lock`.
    pub(crate) async fn run_internal_inverse(&self, key: InverseKey) -> bool {
        let _lifecycle = self.inverse_lock.lock().await;
        self.run_internal_inverse_locked(key).await
    }

    /// Under lifecycle serialization: an already completed or superseded obligation is a no-op.
    /// Only the still-pending journal obligation for `key`, with no successor activation and a
    /// session gate that is still `key`'s or fenced, may fence, drain, restore and complete.
    async fn run_internal_inverse_locked(&self, key: InverseKey) -> bool {
        let still_pending = self
            .release
            .runnable_inverse()
            .is_some_and(|p| key.matches(p));
        if !still_pending
            || self.selection.writer.is_poisoned()
            || self.release.has_other_active(key.digest)
            || !self.sessions.public_gate_allows_inverse(key.digest)
        {
            return false;
        }
        #[cfg(test)]
        self.effects.barrier("inverse_locked");
        let by = TokioInstant::now() + RECOVERY_ALLOWANCE;
        let drained = self
            .sessions
            .quiesce_public_within(key.digest, by)
            .await
            .is_ok();
        let restored = drained && self.effects.restore_preimage().is_ok();
        let (fresh_w, fresh_now, _) = self.live_witnesses_with_custody(None);
        let confirmation = InverseConfirmation {
            digest: key.digest,
            observed_preimage_digest: fresh_w.public_preimage_digest,
            observed_public: self.effects.public_preimage().ok().flatten(),
            drain_confirmed: drained,
            restoration_confirmed: restored && !self.stopped.load(Ordering::SeqCst),
            now_utc_ms: fresh_now.utc_ms,
        };
        self.release
            .confirm_inverse_complete(
                &self.selection,
                self.preimage_enrollment.clone(),
                &confirmation,
            )
            .unwrap_or(false)
    }

    /// Authenticate an `ARXQ` peer before ACK and capture its exact `(uid, gid, principal, incarnation)`.
    pub(crate) fn authenticate_control_peer(
        &self,
        uid: u32,
        gid: u32,
        principal: &str,
    ) -> Option<ControlPeerBinding> {
        if self.stopped.load(Ordering::SeqCst) {
            return None;
        }
        if uid != self.scope.uid || gid != self.scope.gid || principal != self.scope.principal {
            return None;
        }
        let snap = self.selection.snapshot();
        let ok = if let Some(enrollment) = snap.enrollment {
            enrollment.matches_peer(uid, gid, principal)
        } else {
            self.effects
                .matches_staged_control_peer(uid, gid, principal)
        };
        ok.then(|| ControlPeerBinding {
            uid,
            gid,
            principal: principal.to_owned(),
            incarnation: snap.incarnation,
        })
    }

    /// Recovery-owner readback of the current transaction for the authenticated peer.
    pub(crate) fn readback(
        &self,
        peer: &ControlPeerBinding,
        request: &ReadbackRequest,
    ) -> Option<Readback> {
        if self.stopped.load(Ordering::SeqCst)
            || (peer.uid, peer.gid) != (self.scope.uid, self.scope.gid)
            || peer.principal != self.scope.principal
        {
            return None;
        }
        let (witnesses, now, _) = self.live_witnesses_with_custody(None);
        self.release.readback(request, &witnesses, now).ok()
    }

    /// Execute one private `ARXQ` control verb (`Qualify`, `Activate`, `Revoke`) bound to the
    /// exact authenticated `ControlPeerBinding` captured before ACK.
    pub(crate) async fn execute_control(
        self: &Arc<Self>,
        peer: &ControlPeerBinding,
        request: ControlRequest,
    ) -> ControlOutcome {
        if self.stopped.load(Ordering::SeqCst)
            || peer.uid != self.scope.uid
            || peer.gid != self.scope.gid
            || peer.principal != self.scope.principal
        {
            return ControlOutcome::Refused;
        }
        match request {
            ControlRequest::Qualify => self.run_qualify(peer).await,
            // Answered by `readback`; it never reaches the verb executor.
            ControlRequest::Readback { .. } => ControlOutcome::Refused,
            ControlRequest::Activate { record } => {
                // Serialize activation against any running or pending inverse, Revoke or Qualify.
                let _lifecycle = self.inverse_lock.lock().await;
                let snap = self.selection.snapshot();
                let enrollment_ok = snap.enrollment.as_deref().is_some_and(|e| {
                    e.matches_peer(peer.uid, peer.gid, &peer.principal)
                        && self.enrollment_in_scope(e)
                });
                if !enrollment_ok || snap.incarnation != peer.incarnation {
                    return ControlOutcome::Refused;
                }
                let digest: [u8; 32] = Sha256::digest(record.payload()).into();
                let sessions = self.sessions.clone();
                let Ok(public) = self.effects.public_preimage() else {
                    return ControlOutcome::Refused;
                };
                self.with_witness_connection(None, |db| {
                    if let Some(db) = db {
                        match crate::store::vm::linux_test::qualification::has_outstanding(db) {
                            Ok(false) => {}
                            Ok(true) => return ControlOutcome::Refused,
                            Err(_) => return ControlOutcome::Unconfirmed,
                        }
                    }
                    self.release.activate(
                        &self.selection,
                        (&record, public),
                        snap.incarnation,
                        |_| self.live_witnesses_with_custody(db),
                        |_| {
                            ensure!(
                                sessions.reopen_public_epoch(digest),
                                "session controller closed during activation"
                            );
                            Ok(())
                        },
                    )
                })
                .unwrap_or(ControlOutcome::Unconfirmed)
            }
            ControlRequest::Revoke { record } => {
                let _lifecycle = self.inverse_lock.lock().await;
                let res = self.release.revoke(&self.selection, &record, |snap| {
                    let witnesses = self.effects.revocation_witnesses();
                    let (now, _) = self.effects.now();
                    (witnesses, now, snap.incarnation == peer.incarnation)
                });
                match res.needs_inverse {
                    Some(pending) => {
                        if self
                            .run_internal_inverse_locked(InverseKey::of(pending))
                            .await
                        {
                            ControlOutcome::Revoked
                        } else {
                            ControlOutcome::Unconfirmed
                        }
                    }
                    None => res.outcome,
                }
            }
        }
    }

    fn candidate_in_scope(
        &self,
        peer: &ControlPeerBinding,
        candidate: &ValidatedLinuxTestVmEnrollment,
    ) -> bool {
        let (test_root, golden_path) = candidate.paths();
        candidate.matches_peer(peer.uid, peer.gid, &peer.principal)
            && self.enrollment_in_scope(candidate)
            && self.effects.matches_candidate_paths(test_root, golden_path)
    }

    async fn run_qualify(self: &Arc<Self>, peer: &ControlPeerBinding) -> ControlOutcome {
        if !self.effects.custody_ready()
            || self.selection.snapshot().incarnation != peer.incarnation
        {
            return ControlOutcome::Refused;
        }
        // A concurrent qualify refuses; the permit spans reservation, both producers and commit.
        let Ok(serial) = Arc::clone(&self.qualify_serial).try_lock_owned() else {
            return ControlOutcome::Refused;
        };
        let (witnesses, now, _) = self.live_witnesses_with_custody(None);
        // The one-use preparation is spent durably before any qualifier birth or probe, so a
        // crash, timeout or lost reply afterwards can never qualify through it again.
        let run = match self.effects.preparation() {
            Ok(Some(p)) => {
                let Some(stage) = self.effects.qualification_stage() else {
                    return ControlOutcome::Refused;
                };
                if p.transaction_id != *witnesses.transaction_id.as_bytes()
                    || p.deployment_id != *witnesses.deployment_id.as_bytes()
                    || p.candidate_digest != *witnesses.candidate_digest.as_bytes()
                    || p.invocation_id != *witnesses.service_invocation_id.as_bytes()
                    || p.boot_id != *witnesses.host_boot_id.as_bytes()
                {
                    return ControlOutcome::Refused;
                }
                let Ok(run) = self.release.reserve_preparation(
                    &self.selection,
                    p,
                    stage,
                    peer.incarnation,
                    now,
                ) else {
                    return ControlOutcome::Refused;
                };
                Some(run)
            }
            Ok(None) => None,
            _ => return ControlOutcome::Refused,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let runtime = self.clone();
        let peer = peer.clone();
        let spawned = self.spawn_tracked(async move {
            let _serial = serial;
            let _lifetime = run.as_ref().map(QualificationRun::lifetime);
            if run.as_ref().is_some_and(|run| run.hold(now).is_err()) {
                let _ = tx.send(ControlOutcome::Refused);
                return;
            }
            let outcome = tokio::time::timeout(
                QUALIFY_CUTOFF,
                runtime.effects.qualify_with_run(&witnesses, now, run),
            )
            .await;
            let result = match outcome {
                Ok(Ok(qual)) => {
                    let _lifecycle = runtime.inverse_lock.lock().await;
                    // A reopened or retried durable inverse settles first; while it stays
                    // pending, the gate refuses the qualification below.
                    if let Some(pending) = runtime.release.pending_inverse() {
                        runtime
                            .run_internal_inverse_locked(InverseKey::of(pending))
                            .await;
                    }
                    runtime.commit_qualification(&peer, qual)
                }
                Ok(Err(_)) => ControlOutcome::Refused,
                Err(_) => ControlOutcome::Unconfirmed,
            };
            let _ = tx.send(result);
        });
        if !spawned {
            return ControlOutcome::Refused;
        }
        rx.await.unwrap_or(ControlOutcome::Unconfirmed)
    }

    /// Final receipt transaction and conditional selection replacement in ONE critical section
    /// of the release gate and selection writer (Part 1 `commit_qualification`).
    fn commit_qualification(
        &self,
        peer: &ControlPeerBinding,
        qual: QualificationResult,
    ) -> ControlOutcome {
        if qual
            .candidate
            .as_deref()
            .is_some_and(|c| !self.candidate_in_scope(peer, c))
        {
            return ControlOutcome::Refused;
        }
        let candidate = qual.candidate.clone();
        let commit = QualificationCommit {
            expected_incarnation: peer.incarnation,
            candidate: qual.candidate,
            lh02: qual.lh02,
            lh03: qual.lh03,
            provenance: qual.provenance,
        };
        match self.with_witness_connection(None, |db| {
            let sample = |snap: &Selection| {
                let mut s = self.sample_live(snap, db);
                let target = candidate.as_deref().or(snap.enrollment.as_deref());
                s.scope_ok = self.scope_matches_witnesses(&s.witnesses)
                    && target.is_some_and(|e| {
                        e.matches_peer(peer.uid, peer.gid, &peer.principal)
                            && self.enrollment_in_scope(e)
                    });
                s
            };
            self.release
                .commit_qualification(&self.selection, commit, sample, |_| Ok(()))
        }) {
            Ok(Ok(_)) => ControlOutcome::Qualified,
            _ => ControlOutcome::Refused,
        }
    }

    /// Run one internal TTL expiry sweep pass (callable directly by tests too).
    /// Private reaping stays possible even while the public release gate is closed/revoked.
    pub(crate) async fn reap_expired_once(&self) -> Result<()> {
        let clock_failed = self.effects.paired_clock().is_some_and(PairedClock::failed);
        let now_ms = self.now_ms();
        if self.stopped.load(Ordering::SeqCst)
            || clock_failed
            || !(0..=MAX_UTC_MS).contains(&now_ms)
        {
            return Ok(());
        }
        let due = self
            .controller
            .installed_begin_expiry(&self.scope, now_ms)?;
        for (owned, claim) in due {
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            let _ = self.sessions.reap(owned, now_ms);
            match self.sessions.observe_optional(owned) {
                Ok(Some(LiveObservation::Cleaned(receipt)))
                    if receipt.released.vm() == owned && receipt.storage.vm() == owned =>
                {
                    let released = receipt.released.release().map(|r| r.boot().boot_id);
                    self.controller.installed_complete_expiry(
                        &self.scope,
                        claim,
                        released,
                        now_ms,
                    )?;
                }
                Ok(None) => {
                    // Confirmed absent in F-1: dispose only affirmatively never-delivered VMs
                    // and verify exact `StorageRelease.vm == owned` before tombstoning.
                    if self
                        .controller
                        .installed_vm_is_unstarted_for_expiry(owned.vm_id)?
                    {
                        let offline = OfflineTestVm::unstarted(owned);
                        let by = TokioInstant::now() + Duration::from_secs(4);
                        if let Some(storage) =
                            self.effects.live_backend().dispose(offline, by).await
                            && storage.vm() == owned
                        {
                            self.controller.installed_complete_expiry(
                                &self.scope,
                                claim,
                                None,
                                now_ms,
                            )?;
                        }
                    }
                }
                Ok(Some(_)) | Err(_) => {
                    // Still cleaning, quarantined, mismatched, or unreadable: preserve charge.
                }
            }
        }
        Ok(())
    }

    /// Observe live readiness witness from F-1 for `vm_get` / `vm_list` projection.
    pub(crate) fn live_ready(&self, vm_id: Id) -> bool {
        let Ok(Some(owned)) = self.controller.installed_owned_vm(&self.scope, vm_id) else {
            return false;
        };
        matches!(
            self.sessions.observe_optional(owned),
            Ok(Some(LiveObservation::Running(_, Some(_))))
        )
    }

    /// Seal new checkpoints immediately and leave the public selection visible until
    /// an already-admitted final guard has finished. The wait takes only the registry leaf.
    pub(crate) fn stop_accepting(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.release.grants.request_close();
        self.jobs.seal();
        self.release.close_immediately();
        self.sessions.close_admission();
        self.controller.fence_admission();
        self.release.grants.wait_for_checkpoints();
        self.selection.close();
        self.shutdown.cancel();
    }

    /// Exact current outbox row for `operation` in this scope, if still unsettled.
    fn outbox_row(&self, operation: Id) -> Result<Option<OutboxRecord>> {
        Ok(self
            .controller
            .installed_pending_outbox(&self.scope)?
            .into_iter()
            .find(|row| row.operation_id == operation))
    }

    /// Reopen restart media through the effects port's verified clone paths and hold both
    /// handles in the opaque proof until the next epoch commits.
    fn checkpoint_restart(
        &self,
        committed: &CommittedClone,
        prior: BootEpoch,
    ) -> Result<RestartMediaProof> {
        let (disk, vars) = self.effects.open_restart_media(committed)?;
        RestartMediaProof::hold(committed, prior, disk, vars)
    }

    /// Admit and asynchronously drive `vm_create` bound to `admitted_digest`, holding
    /// `ReleaseCommitGuard` across the VM DB commit and clone publication.
    pub(crate) fn admit_create(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        admitted_digest: [u8; 32],
        (template_id, request_id, ttl_seconds): (Id, RequestId, u64),
        reply: &Arc<ReplyLifecycle>,
    ) -> Result<std::result::Result<(Id, Option<i64>), Refusal>> {
        let ctl = &self.controller;
        let Some(golden) = ctl.installed_sealed_golden(&self.scope)? else {
            return Ok(Err(Refusal::NotFound));
        };
        let (host, resources) = self.effects.host_observation();
        let req = InstalledCreateRequest {
            vm_id: [0; 16], // Assigned inside the fresh admission transaction.
            request_id,
            template_id,
            ttl_seconds,
            disk: self.effects.clone_disk_claim(),
            host,
            resources,
            golden,
        };
        let gate =
            |db: &Connection| self.hold_live_release_for(binding, admitted_digest, reply, Some(db));
        match ctl.installed_create_preflight(&self.scope, &req, gate)? {
            Ok(Some(receipt)) => return Ok(Ok(receipt)),
            Err(reason) => return Ok(Err(reason)),
            Ok(None) => {}
        }
        let authority = CreateAuthority::Live {
            runtime: self.clone(),
            binding: binding.clone_for_dispatch(),
            digest: admitted_digest,
            reply: reply.clone(),
        };
        let storage = self.effects.clone().create_session(&req, authority)?;
        let admission = ctl.installed_admit_create(&self.scope, &req, &*storage, gate)?;
        let plan = match admission {
            Err(reason) => return Ok(Err(reason)),
            Ok(InstalledCreateAdmission::Existing(op, lease_end)) => {
                return Ok(Ok((op.id, lease_end)));
            }
            Ok(InstalledCreateAdmission::Fresh(plan)) => plan,
        };
        let receipt = (plan.operation.id, Some(plan.expires_ms));
        if !self.spawn_clone_worker(
            binding,
            admitted_digest,
            plan.clone(),
            reply.clone(),
            storage.clone(),
        ) {
            let _ = self.controller.installed_fail_create(
                &plan,
                None,
                !storage.checkpointed(),
                Some(FailureReason::CleanupUnconfirmed),
            );
            return Ok(Err(Refusal::Shutdown));
        }
        Ok(Ok(receipt))
    }

    /// The same at-effect predicate as Start/Stop guards clone allocation and publication.
    fn spawn_clone_worker(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        admitted_digest: [u8; 32],
        plan: InstalledCreatePlan,
        reply: Arc<ReplyLifecycle>,
        storage: Arc<dyn CreateSession>,
    ) -> bool {
        let runtime = self.clone();
        let binding = binding.clone_for_dispatch();
        self.spawn_tracked(async move {
            let grants = Arc::new(CloneGrants {
                runtime: runtime.clone(),
                binding: binding.clone_for_dispatch(),
                digest: admitted_digest,
                reply: reply.clone(),
                subject: (plan.owned_vm.vm_id, plan.operation.id),
            });
            let outcome = runtime.effects.prepare_clone_granted(&plan, grants).await;
            let failed = match outcome {
                Ok(custody) => {
                    let published = runtime.controller.installed_publish_create_guarded(
                        &runtime.scope,
                        &plan,
                        &custody,
                        &*storage,
                        |db| {
                            runtime.hold_live_release_for(
                                &binding,
                                admitted_digest,
                                &reply,
                                Some(db),
                            )
                        },
                    );
                    match published {
                        Ok(Ok((Status::Succeeded, committed))) => {
                            storage.published();
                            #[cfg(test)]
                            runtime.effects.barrier("after_create_publish");
                            runtime.enroll_published(&plan, &committed);
                            false
                        }
                        // Preparation already returned artifacts on disk; never discard custody
                        // evidence or clear the hold without a disposal receipt.
                        Ok(Ok(_) | Err(_)) | Err(_) => runtime
                            .controller
                            .installed_fail_create(
                                &plan,
                                (!storage.checkpointed()).then_some(&custody),
                                false,
                                Some(FailureReason::CleanupUnconfirmed),
                            )
                            .map(|status| {
                                if status == Status::Succeeded {
                                    storage.published();
                                }
                            })
                            .is_err(),
                    }
                }
                Err(CloneEffectFailure {
                    cleanup_confirmed,
                    cause,
                }) => runtime
                    .controller
                    .installed_fail_create(
                        &plan,
                        None,
                        cleanup_confirmed && !storage.checkpointed(),
                        cause,
                    )
                    .is_err(),
            };
            if failed {
                runtime.latch_unresolved_and_fence();
            }
        })
    }

    fn enroll_published(&self, plan: &InstalledCreatePlan, committed: &CommittedClone) {
        let owned = OwnedTestVm {
            owner: plan.owned_vm.owner,
            vm_id: committed.vm,
            generation: committed.slots.disk.generation,
            claim: committed.scope,
        };
        if !self.enroll_owned(owned, plan.expires_ms) {
            return;
        }
        #[cfg(test)]
        self.effects.barrier("after_create_enroll_before_settle");
        if let Ok(Some(row)) = self.outbox_row(plan.operation.id) {
            let _ = self
                .controller
                .installed_mark_outbox(&self.scope, &row, OutboxState::Settled);
        }
    }

    /// Durably record the enrollment attempt in the VM DB, then enroll the published clone in
    /// the held F-1 journal. Both steps are idempotent (monotonic state, exact-replay insert),
    /// so the create worker and an early Start/Stop may race on the same published clone.
    fn enroll_owned(&self, owned: OwnedTestVm, expires_ms: i64) -> bool {
        self.controller
            .installed_mark_enrolling(owned.vm_id)
            .is_ok()
            && self.sessions.enroll(owned, expires_ms).is_ok()
    }

    /// Scoped VM status with live F-1 readiness projection.
    pub(crate) fn get_vm(&self, vm_id: Id) -> Result<std::result::Result<VmStatus, Refusal>> {
        let mut status = self.controller.installed_get(&self.scope, vm_id)?;
        if let Ok(ref mut vm) = status
            && vm.state == "running"
        {
            vm.ready = self.live_ready(vm_id);
        }
        Ok(status)
    }

    /// Scoped VM list with live F-1 readiness projection.
    pub(crate) fn list_vms(
        &self,
        after: Option<Id>,
        limit: u32,
    ) -> Result<std::result::Result<Vec<VmStatus>, Refusal>> {
        let mut list = self.controller.installed_list(&self.scope, after, limit)?;
        if let Ok(ref mut items) = list {
            for item in items {
                if item.state == "running" {
                    item.ready = self.live_ready(item.id);
                }
            }
        }
        Ok(list)
    }

    /// Scoped operation lookup with release-guarded retry high-water advance.
    pub(crate) fn get_operation(
        self: &Arc<Self>,
        binding: &IntakeBinding,
        admitted_digest: [u8; 32],
        operation_id: Id,
        reply: &ReplyLifecycle,
    ) -> Result<std::result::Result<OperationStatus, Refusal>> {
        self.controller
            .installed_operation(&self.scope, operation_id, |db| {
                self.hold_live_release_for(binding, admitted_digest, reply, Some(db))
            })
    }
}

#[cfg(test)]
impl InstalledTestRuntime {
    pub(crate) fn tracked_job_count(&self) -> usize {
        self.jobs.len()
    }
}
