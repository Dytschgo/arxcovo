//! ADR 0100 joined path: one authenticated `ARXQ` qualify spends its preparation, runs the
//! real LH-03 storage custody and records both receipts, and only those receipts activate.
//! LH-02 is the one scripted producer: its actor half needs a KVM guest, which a hosted
//! runner does not have. The custody side is supplied by the caller through [`BindStorage`].
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::linux_test_installed::{
        clock::{KernelClock, PairedClock},
        qualification_provenance,
        runtime::InstalledClock,
    },
    store::vm::VmStore,
    vm::{
        linux_installed::CatalogBinding, linux_storage::native::installed::InstalledStorageCustody,
    },
};
use std::sync::OnceLock;

/// Runs the storage custody over the opened store, as P1 does.
pub(crate) type BindStorage = Box<
    dyn Fn(
            Arc<VmStore>,
            InstalledScope,
            Arc<PairedClock>,
        ) -> anyhow::Result<Arc<InstalledStorageCustody>>
        + Send
        + Sync,
>;

pub(crate) const STAGE: [u8; 32] = [0x5e; 32];

struct JoinedEffects {
    inner: ControlledEffects,
    clock: Arc<PairedClock>,
    preparation: Preparation,
    bind: BindStorage,
    storage: OnceLock<(Arc<InstalledStorageCustody>, CatalogBinding)>,
}

impl JoinedEffects {
    fn new(boot: Id, bind: BindStorage) -> Self {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
        // The invocation of `lease::tests::assignment`, which the custody fixture serves.
        let inner = ControlledEffects::new(13);
        inner.stage_candidate();
        inner.track();
        let now = clock.sample().unwrap().release();
        let preparation = {
            let mut state = inner.state.lock().unwrap();
            state.witnesses.host_boot_id = hex::encode(boot).parse().unwrap();
            (state.utc_ms, state.mono_ms) = (now.utc_ms, now.monotonic_ms);
            state.receipt_ttl_ms = 60_000;
            Preparation {
                deadline_utc_ms: i64::try_from(now.utc_ms + 120_000).unwrap(),
                deadline_monotonic_ms: i64::try_from(now.monotonic_ms + 120_000).unwrap(),
                ..staging::tracked_preparation(&state.witnesses)
            }
        };
        Self {
            inner,
            clock,
            preparation,
            bind,
            storage: OnceLock::new(),
        }
    }
}

impl InstalledTestEffects for JoinedEffects {
    fn now(&self) -> (ReleaseClockReading, std::time::Instant) {
        let sample = self.clock.sample().unwrap();
        (sample.release(), sample.vm().monotonic)
    }
    fn paired_clock(&self) -> Option<&PairedClock> {
        Some(&self.clock)
    }
    fn witnesses(&self) -> LiveWitnesses {
        let mut witnesses = self.inner.witnesses();
        if let Some((custody, _)) = self.storage.get() {
            match custody.writer_identity() {
                Some(writer) => witnesses.writer_identity = writer,
                None => witnesses.custody_intact = false,
            }
        }
        witnesses
    }
    fn enrollment_binding(&self) -> (Id, Id, [u8; 32], u64) {
        self.inner.enrollment_binding()
    }
    fn host_observation(&self) -> (HostObservation, Resources) {
        self.inner.host_observation()
    }
    fn clone_disk_claim(&self) -> DiskClaim {
        self.inner.clone_disk_claim()
    }
    fn live_backend(&self) -> Arc<dyn LiveBackendPort> {
        self.inner.live_backend()
    }
    fn preparation(&self) -> anyhow::Result<Option<Preparation>> {
        Ok(Some(self.preparation))
    }
    fn qualification_stage(&self) -> Option<[u8; 32]> {
        Some(STAGE)
    }
    fn public_preimage(&self) -> anyhow::Result<Option<PublicPreimage>> {
        self.inner.public_preimage()
    }
    fn prepare_clone(
        &self,
        plan: &InstalledCreatePlan,
        authorize: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>> {
        self.inner.prepare_clone(plan, authorize)
    }
    fn qualify(
        &self,
        _: &LiveWitnesses,
        _: ReleaseClockReading,
    ) -> BoxFuture<'_, anyhow::Result<QualificationResult>> {
        Box::pin(async { anyhow::bail!("a joined qualify needs its spent preparation") })
    }
    fn qualify_with_run(
        &self,
        _: &LiveWitnesses,
        _: ReleaseClockReading,
        run: Option<QualificationRun>,
    ) -> BoxFuture<'_, anyhow::Result<QualificationResult>> {
        Box::pin(async move {
            let run = run.ok_or_else(|| anyhow::anyhow!("no spent preparation"))?;
            run.check(self.preparation, STAGE, self.clock.sample()?.release())?;
            let before = self.witnesses();
            let (custody, golden) = self.storage.get().cloned().unwrap();
            let (host, resources) = self.host_observation();
            tokio::task::spawn_blocking(move || {
                custody.qualify_probe(run, host, resources, golden, RECIPE_DIGEST)
            })
            .await??;
            let after = self.witnesses();
            anyhow::ensure!(before == after, "witnesses moved");
            let now = self.clock.sample()?.release();
            let mut pair = self.inner.qualify(&after, now).await?;
            pair.provenance = Some(qualification_provenance(
                self.preparation,
                &pair.lh02,
                &pair.lh03,
                &after,
            )?);
            Ok(pair)
        })
    }
    fn restore_preimage(&self) -> anyhow::Result<()> {
        self.inner.restore_preimage()
    }
    fn open_restart_media(
        &self,
        committed: &CommittedClone,
    ) -> anyhow::Result<(std::fs::File, std::fs::File)> {
        self.inner.open_restart_media(committed)
    }
    fn matches_candidate_paths(&self, test_root: &str, golden_path: &str) -> bool {
        self.inner.matches_candidate_paths(test_root, golden_path)
    }
    fn on_store_open(&self, controller: &VmController<InstalledClock>, scope: &InstalledScope) {
        self.inner.on_store_open(controller, scope);
    }
    fn bind_store(
        &self,
        controller: &VmController<InstalledClock>,
        scope: &InstalledScope,
    ) -> anyhow::Result<()> {
        let golden = CatalogBinding::read_back(controller, scope, RECIPE_ID)?;
        let store = controller.share_native_store();
        let custody = (self.bind)(store, scope.clone(), self.clock.clone())?;
        assert!(self.storage.set((custody, golden)).is_ok(), "one bind");
        Ok(())
    }
}

/// `(spent preparations, recorded receipts)` in the private release journal.
pub(crate) fn release_rows(dir: &Path) -> (i64, i64) {
    staging::preparation_rows(dir)
}

/// The spent one-use preparation as the release journal holds it: `(nonce, transaction)`.
pub(crate) fn spent(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    read_only_db(&dir.join("linux-test/release.sqlite3"))
        .query_row(
            "SELECT nonce, transaction_id FROM release_preparation_v2",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

/// Qualify twice through the installed listener, then activate with the pair's receipt ids.
/// Returns the three outcomes. Dispatch must stay closed until the activation succeeds.
pub(crate) async fn qualify_twice_then_activate(
    dir: &Path,
    boot: Id,
    bind: BindStorage,
) -> [Outcome; 3] {
    let fx = Arc::new(JoinedEffects::new(boot, bind));
    let signer = fx.clone();
    let (sent, outcomes) = tokio::sync::oneshot::channel();
    let code = staging::run_staged(dir, true, Some(fx), |endpoint, request| async move {
        let first = arxq_qualify(&endpoint).await;
        let replay = arxq_qualify(&endpoint).await;
        let mut closed = connect(&endpoint).await;
        assert_ne!(tool_names(&mut closed).await, EXPECTED_ELEVEN);
        let (activate, _) = signer.inner.sign_activate(0x71, 30_000);
        let active = send_arxq(&endpoint, 'a', &activate).await.unwrap();
        let mut fresh = connect(&endpoint).await;
        assert_eq!(
            tool_names(&mut fresh).await == EXPECTED_ELEVEN,
            active == Outcome::Active
        );
        sent.send([first, replay, active]).unwrap();
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    outcomes.await.unwrap()
}
