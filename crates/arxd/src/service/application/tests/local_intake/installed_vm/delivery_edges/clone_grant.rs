//! F-3b N3: a Clone grant the runtime issued, which stops being live before the physical
//! effect, aborts clone publication and leaves the admitted allocation charged.
#![forbid(unsafe_code)]

use super::super::{r2_edges::read_framed_control_request, reopen_edges::Driver};
use super::*;
use crate::service::linux_test_installed::{
    InstalledLinuxSelection, InstalledTestRuntime,
    runtime::{CloneGrant, CloneGrants},
};

/// Past the service grant lease (`grants::LEASE_MS`, 2 s): an issued grant lapses.
const PAST_LEASE_MS: i64 = 2_500;

/// Delegates to the controlled fixture, but its grant-held preparation behaves like native
/// storage: it takes one grant, compares it again immediately before the effect, and on a
/// lapsed grant reports a failure whose staged cleanup it cannot confirm.
struct LapsingClone {
    inner: Arc<ControlledEffects>,
    observed: Arc<Mutex<Vec<bool>>>,
}

impl InstalledTestEffects for LapsingClone {
    fn now(&self) -> (ReleaseClockReading, std::time::Instant) {
        self.inner.now()
    }
    fn witnesses(&self) -> LiveWitnesses {
        self.inner.witnesses()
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
    fn storage_writer_custody(&self) -> anyhow::Result<StorageWriterCustody> {
        self.inner.storage_writer_custody()
    }
    fn allocate_storage_scope(&self, vm: Id) -> anyhow::Result<StorageScopeCustody> {
        self.inner.allocate_storage_scope(vm)
    }
    fn prepare_clone(
        &self,
        plan: &InstalledCreatePlan,
        authorize: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>> {
        self.inner.prepare_clone(plan, authorize)
    }
    fn prepare_clone_granted(
        &self,
        plan: &InstalledCreatePlan,
        grants: Arc<CloneGrants>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>> {
        let plan = plan.clone();
        Box::pin(async move {
            let grant = grants.acquire();
            let live = |g: &Option<CloneGrant>| g.as_ref().is_some_and(CloneGrant::is_live);
            self.observed.lock().unwrap().push(live(&grant));
            // The grant lapses between issue and the effect (no renewal reaches it).
            self.inner.advance_mono(PAST_LEASE_MS);
            let still = live(&grant);
            self.observed.lock().unwrap().push(still);
            if !still {
                return Err(CloneEffectFailure {
                    cleanup_confirmed: false,
                    cause: Some(FailureReason::CloneFailed),
                });
            }
            self.inner.prepare_clone(&plan, Arc::new(|| true)).await
        })
    }
    fn qualify(
        &self,
        witnesses: &LiveWitnesses,
        now: ReleaseClockReading,
    ) -> BoxFuture<'_, anyhow::Result<QualificationResult>> {
        self.inner.qualify(witnesses, now)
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
    fn expiry_poll_interval(&self) -> Duration {
        self.inner.expiry_poll_interval()
    }
    fn on_store_open(
        &self,
        controller: &VmController<crate::service::linux_test_installed::runtime::InstalledClock>,
        scope: &InstalledScope,
    ) {
        self.inner.on_store_open(controller, scope);
    }
    fn barrier(&self, point: &'static str) {
        self.inner.barrier(point);
    }
}

#[tokio::test]
async fn lapsed_clone_grant_aborts_publication_and_retains_charge() {
    let dir = private_temp();
    let inner = Arc::new(ControlledEffects::new(0xe7));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let effects = Arc::new(LapsingClone {
        inner: inner.clone(),
        observed: observed.clone(),
    });
    let selection = Arc::new(InstalledLinuxSelection::default());
    selection
        .replace(Some(Arc::new(active_for_peer(UID, GID))))
        .unwrap();
    let runtime = InstalledTestRuntime::open(
        dir.path(),
        selection.clone(),
        effects,
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let peer = || {
        runtime
            .authenticate_control_peer(UID, GID, PRINCIPAL)
            .unwrap()
    };
    let qualified = runtime
        .execute_control(&peer(), ControlRequest::Qualify)
        .await;
    assert_eq!(qualified, Outcome::Qualified);
    let (bytes, digest) = inner.sign_activate(0x8a, 600_000);
    let request = read_framed_control_request(&bytes).await;
    assert_eq!(
        runtime.execute_control(&peer(), request).await,
        Outcome::Active
    );
    let binding = selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    let d = Driver {
        runtime,
        binding,
        digest,
        fx: inner.clone(),
    };
    let reply = Driver::reply();
    let (op, _) = d
        .runtime
        .admit_create(&d.binding, d.digest, (TEMPLATE_ID, d.key(1), 120), &reply)
        .unwrap()
        .unwrap();
    assert!(reply.finalize());
    let done = d.terminal(op).await;
    // Cleanup of the possibly staged clone is unconfirmed: the create ends interrupted with
    // the clone failure and an unconfirmed cleanup, never failed-and-released.
    assert_eq!(
        (done.state, done.cleanup, done.failure),
        (
            Status::Interrupted,
            Some("unconfirmed"),
            Some(FailureReason::CloneFailed)
        ),
        "{done:?}"
    );
    assert_eq!(
        *observed.lock().unwrap(),
        [true, false],
        "live, then lapsed"
    );
    assert_eq!(inner.counters.clones.load(Ordering::SeqCst), 0, "no effect");
    d.close().await;
    // The admitted allocation stays held and marked recovering: nothing settled it.
    let db = read_only_db(&dir.path().join("linux-test/vm/activity.sqlite3"));
    let (state, recovering, held): (String, i64, bool) = db
        .query_row(
            "SELECT state, recovering, held_generation IS NOT NULL
             FROM linux_test_allocation_v1 WHERE operation=?1",
            [op],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_ne!(state, "settled");
    assert_eq!((recovering, held), (1, true), "charge retained");
}
