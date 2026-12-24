//! The native qualify after a confirmed spend: the staged preparation is compared before the
//! first producer, and a refused LH-02 never lets LH-03 start.
#![forbid(unsafe_code)]

use super::*;
use crate::service::{
    linux_test_installed::{
        InstalledLinuxSelection, Preparation,
        native::tests::binding,
        release::ReleaseGate,
        witness::{
            DeploymentFacts, DeploymentRecord,
            tests::{Actor, Facts},
        },
    },
    native::LinuxTestConfigFixture,
};

struct Staged(Mutex<Preparation>);

impl DeploymentFacts for Staged {
    fn current(&self, db: Option<&rusqlite::Connection>) -> Result<DeploymentRecord> {
        Facts(WRITER).current(db)
    }
    fn preparation(&self) -> Result<Preparation> {
        Ok(*self.0.lock().unwrap())
    }
}

#[test]
fn a_changed_preparation_or_a_refused_lh02_never_starts_the_storage_probe() {
    const ID: &str = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";
    if rustix::process::getuid().is_root() {
        return;
    }
    if std::env::var("INVOCATION_ID").as_deref() != Ok(ID) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "service::linux_test_installed::native::compose::publication::qualify_entry::a_changed_preparation_or_a_refused_lh02_never_starts_the_storage_probe"])
            .env("INVOCATION_ID", ID).output().unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{out:?}"
        );
        return;
    }
    let config = LinuxTestConfigFixture::new();
    let stage = config.private_stage();
    let digest = stage.digest();
    let probes = Arc::<AtomicUsize>::default();
    let route = StagedRoute {
        deployment: Arc::new(
            StagedDeployment::new(
                &config.layout,
                stage,
                Activity::watch(1000, Vec::new()).unwrap(),
                InstalledStorageCustody::counting_probe_fixture(probes.clone()),
            )
            .unwrap(),
        ),
        slot: Arc::default(),
    };
    let mut effects = staged(&Arc::default(), &route.slot);
    effects.live.bind_route_journal(journal()).unwrap();
    effects.rpc = Arc::new(Actor(true));
    assert!(effects.catalog.set(binding()).is_ok());
    *effects.qualifier.lock().unwrap() = Some(QualifierHandle::refusing());
    effects.route = Some(route);

    let now = effects.now().0;
    let preparation = Preparation {
        nonce: [1; 32],
        transaction_id: [2; 16],
        deployment_id: [3; 16],
        release_digest: [4; 32],
        candidate_digest: [5; 32],
        invocation_id: [6; 16],
        boot_id: [7; 16],
        deadline_utc_ms: i64::try_from(now.utc_ms + 120_000).unwrap(),
        deadline_monotonic_ms: i64::try_from(now.monotonic_ms + 120_000).unwrap(),
    };
    let tmp = private_temp();
    let gate = Arc::new(ReleaseGate::open(tmp.path()).unwrap());
    let selection = Arc::new(InstalledLinuxSelection::default());
    let reserve = |preparation| {
        let incarnation = selection.snapshot().incarnation;
        gate.reserve_preparation(&selection, preparation, digest, incarnation, now)
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // The first run was spent under another nonce than the one now staged.
    let other = Preparation {
        nonce: [8; 32],
        transaction_id: [9; 16],
        ..preparation
    };
    effects.deployment = Arc::new(Staged(Mutex::new(preparation)));
    for (spent, refusal) in [
        (other, "qualification preparation or stage changed"),
        (preparation, "installed qualification refused"),
    ] {
        let run = reserve(spent).unwrap();
        let witnesses = effects.revocation_witnesses();
        let error = runtime
            .block_on(effects.qualify_with_run(&witnesses, now, Some(run)))
            .err()
            .expect("refusal");
        assert!(format!("{error:#}").contains(refusal), "{error:#}");
        assert_eq!(probes.load(Ordering::SeqCst), 0, "{refusal}");
        assert!(reserve(spent).is_err(), "the refused run stays spent");
    }
}
