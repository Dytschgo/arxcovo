mod reassessment;

use super::{r2_edges::read_framed_control_request, receipt_edges::setup_installed_app, *};
use crate::service::{
    Application,
    linux_test_installed::{
        InstalledTestRuntime, IntakeBinding,
        clock::{ClockDomain, ClockSource, PairedClock, RawSample},
        runtime::CloneGrants,
    },
    owner_cli::linux_test::Request,
};

async fn activate(
    runtime: &Arc<InstalledTestRuntime>,
    fx: &ControlledEffects,
) -> (IntakeBinding, [u8; 32]) {
    let peer = || {
        runtime
            .authenticate_control_peer(UID, GID, PRINCIPAL)
            .unwrap()
    };
    assert_eq!(
        runtime.execute_control(&peer(), Request::Qualify).await,
        Outcome::Qualified
    );
    let (signed, digest) = fx.sign_activate(0xac, 600_000);
    assert_eq!(
        runtime
            .execute_control(&peer(), read_framed_control_request(&signed).await)
            .await,
        Outcome::Active
    );
    let binding = runtime
        .selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    assert!(runtime.selection.read().permits_public(&binding));
    (binding, digest)
}

enum ShutdownPath {
    Application,
    Control,
    FatalAccept,
}

async fn shutdown_at_visible_close(path: ShutdownPath) {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x61));
    let (endpoint, mut app) = setup_installed_app(dir.path(), effects.clone());
    app.load_config().await.unwrap();
    app.open_store().await.unwrap();
    let control = app.linux_test_control.clone().unwrap();
    let runtime = control.current_runtime().unwrap();
    let selection = runtime.selection.clone();
    let (binding, digest) = activate(&runtime, &effects).await;
    let grant = CloneGrants::fixture(runtime.clone(), binding.clone_for_dispatch(), digest)
        .acquire()
        .unwrap();
    assert!(grant.is_live());

    let (seen, observed) = mpsc::channel();
    let read_selection = selection.clone();
    selection.on_withdrawal(move || {
        assert!(!read_selection.read().permits_public(&binding));
        assert!(
            grant.hold_fixture_checkpoint(START_MONO_MS).is_none(),
            "first checkpoint guard acquired after the public selection closed"
        );
        seen.send(()).unwrap();
    });
    match path {
        ShutdownPath::Application => app.stop_accepting().unwrap(),
        ShutdownPath::Control => control.stop_accepting(),
        ShutdownPath::FatalAccept => {
            let listener = local::Listener::bind(&endpoint).unwrap();
            let config = Arc::new(crate::config::Config {
                execution: None,
                development_execution: None,
                execution_settings: None,
                listen: None,
                dashboard: None,
                state_dir: dir.path().to_path_buf(),
                local: None,
                agents: Vec::new(),
            });
            let result =
                local::run_fixture_fatal_accept(listener, config, selection, control.clone()).await;
            assert_eq!(result.unwrap_err().to_string(), "listener failed");
        }
    }
    observed
        .try_recv()
        .expect("the selection closure was observed");
    control
        .drain_within(TokioInstant::now() + Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn step3c1_application_shutdown_seals_first_checkpoint_guard() {
    shutdown_at_visible_close(ShutdownPath::Application).await;
}

#[tokio::test]
async fn step3c1_control_shutdown_seals_first_checkpoint_guard() {
    shutdown_at_visible_close(ShutdownPath::Control).await;
}

#[tokio::test]
async fn step3c1_fatal_accept_seals_first_checkpoint_guard() {
    shutdown_at_visible_close(ShutdownPath::FatalAccept).await;
}

#[tokio::test]
async fn step3c1_runtime_shutdown_drains_an_already_held_checkpoint_before_closing() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0x63));
    let (selection, runtime) = drain_edges::open_direct(dir.path(), &fx);
    let (binding, digest) = activate(&runtime, &fx).await;
    let grant = CloneGrants::fixture(runtime.clone(), binding.clone_for_dispatch(), digest)
        .acquire()
        .unwrap();
    let store = runtime.controller.compose_store();
    let prepare = |db: &rusqlite::Transaction<'_>| {
        db.execute("INSERT INTO shutdown_checkpoint VALUES (1)", [])?;
        Ok(())
    };
    let hold = || {
        grant
            .hold_fixture_checkpoint(START_MONO_MS)
            .ok_or_else(|| anyhow::anyhow!("checkpoint admission closed"))
    };
    store
        .transact(|db| {
            db.execute_batch("CREATE TEMP TABLE shutdown_checkpoint (confirmed INTEGER)")?;
            Ok(())
        })
        .unwrap();
    let (acquired, ready) = mpsc::channel();
    std::thread::scope(|threads| {
        let stopping_runtime = runtime.clone();
        let stopper = threads.spawn(move || {
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            stopping_runtime.stop_accepting();
        });
        store
            .transact_guarded(prepare, |_| {
                let guard = hold()?;
                acquired.send(()).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !grant.fixture_checkpoint_admission_sealed() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "shutdown never sealed admission"
                    );
                    std::thread::yield_now();
                }
                assert!(selection.read().permits_public(&binding));
                Ok(guard)
            })
            .unwrap();
        stopper.join().unwrap();
    });
    assert!(!selection.read().permits_public(&binding));
    assert!(store.transact_guarded(prepare, |_| hold()).is_err());
    let committed: i64 = store
        .read_only(|db| {
            Ok(
                db.query_row("SELECT count(*) FROM shutdown_checkpoint", [], |row| {
                    row.get(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(committed, 1);
}

struct ScriptedClock {
    failed: Arc<AtomicBool>,
    raw: RawSample,
}

impl ClockSource for ScriptedClock {
    fn domain(&self) -> std::io::Result<ClockDomain> {
        Ok(ClockDomain {
            boot: [if self.failed.load(Ordering::SeqCst) {
                3
            } else {
                1
            }; 16],
            time_namespace: [2; 16],
        })
    }

    fn read(&self) -> std::io::Result<RawSample> {
        Ok(self.raw)
    }
}

#[tokio::test]
async fn step3c1_clock_failure_outside_release_state_withdraws_published_release() {
    let dir = private_temp();
    let failed = Arc::new(AtomicBool::new(false));
    let clock = Arc::new(
        PairedClock::open(Box::new(ScriptedClock {
            failed: failed.clone(),
            raw: RawSample {
                utc_ms: START_UTC_MS,
                monotonic_ms: START_MONO_MS,
                instant: std::time::Instant::now(),
                bracket: Duration::ZERO,
            },
        }))
        .unwrap(),
    );
    let mut fx = ControlledEffects::new(0x62);
    fx.paired_clock = Some(clock.clone());
    let (selection, runtime) = drain_edges::open_direct(dir.path(), &Arc::new(fx.clone()));
    let (binding, digest) = activate(&runtime, &fx).await;
    let grant = CloneGrants::fixture(runtime.clone(), binding.clone_for_dispatch(), digest)
        .acquire()
        .unwrap();
    assert!(grant.is_live());

    // The background tick first samples this clock outside the release locks.
    failed.store(true, Ordering::SeqCst);
    assert!(clock.sample().is_err());
    assert!(
        !selection.read().permits_public(&binding),
        "failed clock left the release selected"
    );
    assert!(grant.hold_fixture_checkpoint(START_MONO_MS).is_none());
    let pending = runtime.release.pending_inverse().unwrap();
    assert_eq!(pending.digest, digest);

    let db = rusqlite::Connection::open(dir.path().join("linux-test/release.sqlite3")).unwrap();
    let durable_key: (Vec<u8>, Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT activation_digest, invocation_id, preimage_digest FROM release_pending_inverse",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        durable_key,
        (
            digest.to_vec(),
            pending.invocation_id.to_vec(),
            pending.preimage_digest.to_vec()
        )
    );
    runtime.poll_release_health().await;
    assert!(runtime.release.pending_inverse().is_none());
    let status: String = db
        .query_row(
            "SELECT status FROM release_activations WHERE activation_digest=?1",
            [digest],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(status, "revoked");
}
