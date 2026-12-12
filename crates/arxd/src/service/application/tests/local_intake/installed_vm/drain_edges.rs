//! Cancellable drain (split #1): one drain owner, handles retained until observed Ready,
//! restoration on cancellation, timeout and panic, and no success inferred from emptiness.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::{
    InstalledLinuxSelection, InstalledTestRuntime, release::selection_preimage_digest,
};
use std::future::Future;
use tokio::sync::oneshot;

/// The closed selection an inverse restores: the enrollment the runtime opened with.
pub(super) fn opened_preimage() -> [u8; 32] {
    selection_preimage_digest(Some(&active_for_peer(UID, GID)))
}

impl ControlledEffects {
    /// A staged runtime opens without an enrollment and qualifies one candidate; its inverse
    /// restores the absent selection.
    pub(super) fn stage_candidate(&self) {
        let mut state = self.state.lock().unwrap();
        state.qualify_candidate = Some(Arc::new(active_for_peer(UID, GID)));
        state.witnesses.public_preimage_digest = selection_preimage_digest(None);
    }
}

/// Open the real installed runtime directly over on-disk journals with an active selection.
pub(super) fn open_direct(
    dir: &Path,
    effects: &Arc<ControlledEffects>,
) -> (Arc<InstalledLinuxSelection>, Arc<InstalledTestRuntime>) {
    let selection = Arc::new(InstalledLinuxSelection::default());
    selection
        .replace(Some(Arc::new(active_for_peer(UID, GID))))
        .unwrap();
    let runtime = InstalledTestRuntime::open(
        dir,
        selection.clone(),
        effects.clone(),
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    (selection, runtime)
}

/// A tracked worker parked on a oneshot; `done` flips only when the worker actually finishes.
fn blocked_worker(runtime: &InstalledTestRuntime) -> (oneshot::Sender<()>, Arc<AtomicBool>) {
    let (release, parked) = oneshot::channel::<()>();
    let done = Arc::new(AtomicBool::new(false));
    let finished = done.clone();
    assert!(runtime.spawn_tracked(async move {
        let _ = parked.await;
        finished.store(true, Ordering::SeqCst);
    }));
    (release, done)
}

fn within(ms: u64) -> TokioInstant {
    TokioInstant::now() + Duration::from_millis(ms)
}

/// Poll `fut` until it has been pending for `ms`; panics if it resolves first.
async fn stays_pending<F: Future + Unpin>(fut: &mut F, ms: u64) {
    assert!(
        tokio::time::timeout(Duration::from_millis(ms), fut)
            .await
            .is_err(),
        "drain resolved while a tracked worker was still live"
    );
}

#[tokio::test]
async fn cancelled_drain_retries_the_awaited_handle() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xd1));
    let (_selection, runtime) = open_direct(dir.path(), &effects);
    let (release, done) = blocked_worker(&runtime);

    // Poll the drain until it awaits the worker's handle, then drop that future mid-await.
    let mut first = Box::pin(runtime.drain_within(within(10_000)));
    stays_pending(&mut first, 60).await;
    drop(first);
    assert_eq!(
        runtime.tracked_job_count(),
        1,
        "dropped drain restored the handle"
    );
    assert_eq!(runtime.observed_job_joins(), 0);

    // A retry with a short cutoff stays unconfirmed while the worker is live.
    let short = runtime.drain_within(within(80)).await;
    assert!(short.is_err() && !done.load(Ordering::SeqCst));
    assert_eq!(runtime.tracked_job_count(), 1);

    // A retry that is still pending must not succeed before the completion signal.
    let mut retry = Box::pin(runtime.drain_within(within(10_000)));
    stays_pending(&mut retry, 60).await;
    release.send(()).unwrap();
    retry.await.expect("clean retry after the worker completes");
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(runtime.observed_job_joins(), 1, "exactly one observed join");
    assert_eq!(runtime.tracked_job_count(), 0);
    assert!(
        !runtime.spawn_tracked(async {}),
        "sealed registration refuses"
    );
}

#[tokio::test]
async fn concurrent_drainers_never_infer_success_from_an_owned_batch() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xd2));
    let (_selection, runtime) = open_direct(dir.path(), &effects);
    let (release, done) = blocked_worker(&runtime);

    let mut owner = Box::pin(runtime.drain_within(within(10_000)));
    stays_pending(&mut owner, 40).await;
    // The registry is empty while the first drainer owns the batch; a second drainer waits.
    assert_eq!(runtime.tracked_job_count(), 0);
    let mut second = Box::pin(runtime.drain_within(within(10_000)));
    stays_pending(&mut second, 60).await;
    let short = runtime.drain_within(within(50)).await;
    assert!(
        short.is_err(),
        "third drainer cannot claim success while a batch is owned"
    );

    release.send(()).unwrap();
    let (a, b) = tokio::join!(owner, second);
    a.unwrap();
    b.unwrap();
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(runtime.observed_job_joins(), 1);
}

#[tokio::test]
async fn outer_timeout_cancels_drain_and_the_retry_joins_the_same_worker() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xd3));
    let (_selection, runtime) = open_direct(dir.path(), &effects);
    let (release, done) = blocked_worker(&runtime);

    let outer = tokio::time::timeout(
        Duration::from_millis(50),
        runtime.drain_within(within(10_000)),
    )
    .await;
    assert!(outer.is_err(), "outer timeout dropped the drain future");
    assert_eq!(runtime.tracked_job_count(), 1);
    release.send(()).unwrap();
    runtime.drain_within(within(5_000)).await.unwrap();
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(runtime.observed_job_joins(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_with_a_second_blocked_worker_is_latched_and_every_worker_is_joined() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xd4));
    let (selection, runtime) = open_direct(dir.path(), &effects);
    let binding = selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    let (release, done) = blocked_worker(&runtime);
    assert!(runtime.spawn_tracked(async {
        panic!("deliberate tracked worker panic");
    }));

    // The panic latches, but the blocked worker keeps the drain unconfirmed.
    let first = runtime.drain_within(within(300)).await;
    assert!(first.is_err() && !done.load(Ordering::SeqCst));
    assert!(
        runtime.tracked_job_count() >= 1,
        "live worker stays registered"
    );
    release.send(()).unwrap();
    let retry = runtime.drain_within(within(5_000)).await;
    assert!(
        retry.is_err(),
        "a latched panic never yields a confirmed drain"
    );
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(
        runtime.observed_job_joins(),
        2,
        "both workers actually joined"
    );
    assert_eq!(runtime.tracked_job_count(), 0);
    assert!(runtime.check_live_release(&binding).is_err());
}

#[tokio::test]
async fn session_close_and_job_joins_share_one_absolute_cutoff() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xd5));
    let (_selection, runtime) = open_direct(dir.path(), &effects);
    let (_release, done) = blocked_worker(&runtime);
    let started = std::time::Instant::now();
    let drained = runtime.drain_within(within(150)).await;
    assert!(drained.is_err() && !done.load(Ordering::SeqCst));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "drain honored its cutoff"
    );
    assert_eq!(
        runtime.tracked_job_count(),
        1,
        "unconfirmed handle stays owned"
    );
}

/// Spawn a worker that panics on release, let it finish, then reap with `reap` until its
/// finished handle is gone (`remaining` handles stay); the later drain must still fail.
async fn reaped_panic_fails_the_drain(seed: u8, remaining: usize, reap: fn(&InstalledTestRuntime)) {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(seed));
    let (_selection, runtime) = open_direct(dir.path(), &effects);
    let (fire, parked) = oneshot::channel::<()>();
    assert!(runtime.spawn_tracked(async move {
        let _ = parked.await;
        panic!("deliberate reaped worker panic");
    }));
    assert_eq!(runtime.tracked_job_count(), 1);
    fire.send(()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        reap(&runtime);
        if runtime.tracked_job_count() == remaining {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "finished handle was never reaped"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let drained = runtime.drain_within(within(5_000)).await;
    assert!(
        drained.is_err(),
        "a reaped panic never yields a confirmed drain"
    );
    assert_eq!(runtime.tracked_job_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_reaped_by_the_expiry_reap_path_fails_the_drain() {
    reaped_panic_fails_the_drain(0xd6, 0, InstalledTestRuntime::reap_finished_jobs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_reaped_by_a_later_spawn_fails_the_drain() {
    // Each spawn reaps finished handles, then registers one short-lived worker of its own:
    // one handle left means the panicked handle was reaped.
    reaped_panic_fails_the_drain(0xd7, 1, |runtime| {
        assert!(runtime.spawn_tracked(async {}));
    })
    .await;
}

/// Runs the service with `hooks`, then `client` once ready; returns the exit code and the app.
async fn run_service<F, Fut>(
    hooks: super::super::super::Injected,
    client: F,
) -> (ExitCode, ServiceApplication<super::super::super::Injected>)
where
    F: FnOnce(Endpoint, Shutdown) -> Fut,
    Fut: Future<Output = ()>,
{
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let client = {
        let request = request.clone();
        async move {
            ready.notified().await;
            client(endpoint, request).await;
        }
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    (code, app)
}

/// Alignment §4.4 (coordinator decision): an enabled selection whose TEST store cannot open
/// closes TEST only. The ordinary service starts, serves its four tools and audits normally,
/// the seven VM tools stay closed with zero activity, and `ARXQ` refuses before `ACK`.
#[tokio::test]
async fn enabled_selection_store_failure_closes_test_without_ordinary_regression() {
    let dir = private_temp();
    // A regular file where the TEST state directory belongs makes the runtime open fail.
    std::fs::write(dir.path().join("linux-test"), b"not a directory").unwrap();
    let effects = Arc::new(ControlledEffects::new(0x44));
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    hooks.linux_test_enrollment = Some((UID, GID));
    hooks.linux_test_effects = Some(effects);
    let dir_path = dir.path().to_path_buf();
    let (code, app) = run_service(hooks, |endpoint, request| async move {
        let mut conn = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut conn, &dir_path).await;
        let before = service_agent_activity_count(&dir_path);
        let hosts = exchange(&mut conn, call("list_hosts", &json!({}))).await;
        assert!(hosts["result"].is_object(), "{hosts}");
        assert_eq!(service_agent_activity_count(&dir_path), before + 1);
        assert_eq!(
            send_arxq(&endpoint, 'a', br#"{"verb":"qualify"}"#).await,
            None
        );
        let mut fresh = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut fresh, &dir_path).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    // Shutdown keeps the enrollment; only the §4.4 TEST close drops it.
    assert!(
        app.linux_test_selection.enrollment().is_none(),
        "TEST closed"
    );
    assert!(
        app.linux_test_control.is_none(),
        "control entry released at shutdown"
    );
    assert_eq!(
        std::fs::read(dir.path().join("linux-test")).unwrap(),
        b"not a directory"
    );
    // F-3b N5: the degrade wrote exactly the one category line, nothing else.
    assert_eq!(app.linux_test_diagnostics, ["arxd: linux-test-store"]);
    assert_eq!(
        crate::service::application::LINUX_TEST_STORE,
        "linux-test-store"
    );
}

/// F-3 §5: absent and disabled-public startups (no enrollment; or an enrollment with no
/// composed effects, the native production composition) do no TEST I/O: no `linux-test/`
/// state, no installed runtime directory, the closed four-tool surface and `ARXQ` refused
/// before `ACK`.
#[tokio::test]
async fn pristine_absent_and_disabled_do_no_test_io() {
    for enrolled in [false, true] {
        let dir = private_temp();
        let mut hooks = injected(dir.path(), None);
        hooks.linux_owner = true;
        hooks.linux_test_peer = Some((UID, GID));
        if enrolled {
            hooks.linux_test_enrollment = Some((UID, GID));
        }
        let dir_path = dir.path().to_path_buf();
        let (code, app) = run_service(hooks, |endpoint, request| async move {
            let mut conn = connect(&endpoint).await;
            assert_all_seven_closed_zero_audit(&mut conn, &dir_path).await;
            assert_eq!(
                send_arxq(&endpoint, 'a', br#"{"verb":"qualify"}"#).await,
                None
            );
            for absent in ["linux-test", "installed", "run"] {
                assert!(
                    !dir_path.join(absent).exists(),
                    "{absent} enrolled={enrolled}"
                );
            }
            request.cancel();
        })
        .await;
        assert_eq!(code, ExitCode::Clean, "enrolled={enrolled}");
        assert!(app.linux_test_control.is_none());
        assert!(app.linux_test_diagnostics.is_empty(), "no degrade line");
        assert!(!dir.path().join("linux-test").exists());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ordinary_tools_serve_while_post_ready_test_selection_is_blocked() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    let entered = Arc::new(Notify::new());
    let (release, wait) = std::sync::mpsc::sync_channel(1);
    let wait = std::sync::Mutex::new(wait);
    hooks.deferred_test_read = Some(Arc::new({
        let entered = entered.clone();
        move || {
            entered.notify_one();
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            None
        }
    }));
    let path = dir.path().to_path_buf();
    let (code, _) = run_service(hooks, move |endpoint, request| async move {
        tokio::time::timeout(Duration::from_secs(3), entered.notified())
            .await
            .unwrap();
        let mut conn = connect(&endpoint).await;
        let hosts = exchange(&mut conn, call("list_hosts", &json!({}))).await;
        assert!(hosts["result"].is_object(), "{hosts}");
        assert!(!path.join("linux-test").exists());
        release.send(()).unwrap();
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

#[cfg(target_os = "linux")]
async fn staged_peer_receives_ack(endpoint: &Endpoint) -> bool {
    let mut stream = local::fixture_connect(endpoint.clone()).await;
    stream
        .write_all(format!("ARXQ {}\n", "a".repeat(64)).as_bytes())
        .await
        .unwrap();
    let mut ack = [0_u8; 3];
    stream.read_exact(&mut ack).await.is_ok() && &ack == ACK
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn failing_post_ready_enabled_open_closes_test_and_keeps_ordinary_tools() {
    let dir = private_temp();
    let path = dir.path().to_path_buf();
    std::fs::write(path.join("linux-test"), b"not a directory").unwrap();
    let mut hooks = injected(&path, None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    hooks.linux_test_staged_peer = Some((UID, GID, PRINCIPAL));
    hooks.linux_test_effects = Some(Arc::new(ControlledEffects::new(0x45)));
    let read = Arc::new(Notify::new());
    let (release, blocked) = mpsc::sync_channel(1);
    let blocked = Mutex::new(blocked);
    hooks.deferred_test_read = Some(Arc::new({
        let read = read.clone();
        move || {
            read.notify_one();
            blocked
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Some(active_for_peer(UID, GID))
        }
    }));
    let (code, _) = run_service(hooks, |endpoint, stop| async move {
        tokio::time::timeout(Duration::from_secs(3), read.notified())
            .await
            .unwrap();
        assert!(
            staged_peer_receives_ack(&endpoint).await,
            "control peer starts staged"
        );
        let mut ordinary = connect(&endpoint).await;
        assert!(
            exchange(&mut ordinary, call("list_hosts", &json!({}))).await["result"].is_object()
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while staged_peer_receives_ack(&endpoint).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("post-READY open failure must close TEST");
        assert_all_seven_closed_zero_audit(&mut ordinary, &path).await;
        assert!(
            exchange(&mut ordinary, call("list_hosts", &json!({}))).await["result"].is_object()
        );
        stop.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn clean_stop_joins_a_blocked_post_ready_test_construction() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    let entered = Arc::new(Notify::new());
    let (release, blocked) = mpsc::sync_channel(1);
    let blocked = Mutex::new(blocked);
    let retired = Arc::new(AtomicBool::new(false));
    hooks.deferred_test_read = Some(Arc::new({
        let entered = entered.clone();
        let retired = retired.clone();
        move || {
            entered.notify_one();
            blocked
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            retired.store(true, Ordering::SeqCst);
            None
        }
    }));
    let (cancelled, cancellation) = oneshot::channel();
    let mut service = Box::pin(run_service(hooks, |_, stop| async move {
        entered.notified().await;
        stop.cancel();
        cancelled.send(()).unwrap();
    }));
    tokio::select! {
        result = &mut service => panic!("service stopped during construction: {:?}", result.0),
        result = cancellation => result.unwrap(),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut service)
            .await
            .is_err(),
        "clean stop cannot return while TEST construction is blocked"
    );
    assert!(!retired.load(Ordering::SeqCst));
    release.send(()).unwrap();
    let (code, _) = service.await;
    assert!(retired.load(Ordering::SeqCst));
    assert_eq!(code, ExitCode::Clean);
}
