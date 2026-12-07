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
