//! Service-lifetime lazy runtime slot (alignment §4.3, F-3 §1).
//!
//! The closed slot owns only the stop flag and a `tokio::sync::Mutex`
//! construction lock held from the `stopped` check through
//! `open`, registration and the post-registration `start_background` or
//! `stop_accepting`. The owned lock guard moves into the blocking open, so a
//! cancelled caller cannot skip the start or let a second open begin, and the
//! opened runtime is registered even if `stopped` flipped meanwhile:
//! `drain_within` then drains it, never before its background work started.
//! At most one runtime exists per service lifetime; nothing is ever
//! `stop_accepting`-and-dropped.
#![forbid(unsafe_code)]

use super::runtime::BoxFuture;
use anyhow::{Result, anyhow};
use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicBool, Ordering},
};
use tokio::time::Instant;

/// The slot's view of an installed runtime.
pub(crate) trait SlotRuntime: Send + Sync + 'static {
    /// Starts background work; runs only after registration.
    fn start_background(self: &Arc<Self>);
    fn stop_accepting(&self);
    fn drain_until(&self, by: Instant) -> BoxFuture<'_, Result<()>>;
}

impl SlotRuntime for super::InstalledTestRuntime {
    fn start_background(self: &Arc<Self>) {
        Self::start_background(self);
    }
    fn stop_accepting(&self) {
        Self::stop_accepting(self);
    }
    fn drain_until(&self, by: Instant) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.drain_within(by))
    }
}

enum State<R> {
    Empty,
    Open(Arc<R>),
    /// Drained: no second runtime in this service lifetime.
    Spent,
}

pub(crate) struct LazySlot<R> {
    stopped: AtomicBool,
    construction: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<State<R>>,
}

impl<R: SlotRuntime> Default for LazySlot<R> {
    fn default() -> Self {
        Self {
            stopped: AtomicBool::new(false),
            construction: Arc::default(),
            state: Mutex::new(State::Empty),
        }
    }
}

impl<R: SlotRuntime> LazySlot<R> {
    fn state(&self) -> std::sync::MutexGuard<'_, State<R>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The registered runtime while the slot is not stopped.
    pub(crate) fn current(&self) -> Option<Arc<R>> {
        match &*self.state() {
            State::Open(r) if !self.stopped.load(Ordering::SeqCst) => Some(r.clone()),
            _ => None,
        }
    }

    /// The registered runtime, even after stop (readers re-check its own fence).
    pub(crate) fn registered(&self) -> Option<Arc<R>> {
        match &*self.state() {
            State::Open(r) => Some(r.clone()),
            State::Empty | State::Spent => None,
        }
    }

    /// Opens the single runtime once under the construction lock. Startup custody belongs
    /// to the runtime. Runtime jobs start only after registration.
    pub(crate) async fn get_or_open<F>(self: &Arc<Self>, open: F) -> Result<Option<Arc<R>>>
    where
        F: FnOnce() -> Result<Option<Arc<R>>> + Send + 'static,
    {
        let guard = self.construction.clone().lock_owned().await;
        match &*self.state() {
            State::Open(r) => return Ok((!self.stopped.load(Ordering::SeqCst)).then(|| r.clone())),
            State::Spent => return Ok(None),
            State::Empty if self.stopped.load(Ordering::SeqCst) => return Ok(None),
            State::Empty => {}
        }
        let slot = self.clone();
        let opened = tokio::task::spawn_blocking(move || {
            let _held = guard;
            let Some(runtime) = open()? else {
                return Ok(None);
            };
            let mut state = slot.state();
            if !matches!(*state, State::Empty) {
                return Err(anyhow!("installed runtime slot already registered"));
            }
            *state = State::Open(runtime.clone());
            // Decided under the state lock: a later `stop` sees `Open` and stops it.
            let started = !slot.stopped.load(Ordering::SeqCst);
            drop(state);
            // Still under the construction lock, which `drain_within` waits on.
            if started {
                runtime.start_background();
            } else {
                runtime.stop_accepting();
            }
            Ok(Some((runtime, started)))
        })
        .await??;
        Ok(opened.and_then(|(runtime, started)| {
            (started && !self.stopped.load(Ordering::SeqCst)).then_some(runtime)
        }))
    }

    /// Synchronous, lock-free-for-construction stop of a registered runtime.
    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(runtime) = self.registered() {
            runtime.stop_accepting();
        }
    }

    /// Stops, waits out any in-flight open, then drains the registered
    /// runtime against `by`. A failed drain keeps it registered for retry.
    pub(crate) async fn drain_within(&self, by: Instant) -> Result<()> {
        self.stop();
        let _construction = self.construction.lock().await;
        let runtime = match &*self.state() {
            State::Open(r) => r.clone(),
            State::Empty | State::Spent => return Ok(()),
        };
        runtime.drain_until(by).await?;
        *self.state() = State::Spent;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Barrier, atomic::AtomicUsize},
        time::Duration,
    };

    #[derive(Default)]
    struct Fake {
        /// Blocks `start_background` between two barriers.
        gate: Option<(Arc<Barrier>, Arc<Barrier>)>,
        background: AtomicUsize,
        stops: AtomicUsize,
        drains: AtomicUsize,
        jobs: AtomicUsize,
    }

    impl SlotRuntime for Fake {
        fn start_background(self: &Arc<Self>) {
            if let Some((entered, release)) = &self.gate {
                entered.wait();
                release.wait();
            }
            self.background.fetch_add(1, Ordering::SeqCst);
            self.jobs.fetch_add(1, Ordering::SeqCst);
        }
        fn stop_accepting(&self) {
            self.stops.fetch_add(1, Ordering::SeqCst);
        }
        fn drain_until(&self, _: Instant) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                self.drains.fetch_add(1, Ordering::SeqCst);
                self.jobs.store(0, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    fn by() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lazy_open_racing_shutdown_registers_and_drains() {
        let slot = Arc::new(LazySlot::<Fake>::default());
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let opened = Arc::new(Fake::default());
        let (e, r, o) = (entered.clone(), release.clone(), opened.clone());
        let caller = slot.clone();
        let task = tokio::spawn(async move {
            caller
                .get_or_open(move || {
                    e.wait();
                    r.wait();
                    Ok(Some(o))
                })
                .await
        });
        tokio::task::spawn_blocking(move || entered.wait())
            .await
            .unwrap();
        slot.stop();
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        assert!(task.await.unwrap().unwrap().is_none());
        // Registered (not dropped), never started, then drained to zero.
        assert!(slot.current().is_none());
        assert_eq!(opened.background.load(Ordering::SeqCst), 0);
        assert!(opened.stops.load(Ordering::SeqCst) >= 1);
        slot.drain_within(by()).await.unwrap();
        assert_eq!(opened.drains.load(Ordering::SeqCst), 1);
        assert_eq!(opened.jobs.load(Ordering::SeqCst), 0);
        assert_eq!(Arc::strong_count(&opened), 1, "no orphaned runtime");
        let again = slot
            .get_or_open(|| Ok(Some(Arc::new(Fake::default()))))
            .await;
        assert!(again.unwrap().is_none(), "one runtime per service lifetime");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_arxq_opens_one_runtime() {
        let slot = Arc::new(LazySlot::<Fake>::default());
        let opens = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (slot, opens) = (slot.clone(), opens.clone());
            tasks.push(tokio::spawn(async move {
                slot.get_or_open(move || {
                    opens.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    Ok(Some(Arc::new(Fake::default())))
                })
                .await
            }));
        }
        let mut got = Vec::new();
        for task in tasks {
            got.push(task.await.unwrap().unwrap().unwrap());
        }
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert!(got.iter().all(|r| Arc::ptr_eq(r, &got[0])));
        assert_eq!(got[0].background.load(Ordering::SeqCst), 1);
        drop(got);
        slot.drain_within(by()).await.unwrap();
        assert!(slot.current().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_caller_cannot_orphan_or_duplicate_open() {
        let slot = Arc::new(LazySlot::<Fake>::default());
        let opens = Arc::new(AtomicUsize::new(0));
        let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let (o, e, r) = (opens.clone(), entered.clone(), release.clone());
        let first = {
            let slot = slot.clone();
            tokio::spawn(async move {
                slot.get_or_open(move || {
                    o.fetch_add(1, Ordering::SeqCst);
                    e.wait();
                    r.wait();
                    Ok(Some(Arc::new(Fake::default())))
                })
                .await
            })
        };
        tokio::task::spawn_blocking(move || entered.wait())
            .await
            .unwrap();
        first.abort();
        let o2 = opens.clone();
        let second = {
            let slot = slot.clone();
            tokio::spawn(async move {
                slot.get_or_open(move || {
                    o2.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(Arc::new(Fake::default())))
                })
                .await
            })
        };
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        let runtime = second.await.unwrap().unwrap().unwrap();
        assert_eq!(
            opens.load(Ordering::SeqCst),
            1,
            "aborted open still owns the lock"
        );
        assert!(Arc::ptr_eq(&runtime, &slot.current().unwrap()));
        // The aborted caller's open still started background work exactly once.
        assert_eq!(runtime.background.load(Ordering::SeqCst), 1);
        slot.drain_within(by()).await.unwrap();
        assert_eq!(runtime.drains.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.jobs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_racing_post_registration_leaves_no_background() {
        let slot = Arc::new(LazySlot::<Fake>::default());
        let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let opened = Arc::new(Fake {
            gate: Some((entered.clone(), release.clone())),
            ..Fake::default()
        });
        let (caller, o) = (slot.clone(), opened.clone());
        let task = tokio::spawn(async move { caller.get_or_open(move || Ok(Some(o))).await });
        tokio::task::spawn_blocking(move || entered.wait())
            .await
            .unwrap();
        // Registered and starting: a drain now stops it but must wait for the start.
        let drainer = slot.clone();
        let drain = tokio::spawn(async move { drainer.drain_within(by()).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(opened.drains.load(Ordering::SeqCst), 0);
        assert!(slot.current().is_none());
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .unwrap();
        drain.await.unwrap().unwrap();
        assert!(task.await.unwrap().unwrap().is_none());
        assert_eq!(opened.background.load(Ordering::SeqCst), 1);
        assert_eq!(opened.drains.load(Ordering::SeqCst), 1);
        assert_eq!(opened.jobs.load(Ordering::SeqCst), 0, "orphaned job");
        assert_eq!(Arc::strong_count(&opened), 1, "no orphaned runtime");
    }

    #[tokio::test]
    async fn stopped_slot_opens_nothing() {
        let slot = Arc::new(LazySlot::<Fake>::default());
        slot.stop();
        let opened = slot
            .get_or_open(|| Err(anyhow!("open must not run")))
            .await
            .unwrap();
        assert!(opened.is_none());
        slot.drain_within(by()).await.unwrap();
    }
}
