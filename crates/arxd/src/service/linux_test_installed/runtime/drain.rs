//! Tracked background jobs and the deadline-bound, cancellation-safe installed drain.
//! One asynchronous drain owner polls each `JoinHandle` by mutable reference while its batch
//! guard still holds it; the guard restores unconsumed handles on timeout, panic or drop.
#![forbid(unsafe_code)]

use super::InstalledTestRuntime;
use anyhow::{Result, anyhow};
use futures_util::FutureExt;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    runtime::Handle,
    task::JoinHandle,
    time::{Instant, timeout_at},
};

const UNCONFIRMED: &str = "linux-test-drain-unconfirmed";

#[derive(Default)]
struct Registry {
    sealed: bool,
    tasks: Vec<JoinHandle<()>>,
}

/// Registry of every runtime-owned task. Registration is linearized with `seal`.
pub(super) struct Jobs {
    handle: Handle,
    registry: Mutex<Registry>,
    drain_owner: tokio::sync::Mutex<()>,
    /// Shared with every task's `PanicLatch`, so a panic latches here before its handle
    /// resolves and survives reaping of the finished handle.
    panicked: Arc<AtomicBool>,
    #[cfg(test)]
    joins: AtomicUsize,
}

/// Holds the drain owner's current batch; any handle not yet observed Ready is restored.
struct Batch<'a> {
    jobs: &'a Jobs,
    remaining: Vec<JoinHandle<()>>,
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if self.remaining.is_empty() {
            return;
        }
        match self.jobs.registry.lock() {
            Ok(mut registry) => registry.tasks.append(&mut self.remaining),
            // A poisoned registry can never confirm a drain; keep handles owned regardless.
            Err(poisoned) => poisoned.into_inner().tasks.append(&mut self.remaining),
        }
    }
}

/// Latches a task panic (unwinding drop of an armed guard) before its handle resolves: the
/// drain's flag first, then the runtime's custody/public fence.
struct PanicLatch<F: Fn()> {
    panicked: Arc<AtomicBool>,
    on_panic: F,
    armed: bool,
}

impl<F: Fn()> Drop for PanicLatch<F> {
    fn drop(&mut self) {
        if self.armed {
            self.panicked.store(true, Ordering::SeqCst);
            (self.on_panic)();
        }
    }
}

impl Jobs {
    pub(super) fn new(handle: Handle) -> Self {
        Self {
            handle,
            registry: Mutex::default(),
            drain_owner: tokio::sync::Mutex::new(()),
            panicked: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            joins: AtomicUsize::new(0),
        }
    }

    /// Seal registration; later `spawn` calls refuse without starting work.
    pub(super) fn seal(&self) {
        match self.registry.lock() {
            Ok(mut registry) => registry.sealed = true,
            Err(poisoned) => poisoned.into_inner().sealed = true,
        }
    }

    fn spawn(
        &self,
        fut: impl Future<Output = ()> + Send + 'static,
        on_panic: impl Fn() + Send + 'static,
    ) -> bool {
        let Ok(mut registry) = self.registry.lock() else {
            return false;
        };
        if registry.sealed {
            return false;
        }
        registry.tasks.retain_mut(|task| self.unobserved(task));
        let panicked = Arc::clone(&self.panicked);
        registry.tasks.push(self.handle.spawn(async move {
            let mut latch = PanicLatch {
                panicked,
                on_panic,
                armed: true,
            };
            fut.await;
            latch.armed = false;
        }));
        true
    }

    fn reap_finished(&self) {
        if let Ok(mut registry) = self.registry.lock() {
            registry.tasks.retain_mut(|task| self.unobserved(task));
        }
    }

    /// Keep a handle unless it is observed Ready now; a ready `JoinError` latches the panic
    /// before the handle is dropped, so reaping never discards a failure.
    fn unobserved(&self, task: &mut JoinHandle<()>) -> bool {
        if !task.is_finished() {
            return true;
        }
        let Some(joined) = task.now_or_never() else {
            return true;
        };
        #[cfg(test)]
        self.joins.fetch_add(1, Ordering::SeqCst);
        if joined.is_err() {
            self.panicked.store(true, Ordering::SeqCst);
        }
        false
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.registry.lock().map_or(0, |r| r.tasks.len())
    }

    /// Join every registered task under the absolute cutoff `by`. Success requires a sealed,
    /// readable registry, every handle actually observed Ready and no latched panic.
    async fn join_until(&self, by: Instant) -> Result<()> {
        let Ok(_owner) = timeout_at(by, self.drain_owner.lock()).await else {
            return Err(anyhow!(UNCONFIRMED));
        };
        loop {
            let mut batch = {
                let mut registry = self.registry.lock().map_err(|_| anyhow!(UNCONFIRMED))?;
                if !registry.sealed {
                    return Err(anyhow!(UNCONFIRMED));
                }
                Batch {
                    jobs: self,
                    remaining: std::mem::take(&mut registry.tasks),
                }
            };
            if batch.remaining.is_empty() {
                if self.panicked.load(Ordering::SeqCst) {
                    return Err(anyhow!("installed job panicked"));
                }
                return Ok(());
            }
            while let Some(task) = batch.remaining.last_mut() {
                let Ok(joined) = timeout_at(by, task).await else {
                    return Err(anyhow!(UNCONFIRMED));
                };
                batch.remaining.pop();
                #[cfg(test)]
                self.joins.fetch_add(1, Ordering::SeqCst);
                if joined.is_err() {
                    self.panicked.store(true, Ordering::SeqCst);
                }
            }
        }
    }
}

impl InstalledTestRuntime {
    /// Spawn a tracked background task linearized against the shutdown seal. A panic latches
    /// unresolved custody, fences public submissions and fails every later drain.
    pub(crate) fn spawn_tracked(&self, fut: impl Future<Output = ()> + Send + 'static) -> bool {
        if self.stopped.load(Ordering::SeqCst) {
            return false;
        }
        let (selection, release, sessions) = (
            self.selection.clone(),
            self.release.clone(),
            self.sessions.clone(),
        );
        let effects = self.effects.clone();
        self.jobs.spawn(fut, move || {
            let now = effects.now().0.utc_ms;
            let _ = release.latch_unresolved_custody(&selection, now);
            sessions.fence_public();
        })
    }

    /// Drop completed task handles; a panic stays latched on the drain and the release.
    pub(crate) fn reap_finished_jobs(&self) {
        self.jobs.reap_finished();
    }

    #[cfg(test)]
    pub(crate) fn observed_job_joins(&self) -> usize {
        self.jobs.joins.load(Ordering::SeqCst)
    }

    /// Close admission synchronously, publish one absolute cutoff to F-1, then join session
    /// work and registered jobs against that same cutoff. Dropping or timing out the returned
    /// future leaves every unjoined handle registered for a retry.
    pub(crate) fn drain_within(&self, by: Instant) -> impl Future<Output = Result<()>> + '_ {
        self.stop_accepting();
        let session = self.sessions.close_within(by);
        async move {
            let joined = timeout_at(by, async {
                let (session, jobs) = tokio::join!(session, self.jobs.join_until(by));
                session.and(jobs)
            })
            .await;
            // The shutdown fence waited out the final guard. Either this call or a
            // concurrent drain can now take the one revoke.
            let _revoke = self.release.grants.take_revoke();
            anyhow::ensure!(self.release.grants.revoke_taken(), UNCONFIRMED);
            joined.unwrap_or_else(|_| Err(anyhow!(UNCONFIRMED)))?;
            let effects = self.effects.clone();
            let release = self.release.clone();
            timeout_at(
                by,
                tokio::task::spawn_blocking(move || {
                    let retired = effects.retire_route();
                    let clock_failure_utc_ms = effects
                        .paired_clock()
                        .filter(|clock| clock.failed())
                        .map(|clock| clock.last_good().release().utc_ms);
                    release.persist_withdrawal_at_shutdown(clock_failure_utc_ms);
                    retired
                }),
            )
            .await
            .map_err(|_| anyhow!(UNCONFIRMED))??
        }
    }
}
