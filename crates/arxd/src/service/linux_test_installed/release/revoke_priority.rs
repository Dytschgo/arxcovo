//! Revoke priority over `ReleaseGate.state`: a revoke that announced itself before locking the
//! gate linearizes before every later live-release hold, even when the thread that just released
//! the gate re-locks it first (`std::sync::Mutex` makes no fairness promise).
#![forbid(unsafe_code)]

use std::sync::{
    Condvar, LockResult, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicUsize, Ordering},
};

/// Revokes queued on (or inside) the gate, and the signal that the last one retired.
#[derive(Default)]
pub(super) struct RevokePriority {
    queued: AtomicUsize,
    retired: Condvar,
}

/// One queued revoke. Dropping it on any return path or unwind retires it under the gate lock.
pub(super) struct RevokeTurn<'a, T> {
    priority: &'a RevokePriority,
    gate: &'a Mutex<T>,
}

impl RevokePriority {
    /// Announce a revoke BEFORE it locks `gate`. Bind the turn before the gate guard so the guard
    /// drops first and the retirement below can take the lock.
    #[must_use]
    pub(super) fn enter<'a, T>(&'a self, gate: &'a Mutex<T>) -> RevokeTurn<'a, T> {
        self.queued.fetch_add(1, Ordering::SeqCst);
        RevokeTurn {
            priority: self,
            gate,
        }
    }

    /// Release `guard` while any revoke is queued and re-acquire it once all have retired. Only
    /// live-release holds call this; a revoke never waits here.
    pub(super) fn yield_to<'a, T>(
        &self,
        mut guard: MutexGuard<'a, T>,
    ) -> LockResult<MutexGuard<'a, T>> {
        while self.queued.load(Ordering::SeqCst) > 0 {
            guard = self.retired.wait(guard)?;
        }
        Ok(guard)
    }

    #[cfg(test)]
    pub(super) fn queued(&self) -> usize {
        self.queued.load(Ordering::SeqCst)
    }
}

impl<T> Drop for RevokeTurn<'_, T> {
    fn drop(&mut self) {
        // Retire under the gate lock, poisoned or not: a holder that saw `queued > 0` under the
        // lock is already parked in `wait` (which released it) or re-checks after this, so the
        // wakeup cannot be lost.
        let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.priority.queued.fetch_sub(1, Ordering::SeqCst);
        self.priority.retired.notify_all();
    }
}
