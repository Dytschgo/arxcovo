//! The VM store takes this registry leaf last and holds it through `SQLite` commit.
//! Activation retirement takes only the registry. Shutdown can immediately close
//! admission, but cannot deliver or acknowledge the revoke until the guard drops.
#![forbid(unsafe_code)]

use super::{EffectGrant, GrantRegistry, Inner, Ordering};
use std::sync::MutexGuard;

const COMMITTING: u8 = 4;

pub(crate) struct CheckpointGuard<'a> {
    registry: &'a GrantRegistry,
    _inner: MutexGuard<'a, Inner>,
}

impl Drop for CheckpointGuard<'_> {
    fn drop(&mut self) {
        self.registry.state.fetch_and(!COMMITTING, Ordering::SeqCst);
    }
}

impl GrantRegistry {
    pub(in crate::service::linux_test_installed) fn hold_clone_edge(
        &self,
        grant: &EffectGrant,
        now: u64,
    ) -> Option<CheckpointGuard<'_>> {
        let inner = self.inner.try_lock().ok()?;
        if now >= grant.deadline_mono_ms || !self.matches(&inner, grant, now) {
            return None;
        }
        self.state
            .compare_exchange(0, COMMITTING, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        Some(CheckpointGuard {
            registry: self,
            _inner: inner,
        })
    }
}
