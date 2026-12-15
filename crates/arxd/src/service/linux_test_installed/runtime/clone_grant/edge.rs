//! Local evidence for one bounded native preparation edge.
#![forbid(unsafe_code)]

pub(crate) use super::super::super::grants::CheckpointGuard;
use super::CloneGrant;
use crate::vm::Id;
use rustix::time::{ClockId, clock_gettime};
use std::time::{Duration, Instant};

pub(crate) struct CloneGrantEdge<'a> {
    grant: &'a CloneGrant,
    by: Instant,
}

impl CloneGrant {
    pub(crate) fn edge(
        &self,
        vm: Id,
        operation: Id,
        request_deadline: Instant,
    ) -> Option<CloneGrantEdge<'_>> {
        let expires = Duration::from_millis(self.grant.clone_deadline(vm, operation)?);
        let started = Instant::now();
        let by = started
            .checked_add(expires.checked_sub(monotonic()?)?)?
            .min(request_deadline);
        let edge = CloneGrantEdge { grant: self, by };
        edge.is_live().then_some(edge)
    }

    #[cfg(test)]
    pub(crate) fn fixture(vm: Id, operation: Id) -> (Self, std::sync::Arc<super::GrantRegistry>) {
        let registry = std::sync::Arc::new(super::GrantRegistry::new(1).unwrap());
        (
            Self::issue_native_fixture(&registry, vm, operation, [1; 32]),
            registry,
        )
    }

    #[cfg(test)]
    fn issue_native_fixture(
        registry: &std::sync::Arc<super::GrantRegistry>,
        vm: Id,
        operation: Id,
        digest: [u8; 32],
    ) -> Self {
        let grant = registry
            .issue_fixture(
                super::GrantRequest {
                    boot: vm,
                    operation,
                    kind: super::GrantKind::Clone,
                    activation_digest: digest,
                    by_mono_ms: u64::MAX,
                    receipts_expire_mono_ms: u64::MAX,
                },
                monotonic_ms().unwrap(),
            )
            .unwrap();
        Self {
            registry: registry.clone(),
            grant,
            now: Box::new(monotonic_ms),
        }
    }

    // The service fixture uses a scripted clock. Native custody uses CLOCK_MONOTONIC.
    // Arm its edge before withdrawal, on the very same registry.
    #[cfg(test)]
    pub(crate) fn arm_native_fixture<F: FnOnce(&CloneGrantEdge<'_>)>(
        &self,
        vm: Id,
        operation: Id,
        digest: [u8; 32],
        check: F,
    ) -> impl FnOnce() + use<F> {
        let grant = Self::issue_native_fixture(&self.registry, vm, operation, digest);
        let by = grant
            .edge(vm, operation, Instant::now() + Duration::from_secs(5))
            .unwrap()
            .deadline();
        move || {
            assert!(
                Instant::now() < by,
                "native grant expired before withdrawal check"
            );
            check(&CloneGrantEdge { grant: &grant, by });
        }
    }
}

impl CloneGrantEdge<'_> {
    pub(crate) fn deadline(&self) -> Instant {
        self.by
    }

    pub(crate) fn is_live(&self) -> bool {
        self.hold().is_some()
    }

    pub(crate) fn hold(&self) -> Option<CheckpointGuard<'_>> {
        let guard = self
            .grant
            .registry
            .hold_clone_edge(&self.grant.grant, monotonic_ms()?)?;
        (Instant::now() < self.by).then_some(guard)
    }
}

fn monotonic() -> Option<Duration> {
    let time = clock_gettime(ClockId::Monotonic);
    Some(Duration::new(
        time.tv_sec.try_into().ok()?,
        time.tv_nsec.try_into().ok()?,
    ))
}

fn monotonic_ms() -> Option<u64> {
    monotonic()?.as_millis().try_into().ok()
}
