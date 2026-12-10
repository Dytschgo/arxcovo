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
        let grant = registry
            .issue_fixture(
                super::GrantRequest {
                    boot: vm,
                    operation,
                    kind: super::GrantKind::Clone,
                    activation_digest: [1; 32],
                    by_mono_ms: u64::MAX,
                    receipts_expire_mono_ms: u64::MAX,
                },
                monotonic_ms().unwrap(),
            )
            .unwrap();
        (
            Self {
                registry: registry.clone(),
                grant,
                now: Box::new(monotonic_ms),
            },
            registry,
        )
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
