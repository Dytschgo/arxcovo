//! Per-operation Clone grants for one admitted create (alignment §4.6): each `acquire` re-runs
//! the full live release predicate, registers one exact grant while that guard is held and
//! drops the guard; the storage runner compares the grant again (`is_live`) immediately before
//! each guarded syscall. Child of `runtime`, so it shares the runtime's private grant registry.
#![forbid(unsafe_code)]

use super::{
    super::grants::{EffectGrant, GrantKind, GrantRegistry, GrantRequest},
    InstalledTestRuntime, IntakeBinding, ReplyLifecycle, mono_ms,
};
use crate::vm::Id;
use std::sync::Arc;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) mod edge;

/// Per-operation Clone grant source for one admitted create. Each `acquire` re-runs the full
/// live release predicate, holds its guard while registering one exact grant, and drops it.
pub(crate) struct CloneGrants {
    pub(super) runtime: Arc<InstalledTestRuntime>,
    pub(super) binding: IntakeBinding,
    pub(super) digest: [u8; 32],
    pub(super) reply: Arc<ReplyLifecycle>,
    pub(super) subject: (Id, Id),
}

/// One issued Clone grant; `is_live` is the final comparison immediately before an effect.
pub(crate) struct CloneGrant {
    registry: Arc<GrantRegistry>,
    grant: EffectGrant,
    now: Box<dyn Fn() -> Option<u64> + Send + Sync>,
}

impl CloneGrants {
    #[cfg(test)]
    pub(crate) fn fixture(
        runtime: Arc<InstalledTestRuntime>,
        binding: IntakeBinding,
        digest: [u8; 32],
    ) -> Self {
        Self {
            runtime,
            binding,
            digest,
            reply: ReplyLifecycle::new(tokio_util::sync::CancellationToken::new()),
            subject: ([0xa1; 16], [0xa2; 16]),
        }
    }

    pub(crate) fn acquire(&self) -> Option<CloneGrant> {
        let rt = &self.runtime;
        let held = rt
            .hold_live_release_for(&self.binding, self.digest, &self.reply, None)
            .ok()?;
        let req = GrantRequest {
            boot: self.subject.0,
            operation: self.subject.1,
            kind: GrantKind::Clone,
            activation_digest: self.digest,
            by_mono_ms: u64::MAX,
            receipts_expire_mono_ms: u64::MAX,
        };
        let grant = rt
            .release
            .grants
            .issue_held(&held, req, mono_ms(&*rt.effects)?)?;
        drop(held);
        let (registry, effects) = (rt.release.grants.clone(), rt.effects.clone());
        Some(CloneGrant {
            registry,
            grant,
            now: Box::new(move || mono_ms(&*effects)),
        })
    }
}

impl CloneGrant {
    #[cfg(test)]
    pub(crate) fn hold_fixture_checkpoint(
        &self,
        now: u64,
    ) -> Option<super::super::grants::CheckpointGuard<'_>> {
        self.registry.hold_clone_edge(&self.grant, now)
    }

    #[cfg(test)]
    pub(crate) fn fixture_checkpoint_admission_sealed(&self) -> bool {
        self.registry.closing()
    }

    pub(crate) fn is_live(&self) -> bool {
        (self.now)().is_some_and(|now| self.registry.admits(&self.grant, now))
    }
}
