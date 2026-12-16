//! The original request, before Tx 1 assigns a VM or operation for Clone grants.
#![forbid(unsafe_code)]

use super::{InstalledTestRuntime, IntakeBinding, ReleaseCommitGuard, ReplyLifecycle};
use anyhow::{Result, ensure};
use rusqlite::Connection;
use std::{sync::Arc, time::Instant};

pub(crate) enum CreateAuthority {
    Live {
        runtime: Arc<InstalledTestRuntime>,
        binding: IntakeBinding,
        digest: [u8; 32],
        reply: Arc<ReplyLifecycle>,
    },
    #[cfg(all(
        test,
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    Fixture,
}

impl CreateAuthority {
    pub(crate) fn check_open(&self, by: Instant) -> Result<()> {
        ensure!(Instant::now() < by, "create admission expired");
        match self {
            Self::Live { runtime, reply, .. } => ensure!(
                !runtime.stopped.load(std::sync::atomic::Ordering::SeqCst)
                    && !runtime.release.grants.closing()
                    && !reply.cancelled_before_reply(),
                "create admission closed"
            ),
            #[cfg(all(
                test,
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64",
                any(target_env = "gnu", target_env = "musl")
            ))]
            Self::Fixture => {}
        }
        Ok(())
    }

    pub(crate) fn hold(
        &self,
        db: Option<&Connection>,
        by: Instant,
    ) -> Result<Option<ReleaseCommitGuard<'_>>> {
        ensure!(Instant::now() < by, "create admission expired");
        match self {
            Self::Live {
                runtime,
                binding,
                digest,
                reply,
            } => {
                let held = runtime
                    .hold_live_release_for(binding, *digest, reply, db)
                    .map_err(|_| anyhow::anyhow!("create admission closed"))?;
                self.check_open(by)?;
                Ok(Some(held))
            }
            #[cfg(all(
                test,
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64",
                any(target_env = "gnu", target_env = "musl")
            ))]
            Self::Fixture => Ok(None),
        }
    }

    // The registry is the last lock. Only use this for a commit or publication,
    // never across manager or writer IPC.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(crate) fn checkpoint(
        &self,
        db: Option<&Connection>,
        by: Instant,
    ) -> Result<Option<(super::CheckpointGuard<'_>, ReleaseCommitGuard<'_>)>> {
        let held = self.hold(db, by)?;
        match self {
            Self::Live { runtime, .. } => {
                let held = held.ok_or_else(|| anyhow::anyhow!("missing create release"))?;
                let checkpoint = runtime
                    .release
                    .grants
                    .hold_create_checkpoint(&held)
                    .ok_or_else(|| anyhow::anyhow!("create checkpoint closed"))?;
                ensure!(Instant::now() < by, "create admission expired");
                Ok(Some((checkpoint, held)))
            }
            #[cfg(all(
                test,
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64",
                any(target_env = "gnu", target_env = "musl")
            ))]
            Self::Fixture => Ok(None),
        }
    }
}
