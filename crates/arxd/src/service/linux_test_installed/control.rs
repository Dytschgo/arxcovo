//! Private non-MCP `ARXQ` control handler and lazy inactive-baseline entry on the installed Linux socket.
#![forbid(unsafe_code)]

use super::{
    InstalledLinuxSelection, InstalledTestEffects, InstalledTestRuntime,
    runtime::ControlPeerBinding,
};
use crate::service::owner_cli::linux_test::{ACK, Outcome, Request};
use anyhow::{Result, bail};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub(crate) type StagedPeerCheck = Arc<dyn Fn(u32, u32, &str) -> bool + Send + Sync>;
pub(crate) type LazyEffectsFactory =
    Arc<dyn Fn() -> Option<Arc<dyn InstalledTestEffects>> + Send + Sync>;

/// Service-owned zero-I/O control entry bridging eager active runtimes and the lazy
/// inactive-baseline `ARXQ` route without opening VM DBs or schedulers on absent/disabled startup.
pub(crate) struct InstalledControlEntry {
    selection: Arc<InstalledLinuxSelection>,
    state_root: PathBuf,
    stopped: AtomicBool,
    runtime: Mutex<Option<Arc<InstalledTestRuntime>>>,
    staged_peer: StagedPeerCheck,
    lazy_effects: LazyEffectsFactory,
}

impl InstalledControlEntry {
    pub(crate) fn new(
        selection: Arc<InstalledLinuxSelection>,
        state_root: PathBuf,
        initial_runtime: Option<Arc<InstalledTestRuntime>>,
        staged_peer: StagedPeerCheck,
        lazy_effects: LazyEffectsFactory,
    ) -> Arc<Self> {
        Arc::new(Self {
            selection,
            state_root,
            stopped: AtomicBool::new(false),
            runtime: Mutex::new(initial_runtime),
            staged_peer,
            lazy_effects,
        })
    }

    pub(crate) fn current_runtime(&self) -> Option<Arc<InstalledTestRuntime>> {
        self.runtime.lock().ok().and_then(|slot| slot.clone())
    }

    /// Synchronous lock-free shutdown fence: never waits on VM/store mutexes.
    pub(crate) fn stop_accepting(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.selection.close();
        if let Ok(slot) = self.runtime.try_lock()
            && let Some(rt) = slot.as_ref()
        {
            rt.stop_accepting();
        }
    }

    /// Drain whichever runtime was opened (eagerly at startup or lazily via `ARXQ`).
    pub(crate) async fn drain_within(&self, by: tokio::time::Instant) -> Result<()> {
        self.stop_accepting();
        let runtime = self.current_runtime();
        if let Some(rt) = runtime {
            rt.drain_within(by).await?;
        }
        Ok(())
    }

    fn authenticate_peer(&self, uid: u32, gid: u32, principal: &str) -> Option<ControlPeerBinding> {
        if self.stopped.load(Ordering::SeqCst) {
            return None;
        }
        if let Some(rt) = self.current_runtime() {
            return rt.authenticate_control_peer(uid, gid, principal);
        }
        if !(self.staged_peer)(uid, gid, principal) {
            return None;
        }
        Some(ControlPeerBinding {
            uid,
            gid,
            principal: principal.to_owned(),
            incarnation: self.selection.snapshot().incarnation,
        })
    }

    async fn get_or_open_runtime(self: &Arc<Self>) -> Result<Option<Arc<InstalledTestRuntime>>> {
        if self.stopped.load(Ordering::SeqCst) {
            return Ok(None);
        }
        if let Some(rt) = self.current_runtime() {
            return Ok(Some(rt));
        }
        let Some(effects) = (self.lazy_effects)() else {
            return Ok(None);
        };
        let state_root = self.state_root.clone();
        let selection = self.selection.clone();
        let handle = tokio::runtime::Handle::current();
        let opened = tokio::task::spawn_blocking(move || {
            InstalledTestRuntime::open(&state_root, selection, effects, handle)
        })
        .await??;
        let registered = {
            let mut slot = self
                .runtime
                .lock()
                .map_err(|_| anyhow::anyhow!("installed control entry unavailable"))?;
            if self.stopped.load(Ordering::SeqCst) {
                opened.stop_accepting();
                return Ok(None);
            }
            if let Some(existing) = slot.as_ref() {
                opened.stop_accepting();
                existing.clone()
            } else {
                *slot = Some(opened.clone());
                opened
            }
        };
        registered.start_background();
        Ok(Some(registered))
    }
}

/// Handle one private `ARXQ` control stream on the installed Linux socket.
/// The caller has already read and validated the 70-byte `ARXQ <64-hex>\n`
/// preamble within `AUTH_TIMEOUT` and authenticated `principal` against the
/// service agent registry. This path NEVER enters `rmcp`.
pub(crate) async fn serve_control_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    entry: Arc<InstalledControlEntry>,
    peer: Option<(u32, u32)>,
    principal: &str,
) -> Result<()> {
    // Control client requires validated staged/active binding AND kernel UID/GID/principal
    // before ACK. Wrong role or missing credentials close before ACK with zero effects.
    let Some((uid, gid)) = peer else {
        bail!("linux-test-control-peer-missing");
    };
    let Some(peer_binding) = entry.authenticate_peer(uid, gid, principal) else {
        bail!("linux-test-control-peer-rejected");
    };
    tokio::time::timeout(crate::local::AUTH_TIMEOUT, stream.write_all(ACK))
        .await
        .map_err(|_| anyhow::anyhow!("linux-test-control-ack-timeout"))??;

    #[cfg(all(test, windows))]
    let Ok(request) = Request::read_without_eof_for_windows_pipe(&mut stream).await else {
        return Ok(());
    };
    #[cfg(not(all(test, windows)))]
    let Ok(request) = Request::read(&mut stream).await else {
        return Ok(());
    };
    let verb = request.verb();
    let outcome = match entry.get_or_open_runtime().await {
        Ok(Some(runtime)) => runtime.execute_control(&peer_binding, request).await,
        Ok(None) => Outcome::Refused,
        Err(_) => Outcome::Unconfirmed,
    };
    let _ = outcome.send(verb, &mut stream).await;
    Ok(())
}

/// Helper to reject an `ARXQ` stream when no installed Linux TEST control entry is configured.
pub(crate) fn refuse_unconfigured_control() -> anyhow::Error {
    anyhow::anyhow!("linux-test-control-unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn arxq_request_read_accepts_clean_eof_and_rejects_trailing_bytes() {
        let payload = br#"{"verb":"qualify"}"#;
        let len = u32::try_from(payload.len()).unwrap().to_be_bytes();

        // Clean single frame followed by EOF succeeds.
        let (mut client, mut server) = tokio::io::duplex(256);
        let write = async {
            client.write_all(&len).await.unwrap();
            client.write_all(payload).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let ((), parsed) = tokio::join!(write, Request::read(&mut server));
        assert!(
            parsed.is_ok(),
            "clean single ARXQ frame with EOF must parse"
        );

        // Any trailing byte after the framed request must be rejected.
        let (mut client, mut server) = tokio::io::duplex(256);
        let write = async {
            client.write_all(&len).await.unwrap();
            client.write_all(payload).await.unwrap();
            client.write_all(b"x").await.unwrap();
            client.shutdown().await.unwrap();
        };
        let ((), parsed) = tokio::join!(write, Request::read(&mut server));
        assert!(parsed.is_err(), "trailing bytes after ARXQ frame must fail");
    }
}
