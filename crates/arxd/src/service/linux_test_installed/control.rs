//! Private non-MCP `ARXQ` control handler and lazy inactive-baseline entry on the installed Linux socket.
#![forbid(unsafe_code)]

use super::{
    InstalledLinuxSelection, InstalledTestEffects, InstalledTestRuntime,
    runtime::ControlPeerBinding, slot::LazySlot,
};
use crate::service::owner_cli::linux_test::{ACK, Outcome, QualifyEvidence, Request, Verb};
use anyhow::{Result, bail};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub(crate) type StagedPeerCheck = Arc<dyn Fn(u32, u32, &str) -> bool + Send + Sync>;
pub(crate) type LazyEffectsFactory =
    Arc<dyn Fn() -> Option<Arc<dyn InstalledTestEffects>> + Send + Sync>;
/// Staged peer check after kernel credentials: the authenticated stage digest pinned at `ACK`,
/// or `None` to refuse before `ACK`.
pub(crate) type StagePin = Arc<dyn Fn(u32, u32, &str) -> Option<[u8; 32]> + Send + Sync>;
/// Lazy effects for an explicit request from a staged peer, composed only from the stage whose
/// digest was pinned at `ACK` (a stage exchanged after `ACK` refuses).
pub(crate) type StagedEffects =
    Arc<dyn Fn([u8; 32]) -> Option<Arc<dyn InstalledTestEffects>> + Send + Sync>;

/// Service-owned zero-I/O control entry bridging eager active runtimes and the lazy
/// inactive-baseline `ARXQ` route without opening VM DBs or schedulers on absent/disabled startup.
/// Both paths go through one `LazySlot` (alignment §4.3): one construction lock, a spawn-free
/// open, registration before background work, and drain of whatever was registered.
pub(crate) struct InstalledControlEntry {
    selection: Arc<InstalledLinuxSelection>,
    state_root: PathBuf,
    stopped: Arc<AtomicBool>,
    slot: Arc<LazySlot<InstalledTestRuntime>>,
    staged_peer: StagePin,
    lazy_effects: StagedEffects,
    close_launch: Box<dyn Fn() -> bool + Send + Sync>,
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
use super::launch::close_launch_slot;

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
)))]
fn close_launch_slot() -> bool {
    true
}

impl InstalledControlEntry {
    pub(crate) fn new(
        selection: Arc<InstalledLinuxSelection>,
        state_root: PathBuf,
        staged_peer: StagePin,
        lazy_effects: StagedEffects,
    ) -> Arc<Self> {
        Arc::new(Self {
            selection,
            state_root,
            stopped: Arc::default(),
            slot: Arc::default(),
            staged_peer,
            lazy_effects,
            close_launch: Box::new(close_launch_slot),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_launch_port<P: Send + 'static, C: Send + 'static>(
        &mut self,
        port: crate::service::launch::controller::LaunchPort<P, C>,
    ) {
        self.close_launch = Box::new(move || port.close());
    }

    pub(crate) fn current_runtime(&self) -> Option<Arc<InstalledTestRuntime>> {
        self.slot.registered()
    }

    /// Composes P0 and opens P1/P2 under the same slot lock, at startup or for `ARXQ`.
    /// Runtime jobs start only after registration.
    pub(crate) async fn open_runtime(
        self: &Arc<Self>,
        compose: impl FnOnce() -> Option<Arc<dyn InstalledTestEffects>> + Send + 'static,
    ) -> Result<Option<Arc<InstalledTestRuntime>>> {
        self.open_checked_runtime(move || Ok(compose())).await
    }

    pub(crate) async fn open_checked_runtime(
        self: &Arc<Self>,
        compose: impl FnOnce() -> Result<Option<Arc<dyn InstalledTestEffects>>> + Send + 'static,
    ) -> Result<Option<Arc<InstalledTestRuntime>>> {
        let state_root = self.state_root.clone();
        let selection = self.selection.clone();
        let handle = tokio::runtime::Handle::current();
        let stop = self.stopped.clone();
        self.slot
            .get_or_open(move || {
                compose()?
                    .map(|effects| {
                        InstalledTestRuntime::open_cancellable(
                            &state_root,
                            selection,
                            effects,
                            handle,
                            &stop,
                        )
                    })
                    .transpose()
            })
            .await
    }

    /// Closes TEST for this service lifetime without the service shutdown fence (alignment
    /// §4.4): no runtime opens, `ARXQ` refuses before `ACK`, and the selection drops its
    /// enrollment so listeners keep only the ordinary surface.
    pub(crate) fn close_test(&self) -> Result<()> {
        let closed = self.stop_test();
        self.selection.replace(None)?;
        anyhow::ensure!(closed, "TEST launch slot did not close");
        Ok(())
    }

    /// Stop the registered runtime before closing the selection. When there is no
    /// runtime, the slot's stop flag prevents an in-flight open from admitting work.
    pub(crate) fn stop_accepting(&self) {
        // The main controller retains any close failure as a terminal Layout exit.
        let _ = self.stop_test();
        self.selection.close();
    }

    fn stop_test(&self) -> bool {
        self.stopped.store(true, Ordering::SeqCst);
        self.slot.stop();
        (self.close_launch)()
    }

    /// Drain whichever runtime was registered (eagerly at startup or lazily via `ARXQ`),
    /// waiting out an in-flight open first.
    pub(crate) async fn drain_within(&self, by: tokio::time::Instant) -> Result<()> {
        self.stop_accepting();
        self.slot.drain_within(by).await
    }

    /// The peer binding, plus the stage digest pinned at `ACK` when no runtime is open yet.
    fn authenticate_peer(
        &self,
        uid: u32,
        gid: u32,
        principal: &str,
    ) -> Option<(ControlPeerBinding, Option<[u8; 32]>)> {
        if self.stopped.load(Ordering::SeqCst) {
            return None;
        }
        if let Some(rt) = self.slot.current() {
            return rt
                .authenticate_control_peer(uid, gid, principal)
                .map(|binding| (binding, None));
        }
        let pinned = (self.staged_peer)(uid, gid, principal)?;
        let binding = ControlPeerBinding {
            uid,
            gid,
            principal: principal.to_owned(),
            incarnation: self.selection.snapshot().incarnation,
        };
        Some((binding, Some(pinned)))
    }

    async fn get_or_open_runtime(
        self: &Arc<Self>,
        pinned: Option<[u8; 32]>,
    ) -> Result<Option<Arc<InstalledTestRuntime>>> {
        if self.stopped.load(Ordering::SeqCst) {
            return Ok(None);
        }
        if let Some(rt) = self.slot.current() {
            return Ok(Some(rt));
        }
        // A peer authenticated against a runtime that has since closed holds no stage pin.
        let compose = self.lazy_effects.clone();
        self.open_runtime(move || pinned.and_then(|digest| compose(digest)))
            .await
    }

    /// The runtime a read-only recovery readback may consult: only one already registered.
    /// A readback never composes effects, opens a runtime or creates TEST state.
    fn readback_runtime(&self) -> Option<Arc<InstalledTestRuntime>> {
        if self.stopped.load(Ordering::SeqCst) {
            return None;
        }
        self.current_runtime()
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
    let Some((peer_binding, pinned)) = entry.authenticate_peer(uid, gid, principal) else {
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
    let outcome = match request {
        // Recovery readback is read-only: it is answered only by a runtime that is already
        // open, never by lazily composing one from the stage pinned at `ACK`.
        Request::Readback { request } => {
            let data = entry
                .readback_runtime()
                .and_then(|runtime| runtime.readback(&peer_binding, &request));
            match data {
                Some(data) => {
                    let _ = Outcome::send_readback(data, &mut stream).await;
                    return Ok(());
                }
                None => Outcome::Refused,
            }
        }
        request => match entry.get_or_open_runtime(pinned).await {
            Ok(Some(runtime)) => runtime.execute_control(&peer_binding, request).await,
            Ok(None) if verb == Verb::Qualify => {
                let _ = QualifyEvidence::OpenUnavailable {}.send(&mut stream).await;
                return Ok(());
            }
            Err(error) if verb == Verb::Qualify => {
                let _ = open_failure(&error).send(&mut stream).await;
                return Ok(());
            }
            Ok(None) => Outcome::Refused,
            Err(_) => Outcome::Unconfirmed,
        },
    };
    let _ = outcome.send(verb, &mut stream).await;
    Ok(())
}

// Only a typed marker from this open can attest to the gate. Never forward error text.
fn open_failure(error: &anyhow::Error) -> QualifyEvidence {
    error
        .downcast_ref::<QualifyEvidence>()
        .copied()
        .unwrap_or(QualifyEvidence::OpenFailed {})
}

/// Helper to reject an `ARXQ` stream when no installed Linux TEST control entry is configured.
pub(crate) fn refuse_unconfigured_control() -> anyhow::Error {
    anyhow::anyhow!("linux-test-control-unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test]
    async fn failed_store_open_returns_only_fixed_evidence_before_p3() {
        use crate::service::{
            linux_test_installed::NativeDormantEffects,
            linux_test_vm_enrollment::tests::active_for_peer,
        };

        // A file in place of the state directory fails before route binding.
        let file = tempfile::NamedTempFile::new().unwrap();
        let enrollment = Arc::new(active_for_peer(1000, 1000));
        let effects: Arc<dyn InstalledTestEffects> =
            Arc::new(NativeDormantEffects::new(enrollment));
        let entry = InstalledControlEntry::new(
            Arc::default(),
            file.path().to_owned(),
            Arc::new(|_, _, _| Some([1; 32])),
            Arc::new(move |_| Some(effects.clone())),
        );
        let (mut client, server) = tokio::io::duplex(512);
        client
            .write_all(b"\0\0\0\x12{\"verb\":\"qualify\"}")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        serve_control_stream(server, entry.clone(), Some((1000, 1000)), "owner")
            .await
            .unwrap();
        let mut reply = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut reply)
            .await
            .unwrap();
        assert!(entry.current_runtime().is_none());
        assert!(reply.starts_with(ACK));
        assert_eq!(
            &reply[ACK.len() + 4..],
            br#"{"outcome":"unconfirmed","evidence":{"reason":"open_failed"}}"#
        );
    }

    /// The stage pinned at `ACK` is the only one a lazy open composes from: a stage exchanged
    /// between `ACK` and the request, or a peer the stage does not name, opens nothing.
    #[tokio::test]
    async fn lazy_open_composes_only_from_the_stage_pinned_at_ack() {
        let current = Arc::new(Mutex::new([1_u8; 32]));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let pin: StagePin = {
            let current = current.clone();
            Arc::new(move |uid, _, _| (uid == 7).then(|| *current.lock().unwrap()))
        };
        let effects: StagedEffects = {
            let (current, seen) = (current.clone(), seen.clone());
            Arc::new(move |pinned| {
                seen.lock().unwrap().push(pinned);
                // A real factory re-reads the stage and refuses a different digest.
                (pinned == *current.lock().unwrap()).then_some(())?;
                None
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let entry = InstalledControlEntry::new(
            Arc::new(InstalledLinuxSelection::default()),
            dir.path().to_path_buf(),
            pin,
            effects,
        );
        assert!(
            entry.authenticate_peer(8, 7, "owner").is_none(),
            "unnamed peer"
        );
        let (_, pinned) = entry.authenticate_peer(7, 7, "owner").unwrap();
        assert_eq!(pinned, Some([1; 32]));
        *current.lock().unwrap() = [2; 32];
        assert!(entry.get_or_open_runtime(pinned).await.unwrap().is_none());
        assert!(entry.get_or_open_runtime(None).await.unwrap().is_none());
        assert_eq!(
            *seen.lock().unwrap(),
            [[1; 32]],
            "an unpinned request never composes"
        );
        assert!(entry.current_runtime().is_none());
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "no TEST state"
        );
    }

    /// O1: a recovery readback from a staged peer with no open runtime refuses without
    /// composing effects, opening the runtime or creating any TEST directory or database.
    #[tokio::test]
    async fn readback_without_open_runtime_refuses_and_never_lazily_opens() {
        let composed = Arc::new(Mutex::new(0_u32));
        let pin: StagePin = Arc::new(|_, _, _| Some([1; 32]));
        let effects: StagedEffects = {
            let composed = composed.clone();
            Arc::new(move |_| {
                *composed.lock().unwrap() += 1;
                None
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let entry = InstalledControlEntry::new(
            Arc::new(InstalledLinuxSelection::default()),
            dir.path().join("linux-test"),
            pin,
            effects,
        );
        let payload = format!(
            r#"{{"verb":"readback","payload":{{"purpose":"readback","version":1,"challenge":"{}","expires_utc_ms":1,"expires_monotonic_ms":1}},"signature":"{}"}}"#,
            "11".repeat(32),
            "22".repeat(64),
        );
        let (mut client, server) = tokio::io::duplex(4096);
        let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
        client.write_all(&len).await.unwrap();
        client.write_all(payload.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        serve_control_stream(server, entry.clone(), Some((7, 7)), "owner")
            .await
            .unwrap();
        let mut reply = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut reply)
            .await
            .unwrap();
        assert!(reply.starts_with(ACK), "the staged peer was acknowledged");
        let body = String::from_utf8_lossy(&reply[ACK.len()..]);
        assert!(body.contains(r#""outcome":"refused""#), "reply: {body}");
        assert_eq!(*composed.lock().unwrap(), 0, "no lazy compose");
        assert!(entry.current_runtime().is_none(), "no runtime opened");
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "no TEST directory or database"
        );
    }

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
