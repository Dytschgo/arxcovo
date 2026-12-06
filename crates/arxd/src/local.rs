//! Authenticated local transport; executor selection stays internal to startup.
use anyhow::{Context, Result, bail};
use rmcp::{ServiceExt, transport::async_rw::AsyncRwTransport};
use serde::Deserialize;
use std::{io::Read, path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

#[cfg(any(target_os = "linux", test))]
use crate::service::linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment;

#[cfg(windows)]
#[path = "local_windows.rs"]
mod platform;
#[cfg(unix)]
#[path = "local_unix.rs"]
mod platform;

#[cfg(windows)]
pub use platform::{ForegroundBridge, ForegroundBridgeError, bind_foreground_bridge};
#[cfg(windows)]
pub(crate) use platform::{current_identity, kernel_server_pid, sid_text};

pub(crate) use platform::owned as require_owner;

pub(crate) fn vm_supervisor_identity() -> Result<String> {
    #[cfg(windows)]
    return current_identity();
    #[cfg(unix)]
    Ok(crate::unix_ffi::effective_uid().to_string())
}

pub const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
pub const FRAME_TIMEOUT: Duration = Duration::from_mins(5);
// A 4 KiB vault script can occupy 24 KiB when each byte is JSON-escaped.
// The rest is headroom for the JSON-RPC envelope and its terminating newline.
pub const FRAME_LIMIT: usize = 32 * 1024;
pub const RESPONSE_LIMIT: usize = 65536;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub address: String,
    /// Windows SID or Unix decimal UID allowed to connect at the OS boundary.
    pub client_identity: String,
}
impl Endpoint {
    /// # Errors
    ///
    /// Returns an error when the platform rejects the address or client identity.
    pub fn validate(&self) -> Result<()> {
        platform::validate_address(&self.address)?;
        platform::validate_identity(&self.client_identity)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub address: String,
    pub expected_server_identity: String,
    // Kept in the private configuration, never accepted through argv or environment.
    token: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientFile {
    address: String,
    expected_server_identity: String,
    token: String,
    #[cfg(target_os = "linux")]
    delegated: Option<platform::delegated::Profile>,
}

pub struct LoadedClient {
    ordinary: ClientConfig,
    #[cfg(target_os = "linux")]
    delegated: Option<platform::delegated::Profile>,
}

impl LoadedClient {
    #[cfg(windows)]
    #[must_use]
    pub fn address(&self) -> &str {
        &self.ordinary.address
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) use platform::delegated::endpoint_controls;
#[cfg(target_os = "linux")]
pub(crate) use platform::delegated::{AgentListener, Profile, group_member};

pub(crate) use platform::owned;

pub(crate) fn private_file(path: &Path) -> Result<Vec<u8>> {
    crate::config::checked_path(path)?;
    crate::security::private(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("parent required"))?;
    crate::security::private(parent)?;
    platform::owned(path)?;
    platform::owned(parent)?;
    if !path.is_file() {
        bail!("file required");
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(16385)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        bail!("configuration too large");
    }
    Ok(bytes)
}
impl ClientConfig {
    /// # Errors
    ///
    /// Returns an error when the private file, JSON, address, identity, or 64-hex token is invalid.
    pub fn load(path: &Path) -> Result<LoadedClient> {
        let file: ClientFile = serde_json::from_slice(&private_file(path)?)
            .map_err(|_| anyhow::anyhow!("invalid client configuration"))?;
        let value = Self {
            address: file.address,
            expected_server_identity: file.expected_server_identity,
            token: file.token,
        };
        #[cfg(target_os = "linux")]
        match &file.delegated {
            Some(profile) => platform::delegated::validate(&value, profile)?,
            None => platform::validate_address(&value.address)?,
        }
        #[cfg(not(target_os = "linux"))]
        platform::validate_address(&value.address)?;
        platform::validate_identity(&value.expected_server_identity)?;
        if value.token.len() != 64
            || !value
                .token
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            bail!("invalid credential");
        }
        Ok(LoadedClient {
            ordinary: value,
            #[cfg(target_os = "linux")]
            delegated: file.delegated,
        })
    }
}

// Credential-query failure is a rejected peer, never an authenticated fallback.
fn verified_peer<S>(stream: S, identity_matches: &Result<bool>) -> Option<S> {
    match identity_matches {
        Ok(true) => Some(stream),
        _ => None,
    }
}

/// Exposed for the daemon and tests; construction reserves the endpoint exclusively.
// None is a rejected/disconnected peer; Err is a listener failure.
pub(crate) trait Acceptor {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn accept(&mut self) -> impl std::future::Future<Output = Result<Option<Self::Stream>>> + Send;

    #[cfg(any(target_os = "linux", test))]
    fn linux_peer(&self, _stream: &Self::Stream) -> Option<LinuxPeer> {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy)]
pub(crate) struct LinuxPeer {
    uid: u32,
    gid: u32,
}

pub struct Listener {
    inner: platform::Listener,
    pins: Vec<crate::service::native::Observed>,
    #[cfg(target_os = "linux")]
    linux_test_vm: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
}
impl Acceptor for Listener {
    type Stream = <platform::Listener as Acceptor>::Stream;
    fn accept(&mut self) -> impl std::future::Future<Output = Result<Option<Self::Stream>>> + Send {
        self.inner.accept()
    }

    #[cfg(target_os = "linux")]
    fn linux_peer(&self, stream: &Self::Stream) -> Option<LinuxPeer> {
        let cred = stream.peer_cred().ok()?;
        Some(LinuxPeer {
            uid: cred.uid(),
            gid: cred.gid(),
        })
    }
}

/// A real listener whose next accept fails once `trip` is notified, to
/// witness fatal listener handling through the actual local transport.
#[cfg(test)]
pub(crate) struct TripAcceptor {
    inner: Listener,
    trip: Arc<tokio::sync::Notify>,
}

#[cfg(test)]
impl TripAcceptor {
    pub(crate) fn new(inner: Listener, trip: Arc<tokio::sync::Notify>) -> Self {
        Self { inner, trip }
    }
}

#[cfg(test)]
impl Acceptor for TripAcceptor {
    type Stream = <Listener as Acceptor>::Stream;
    async fn accept(&mut self) -> Result<Option<Self::Stream>> {
        tokio::select! {
            biased;
            () = self.trip.notified() => bail!("listener failed"),
            stream = self.inner.accept() => stream,
        }
    }
}
impl Listener {
    /// # Errors
    ///
    /// Returns an error when endpoint validation or the platform bind fails.
    pub fn bind(endpoint: &Endpoint) -> Result<Self> {
        endpoint.validate()?;
        Ok(Self {
            inner: platform::Listener::bind(endpoint)?,
            pins: Vec::new(),
            #[cfg(target_os = "linux")]
            linux_test_vm: None,
        })
    }
    pub(crate) fn bind_service(
        layout: &crate::service::layout::Layout,
        client: String,
    ) -> Result<Self> {
        crate::service::native::require_service_identity()?;
        let endpoint = Endpoint {
            address: layout
                .endpoint()
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("endpoint"))?
                .into(),
            client_identity: client,
        };
        platform::validate_identity(&endpoint.client_identity)?;
        #[cfg(unix)]
        let pins = vec![crate::service::native::endpoint_guard(layout)?];
        #[cfg(windows)]
        let pins = Vec::new();
        Ok(Self {
            inner: platform::Listener::bind_service(&endpoint)?,
            pins,
            #[cfg(target_os = "linux")]
            linux_test_vm: None,
        })
    }

    /// Bind the installed Linux endpoint to the enrolled owner when selected.
    /// An absent or disabled selection uses the configured inventory client.
    #[cfg(target_os = "linux")]
    #[allow(dead_code, reason = "protected startup composition follows in LH-05")]
    pub(crate) fn bind_linux_test_service(
        layout: &crate::service::layout::Layout,
        client: String,
        enrollment: Option<ValidatedLinuxTestVmEnrollment>,
        #[cfg(test)] fixture_address: Option<&str>,
    ) -> Result<Self> {
        let client = match &enrollment {
            Some(enrollment) => enrollment.uid().to_string(),
            None => client,
        };
        #[cfg(not(test))]
        let mut listener = Self::bind_service(layout, client)?;
        // Linux fixtures use a private temporary socket under the test login.
        // Only the low-level endpoint bind is substituted.
        #[cfg(test)]
        let mut listener = match fixture_address {
            Some(address) => Self::bind(&Endpoint {
                address: address.into(),
                client_identity: client,
            })?,
            None => Self::bind_service(layout, client)?,
        };
        listener.linux_test_vm = enrollment.map(Arc::new);
        Ok(listener)
    }

    pub(crate) async fn run_service(
        mut self,
        config: Arc<crate::config::Config>,
        activity: Arc<crate::store::Activity>,
        stop: crate::service::Shutdown,
        request_frames: FramePolicy,
        #[cfg(test)] installed_test_vm: Option<Arc<crate::mcp::vm::Supervisor>>,
    ) -> Result<()> {
        let _pins = std::mem::take(&mut self.pins);
        #[cfg(target_os = "linux")]
        let linux_test_vm = self.linux_test_vm.take();
        #[cfg(test)]
        let installed_test_vm = installed_test_vm
            .map(crate::mcp::vm::tests::InstalledRoute::new)
            .transpose()?;
        run_listener_with(
            self,
            config,
            Some(activity),
            stop,
            ConnectionProfile {
                #[cfg(target_os = "linux")]
                linux_test_vm,
                #[cfg(test)]
                installed_test_vm,
                request_frames,
                ..ConnectionProfile::default()
            },
        )
        .await
    }
    /// # Errors
    ///
    /// Returns an error when the local listener fails.
    pub async fn run(
        self,
        config: Arc<crate::config::Config>,
        activity: Arc<crate::store::Activity>,
    ) -> Result<()> {
        run_listener(self.inner, config, activity).await
    }
    /// Stop accepting connections and join aborted connection tasks. Detached
    /// SDK request handlers are fenced by execution admission, not this join.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener fails before shutdown.
    pub async fn run_until(
        self,
        config: Arc<crate::config::Config>,
        activity: Arc<crate::store::Activity>,
        stop: crate::service::Shutdown,
    ) -> Result<()> {
        run_listener_until(self.inner, config, activity, stop).await
    }
}

/// The foreground candidate has its own store, listener and shutdown path.
///
/// The validated root pin is checked again immediately before the store
/// opens, before the startup sweep and before bind. The supervisor then owns
/// it for as long as any store user lives. A mismatch is `server-state`.
/// For an enrolled store, the ledger and vault open through the held volume
/// path so startup cannot follow a reassigned drive letter.
///
/// # Errors
///
/// Returns an error when the root pin, store, or listener fails. A pin mismatch is `server-state`.
pub async fn run_vm_profile(profile: crate::config::VmForeground) -> Result<()> {
    use crate::mcp::vm::Supervisor;
    let crate::config::VmForeground {
        config,
        profile,
        custody,
    } = profile;
    let endpoint = config.local.as_ref().context("server-config")?;
    // The supervisor owns the pin from here, so every store user, including
    // a detached close or recovery after an unconfirmed result, keeps it.
    let state = custody.state_path(&config.state_dir);
    let supervisor = state
        .access(|path| Supervisor::open(path, profile, custody))
        .context("server-state")?;
    supervisor.verify_roots().context("server-state")?;
    // One bounded sweep before any tool is published.
    supervisor.startup_sweep().context("server-state")?;
    supervisor.verify_roots().context("server-state")?;
    state
        .access(|path| supervisor.open_vault(path))
        .context("server-state")?;
    supervisor.verify_roots().context("server-state")?;
    let listener = Listener::bind(endpoint).context("server-bind")?;
    serve_vm_profile(listener, Arc::new(config), supervisor, async {
        tokio::signal::ctrl_c().await.context("server-listener")
    })
    .await
}

/// Bound for each independent teardown stage after admission is fenced.
const VM_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serve until the listener fails, the reaper fails or `interrupt` resolves.
/// See [`serve_vm_profile_within`].
pub(crate) async fn serve_vm_profile(
    listener: impl Acceptor + Send + 'static,
    config: Arc<crate::config::Config>,
    supervisor: Arc<crate::mcp::vm::Supervisor>,
    interrupt: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    serve_vm_profile_within(listener, config, supervisor, interrupt, VM_DRAIN_TIMEOUT).await
}

/// Teardown fences foreground admission at once (without locks), stops and
/// joins the listener and the reaper, passes the lock-taking close barrier,
/// drains admitted workers and their terminal audit, and only then runs final
/// recovery. Every stage has its own `bound`.
///
/// A clean origin, such as an interrupt that won the race against an already
/// failed listener, adopts the first joined failure (listener, then reaper);
/// the initiating error otherwise stays. An unresolved stage takes precedence
/// over either as `server-drain-unconfirmed`. After an unconfirmed result a
/// detached blocking close or recovery may still finish in-process; the
/// foreground executable exits nonzero at once, and an in-process caller
/// gets no teardown-success claim.
pub(crate) async fn serve_vm_profile_within(
    listener: impl Acceptor + Send + 'static,
    config: Arc<crate::config::Config>,
    supervisor: Arc<crate::mcp::vm::Supervisor>,
    interrupt: impl std::future::Future<Output = Result<()>>,
    bound: Duration,
) -> Result<()> {
    let stop = crate::service::Shutdown::default();
    let reaper_stop = crate::service::Shutdown::default();
    let mut listener_task = tokio::spawn(run_vm_listener(
        listener,
        config,
        supervisor.clone(),
        stop.clone(),
    ));
    let mut reaper = tokio::spawn({
        let supervisor = supervisor.clone();
        let reaper_stop = reaper_stop.clone();
        async move { supervisor.run_reaper(&reaper_stop).await }
    });
    let (origin, listener_done, reaper_done) = tokio::select! {
        result = &mut listener_task => (joined_task(result, "server-listener"), true, false),
        result = &mut reaper => (joined_task(result, "server-state"), false, true),
        () = supervisor.wait_for_root_loss() => (Err(anyhow::anyhow!("server-state")), false, false),
        result = interrupt => (result, false, false),
    };
    supervisor.fence();
    stop.cancel();
    reaper_stop.cancel();
    let mut drained = true;
    let mut failures = Vec::new();
    for (task, done, category) in [
        (&mut listener_task, listener_done, "server-listener"),
        (&mut reaper, reaper_done, "server-state"),
    ] {
        if done {
            continue;
        }
        // Each remaining task is joined exactly once, within its bound.
        if let Ok(result) = tokio::time::timeout(bound, &mut *task).await {
            failures.extend(joined_task(result, category).err());
        } else {
            task.abort();
            drained = false;
        }
    }
    let origin = match origin {
        Ok(()) => failures.into_iter().next().map_or(Ok(()), Err),
        error => error,
    };
    // The barrier takes the gates, so any admission already past the fence
    // is registered before workers drain and recovery begins.
    // Custody recovery assumes only quiescence: every worker and stop joined
    // and local ingress confirmed down. A publication that is quiescent but
    // not settled, such as DNS cleanup still pending, does not bar it, and
    // still makes the drain unconfirmed. A worker or local custody timeout
    // does bar it.
    let quiescent = drained && supervisor.close_within(bound).await.is_ok();
    let settlement = if quiescent {
        supervisor.drain_workers(bound).await.ok()
    } else {
        None
    };
    let recovered = settlement.is_some() && supervisor.recover(bound).await.is_ok();
    drained = recovered && settlement == Some(crate::vm::runtime::publication::Drained::Clean);
    if !drained {
        // The originating failure stays below the fixed drain category.
        return Err(match origin {
            Err(error) => error.context("server-drain-unconfirmed"),
            Ok(()) => anyhow::anyhow!("server-drain-unconfirmed"),
        });
    }
    origin
}

/// A joined supervised task's result under its fixed category. A panic or
/// cancellation is a failure of that task, never a clean exit.
fn joined_task(
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
    category: &'static str,
) -> Result<()> {
    result
        .unwrap_or_else(|_| Err(anyhow::anyhow!("task failed")))
        .context(category)
}

pub(crate) async fn run_vm_listener(
    listener: impl Acceptor,
    config: Arc<crate::config::Config>,
    supervisor: Arc<crate::mcp::vm::Supervisor>,
    stop: crate::service::Shutdown,
) -> Result<()> {
    run_listener_with(
        listener,
        config,
        None,
        stop,
        ConnectionProfile {
            #[cfg(any(target_os = "linux", test))]
            linux_test_vm: None,
            #[cfg(target_os = "linux")]
            build: None,
            vm: Some(supervisor),
            request_frames: FramePolicy::StrictTools,
            #[cfg(test)]
            installed_test_vm: None,
        },
    )
    .await
}
async fn run_listener(
    listener: impl Acceptor,
    config: Arc<crate::config::Config>,
    activity: Arc<crate::store::Activity>,
) -> Result<()> {
    run_listener_until(
        listener,
        config,
        activity,
        crate::service::Shutdown::default(),
    )
    .await
}
#[derive(Clone, Default)]
struct ConnectionProfile {
    #[cfg(any(target_os = "linux", test))]
    linux_test_vm: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    #[cfg(target_os = "linux")]
    build: Option<Arc<crate::service::cluster_build::BuildService>>,
    vm: Option<Arc<crate::mcp::vm::Supervisor>>,
    #[cfg(test)]
    installed_test_vm: Option<crate::mcp::vm::tests::InstalledRoute>,
    request_frames: FramePolicy,
}

#[cfg(any(target_os = "linux", test))]
fn select_request_frames(
    profile: &ConnectionProfile,
    peer: Option<LinuxPeer>,
    authenticated_principal: &str,
) -> Result<FramePolicy> {
    let Some(enrollment) = &profile.linux_test_vm else {
        return Ok(profile.request_frames);
    };
    anyhow::ensure!(
        peer.is_some_and(|peer| enrollment.matches_peer(
            peer.uid,
            peer.gid,
            authenticated_principal
        )),
        "linux-test-peer-rejected"
    );
    Ok(FramePolicy::StrictTools)
}

async fn run_listener_until(
    listener: impl Acceptor,
    config: Arc<crate::config::Config>,
    activity: Arc<crate::store::Activity>,
    stop: crate::service::Shutdown,
) -> Result<()> {
    run_listener_with(
        listener,
        config,
        Some(activity),
        stop,
        ConnectionProfile::default(),
    )
    .await
}

#[cfg(target_os = "linux")]
pub(crate) async fn run_delegated(
    listener: AgentListener,
    config: Arc<crate::config::Config>,
    activity: Arc<crate::store::Activity>,
    stop: crate::service::Shutdown,
    build: Arc<crate::service::cluster_build::BuildService>,
) -> Result<()> {
    run_listener_with(
        listener,
        config,
        Some(activity),
        stop,
        ConnectionProfile {
            build: Some(build),
            ..ConnectionProfile::default()
        },
    )
    .await
}

async fn run_listener_with(
    mut listener: impl Acceptor,
    config: Arc<crate::config::Config>,
    activity: Option<Arc<crate::store::Activity>>,
    stop: crate::service::Shutdown,
    profile: ConnectionProfile,
) -> Result<()> {
    let capacity = Arc::new(tokio::sync::Semaphore::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    let mut reported_rejection = false;
    let result = loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            biased;
            () = stop.cancelled() => break Ok(()),
            stream = listener.accept() => {
                let stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => {
                        if let Some(vm) = &profile.vm {
                            // Lock-free, so a stuck gate cannot hold the
                            // failure back from the supervisor.
                            vm.fence();
                            #[cfg(test)]
                            vm.fatal_accept_observed(&stop).await;
                        }
                        #[cfg(test)]
                        if let Some(vm) = &profile.installed_test_vm {
                            vm.supervisor.fence();
                        }
                        break Err(error);
                    }
                };
                let Some(stream) = stream else {
                    if !reported_rejection {
                        eprintln!("arxd: server-peer-rejected");
                        reported_rejection = true;
                    }
                    // Rate-limit rejection work, including credential lookup failures.
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    drop(stream);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                let config = config.clone();
                let activity = activity.clone();
                #[cfg(any(target_os = "linux", test))]
                let peer = profile.linux_test_vm.as_ref().and_then(|_| listener.linux_peer(&stream));
                let profile = profile.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = connection(
                        stream,
                        config,
                        activity,
                        profile,
                        #[cfg(any(target_os = "linux", test))]
                        peer,
                    ).await;
                });
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    };
    drop(listener);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    result
    // ServiceApplication cancels and joins dedicated workers after connections stop.
}
#[cfg(target_os = "linux")]
struct CloseDelegated(crate::service::Shutdown);

#[cfg(target_os = "linux")]
impl Drop for CloseDelegated {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

async fn authenticate_local_peer(
    stream: &mut (impl AsyncRead + Unpin),
    config: &crate::config::Config,
) -> Result<crate::config::AuthenticatedAgent> {
    tokio::time::timeout(AUTH_TIMEOUT, async {
        let mut preamble = [0u8; 70]; // "ARX1 " + exactly 64 hex + newline
        stream.read_exact(&mut preamble).await?;
        if &preamble[..5] != b"ARX1 " || preamble[69] != b'\n' {
            bail!("invalid authentication");
        }
        let token = std::str::from_utf8(&preamble[5..69])?;
        config
            .authenticate_agent(token)
            .ok_or_else(|| anyhow::anyhow!("authentication failed"))
    })
    .await?
}

async fn connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    config: Arc<crate::config::Config>,
    activity: Option<Arc<crate::store::Activity>>,
    profile: ConnectionProfile,
    #[cfg(any(target_os = "linux", test))] peer: Option<LinuxPeer>,
) -> Result<()> {
    let agent = authenticate_local_peer(&mut stream, &config).await?;
    #[cfg(any(target_os = "linux", test))]
    let request_frames = select_request_frames(&profile, peer, agent.principal())?;
    #[cfg(not(any(target_os = "linux", test)))]
    let request_frames = profile.request_frames;
    tokio::time::timeout(AUTH_TIMEOUT, stream.write_all(b"OK\n")).await??;
    let principal = agent.principal().to_owned();
    let (read, write) = tokio::io::split(stream);
    let vm = profile
        .vm
        .as_ref()
        .map(|vm| vm.connection(principal.clone()));
    #[cfg(test)]
    let installed_vm = profile
        .installed_test_vm
        .as_ref()
        .map(|route| (route, route.supervisor.connection(principal.clone())));
    // Bound SDK requests at 32 KiB and response frames at 64 KiB. Idle authenticated
    // sessions may retain one of eight slots; partial frames and writes time out.
    let (sdk, pump) = tokio::io::duplex(FRAME_LIMIT);
    let (sdk_read, sdk_write) = tokio::io::split(sdk);
    let (pump_read, pump_write) = tokio::io::split(pump);
    #[cfg(target_os = "linux")]
    let close = profile
        .build
        .as_ref()
        .map(|_| CloseDelegated(crate::service::Shutdown::default()));
    // Only the strict intake's decoder admits growth from a classified
    // rewrite. The same policy selects the pump, which enforces the wire cap.
    let sdk_limit = if request_frames == FramePolicy::StrictTools {
        FRAME_LIMIT + REWRITE_GROWTH
    } else {
        FRAME_LIMIT
    };
    let protocol = async {
        let transport =
            AsyncRwTransport::new_server(sdk_read, sdk_write).with_max_line_length(sdk_limit);
        if let Some(connection) = &vm {
            return serve_inventory(connection.inventory(), transport).await;
        }
        let handler = crate::mcp::Inventory {
            execution: config.execution.clone(),
            activity: activity.context("missing inventory")?,
            principal: Some(crate::mcp::Principal(principal)),
        };
        #[cfg(test)]
        if let Some((route, vm)) = &installed_vm {
            let owner = crate::mcp::linux_owner::Local {
                inventory: handler,
                agent: Arc::new(agent),
            };
            return serve_inventory(route.inventory(owner, vm.inventory()), transport).await;
        }
        #[cfg(target_os = "linux")]
        if let (Some(build), Some(close)) = (profile.build, &close) {
            let delegated = crate::mcp::DelegatedInventory {
                local: handler,
                build,
                closed: close.0.clone(),
            };
            return serve_inventory(delegated, transport).await;
        }
        #[cfg(any(test, target_os = "linux"))]
        if handler.activity.linux_owner_execution.is_some() {
            let handler = crate::mcp::linux_owner::Local {
                inventory: handler,
                agent: Arc::new(agent),
            };
            return serve_inventory(handler, transport).await;
        }
        let _ = profile;
        serve_inventory(handler, transport).await
    };
    tokio::select! {
        result = protocol => result?,
        result = forward_checked(
            read,
            pump_write,
            FRAME_LIMIT,
            request_frames,
        ) => result?,
        result = forward_bounded(pump_read, write, RESPONSE_LIMIT) => result?,
    }
    Ok(())
}

async fn serve_inventory(
    handler: impl rmcp::ServerHandler,
    transport: impl rmcp::transport::Transport<rmcp::RoleServer> + 'static,
) -> Result<()> {
    let service = tokio::time::timeout(AUTH_TIMEOUT, handler.serve(transport)).await??;
    service.waiting().await?;
    Ok(())
}

/// No credential bytes are written until `connect()` has verified kernel identity.
///
/// # Errors
///
/// Returns an error when the peer connect, identity check, or frame bridge fails.
pub async fn bridge(config: LoadedClient) -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(profile) = config.delegated {
        let stream = tokio::time::timeout(
            AUTH_TIMEOUT,
            platform::delegated::connect(&config.ordinary, &profile),
        )
        .await
        .context("peer-connect-timeout")?
        .context("peer-connect-or-identity")?;
        return bridge_connected(
            stream,
            config.ordinary,
            tokio::io::stdin(),
            tokio::io::stdout(),
        )
        .await;
    }
    bridge_io(config.ordinary, tokio::io::stdin(), tokio::io::stdout()).await
}
/// The stdio bridge over any byte streams; tests drive it with in-memory pipes.
async fn bridge_io<I: AsyncRead + Unpin, O: AsyncWrite + Unpin>(
    config: ClientConfig,
    input: I,
    output: O,
) -> Result<()> {
    let stream = tokio::time::timeout(AUTH_TIMEOUT, platform::connect(&config))
        .await
        .context("peer-connect-timeout")?
        .context("peer-connect-or-identity")?;
    bridge_connected(stream, config, input, output).await
}

async fn bridge_connected(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    config: ClientConfig,
    input: impl AsyncRead + Unpin,
    output: impl AsyncWrite + Unpin,
) -> Result<()> {
    authenticate_bridge(&mut stream, &config.token).await?;
    drop(config);
    let (read, write) = tokio::io::split(stream);
    // MCP's official newline-delimited stdio wire format, unchanged end to end.
    // The SDK owns initialize/tool dispatch on the daemon; the bridge owns no state.
    tokio::select! {
        result = forward(input, write) => result,
        result = forward_bounded(read, output, RESPONSE_LIMIT) => result,
    }
}

async fn authenticate_bridge(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    token: &str,
) -> Result<()> {
    tokio::time::timeout(AUTH_TIMEOUT, async {
        stream.write_all(b"ARX1 ").await?;
        stream.write_all(token.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        let mut ack = [0; 3];
        stream.read_exact(&mut ack).await?;
        if &ack != b"OK\n" {
            bail!("authentication failed");
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("peer-auth-timeout")?
    .context("peer-auth-rejected")
}

#[cfg(test)]
pub(crate) async fn connect_vm_fixture(
    address: &str,
    identity: &str,
    token: &str,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + use<>> {
    let config = ClientConfig {
        address: address.to_owned(),
        expected_server_identity: identity.to_owned(),
        token: token.to_owned(),
    };
    let mut stream = tokio::time::timeout(AUTH_TIMEOUT, platform::connect(&config))
        .await
        .context("peer-connect-timeout")?
        .context("peer-connect-or-identity")?;
    authenticate_bridge(&mut stream, &config.token).await?;
    Ok(stream)
}
async fn forward<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(read: R, write: W) -> Result<()> {
    forward_bounded(read, write, FRAME_LIMIT).await
}
async fn forward_bounded<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    read: R,
    write: W,
    limit: usize,
) -> Result<()> {
    forward_checked(read, write, limit, FramePolicy::Opaque).await
}

/// How the authenticated pump treats a complete request frame before the SDK.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum FramePolicy {
    /// Forward bounded frames unchanged (legacy, delegated and bridge paths).
    #[default]
    Opaque,
    /// Closed tool profiles: see [`strict_tool_frame`].
    StrictTools,
}

/// Reserved argument key carrying the pump's classification of a present
/// non-object `tools/call` argument value. A client may send it too; either
/// way the closed handler can only answer `invalid`.
pub(crate) const INVALID_TOOL_ARGUMENTS: &str = "\u{0}invalid_arguments";

/// The JSON text that replaces a present non-object `params.arguments`.
const INVALID_ARGUMENTS_JSON: &str = r#"{"\u0000invalid_arguments":true}"#;

/// The most a classified rewrite can grow a frame: the replacement minus the
/// shortest JSON value it can replace (one byte, such as `0`).
pub(crate) const REWRITE_GROWTH: usize = INVALID_ARGUMENTS_JSON.len() - 1;

/// Validate one framed request for a closed tool profile before rmcp parses
/// it. Duplicate (including escape-equivalent) keys, excess depth, invalid
/// UTF-8 and trailing data are untrusted malformed frames and close the
/// session. A structurally valid `tools/call` whose `params.arguments` is
/// present but not an object stays a trusted call: only the raw text of that
/// value is replaced with [`INVALID_TOOL_ARGUMENTS`], so the handler refuses
/// and audits it while every other byte, including `_meta` and an invalid
/// envelope, is unchanged. `line` is already bounded by the wire limit; the
/// rewrite grows it by at most [`REWRITE_GROWTH`]. The original bytes are
/// forwarded whenever no replacement is needed.
pub(crate) fn strict_tool_frame(line: Vec<u8>) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Envelope<'a> {
        #[serde(borrow)]
        params: Params<'a>,
    }
    #[derive(Deserialize)]
    struct Params<'a> {
        #[serde(borrow)]
        arguments: &'a serde_json::value::RawValue,
    }
    let value = check_json(&line)?;
    let tool_call = value.get("method").and_then(serde_json::Value::as_str) == Some("tools/call");
    let replace = tool_call
        && value
            .pointer("/params/arguments")
            .is_some_and(|arguments| !arguments.is_object());
    if !replace {
        return Ok(line);
    }
    // A valid JSON text is valid UTF-8, and check_json already rejected
    // duplicate keys, so the borrowed span is the value checked above.
    let text = std::str::from_utf8(&line)?;
    let raw = serde_json::from_str::<Envelope<'_>>(text)?
        .params
        .arguments
        .get();
    let start = raw.as_ptr() as usize - text.as_ptr() as usize;
    let end = start + raw.len();
    let mut frame = Vec::with_capacity(line.len() + REWRITE_GROWTH);
    frame.extend_from_slice(&line[..start]);
    frame.extend_from_slice(INVALID_ARGUMENTS_JSON.as_bytes());
    frame.extend_from_slice(&line[end..]);
    anyhow::ensure!(
        frame.len() <= FRAME_LIMIT + REWRITE_GROWTH,
        "frame too large"
    );
    Ok(frame)
}

async fn forward_checked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    read: R,
    mut write: W,
    limit: usize,
    policy: FramePolicy,
) -> Result<()> {
    let mut read = BufReader::with_capacity(limit, read);
    loop {
        let mut first = [0];
        if read.read(&mut first).await? == 0 {
            return Ok(());
        }
        let mut line = vec![first[0]];
        let present = tokio::time::timeout(FRAME_TIMEOUT, async {
            if first[0] == b'\n' {
                return Ok(true);
            }
            loop {
                let mut byte = [0];
                if read.read(&mut byte).await? == 0 {
                    if !line.is_empty() {
                        bail!("incomplete frame");
                    }
                    return Ok(false);
                }
                if line.len() >= limit {
                    bail!("frame too large");
                }
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok::<_, anyhow::Error>(true);
                }
            }
        })
        .await??;
        if !present {
            return Ok(());
        }
        if policy == FramePolicy::StrictTools {
            line = strict_tool_frame(line)?;
        }
        tokio::time::timeout(AUTH_TIMEOUT, async {
            write.write_all(&line).await?;
            write.flush().await
        })
        .await??;
    }
}

/// Reject duplicate (including escape-equivalent) object keys before rmcp
/// materializes a map. Limits apply to arrays and objects alike.
pub(crate) fn check_json(bytes: &[u8]) -> Result<serde_json::Value> {
    use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
    use serde_json::{Map, Value};

    struct Bounded(u8);
    impl<'de> DeserializeSeed<'de> for Bounded {
        type Value = Value;
        fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
            if self.0 >= 16 {
                return Err(D::Error::custom("JSON nesting limit"));
            }
            de.deserialize_any(self)
        }
    }
    impl<'de> Visitor<'de> for Bounded {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded JSON")
        }
        fn visit_unit<E: Error>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
            let mut values = Vec::new();
            while let Some(value) = seq.next_element_seed(Bounded(self.0 + 1))? {
                values.push(value);
            }
            Ok(Value::Array(values))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let mut values = Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if values.contains_key(&key) {
                    return Err(A::Error::custom("duplicate JSON key"));
                }
                values.insert(key, map.next_value_seed(Bounded(self.0 + 1))?);
            }
            Ok(Value::Object(values))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let result = Bounded(0).deserialize(&mut de)?;
    de.end()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::linux_test_vm_enrollment::tests as enrollment;
    use serde_json::{Value, json};
    use tokio::io::AsyncBufReadExt;

    struct Scripted(std::collections::VecDeque<Result<Option<tokio::io::DuplexStream>>>);
    impl Acceptor for Scripted {
        type Stream = tokio::io::DuplexStream;
        async fn accept(&mut self) -> Result<Option<Self::Stream>> {
            match self.0.pop_front() {
                Some(value) => value,
                None => std::future::pending().await,
            }
        }
    }
    fn create_private_test_dir() -> tempfile::TempDir {
        #[cfg(target_os = "macos")]
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        #[cfg(not(target_os = "macos"))]
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        unsafe {
            use std::{os::windows::ffi::OsStrExt, ptr};
            use windows_sys::Win32::{
                Foundation::LocalFree,
                Security::{
                    Authorization::{
                        ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT,
                        SetNamedSecurityInfoW,
                    },
                    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
                    PROTECTED_DACL_SECURITY_INFORMATION,
                },
            };
            let identity = platform::current_identity().unwrap();
            let text: Vec<u16> = format!("D:P(A;OICI;FA;;;{identity})")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut sd = ptr::null_mut();
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &raw mut sd,
                    ptr::null_mut()
                ),
                0
            );
            let (mut present, mut defaulted) = (0, 0);
            let mut acl = ptr::null_mut();
            assert_ne!(
                GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut acl, &raw mut defaulted),
                0
            );
            let path: Vec<u16> = dir
                .path()
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            assert_eq!(
                SetNamedSecurityInfoW(
                    path.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    acl,
                    ptr::null_mut()
                ),
                0
            );
            LocalFree(sd);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    struct EnrollmentFixture {
        stop: crate::service::Shutdown,
        task: tokio::task::JoinHandle<Result<()>>,
        endpoint: Endpoint,
        dir: tempfile::TempDir,
    }

    struct FixturePeerListener(Listener, Option<LinuxPeer>);
    impl Acceptor for FixturePeerListener {
        type Stream = <Listener as Acceptor>::Stream;

        async fn accept(&mut self) -> Result<Option<Self::Stream>> {
            self.0.accept().await
        }

        fn linux_peer(&self, _: &Self::Stream) -> Option<LinuxPeer> {
            self.1
        }
    }

    const ENROLLED_PEER: LinuxPeer = LinuxPeer {
        uid: enrollment::UID,
        gid: enrollment::GID,
    };

    impl EnrollmentFixture {
        fn start(active: bool, peer: Option<LinuxPeer>) -> Self {
            Self::start_profile(
                enrollment::selection(active),
                peer,
                crate::store::Activity::open,
            )
        }

        fn start_profile(
            selection: Option<ValidatedLinuxTestVmEnrollment>,
            peer: Option<LinuxPeer>,
            open_activity: fn(&Path) -> Result<crate::store::Activity>,
        ) -> Self {
            Self::start_with(open_activity, move |endpoint, config, activity, stop| {
                let listener = Listener::bind(endpoint).unwrap();
                tokio::spawn(run_listener_with(
                    FixturePeerListener(listener, peer),
                    config,
                    Some(activity),
                    stop,
                    ConnectionProfile {
                        linux_test_vm: selection.map(Arc::new),
                        ..ConnectionProfile::default()
                    },
                ))
            })
        }

        #[cfg(target_os = "linux")]
        fn start_kernel(selection: Option<ValidatedLinuxTestVmEnrollment>) -> Self {
            use crate::service::layout::{Layout, Platform};
            Self::start_with(
                crate::store::Activity::open,
                move |endpoint, config, activity, stop| {
                    let listener = Listener::bind_linux_test_service(
                        &Layout::for_test(Platform::Linux),
                        endpoint.client_identity.clone(),
                        selection,
                        Some(&endpoint.address),
                    )
                    .unwrap();
                    tokio::spawn(listener.run_service(
                        config,
                        activity,
                        stop,
                        FramePolicy::Opaque,
                        None,
                    ))
                },
            )
        }

        fn start_with(
            open_activity: fn(&Path) -> Result<crate::store::Activity>,
            serve: impl FnOnce(
                &Endpoint,
                Arc<crate::config::Config>,
                Arc<crate::store::Activity>,
                crate::service::Shutdown,
            ) -> tokio::task::JoinHandle<Result<()>>,
        ) -> Self {
            use sha2::{Digest, Sha256};
            let dir = create_private_test_dir();
            #[cfg(windows)]
            let endpoint = Endpoint {
                address: format!(
                    r"\\.\pipe\arxcovo-enrollment-{}-{}",
                    std::process::id(),
                    dir.path()
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .replace('.', "-")
                ),
                client_identity: platform::current_identity().unwrap(),
            };
            #[cfg(unix)]
            let endpoint = Endpoint {
                address: dir.path().join("e.sock").to_str().unwrap().into(),
                client_identity: crate::unix_ffi::effective_uid().to_string(),
            };
            let config = Arc::new(crate::config::Config {
                execution: None,
                execution_settings: None,
                development_execution: None,
                listen: None,
                dashboard: None,
                state_dir: dir.path().into(),
                local: None,
                agents: [(b'a', enrollment::PRINCIPAL), (b'b', "foreign")]
                    .into_iter()
                    .map(|(token, principal)| crate::config::Agent {
                        principal: principal.into(),
                        token_sha256: hex::encode(Sha256::digest([token; 64])),
                    })
                    .collect(),
            });
            let stop = crate::service::Shutdown::default();
            let task = serve(
                &endpoint,
                config,
                Arc::new(open_activity(dir.path()).unwrap()),
                stop.clone(),
            );
            Self {
                stop,
                task,
                endpoint,
                dir,
            }
        }

        async fn connect(&self, token: char) -> impl AsyncRead + AsyncWrite + Unpin + use<> {
            let mut stream = fixture_connect(self.endpoint.clone()).await;
            stream
                .write_all(format!("ARX1 {}\n", token.to_string().repeat(64)).as_bytes())
                .await
                .unwrap();
            stream
        }

        #[cfg(target_os = "linux")]
        async fn assert_uid_rejected(&self) {
            let mut stream = fixture_connect(self.endpoint.clone()).await;
            // An accepted connection would wait the full authentication timeout.
            assert!(matches!(
                tokio::time::timeout(AUTH_TIMEOUT / 2, stream.read(&mut [0])).await,
                Ok(Ok(0) | Err(_))
            ));
        }

        async fn initialize(&self) -> BufReader<impl AsyncRead + AsyncWrite + Unpin + use<>> {
            self.initialize_as('a').await
        }

        async fn initialize_as(
            &self,
            token: char,
        ) -> BufReader<impl AsyncRead + AsyncWrite + Unpin + use<>> {
            let mut stream = self.connect(token).await;
            let mut ack = [0; 3];
            tokio::time::timeout(AUTH_TIMEOUT, stream.read_exact(&mut ack))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&ack, b"OK\n");
            let mut raw = BufReader::new(stream);
            let init = exchange_fixture(
                &mut raw,
                json!({
                    "jsonrpc":"2.0","id":0,"method":"initialize","params":{
                        "protocolVersion":"2025-06-18","capabilities":{},
                        "clientInfo":{"name":"fixture","version":"1"}
                    }
                }),
            )
            .await;
            assert!(init["result"]["capabilities"]["tools"].is_object());
            raw.get_mut()
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
                .await
                .unwrap();
            raw
        }

        async fn finish(self) {
            self.stop.cancel();
            self.task.await.unwrap().unwrap();
        }
    }

    async fn exchange_fixture(
        raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
        frame: Value,
    ) -> Value {
        raw.get_mut()
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        receive_fixture(raw).await
    }

    async fn receive_fixture(raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>) -> Value {
        let mut line = String::new();
        tokio::time::timeout(AUTH_TIMEOUT, raw.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn assert_fixture_closed(mut stream: impl AsyncRead + Unpin) {
        assert!(matches!(
            tokio::time::timeout(AUTH_TIMEOUT, stream.read(&mut [0]))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
    }

    fn assert_redacted_invalid(response: &Value) {
        assert_eq!(
            response["error"],
            json!({"code": -32602, "message": "unknown tool or arguments"})
        );
    }

    #[tokio::test]
    async fn enrolled_test_intake_authenticates_principal_and_both_peer_ids_before_ack() {
        for (peer, token) in [
            (Some(ENROLLED_PEER), 'b'), // a real credential for a different principal
            (Some(ENROLLED_PEER), 'c'), // an unrecognized credential
            (
                Some(LinuxPeer {
                    uid: enrollment::UID + 1,
                    ..ENROLLED_PEER
                }),
                'a',
            ),
            (
                Some(LinuxPeer {
                    gid: enrollment::GID + 1,
                    ..ENROLLED_PEER
                }),
                'a',
            ),
            (None, 'a'),
        ] {
            let fixture = EnrollmentFixture::start(true, peer);
            assert_fixture_closed(fixture.connect(token).await).await;
            fixture.finish().await;
        }
    }

    #[tokio::test]
    async fn enrollment_preserves_installed_linux_owner_agent_attribution() {
        for (selection, strict, peer, token, principal) in [
            (
                enrollment::selection(true),
                true,
                Some(ENROLLED_PEER),
                'a',
                enrollment::PRINCIPAL,
            ),
            (enrollment::selection(false), false, None, 'b', "foreign"),
            (None, false, None, 'b', "foreign"),
        ] {
            let fixture = EnrollmentFixture::start_profile(selection, peer, |path| {
                let mut activity = crate::store::Activity::open_service_fixture(path)?;
                // Exercise the owner route and its receipt without launching a process.
                activity.dedicated = None;
                activity.linux_owner_execution = Some(Arc::default());
                Ok(activity)
            });
            let mut raw = fixture.initialize_as(token).await;

            let response = exchange_fixture(
                &mut raw,
                json!({
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":"list_hosts","arguments":null}
                }),
            )
            .await;
            if strict {
                assert_redacted_invalid(&response);
            } else {
                assert!(response["result"].is_object());
            }

            let response = exchange_fixture(
                &mut raw,
                json!({
                    "jsonrpc":"2.0","id":2,"method":"tools/call",
                    "params":{"name":"discover_tools","arguments":{}}
                }),
            )
            .await;
            let refusal = &response["error"]["data"];
            assert_eq!(refusal["execution_reason"], "owner_session_absent");
            let id = refusal["activity_id"].as_i64().unwrap();
            let receipt: (String, String, String) =
                rusqlite::Connection::open(fixture.dir.path().join("activity.sqlite3"))
                    .unwrap()
                    .query_row(
                        "SELECT actor_kind, principal, identity_mode FROM activity WHERE id=?",
                        [id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .unwrap();
            assert_eq!(
                receipt,
                (
                    "agent".into(),
                    principal.into(),
                    "installed_linux_owner".into()
                )
            );
            drop(raw);
            fixture.finish().await;
        }
    }

    #[tokio::test]
    async fn enrolled_test_intake_rejects_malformed_json_before_the_sdk() {
        let fixture = EnrollmentFixture::start(true, Some(ENROLLED_PEER));
        assert_strict_frame_refusals(&fixture).await;
        fixture.finish().await;
    }

    async fn assert_strict_frame_refusals(fixture: &EnrollmentFixture) {
        let mut boundary = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec();
        boundary.resize(FRAME_LIMIT - 1, b' ');
        boundary.push(b'\n');
        let mut raw = fixture.initialize().await;
        raw.get_mut().write_all(&boundary).await.unwrap();
        let response = receive_fixture(&mut raw).await;
        assert_eq!(response["id"], 1);
        let tools = response["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|tool| tool["name"] == "list_hosts"));
        drop(raw);

        // The same valid request with one extra space exceeds the wire limit.
        boundary.insert(FRAME_LIMIT - 1, b' ');

        let frames = [
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"list_hosts\",\"arguments\":{\"x\":1,\"x\":2}}}\n".to_vec(),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_hosts","arguments":{"x":1,"\u0078":2}}}"#
                .iter().copied().chain([b'\n']).collect(),
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"extra\":{}0{}}}\n",
                "[".repeat(17), "]".repeat(17),
            ).into_bytes(),
            boundary,
        ];
        for frame in frames {
            let mut raw = fixture.initialize().await;
            let _ = raw.get_mut().write_all(&frame).await;
            assert_fixture_closed(raw).await;
        }
    }

    #[tokio::test]
    async fn enrolled_test_intake_classifies_bad_arguments_and_default_uses_legacy() {
        for active in [true, false] {
            // The default legacy path does not require Linux credentials.
            let fixture = EnrollmentFixture::start(active, active.then_some(ENROLLED_PEER));
            let mut raw = fixture.initialize().await;
            let values: &[_] = if active {
                &["null", "false", "[]", "1", "\"private-fixture-value\""]
            } else {
                &["null"]
            };
            for arguments in values {
                // JSON decoding recognizes the escaped field. Classify the value
                // on the wire before the SDK can normalize null to absent.
                let frame = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"list_hosts","\u0061rguments":{arguments}}}}}"#,
                );
                raw.get_mut()
                    .write_all(format!("{frame}\n").as_bytes())
                    .await
                    .unwrap();
                let response = receive_fixture(&mut raw).await;
                if active {
                    assert_redacted_invalid(&response);
                } else {
                    assert!(response["result"].is_object());
                }
            }
            let list = exchange_fixture(
                &mut raw,
                json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            )
            .await;
            let tools = list["result"]["tools"].as_array().unwrap();
            assert!(tools.iter().any(|tool| tool["name"] == "list_hosts"));
            assert!(!tools.iter().any(|tool| tool["name"] == "vm_list"));
            let response = exchange_fixture(
                &mut raw,
                json!({
                    "jsonrpc":"2.0","id":2,"method":"tools/call",
                    "params":{"name":"vm_list","arguments":{}}
                }),
            )
            .await;
            assert_redacted_invalid(&response);
            fixture.finish().await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn installed_intake_uses_kernel_credentials_for_enrolled_strict_frames() {
        let uid = crate::unix_ffi::effective_uid();
        let gid = crate::unix_ffi::effective_gid();
        if !(1000..u32::MAX).contains(&uid) || matches!(gid, 0 | u32::MAX) {
            // Privileged or system-account runners can exercise refusal. The
            // positive handshake requires an eligible non-root Linux runner.
            let fixture = EnrollmentFixture::start_kernel(enrollment::selection(true));
            if uid == enrollment::UID {
                // The acceptor allows this UID. Authenticate to reach the GID check.
                assert_fixture_closed(fixture.connect('a').await).await;
            } else {
                fixture.assert_uid_rejected().await;
            }
            fixture.finish().await;
            return;
        }

        let fixture = EnrollmentFixture::start_kernel(Some(enrollment::active_for_peer(uid, gid)));
        assert_fixture_closed(fixture.connect('b').await).await;
        let mut raw = fixture.initialize().await;
        let response = exchange_fixture(
            &mut raw,
            json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"list_hosts","arguments":null}
            }),
        )
        .await;
        assert_redacted_invalid(&response);
        drop(raw);
        assert_strict_frame_refusals(&fixture).await;
        fixture.finish().await;

        // A foreign UID fails at accept. A foreign GID for the enrolled UID
        // fails after the valid preamble reaches the enrollment gate.
        let other_uid = if uid == 1000 { 1001 } else { 1000 };
        let other_gid = if gid == 1002 { 1003 } else { 1002 };
        let fixture =
            EnrollmentFixture::start_kernel(Some(enrollment::active_for_peer(other_uid, gid)));
        fixture.assert_uid_rejected().await;
        fixture.finish().await;
        let fixture =
            EnrollmentFixture::start_kernel(Some(enrollment::active_for_peer(uid, other_gid)));
        assert_fixture_closed(fixture.connect('a').await).await;
        fixture.finish().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn installed_kernel_intake_keeps_absent_and_disabled_enrollment_opaque() {
        for selection in [None, enrollment::selection(false)] {
            let fixture = EnrollmentFixture::start_kernel(selection);
            let mut raw = fixture.initialize().await;
            let response = exchange_fixture(
                &mut raw,
                json!({
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":"list_hosts","arguments":null}
                }),
            )
            .await;
            assert!(response["result"].is_object());
            assert_redacted_invalid(
                &exchange_fixture(
                    &mut raw,
                    json!({
                        "jsonrpc":"2.0","id":2,"method":"tools/call",
                        "params":{"name":"vm_list","arguments":{}}
                    }),
                )
                .await,
            );
            fixture.finish().await;
        }
    }

    #[tokio::test]
    async fn rejected_peer_then_sdk_initialize_and_fatal_listener_error() {
        use sha2::{Digest, Sha256};
        let dir = create_private_test_dir();
        // The test seam injects the same rejected-peer outcome used by failed
        // kernel credential lookups; subsequent traffic uses the real SDK.
        let token = "a".repeat(64);
        let cfg = Arc::new(crate::config::Config {
            execution: None,
            development_execution: None,
            execution_settings: None,
            local: None,
            listen: None,
            dashboard: None,
            state_dir: dir.path().into(),
            agents: vec![crate::config::Agent {
                principal: "fixture".into(),
                token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
            }],
        });
        let activity = Arc::new(crate::store::Activity::open(dir.path()).unwrap());
        let (mut client, server) = tokio::io::duplex(FRAME_LIMIT);
        let (rejected, _other) = tokio::io::duplex(128);
        let rejected = verified_peer(
            rejected,
            &Err(std::io::Error::from(std::io::ErrorKind::NotConnected).into()),
        );
        let task = tokio::spawn(run_listener(
            Scripted([Ok(rejected), Ok(Some(server))].into()),
            cfg.clone(),
            activity.clone(),
        ));
        client
            .write_all(format!("ARX1 {token}\n").as_bytes())
            .await
            .unwrap();
        let mut ack = [0; 3];
        tokio::time::timeout(AUTH_TIMEOUT, client.read_exact(&mut ack))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ack, b"OK\n");
        let (read, write) = tokio::io::split(client);
        let peer = tokio::time::timeout(
            AUTH_TIMEOUT,
            ().serve(AsyncRwTransport::new_client(read, write)),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(peer.list_tools(None).await.is_ok());
        tokio::time::pause();
        tokio::time::advance(FRAME_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        assert!(
            peer.list_tools(None).await.is_ok(),
            "initialized SDK session must survive idle beyond the old total lease"
        );
        peer.cancel().await.unwrap();
        assert!(!task.is_finished());
        task.abort();
        let _ = task.await;
        let result = tokio::time::timeout(
            AUTH_TIMEOUT,
            run_listener(
                Scripted([Err(anyhow::anyhow!("injected listener failure"))].into()),
                cfg,
                activity,
            ),
        )
        .await
        .unwrap();
        assert!(
            result.is_err(),
            "unrecoverable listener errors must terminate, never spin"
        );
    }
    #[test]
    fn strict_rewrite_replaces_only_the_argument_value() {
        let replacement: serde_json::Value = serde_json::from_str(INVALID_ARGUMENTS_JSON).unwrap();
        assert_eq!(
            replacement,
            serde_json::json!({ INVALID_TOOL_ARGUMENTS: true })
        );
        // Present non-object values, including the one-byte maximum growth,
        // keep every other byte, `_meta` and member order included.
        let frame = |value: &str| {
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{{\"_meta\":{{\"k\":1}},\"arguments\" : {value} ,\"name\":\"vm_list\"}}}}\n"
            )
        };
        for value in ["0", "null", "\"x\"", "[1, {\"a\":2}]", "true"] {
            let rewritten = strict_tool_frame(frame(value).into_bytes()).unwrap();
            assert_eq!(
                String::from_utf8(rewritten).unwrap(),
                frame(INVALID_ARGUMENTS_JSON),
                "{value}"
            );
        }
        assert_eq!(
            frame(INVALID_ARGUMENTS_JSON).len() - frame("0").len(),
            REWRITE_GROWTH
        );
        // An invalid envelope stays invalid: no id or name is supplied.
        let envelope = b"{\"method\":\"tools/call\",\"params\":{\"arguments\":1}}\n".to_vec();
        assert_eq!(
            strict_tool_frame(envelope).unwrap(),
            format!("{{\"method\":\"tools/call\",\"params\":{{\"arguments\":{INVALID_ARGUMENTS_JSON}}}}}\n")
                .into_bytes()
        );
        // Omitted or object arguments, other methods and a non-object
        // params are forwarded byte for byte.
        for frame in [
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"vm_list\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"vm_list\",\"arguments\":{ }}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"arguments\":1}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":5}\n",
        ] {
            assert_eq!(
                strict_tool_frame(frame.as_bytes().to_vec()).unwrap(),
                frame.as_bytes()
            );
        }
        // Untrusted malformed frames still fail before any rewrite.
        assert!(
            strict_tool_frame(
                b"{\"method\":\"tools/call\",\"params\":{\"arguments\":1,\"\\u0061rguments\":2}}\n"
                    .to_vec()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn joined_task_failures_keep_their_fixed_category() {
        let panicked = tokio::spawn(async { panic!("listener task panic") }).await;
        assert_eq!(
            joined_task(panicked, "server-listener")
                .unwrap_err()
                .to_string(),
            "server-listener"
        );
        let failed: std::result::Result<Result<()>, _> = Ok(Err(anyhow::anyhow!("reaper")));
        assert_eq!(
            joined_task(failed, "server-state").unwrap_err().to_string(),
            "server-state"
        );
        assert!(joined_task(Ok(Ok(())), "server-state").is_ok());
    }

    #[tokio::test]
    async fn response_frame_limit_includes_newline_and_withholds_oversize() {
        for size in [RESPONSE_LIMIT, RESPONSE_LIMIT + 1] {
            let mut payload = vec![b'x'; size];
            payload[size - 1] = b'\n';
            let (mut input, reader) = tokio::io::duplex(RESPONSE_LIMIT * 2);
            let (writer, mut output) = tokio::io::duplex(RESPONSE_LIMIT * 2);
            input.write_all(&payload).await.unwrap();
            drop(input);
            let result = forward_bounded(reader, writer, RESPONSE_LIMIT).await;
            let mut bytes = Vec::new();
            output.read_to_end(&mut bytes).await.unwrap();
            if size == RESPONSE_LIMIT {
                assert!(result.is_ok());
                assert_eq!(bytes, payload);
            } else {
                assert!(result.is_err());
                assert!(bytes.is_empty());
            }
        }
    }
    #[tokio::test(start_paused = true)]
    async fn idle_frames_survive_but_partial_frames_expire() {
        let (mut input, reader) = tokio::io::duplex(128);
        let (writer, mut output) = tokio::io::duplex(128);
        let task = tokio::spawn(forward(reader, writer));
        tokio::task::yield_now().await;
        tokio::time::advance(FRAME_TIMEOUT * 2).await;
        assert!(!task.is_finished());
        input.write_all(b"ok\n").await.unwrap();
        let mut frame = [0; 3];
        output.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"ok\n");
        input.write_all(b"partial").await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(FRAME_TIMEOUT + Duration::from_secs(1)).await;
        assert!(task.await.unwrap().is_err());
    }
    #[tokio::test]
    async fn bridge_forwards_worst_case_escaped_vault_script() {
        let script = "\u{1}".repeat(arx_guest::MAX_SCRIPT);
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "vault_add_version",
                "arguments": {
                    "os": "ubuntu",
                    "name": "a".repeat(48),
                    "script": script,
                    "request_id": "a".repeat(32),
                }
            }
        });
        let mut frame = serde_json::to_vec(&request).unwrap();
        assert!(frame.len() > 6 * arx_guest::MAX_SCRIPT);
        frame.push(b'\n');

        let mut forwarded = Vec::new();
        forward(frame.as_slice(), &mut forwarded).await.unwrap();
        assert_eq!(forwarded, frame);
    }
    #[tokio::test]
    async fn bridge_frames_are_bounded_and_partial_frames_are_withheld() {
        let mut boundary = vec![b' '; FRAME_LIMIT - 1];
        boundary.push(b'\n');
        let mut forwarded = Vec::new();
        forward(boundary.as_slice(), &mut forwarded).await.unwrap();
        assert_eq!(forwarded, boundary);

        let mut oversized = boundary;
        oversized.insert(0, b' ');
        for (frame, reason) in [
            (oversized.as_slice(), "frame too large"),
            (b"partial", "incomplete frame"),
        ] {
            let mut forwarded = Vec::new();
            let error = forward(frame, &mut forwarded).await.unwrap_err();
            assert_eq!(error.to_string(), reason);
            assert!(forwarded.is_empty());
        }
    }
}
#[cfg(all(test, windows))]
#[path = "local_execution_tests.rs"]
mod execution_tests;

#[cfg(test)]
pub(crate) async fn fixture_connect(endpoint: Endpoint) -> impl AsyncRead + AsyncWrite + Unpin {
    #[cfg(windows)]
    let identity = platform::current_identity().unwrap();
    #[cfg(unix)]
    let identity = crate::unix_ffi::effective_uid().to_string();
    platform::connect(&ClientConfig {
        address: endpoint.address,
        expected_server_identity: identity,
        token: "a".repeat(64),
    })
    .await
    .unwrap()
}

#[cfg(test)]
mod service_bridge_tests {
    #[tokio::test]
    async fn fixed_service_endpoint_requires_privileged_server_identity_before_connect() {
        #[cfg(windows)]
        let identity = "S-1-5-32-544";
        #[cfg(unix)]
        let identity = "1001";
        let config = super::ClientConfig {
            address: crate::service::layout::Layout::system()
                .unwrap()
                .endpoint()
                .to_str()
                .unwrap()
                .into(),
            expected_server_identity: identity.into(),
            token: "a".repeat(64),
        };
        // The fixed category is returned before touching a real pipe/socket.
        let error = super::platform::connect(&config).await.err().unwrap();
        assert_eq!(error.to_string(), "service identity required");
    }
}
