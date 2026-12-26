//! Production composition. There is no CLI/test adapter selector.
use super::{
    Application, ExitCode, Shutdown,
    config::ServiceConfig,
    layout::{Error, Layout},
    native,
    owner_worker::{Drain, OWNER_WORKER_DRAIN, OwnerExecution, Settings, Supervisor},
    preflight::ExecutionUnavailable,
};
#[cfg(any(target_os = "linux", test))]
use super::{
    linux_test_installed::{
        InstalledControlEntry, InstalledLinuxSelection, InstalledTestEffects, LazyEffectsFactory,
        StagePin, StagedEffects, StagedPeerCheck,
    },
    linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
};
use crate::{
    local::{FramePolicy, Listener},
    store::{Activity, Lifecycle},
};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// ADR 0086 dashboard profile inputs: the UI snapshot read from verified
/// handles, the service-owned credential state, and the observation handles
/// that pin the UI root and that state.
pub(crate) struct DashboardPaths {
    pub(crate) assets: crate::dashboard::Assets,
    pub(crate) state: PathBuf,
    pub(crate) pins: Vec<native::Observed>,
}

pub(crate) trait Hooks: Send + Sync + 'static {
    #[cfg(test)]
    fn start_discovery(
        &self,
    ) -> Option<Box<dyn FnOnce(crate::development::Cancellation) -> bool + Send>> {
        None
    }
    #[cfg(test)]
    fn discovery_barrier(&self, _: &'static str) {}
    #[cfg(test)]
    fn local_frame_policy(&self) -> FramePolicy {
        FramePolicy::Opaque
    }
    fn load(&self) -> Result<(Layout, ServiceConfig), ExitCode>;
    #[cfg(any(target_os = "linux", test))]
    fn load_linux_test(
        &self,
    ) -> Result<
        (
            Layout,
            ServiceConfig,
            Option<ValidatedLinuxTestVmEnrollment>,
        ),
        ExitCode,
    > {
        let (layout, config) = self.load()?;
        Ok((layout, config, None))
    }
    fn layout(&self, layout: &Layout) -> Result<Vec<native::Observed>, ExitCode>;
    fn store(&self, layout: &Layout) -> Result<Activity, ExitCode>;
    fn bind(&self, layout: &Layout, client: String) -> Result<Listener, ExitCode>;
    #[cfg(any(target_os = "linux", test))]
    fn bind_linux_test(
        &self,
        layout: &Layout,
        client: String,
        _: Arc<InstalledLinuxSelection>,
    ) -> Result<Listener, ExitCode> {
        self.bind(layout, client)
    }
    #[cfg(any(target_os = "linux", test))]
    fn linux_test_effects(
        &self,
        _: &Layout,
        _: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    ) -> Option<Arc<dyn InstalledTestEffects>> {
        None
    }
    /// Read native eager TEST selection only after ordinary readiness.
    #[cfg(target_os = "linux")]
    fn deferred_linux_test_selection(
        &self,
        _: &Layout,
        _: &ServiceConfig,
    ) -> Option<Result<Option<ValidatedLinuxTestVmEnrollment>, ExitCode>> {
        None
    }
    /// Staged peer matcher for the lazy inactive-baseline `ARXQ` control route.
    /// Defaults strictly fail-closed until a validated staged identity is supplied;
    /// runs without opening any VM DBs, journals, or schedulers.
    #[cfg(any(target_os = "linux", test))]
    fn linux_test_staged_peer(&self, layout: &Layout, config: &ServiceConfig) -> StagedPeerCheck {
        default_linux_test_staged_peer(layout, config)
    }
    /// Lazy effects factory for an authenticated `ARXQ` request arriving on an inactive baseline.
    /// Returns `None` on dormant native Linux without creating any VM DBs or schedulers.
    #[cfg(any(target_os = "linux", test))]
    fn linux_test_lazy_effects(&self, _: &Layout) -> LazyEffectsFactory {
        Arc::new(|| None)
    }
    /// The stage digest pinned at `ACK` for a staged peer. The default adapts the boolean
    /// matcher with one fixed pin (fixtures have no private stage); native hooks read the
    /// authenticated stage after kernel credentials.
    #[cfg(any(target_os = "linux", test))]
    fn linux_test_stage_pin(&self, layout: &Layout, config: &ServiceConfig) -> StagePin {
        let check = self.linux_test_staged_peer(layout, config);
        Arc::new(move |uid, gid, principal| check(uid, gid, principal).then_some([0; 32]))
    }
    /// Staged effects composed only from the stage pinned at `ACK`; the default adapts the
    /// lazy fixture factory.
    #[cfg(any(target_os = "linux", test))]
    fn linux_test_staged_effects(&self, layout: &Layout) -> StagedEffects {
        let lazy = self.linux_test_lazy_effects(layout);
        Arc::new(move |_| lazy())
    }
    #[cfg(any(target_os = "linux", test))]
    fn linux_test_state_root(&self, layout: &Layout) -> PathBuf {
        layout.state().to_path_buf()
    }
    fn preflight(&self, layout: &Layout, config: &ServiceConfig) -> ExecutionUnavailable;
    fn executor(&self, _: &Layout, _: &ServiceConfig) -> Arc<super::executor::Execution> {
        super::executor::Execution::unavailable()
    }
    /// Observe the dashboard profile's UI tree and credential state. The
    /// default refuses, so no hook set serves a dashboard it did not observe.
    fn dashboard(&self, _: &Layout) -> Result<DashboardPaths, ExitCode> {
        Err(ExitCode::Layout)
    }
    fn dashboard_credentials(
        &self,
        path: &std::path::Path,
    ) -> Result<(crate::dashboard::password::Verifier, std::fs::File), ExitCode> {
        crate::dashboard::password::Verifier::load(path).map_err(|_| ExitCode::Config)
    }
    /// Explicit composition seam for a qualified Linux backend. Native hooks
    /// inherit the refusal until the installed route is qualified on Linux.
    #[cfg(any(test, target_os = "linux"))]
    fn linux_owner_backend(
        &self,
        _: &Layout,
        _: &ServiceConfig,
        _: &crate::development::Cancellation,
    ) -> Result<super::linux_owner_execution::Qualified, ExecutionUnavailable> {
        Err(ExecutionUnavailable::OwnerSessionAbsent)
    }
    /// ADR 0086: no worker is started by the default hooks.
    fn owner_worker(&self, _: &Layout, _: &ServiceConfig) -> Option<Supervisor> {
        None
    }
}
/// The only audit category an enabled-selection TEST store failure records (alignment §4.4).
#[cfg(any(target_os = "linux", test))]
pub(crate) const LINUX_TEST_STORE: &str = "linux-test-store";
/// Production default staged peer matcher: strictly fail-closed when no validated
/// staged enrollment exists, refusing `ARXQ` before `ACK`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn default_linux_test_staged_peer(_: &Layout, _: &ServiceConfig) -> StagedPeerCheck {
    Arc::new(|_uid, _gid, _principal| false)
}

pub(crate) struct Native {
    #[cfg(target_os = "linux")]
    entry_rights: super::config::Rights,
    /// The release `run_installed` verified on the initial main thread
    /// before any clone (ADR 0101 L1311–1316).
    #[cfg(target_os = "linux")]
    release: super::release_manifest::Verified,
    #[cfg(windows)]
    session_changes: Arc<tokio::sync::Notify>,
}
impl Hooks for Native {
    fn executor(&self, layout: &Layout, config: &ServiceConfig) -> Arc<super::executor::Execution> {
        super::executor::Execution::configured(layout.clone(), config.clone())
    }
    /// Native installed TEST effects; `None` (TEST closed) until every dependency composes.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    fn linux_test_effects(
        &self,
        layout: &Layout,
        enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    ) -> Option<Arc<dyn InstalledTestEffects>> {
        super::linux_test_installed::open_native_effects(layout, enrollment)
    }
    /// The authenticated private stage, read only after kernel peer credentials (spec §2).
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    fn linux_test_stage_pin(&self, layout: &Layout, _: &ServiceConfig) -> StagePin {
        let layout = layout.clone();
        Arc::new(move |uid, gid, principal| {
            super::linux_test_installed::stage_peer(&layout, uid, gid, principal)
        })
    }
    /// Explicit staged qualify composes only from the stage pinned at `ACK`.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    fn linux_test_staged_effects(&self, layout: &Layout) -> StagedEffects {
        let layout = layout.clone();
        Arc::new(move |pinned| super::linux_test_installed::open_staged_effects(&layout, pinned))
    }
    fn load(&self) -> Result<(Layout, ServiceConfig), ExitCode> {
        native::require_service_identity().map_err(category)?;
        let layout = Layout::system().map_err(category)?;
        // ADR 0101 D2-2: `arxd.service` verified its own release (both
        // compiled digests and the root-owned `release.sha256`) before any
        // thread, and loads the configuration through the live `arx-lookup`
        // agreement, before READY=1 and before any runtime surface opens.
        #[cfg(target_os = "linux")]
        let config = native::read_service_config(&layout, self.linux_service_resolver()?)
            .map_err(category)?;
        #[cfg(not(target_os = "linux"))]
        let config = native::read_config(&layout).map_err(category)?;
        #[cfg(target_os = "linux")]
        if self.entry_rights != config.rights() {
            return Err(ExitCode::Config);
        }
        Ok((layout, config))
    }
    #[cfg(target_os = "linux")]
    fn deferred_linux_test_selection(
        &self,
        layout: &Layout,
        loaded: &ServiceConfig,
    ) -> Option<Result<Option<ValidatedLinuxTestVmEnrollment>, ExitCode>> {
        Some((|| {
            let (config, enrollment) =
                native::read_installed_config(layout, self.linux_service_resolver()?)
                    .map_err(category)?;
            let serialize =
                |c: &ServiceConfig| c.serialized(c.granted_batch_right()).map_err(category);
            if serialize(&config)? != serialize(loaded)? {
                return Err(ExitCode::Config);
            }
            Ok(enrollment)
        })())
    }
    fn layout(&self, layout: &Layout) -> Result<Vec<native::Observed>, ExitCode> {
        if std::env::current_exe().map_err(|_| ExitCode::Layout)? != layout.binary() {
            return Err(ExitCode::Layout);
        }
        #[cfg(target_os = "macos")]
        let endpoint = native::ensure_endpoint_directory(layout).map_err(|_| ExitCode::Layout)?;
        let pins = native::observe_layout(layout).map_err(category)?;
        #[cfg(target_os = "macos")]
        let pins = {
            let mut pins = pins;
            pins.push(endpoint);
            pins
        };
        Ok(pins)
    }
    fn store(&self, layout: &Layout) -> Result<Activity, ExitCode> {
        Activity::open_service(layout).map_err(|error| store_category(&error))
    }
    fn bind(&self, layout: &Layout, client: String) -> Result<Listener, ExitCode> {
        Listener::bind_service(layout, client).map_err(|_| ExitCode::Endpoint)
    }
    #[cfg(target_os = "linux")]
    fn bind_linux_test(
        &self,
        layout: &Layout,
        client: String,
        selection: Arc<InstalledLinuxSelection>,
    ) -> Result<Listener, ExitCode> {
        Listener::bind_linux_test_service(
            layout,
            client,
            selection,
            #[cfg(test)]
            None,
        )
        .map_err(|_| ExitCode::Endpoint)
    }
    // Native hooks inherit `linux_test_effects -> None`: no dormant effects port is composed
    // in production, so TEST stays closed until the installed actor route supplies effects.
    fn dashboard(&self, layout: &Layout) -> Result<DashboardPaths, ExitCode> {
        let observed = native::observe_dashboard(layout).map_err(category)?;
        Ok(DashboardPaths {
            assets: crate::dashboard::Assets::from_verified(observed.files)
                .map_err(|_| ExitCode::Layout)?,
            state: layout.dashboard_state(),
            pins: observed.pins,
        })
    }
    #[cfg(windows)]
    fn dashboard_credentials(
        &self,
        path: &std::path::Path,
    ) -> Result<(crate::dashboard::password::Verifier, std::fs::File), ExitCode> {
        super::owner_windows::dashboard::load(path)
    }
    #[cfg(windows)]
    fn owner_worker(&self, layout: &Layout, config: &ServiceConfig) -> Option<Supervisor> {
        use super::owner_worker::{Broker, Timing, native::NativePlatform};
        let owner = config.owner_identity()?;
        // The worker executable is the pinned service binary.
        let platform = NativePlatform::service(layout.binary().to_path_buf()).ok()?;
        let (broker, state) = Broker::new(Arc::new(platform), owner.to_owned(), Timing::default());
        Some(Supervisor::spawn_with_session_changes(
            broker,
            state,
            self.session_changes.clone(),
        ))
    }
    fn preflight(&self, layout: &Layout, config: &ServiceConfig) -> ExecutionUnavailable {
        // `arxd.service` on Linux agrees every owner lookup live (ADR 0101 D2-2).
        #[cfg(target_os = "linux")]
        let Some(resolver) = super::owner_agreement::installed_service_resolver() else {
            return ExecutionUnavailable::PreflightFailed;
        };
        #[cfg(not(target_os = "linux"))]
        let resolver = &native::NativeResolver;
        match config.execution_preflight(layout, resolver) {
            Ok(()) => ExecutionUnavailable::MechanismUnavailable,
            Err(reason) => reason,
        }
    }
}
#[cfg(target_os = "linux")]
impl Native {
    /// The one `arxd.service` owner resolver of this process, built from the
    /// release `run_installed` verified before any thread; nothing verifies
    /// a second time, so the two can never drift.
    fn linux_service_resolver(
        &self,
    ) -> Result<&'static super::owner_agreement::ServiceResolver, ExitCode> {
        let release = self.release;
        super::owner_agreement::service_resolver(|| Ok(release)).map_err(|_| ExitCode::Layout)
    }
}
fn store_category(error: &anyhow::Error) -> ExitCode {
    match error.downcast_ref::<Error>() {
        Some(Error::Permissions | Error::OwnerRequired) => ExitCode::Permissions,
        _ => ExitCode::Store,
    }
}
pub(super) fn category(error: Error) -> ExitCode {
    match error {
        Error::Config
        | Error::Identity
        | Error::AccountMissing
        | Error::Rights
        | Error::Workspace => ExitCode::Config,
        Error::Permissions | Error::OwnerRequired => ExitCode::Permissions,
        _ => ExitCode::Layout,
    }
}
#[derive(Default)]
struct Blocking {
    count: AtomicUsize,
    done: tokio::sync::Notify,
}
struct Active(Arc<Blocking>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.count.fetch_sub(1, Ordering::SeqCst);
        self.0.done.notify_one();
    }
}
impl Blocking {
    async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce() -> Result<T, ExitCode> + Send + 'static,
    ) -> Result<T, ExitCode> {
        self.count.fetch_add(1, Ordering::SeqCst);
        let active = Active(self.clone());
        tokio::task::spawn_blocking(move || {
            let _active = active;
            f()
        })
        .await
        .map_err(|_| ExitCode::Layout)?
    }
    async fn drain(&self) {
        loop {
            let done = self.done.notified();
            if self.count.load(Ordering::SeqCst) == 0 {
                break;
            }
            done.await;
        }
    }
}
pub(crate) struct ServiceApplication<H = Native> {
    hooks: Arc<H>,
    blocking: Arc<Blocking>,
    layout: Option<Layout>,
    config: Option<ServiceConfig>,
    pins: Vec<native::Observed>,
    activity: Option<Arc<Activity>>,
    listener: Option<Listener>,
    serving: Option<tokio::task::JoinHandle<Result<(), ExitCode>>>,
    /// ADR 0086: the bound dashboard listener and router, until `serve`.
    dashboard: Option<(crate::dashboard::Listener, axum::Router)>,
    dashboard_pins: Vec<native::Observed>,
    dashboard_serving: Option<tokio::task::JoinHandle<Result<(), ExitCode>>>,
    dashboard_stop: Shutdown,
    /// ADR 0086 PR 3: the owner-worker supervisor, from `serve` until drain.
    owner_worker: Option<Supervisor>,
    /// A worker's exit or its hosted VM teardown was not confirmed at drain:
    /// stop is audited as failed.
    owner_drain_unconfirmed: bool,
    #[cfg(target_os = "linux")]
    cluster: Option<super::cluster_runtime::Child>,
    #[cfg(any(target_os = "linux", test))]
    linux_test_selection: Arc<InstalledLinuxSelection>,
    #[cfg(any(target_os = "linux", test))]
    linux_test_control: Option<Arc<InstalledControlEntry>>,
    #[cfg(target_os = "linux")]
    linux_test_eager: Option<tokio::task::JoinHandle<()>>,
    /// Exact diagnostic lines this service wrote for a TEST-closed degrade (alignment §4.4).
    #[cfg(test)]
    linux_test_diagnostics: Vec<String>,
    #[cfg(test)]
    discovery: Option<tokio::task::JoinHandle<Result<(), ExitCode>>>,
    #[cfg(test)]
    discovery_started: bool,
    stop: Shutdown,
    endpoint_failure: Shutdown,
}
impl ServiceApplication<Native> {
    #[cfg(unix)]
    pub(crate) fn native(
        #[cfg(target_os = "linux")] entry_rights: super::config::Rights,
        #[cfg(target_os = "linux")] release: super::release_manifest::Verified,
    ) -> Self {
        Self::new(Native {
            #[cfg(target_os = "linux")]
            entry_rights,
            #[cfg(target_os = "linux")]
            release,
        })
    }

    #[cfg(windows)]
    pub(crate) fn native(session_changes: Arc<tokio::sync::Notify>) -> Self {
        Self::new(Native { session_changes })
    }
}
impl<H: Hooks> ServiceApplication<H> {
    #[cfg(test)]
    pub(crate) fn discovery_finished_for_test(&self) -> bool {
        self.discovery
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }
    #[cfg(test)]
    pub(crate) fn discovery_fixture(hooks: H, activity: Arc<Activity>) -> Self {
        let mut app = Self::new(hooks);
        app.activity = Some(activity);
        app
    }
    fn new(hooks: H) -> Self {
        Self {
            hooks: Arc::new(hooks),
            blocking: Arc::default(),
            layout: None,
            config: None,
            pins: Vec::new(),
            activity: None,
            listener: None,
            serving: None,
            dashboard: None,
            dashboard_pins: Vec::new(),
            dashboard_serving: None,
            dashboard_stop: Shutdown::default(),
            owner_worker: None,
            owner_drain_unconfirmed: false,
            #[cfg(target_os = "linux")]
            cluster: None,
            #[cfg(any(target_os = "linux", test))]
            linux_test_selection: Arc::default(),
            #[cfg(any(target_os = "linux", test))]
            linux_test_control: None,
            #[cfg(target_os = "linux")]
            linux_test_eager: None,
            #[cfg(test)]
            linux_test_diagnostics: Vec::new(),
            #[cfg(test)]
            discovery: None,
            #[cfg(test)]
            discovery_started: false,
            stop: Shutdown::default(),
            endpoint_failure: Shutdown::default(),
        }
    }
    #[cfg(target_os = "linux")]
    fn start_eager_linux_test(&mut self) {
        if let (Some(entry), Some(layout), Some(config)) = (
            self.linux_test_control.clone(),
            self.layout.clone(),
            self.config.clone(),
        ) {
            let hooks = self.hooks.clone();
            let selection = self.linux_test_selection.clone();
            self.linux_test_eager = Some(tokio::spawn(async move {
                let result = entry
                    .open_checked_runtime(move || {
                        let Some(result) = hooks.deferred_linux_test_selection(&layout, &config)
                        else {
                            return Ok(None);
                        };
                        let enrollment = match result {
                            Ok(Some(enrollment)) => Arc::new(enrollment),
                            Ok(None) => return Ok(None),
                            Err(_) => {
                                // Keep the authorized lazy route independent of eager selection.
                                eprintln!("arxd: {LINUX_TEST_STORE}");
                                return Ok(None);
                            }
                        };
                        let effects = hooks.linux_test_effects(&layout, Some(enrollment.clone()));
                        if effects.is_some() {
                            selection.replace(Some(enrollment))?;
                        }
                        Ok(effects)
                    })
                    .await;
                if result.is_err() {
                    let _ = entry.close_test();
                    eprintln!("arxd: {LINUX_TEST_STORE}");
                }
            }));
        }
    }

    #[cfg(any(target_os = "linux", test))]
    async fn drain_linux_test(
        control: Option<Arc<InstalledControlEntry>>,
        #[cfg(target_os = "linux")] eager: Option<tokio::task::JoinHandle<()>>,
        by: tokio::time::Instant,
    ) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(task) = eager {
            // Abort the waiter, then let the construction slot drain any blocking open.
            task.abort();
            let _ = task.await;
        }
        if let Some(control) = control {
            control.drain_within(by).await
        } else {
            Ok(())
        }
    }

    async fn audit(&self, event: Lifecycle, outcome: &'static str) -> Result<(), ExitCode> {
        let Some(activity) = self.activity.clone() else {
            return Err(ExitCode::Store);
        };
        self.blocking
            .run(move || {
                let id = activity
                    .start_lifecycle(event)
                    .map_err(|_| ExitCode::Store)?;
                activity.finish(id, outcome).map_err(|_| ExitCode::Store)
            })
            .await
    }
    /// ADR 0086: bind the loopback dashboard and build its router before
    /// readiness. Owner execution stays unavailable: no executor reaches the
    /// router, so owner command streams refuse.
    async fn bind_dashboard(&mut self, listen: SocketAddr) -> Result<(), ExitCode> {
        let hooks = self.hooks.clone();
        let layout = self.layout.clone().ok_or(ExitCode::Layout)?;
        let dist = layout.dashboard_dist();
        let paths = self
            .blocking
            .run({
                let hooks = hooks.clone();
                move || hooks.dashboard(&layout)
            })
            .await?;
        // `dist` names the verified root; the router serves the snapshot.
        let settings = crate::dashboard::DashboardConfig {
            listen,
            dist,
            tls: None,
            vm_state: None,
            simple_vm_status: None,
        };
        let listener = crate::dashboard::Listener::bind_literal(&settings)
            .await
            .map_err(|_| ExitCode::Endpoint)?;
        let activity = self.activity.clone().ok_or(ExitCode::Store)?;
        let (assets, state) = (paths.assets, paths.state);
        let prepared = self
            .blocking
            .run(move || {
                let credentials = hooks.dashboard_credentials(&state)?;
                let router = listener
                    .router_with_credentials(&settings, assets, activity, credentials, None)
                    .map_err(|_| ExitCode::Config)?;
                Ok((listener, router))
            })
            .await?;
        self.dashboard_pins = paths.pins;
        self.dashboard = Some(prepared);
        Ok(())
    }
}
impl<H: Hooks> Application for ServiceApplication<H> {
    async fn load_config(&mut self) -> Result<(), ExitCode> {
        let hooks = self.hooks.clone();
        #[cfg(any(target_os = "linux", test))]
        let (layout, config) = {
            let (layout, config, enrollment) =
                self.blocking.run(move || hooks.load_linux_test()).await?;
            if layout.platform() == super::layout::Platform::Linux {
                self.linux_test_selection
                    .replace(enrollment.map(Arc::new))
                    .map_err(|_| ExitCode::Config)?;
            }
            (layout, config)
        };
        #[cfg(not(any(target_os = "linux", test)))]
        let (layout, config) = self.blocking.run(move || hooks.load()).await?;
        self.layout = Some(layout);
        self.config = Some(config);
        Ok(())
    }
    async fn verify_layout(&mut self) -> Result<(), ExitCode> {
        let hooks = self.hooks.clone();
        let layout = self.layout.clone().ok_or(ExitCode::Layout)?;
        self.pins = self.blocking.run(move || hooks.layout(&layout)).await?;
        Ok(())
    }
    async fn open_store(&mut self) -> Result<(), ExitCode> {
        let hooks = self.hooks.clone();
        let layout = self.layout.clone().ok_or(ExitCode::Layout)?;
        let mut activity = self
            .blocking
            .run({
                let layout = layout.clone();
                move || hooks.store(&layout)
            })
            .await?;
        let config = self.config.as_ref().ok_or(ExitCode::Config)?;
        #[cfg(any(test, target_os = "linux"))]
        let linux_owner = layout.platform() == super::layout::Platform::Linux
            && config.owner_identity().is_some();
        #[cfg(not(any(test, target_os = "linux")))]
        let linux_owner = false;
        if linux_owner {
            #[cfg(any(test, target_os = "linux"))]
            {
                activity.dedicated = None;
                activity.linux_owner_execution = Some(Arc::default());
            }
        } else if config.owner_identity().is_some() {
            let (_, memory_bytes, pids) = config.limits();
            activity.dedicated = None;
            activity.owner_execution = Some(OwnerExecution::new(Settings {
                workspace: config.workspace().into(),
                environment: config.environment().clone(),
                limits: crate::development::Limits {
                    memory_bytes: usize::try_from(memory_bytes).unwrap_or(0),
                    pids,
                },
                vm_config: config.owner_vm_config().map(Into::into),
            }));
        } else {
            activity.dedicated = Some(
                self.hooks
                    .executor(self.layout.as_ref().ok_or(ExitCode::Layout)?, config),
            );
        }
        self.activity = Some(Arc::new(activity));
        #[cfg(any(target_os = "linux", test))]
        if layout.platform() == super::layout::Platform::Linux {
            let state_root = self.hooks.linux_test_state_root(&layout);
            let staged_peer = self.hooks.linux_test_stage_pin(&layout, config);
            let lazy_effects = self.hooks.linux_test_staged_effects(&layout);
            let entry = InstalledControlEntry::new(
                self.linux_test_selection.clone(),
                state_root,
                staged_peer,
                lazy_effects,
            );
            // Registered on `self` before any open, so shutdown drains whatever opens.
            self.linux_test_control = Some(entry.clone());
            // Some component fixtures seed an already observed enrollment.
            #[cfg(test)]
            let (hooks, layout) = (self.hooks.clone(), layout.clone());
            #[cfg(test)]
            if let Some(enrollment) = self.linux_test_selection.enrollment()
                && entry
                    .open_runtime(move || hooks.linux_test_effects(&layout, Some(enrollment)))
                    .await
                    .is_err()
            {
                // Alignment §4.4: an enabled-selection store failure closes TEST only; the
                // ordinary service keeps its four tools and records the category alone.
                entry.close_test().map_err(|_| ExitCode::Config)?;
                let line = format!("arxd: {LINUX_TEST_STORE}");
                eprintln!("{line}");
                self.linux_test_diagnostics.push(line);
            }
        }
        Ok(())
    }
    async fn service_start(&mut self) -> Result<(), ExitCode> {
        self.audit(Lifecycle::Start, "succeeded").await
    }
    async fn bind(&mut self, _: Shutdown) -> Result<(), ExitCode> {
        let hooks = self.hooks.clone();
        let layout = self.layout.clone().ok_or(ExitCode::Layout)?;
        let client = self
            .config
            .as_ref()
            .ok_or(ExitCode::Config)?
            .client_identity()
            .to_owned();
        #[cfg(any(target_os = "linux", test))]
        let selection = self.linux_test_selection.clone();
        self.listener = Some(
            self.blocking
                .run(move || {
                    #[cfg(any(target_os = "linux", test))]
                    let bound = if layout.platform() == super::layout::Platform::Linux {
                        hooks.bind_linux_test(&layout, client, selection)
                    } else {
                        hooks.bind(&layout, client)
                    };
                    #[cfg(not(any(target_os = "linux", test)))]
                    let bound = hooks.bind(&layout, client);
                    bound
                })
                .await?,
        );
        // Both endpoints are bound before the host reports readiness.
        if let Some(listen) = self
            .config
            .as_ref()
            .ok_or(ExitCode::Config)?
            .dashboard_listen()
        {
            self.bind_dashboard(listen).await?;
        }
        #[cfg(target_os = "linux")]
        if let Some(config) = &self.config
            && let Some(launch) = config.cluster()
        {
            self.cluster = Some(super::cluster_runtime::Child::spawn(
                launch,
                self.layout.as_ref().ok_or(ExitCode::Layout)?,
                config,
            )?);
            self.cluster.as_mut().unwrap().wait_ready().await?;
        }
        Ok(())
    }
    async fn preflight(&mut self) {
        let hooks = self.hooks.clone();
        if let (Some(layout), Some(config), Some(activity)) = (
            self.layout.clone(),
            self.config.clone(),
            self.activity.clone(),
        ) {
            #[cfg(any(test, target_os = "linux"))]
            if let Some(execution) = activity.linux_owner_execution.clone() {
                let startup = execution.clone();
                let preflight = self
                    .blocking
                    .run(move || {
                        // Keep the ordinary inventory preflight separate from owner
                        // qualification. It cannot supply a dedicated executor.
                        startup.preflight(&layout, &config, |stop| {
                            hooks.linux_owner_backend(&layout, &config, stop)
                        });
                        Ok(())
                    })
                    .await;
                if preflight.is_err() {
                    execution.quarantine_startup();
                }
                return;
            }
            let reason = self
                .blocking
                .run(move || Ok(hooks.preflight(&layout, &config)))
                .await
                .unwrap_or(ExecutionUnavailable::PreflightFailed);
            activity.set_service_reason(reason);
        }
    }
    fn endpoint_failure(&self) -> Option<Shutdown> {
        Some(self.endpoint_failure.clone())
    }
    fn start_discovery(&mut self) {
        // No build-account backend: never probe the privileged service's PATH.
        #[cfg(test)]
        {
            if self.discovery_started {
                return;
            }
            self.discovery_started = true;
            let Some(setup) = self.hooks.start_discovery() else {
                return;
            };
            let Some(activity) = self.activity.clone() else {
                return;
            };
            let Some(execution) = activity.dedicated.clone() else {
                return;
            };
            let blocking = self.blocking.clone();
            let hooks = self.hooks.clone();
            let stop = execution.shutdown_token_for_test();
            self.discovery = Some(tokio::spawn(async move {
                let setup_stop = stop.clone();
                if !blocking.run(move || Ok(setup(setup_stop))).await? {
                    return Ok(());
                }
                let barrier_hooks = hooks.clone();
                blocking
                    .run(move || {
                        barrier_hooks.discovery_barrier("ready");
                        Ok(())
                    })
                    .await?;
                if stop.is_cancelled() {
                    return Ok(());
                }
                let a = activity.clone();
                let (id, observation) = blocking
                    .run(move || {
                        let observation = a.discovery_observation().map_err(|_| ExitCode::Store)?;
                        let id = a.start_daemon_discovery().map_err(|_| ExitCode::Store)?;
                        Ok((id, observation))
                    })
                    .await?;
                let barrier_hooks = hooks.clone();
                blocking
                    .run(move || {
                        barrier_hooks.discovery_barrier("row");
                        Ok(())
                    })
                    .await?;
                let result = execution.dispatch(None, activity.clone(), id).await;
                if let Ok(response) = result {
                    activity.cache_discovery(observation, &response);
                }
                blocking
                    .run(move || {
                        hooks.discovery_barrier("dispatch");
                        Ok(())
                    })
                    .await?;
                Ok(())
            }));
        }
    }
    async fn serve(&mut self) -> Result<(), ExitCode> {
        #[cfg(target_os = "linux")]
        self.start_eager_linux_test();
        let config = self.config.as_ref().ok_or(ExitCode::Config)?;
        let transport = Arc::new(crate::config::Config {
            execution: None,
            development_execution: None,
            execution_settings: None,
            listen: None,
            dashboard: None,
            state_dir: self.layout.as_ref().ok_or(ExitCode::Layout)?.state().into(),
            local: None,
            agents: config
                .agents()
                .map(|(p, t)| crate::config::Agent {
                    principal: p.into(),
                    token_sha256: t.into(),
                })
                .collect(),
        });
        let mut listener = self.listener.take().ok_or(ExitCode::Endpoint)?;
        listener.observe_failure(self.endpoint_failure.clone());
        let activity = self.activity.clone().ok_or(ExitCode::Store)?;
        let stop = self.stop.clone();
        // Worker readiness is not SCM readiness: the owner may be logged off.
        if activity.owner_execution.is_some() && self.owner_worker.is_none() {
            let layout = self.layout.as_ref().ok_or(ExitCode::Layout)?;
            self.owner_worker = self.hooks.owner_worker(layout, config);
        }
        if let (Some(owner), Some(worker)) = (&activity.owner_execution, &self.owner_worker) {
            owner.attach(worker.client());
        }
        if let Some((dashboard, router)) = self.dashboard.take() {
            let stop = self.dashboard_stop.subscribe();
            self.dashboard_serving = Some(tokio::spawn(async move {
                dashboard
                    .run(router, stop)
                    .await
                    .map_err(|_| ExitCode::Endpoint)
            }));
        }
        // Fixtures can select strict intake without a native enrollment.
        #[cfg(test)]
        let request_frames = self.hooks.local_frame_policy();
        #[cfg(not(test))]
        let request_frames = FramePolicy::Opaque;
        #[cfg(any(target_os = "linux", test))]
        let linux_test_control = self.linux_test_control.clone();
        self.serving = Some(tokio::spawn(async move {
            listener
                .run_service(
                    transport,
                    activity,
                    stop,
                    request_frames,
                    #[cfg(any(target_os = "linux", test))]
                    linux_test_control,
                )
                .await
                .map_err(|_| ExitCode::Endpoint)
        }));
        let failure = self.endpoint_failure.clone();
        let task = self.serving.as_mut().unwrap();
        let dashboard = self.dashboard_serving.as_mut();
        // `None` means the dashboard listener ended while serving.
        let served = async move {
            let Some(dashboard) = dashboard else {
                return Some(task.await);
            };
            tokio::select! {
                returned = task => Some(returned),
                _ = dashboard => None,
            }
        };
        let served = async {
            tokio::select! {
                biased;
                () = failure.cancelled() => Err(ExitCode::Endpoint),
                returned = served => Ok(returned),
            }
        };
        #[cfg(target_os = "linux")]
        let served = if let Some(cluster) = self.cluster.as_mut() {
            tokio::select! {
                served = served => served,
                returned = cluster.failed_or_exited() => return returned,
            }
        } else {
            served.await
        };
        #[cfg(not(target_os = "linux"))]
        let served = served.await;
        let Some(returned) = served? else {
            // Its handle has completed; drain must not poll it again.
            self.dashboard_serving.take();
            return Err(ExitCode::Endpoint);
        };
        self.serving.take();
        returned.map_err(|_| ExitCode::Endpoint)?
    }
    fn stop_accepting(&mut self) -> Result<(), ExitCode> {
        #[cfg(any(target_os = "linux", test))]
        {
            if let Some(control) = &self.linux_test_control {
                control.stop_accepting();
            } else {
                self.linux_test_selection.close();
            }
        }
        if let Some(e) = self.activity.as_ref().and_then(|a| a.dedicated.as_ref()) {
            e.shutdown();
        }
        if let Some(owner) = self
            .activity
            .as_ref()
            .and_then(|a| a.owner_execution.as_ref())
        {
            owner.close();
        }
        if let Some(worker) = &self.owner_worker {
            worker.stop();
        }
        #[cfg(any(test, target_os = "linux"))]
        if let Some(execution) = self
            .activity
            .as_ref()
            .and_then(|a| a.linux_owner_execution.as_ref())
        {
            execution.close();
        }
        self.dashboard_stop.cancel();
        self.dashboard.take();
        #[cfg(target_os = "linux")]
        if self.cluster.is_some() {
            return Ok(());
        }
        self.stop.cancel();
        self.listener.take();
        Ok(())
    }
    async fn drain(&mut self) -> Result<(), ExitCode> {
        self.drain_within(tokio::time::Instant::now() + std::time::Duration::from_secs(10))
            .await
    }
    async fn drain_within(&mut self, by: tokio::time::Instant) -> Result<(), ExitCode> {
        #[cfg(any(target_os = "linux", test))]
        let linux_drain = Self::drain_linux_test(
            self.linux_test_control.clone(),
            #[cfg(target_os = "linux")]
            self.linux_test_eager.take(),
            by,
        );

        let drain_service = Box::pin(async {
            let mut result = Ok(());
            #[cfg(target_os = "linux")]
            if let Some(cluster) = self.cluster.as_mut() {
                result = cluster.quiesce().await;
                self.stop.cancel();
                self.listener.take();
            }
            if let Some(task) = self.serving.as_mut() {
                let served = task.await.map_err(|_| ExitCode::Endpoint).and_then(|r| r);
                result = result.and(served);
            }
            self.serving.take();
            if let Some(task) = self.dashboard_serving.as_mut() {
                let served = task.await.map_err(|_| ExitCode::Endpoint).and_then(|r| r);
                result = result.and(served);
            }
            self.dashboard_serving.take();
            // Send shutdown and wait within the bound; past it, abort and confirm
            // that each worker's Job closed and its process exited. An
            // unconfirmed release, or a hosted VM teardown the worker did not
            // confirm clean (ADR 0086 PR 5), fails the drain and the stop audit.
            if let Some(worker) = self.owner_worker.take() {
                let unconfirmed = match worker.drain(OWNER_WORKER_DRAIN).await {
                    Drain::Clean | Drain::Forced => false,
                    Drain::VmUnconfirmed | Drain::Unconfirmed => true,
                };
                self.owner_drain_unconfirmed |= unconfirmed;
                if unconfirmed && result.is_ok() {
                    result = Err(ExitCode::Store);
                }
            }
            if let Some(owner) = self
                .activity
                .as_ref()
                .and_then(|a| a.owner_execution.as_ref())
            {
                owner.drain().await;
            }
            if let Some(e) = self.activity.as_ref().and_then(|a| a.dedicated.as_ref()) {
                #[cfg(test)]
                self.hooks.discovery_barrier("drain_execution");
                let drained = e.drain().await.map_err(|_| ExitCode::Store);
                if result.is_ok() {
                    result = drained;
                }
            }
            #[cfg(test)]
            if let Some(task) = self.discovery.as_mut() {
                self.hooks.discovery_barrier("drain_sequence");
                let joined = task.await.map_err(|_| ExitCode::Store).and_then(|r| r);
                if result.is_ok() {
                    result = joined;
                }
            }
            #[cfg(test)]
            self.discovery.take();
            #[cfg(test)]
            self.hooks.discovery_barrier("drain_blocking");
            self.blocking.drain().await;
            #[cfg(any(test, target_os = "linux"))]
            if let Some(execution) = self
                .activity
                .as_ref()
                .and_then(|a| a.linux_owner_execution.as_ref())
                && !execution.drain().await
            {
                self.owner_drain_unconfirmed = true;
                result = result.and(Err(ExitCode::Store));
            }
            if let Some(activity) = self.activity.clone() {
                let pending = self
                    .blocking
                    .run(move || activity.shutdown_pending().map_err(|_| ExitCode::Store))
                    .await;
                if result.is_ok() {
                    result = pending;
                }
            }
            result
        });

        #[cfg(any(target_os = "linux", test))]
        let (mut result, linux_res) = tokio::join!(drain_service, linux_drain);
        #[cfg(not(any(target_os = "linux", test)))]
        let result = drain_service.await;

        #[cfg(any(target_os = "linux", test))]
        if linux_res.is_err() {
            self.owner_drain_unconfirmed = true;
            result = result.and(Err(ExitCode::Store));
        }
        let _ = by;
        result
    }
    async fn finish_after_drain(&mut self, drained: bool) -> Result<(), ExitCode> {
        #[cfg(target_os = "linux")]
        if let Some(cluster) = self.cluster.as_mut() {
            return cluster.finish_after_drain(drained).await;
        }
        let _ = drained;
        Ok(())
    }
    async fn service_stop(&mut self) -> Result<(), ExitCode> {
        // An unconfirmed worker release or VM teardown is never audited as
        // a clean stop.
        let outcome = if self.owner_drain_unconfirmed {
            "failed"
        } else {
            "succeeded"
        };
        self.audit(Lifecycle::Stop, outcome).await
    }
    fn release(&mut self) -> Result<(), ExitCode> {
        if let Some(task) = self.serving.take() {
            task.abort();
        }
        if let Some(task) = self.dashboard_serving.take() {
            task.abort();
        }
        if let Some(worker) = self.owner_worker.take() {
            worker.abort();
        }
        self.dashboard.take();
        self.dashboard_pins.clear();
        self.listener.take();
        self.activity.take();
        #[cfg(target_os = "linux")]
        if let Some(task) = self.linux_test_eager.take() {
            task.abort();
        }
        #[cfg(any(target_os = "linux", test))]
        if let Some(control) = self.linux_test_control.take() {
            control.stop_accepting();
        }
        self.pins.clear();
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
