use super::super::{
    Host, Reporter, State,
    config::{
        ServiceConfig,
        tests::{FakeResolver, fixture, windows_fixture},
    },
    layout::Platform,
};
use super::*;
use std::{path::PathBuf, sync::Mutex};

pub(crate) mod local_intake;

pub(crate) fn private_temp() -> tempfile::TempDir {
    #[cfg(target_os = "macos")]
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    #[cfg(not(target_os = "macos"))]
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{Authorization::*, *},
        };
        let identity = crate::local::current_identity().unwrap();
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
    dir
}
#[cfg(target_os = "linux")]
type DeferredTestSelection = dyn Fn() -> Option<ValidatedLinuxTestVmEnrollment> + Send + Sync;

struct Injected {
    dir: PathBuf,
    #[cfg(target_os = "linux")]
    invocation: Option<&'static str>,
    endpoint: crate::local::Endpoint,
    events: Arc<Mutex<Vec<&'static str>>>,
    failure: Option<&'static str>,
    abandoned_principal: Option<&'static str>,
    dashboard: Option<DashboardFixture>,
    /// ADR 0086 PR 3: a scripted owner session for the worker supervisor.
    owner: Option<Arc<crate::service::owner_worker::tests::Fake>>,
    owner_profile: bool,
    /// ADR 0091: Linux main-login owner profile, client UID `1000`.
    linux_owner: bool,
    linux_owner_hardware: Option<super::super::owner_linux::backend::Installed>,
    /// ADR 0086 PR 5: name an owner VM config the service must never open.
    owner_vm: bool,
    local_frames: FramePolicy,
    linux_test_enrollment: Option<(u32, u32)>,
    #[cfg(target_os = "linux")]
    deferred_test_read: Option<Arc<DeferredTestSelection>>,
    linux_test_peer: Option<(u32, u32)>,
    linux_test_effects: Option<Arc<dyn InstalledTestEffects>>,
    linux_test_lazy_effects: Option<Arc<dyn InstalledTestEffects>>,
    linux_test_staged_peer: Option<(u32, u32, &'static str)>,
}
/// ADR 0086 profile inputs: a loopback address, a UI tree and private state.
struct DashboardFixture {
    listen: std::net::SocketAddr,
    dist: PathBuf,
    state: PathBuf,
    /// UI objects given a writable protection, as a tampered install would.
    untrusted: Vec<PathBuf>,
}
impl Injected {
    fn event(&self, name: &'static str) -> Result<(), ExitCode> {
        self.events.lock().unwrap().push(name);
        if self.failure == Some(name) {
            Err(ExitCode::Layout)
        } else {
            Ok(())
        }
    }
}
impl Hooks for Injected {
    fn local_frame_policy(&self) -> FramePolicy {
        self.local_frames
    }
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
        let enrollment = self.linux_test_enrollment.map(|(uid, gid)| {
            crate::service::linux_test_vm_enrollment::tests::active_for_peer(uid, gid)
        });
        Ok((layout, config, enrollment))
    }
    #[cfg(target_os = "linux")]
    fn deferred_linux_test_selection(
        &self,
        _: &Layout,
        _: &ServiceConfig,
    ) -> Option<Result<Option<ValidatedLinuxTestVmEnrollment>, ExitCode>> {
        Some(Ok(self.deferred_test_read.as_ref()?()))
    }
    fn bind_linux_test(
        &self,
        layout: &Layout,
        client: String,
        selection: Arc<InstalledLinuxSelection>,
    ) -> Result<Listener, ExitCode> {
        let mut listener = self.bind(layout, client)?;
        listener.attach_linux_test(selection, self.linux_test_peer);
        Ok(listener)
    }
    fn linux_test_effects(
        &self,
        _: &Layout,
        _: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
    ) -> Option<Arc<dyn InstalledTestEffects>> {
        self.linux_test_effects.clone()
    }
    fn linux_test_staged_peer(&self, layout: &Layout, config: &ServiceConfig) -> StagedPeerCheck {
        match self.linux_test_staged_peer {
            Some((u, g, p)) => {
                Arc::new(move |uid, gid, principal| uid == u && gid == g && principal == p)
            }
            None => super::default_linux_test_staged_peer(layout, config),
        }
    }
    fn linux_test_lazy_effects(&self, _: &Layout) -> LazyEffectsFactory {
        let effects = self.linux_test_lazy_effects.clone();
        Arc::new(move || effects.clone())
    }
    fn linux_test_state_root(&self, _: &Layout) -> PathBuf {
        self.dir.clone()
    }
    fn load(&self) -> Result<(Layout, ServiceConfig), ExitCode> {
        use sha2::{Digest, Sha256};
        self.event("config")?;
        let (layout, mut v) = match &self.dashboard {
            Some(dashboard) => {
                let mut v = windows_fixture();
                v["dashboard"] = serde_json::json!({ "listen": dashboard.listen.to_string() });
                (Layout::for_test(Platform::Windows), v)
            }
            None if self.owner.is_some() => {
                (Layout::for_test(Platform::Windows), windows_fixture())
            }
            None => (Layout::for_test(Platform::Linux), fixture()),
        };
        v["agents"][0]["token_sha256"] =
            hex::encode(Sha256::digest("a".repeat(64).as_bytes())).into();
        if self.linux_test_effects.is_some()
            || self.linux_test_lazy_effects.is_some()
            || self.linux_test_staged_peer.is_some()
        {
            v["agents"].as_array_mut().unwrap().push(serde_json::json!({
                "principal":"second",
                "token_sha256":hex::encode(Sha256::digest("b".repeat(64).as_bytes()))
            }));
        }
        if self.linux_owner {
            v.as_object_mut().unwrap().remove("build_account");
            v["owner"] = serde_json::json!({"identity": "1000"});
            v["client"]["identity"] = "1000".into();
            v["workspace"] = "/var/lib/arxcovo-work".into();
            v["rights"] = "standard".into();
            v["granted_batch_right"] = false.into();
        } else if self.owner_profile || self.owner.is_some() {
            let owner = crate::service::owner_worker::tests::OWNER;
            v.as_object_mut().unwrap().remove("build_account");
            v["owner"] = serde_json::json!({"identity":owner});
            if self.owner_vm {
                // Deliberately absent: the service never opens this path.
                v["owner"]["vm_config"] = r"C:\absent\owner-vm.json".into();
            }
            v["client"]["identity"] = owner.into();
            v["granted_batch_right"] = false.into();
        }
        if let Some(hardware) = &self.linux_owner_hardware {
            let config = hardware.configuration(&layout);
            return Ok((layout, config));
        }
        let config = ServiceConfig::parse_inventory(
            &serde_json::to_vec(&v).unwrap(),
            &layout,
            &FakeResolver::default(),
        )
        .unwrap();
        Ok((layout, config))
    }
    fn layout(&self, _: &Layout) -> Result<Vec<native::Observed>, ExitCode> {
        self.event("layout")?;
        Ok(Vec::new())
    }
    fn store(&self, _: &Layout) -> Result<Activity, ExitCode> {
        self.event("store")?;
        let activity = Activity::open_service_fixture(&self.dir).map_err(|_| ExitCode::Store)?;
        if let Some(principal) = self.abandoned_principal {
            activity
                .start(principal, "list_hosts")
                .map_err(|_| ExitCode::Store)?;
        }
        Ok(activity)
    }
    fn bind(&self, _: &Layout, client: String) -> Result<Listener, ExitCode> {
        self.event("bind")?;
        if self.linux_owner && self.linux_owner_hardware.is_none() && client != "1000" {
            return Err(ExitCode::Endpoint);
        }
        #[cfg(target_os = "linux")]
        if let Some(invocation) = self.invocation {
            return Listener::activation_fixture(&self.endpoint, invocation)
                .map_err(|_| ExitCode::Endpoint);
        }
        Listener::bind(&self.endpoint).map_err(|_| ExitCode::Endpoint)
    }
    fn linux_owner_backend(
        &self,
        layout: &Layout,
        config: &ServiceConfig,
        stop: &crate::development::Cancellation,
    ) -> Result<super::super::linux_owner_execution::Qualified, ExecutionUnavailable> {
        self.linux_owner_hardware
            .as_ref()
            .ok_or(ExecutionUnavailable::OwnerSessionAbsent)?
            .qualify(layout, config, stop)
    }
    fn preflight(&self, layout: &Layout, config: &ServiceConfig) -> ExecutionUnavailable {
        if self.linux_owner {
            self.events.lock().unwrap().push("preflight");
            let reason = config
                .execution_preflight(layout, &FakeResolver::default())
                .unwrap_err();
            assert_eq!(reason, ExecutionUnavailable::OwnerSessionAbsent);
            return reason;
        }
        self.event("preflight").unwrap();
        ExecutionUnavailable::PreflightFailed
    }
    fn dashboard(&self, _: &Layout) -> Result<DashboardPaths, ExitCode> {
        self.event("dashboard")?;
        let dashboard = self.dashboard.as_ref().ok_or(ExitCode::Layout)?;
        // The production tree walk and integrity policy with synthetic
        // ownership; the empty pins mean no real ACL is asserted here.
        let files =
            native::read_fixture_tree(&dashboard.dist, &dashboard.untrusted).map_err(category)?;
        Ok(DashboardPaths {
            assets: crate::dashboard::Assets::from_verified(files).map_err(|_| ExitCode::Layout)?,
            state: dashboard.state.clone(),
            pins: Vec::new(),
        })
    }
    fn owner_worker(&self, _: &Layout, _: &ServiceConfig) -> Option<Supervisor> {
        use crate::service::owner_worker::{Broker, tests};
        let fake = self.owner.clone()?;
        self.events.lock().unwrap().push("owner_worker");
        let (broker, state) = Broker::new(fake, tests::OWNER.into(), tests::fast());
        Some(Supervisor::spawn(broker, state))
    }
}
struct Report {
    ready: Arc<tokio::sync::Notify>,
    running: bool,
}
impl Reporter for Report {
    fn report(&mut self, state: State, _: ExitCode) -> Result<(), ExitCode> {
        if state == State::Running {
            self.running = true;
            self.ready.notify_one();
        }
        Ok(())
    }
}
fn injected(dir: &std::path::Path, failure: Option<&'static str>) -> Injected {
    #[cfg(windows)]
    let endpoint = crate::local::Endpoint {
        address: format!(
            r"\\.\pipe\arxcovo-app-test-{}-{}",
            std::process::id(),
            dir.file_name().unwrap().to_string_lossy().replace('.', "-")
        ),
        client_identity: crate::local::current_identity().unwrap(),
    };
    #[cfg(unix)]
    let endpoint = crate::local::Endpoint {
        address: dir.join("a.sock").to_str().unwrap().into(),
        client_identity: crate::unix_ffi::effective_uid().to_string(),
    };
    Injected {
        dir: dir.into(),
        #[cfg(target_os = "linux")]
        invocation: None,
        endpoint,
        events: std::sync::Arc::default(),
        failure,
        abandoned_principal: Some("abandoned"),
        dashboard: None,
        owner: None,
        owner_profile: false,
        linux_owner: false,
        linux_owner_hardware: None,
        owner_vm: false,
        local_frames: FramePolicy::Opaque,
        linux_test_enrollment: None,
        #[cfg(target_os = "linux")]
        deferred_test_read: None,
        linux_test_peer: None,
        linux_test_effects: None,
        linux_test_lazy_effects: None,
        linux_test_staged_peer: None,
    }
}
/// Records readiness in the same ordered log as the hooks.
struct Ordered {
    events: Arc<Mutex<Vec<&'static str>>>,
    ready: Arc<tokio::sync::Notify>,
}
impl Reporter for Ordered {
    fn report(&mut self, state: State, _: ExitCode) -> Result<(), ExitCode> {
        if state == State::Running {
            self.events.lock().unwrap().push("running");
            self.ready.notify_one();
        }
        Ok(())
    }
}
/// A UI tree and private credential state under the test directory. The
/// password record is the real Argon2id form `dashboard-password` writes.
fn dashboard_fixture(
    dir: &std::path::Path,
    listen: std::net::SocketAddr,
    password: bool,
) -> DashboardFixture {
    let dist = dir.join("ui");
    std::fs::create_dir(&dist).unwrap();
    std::fs::write(
        dist.join("index.html"),
        "<!doctype html><title>service-dashboard-marker</title>",
    )
    .unwrap();
    let state = dir.join("dashboard");
    crate::dashboard::tests::private_dir(&state);
    if password {
        crate::dashboard::provision_password_for_test(&state, "service-profile-test").unwrap();
    }
    DashboardFixture {
        listen,
        dist,
        state,
        untrusted: Vec::new(),
    }
}
fn free_loopback() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
/// One raw HTTP/1.1 exchange; the dashboard closes every connection.
async fn http(address: std::net::SocketAddr, request: String) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}
/// The only browser authority the service dashboard answers to: the literal
/// bound socket (`127.0.0.1:port` or `[::1]:port`), never `localhost`.
fn authority(address: std::net::SocketAddr) -> String {
    address.to_string()
}
async fn http_get(address: std::net::SocketAddr, path: &str) -> String {
    let host = authority(address);
    http(
        address,
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    )
    .await
}
fn json_body(response: &str) -> serde_json::Value {
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}
/// Sign in with the service-owned credential record, read views, and
/// confirm that owner execution stays unavailable in this slice.
async fn signed_in_owner_terminal_is_unavailable(
    listen: std::net::SocketAddr,
    activity: &std::path::Path,
    reason: &str,
    vm_reason: Option<&str>,
) {
    let host_header = authority(listen);
    let origin = format!("http://{host_header}");
    let credentials = r#"{"username":"owner","password":"service-profile-test"}"#;
    let login = http(
        listen,
        format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: {host_header}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{credentials}",
            credentials.len()
        ),
    )
    .await;
    assert!(
        login.starts_with("HTTP/1.1 200"),
        "service credential signs in"
    );
    let cookie = login
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .starts_with("set-cookie:")
                .then(|| line[11..].trim().split(';').next().unwrap().to_owned())
        })
        .unwrap();
    let csrf = json_body(&login)["csrfToken"].as_str().unwrap().to_owned();
    let read = |path: &str| {
        http(
            listen,
            format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\nCookie: {cookie}\r\n\r\n"),
        )
    };
    let vms = read("/api/v1/vms").await;
    match vm_reason {
        None => {
            assert!(vms.starts_with("HTTP/1.1 200"), "portable read view serves");
            assert_eq!(json_body(&vms)["vms"], serde_json::json!([]));
        }
        // ADR 0086 PR 5: VM views come only through the verified worker.
        Some(code) => {
            assert!(vms.starts_with("HTTP/1.1 503"), "{vms}");
            assert_eq!(json_body(&vms)["error"]["code"], code);
            let one = read(&format!("/api/v1/vms/{}", "ab".repeat(16))).await;
            assert_eq!(json_body(&one)["error"]["code"], code);
        }
    }
    let host: String = {
        let db = rusqlite::Connection::open(activity).unwrap();
        db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
        db.query_row("SELECT host_id FROM local_host_identity", [], |r| r.get(0))
            .unwrap()
    };
    // Host views answer only on supported host platforms (macOS refuses).
    // The profile itself is Windows-only; this fixture runs everywhere.
    let hosts = read("/api/v1/hosts").await;
    if cfg!(any(windows, target_os = "linux")) {
        assert!(hosts.starts_with("HTTP/1.1 200"), "host view serves");
        assert_eq!(json_body(&hosts)["hosts"][0]["id"], host.as_str());
    } else {
        assert!(hosts.starts_with("HTTP/1.1 503"), "unsupported host view");
    }
    // Owner execution stays unavailable in this slice.
    let terminal = http(
        listen,
        format!(
            "POST /api/v1/hosts/{host}/terminal HTTP/1.1\r\nHost: {host_header}\r\nOrigin: {origin}\r\nCookie: {cookie}\r\nX-Arx-Csrf: {csrf}\r\nContent-Length: 0\r\n\r\n"
        ),
    )
    .await;
    assert!(
        terminal.starts_with("HTTP/1.1 503"),
        "owner terminal is unavailable without a verified worker"
    );
    assert_eq!(json_body(&terminal)["error"]["code"], reason);
    assert!(read("/api/v1/activity").await.starts_with("HTTP/1.1 200"));
}
#[tokio::test]
async fn dashboard_profile_is_ready_only_with_both_endpoints_and_drains_on_stop() {
    let dir = private_temp();
    let listen = free_loopback();
    let mut hooks = injected(dir.path(), None);
    hooks.dashboard = Some(dashboard_fixture(dir.path(), listen, true));
    let events = hooks.events.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let stop = request.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let mut reporter = Ordered {
        events: events.clone(),
        ready: ready.clone(),
    };
    let observed = events.clone();
    let activity_db = dir.path().join("activity.sqlite3");
    let client = async move {
        ready.notified().await;
        assert_eq!(
            *observed.lock().unwrap(),
            [
                "config",
                "layout",
                "store",
                "bind",
                "dashboard",
                "preflight",
                "running"
            ],
            "readiness follows both endpoint binds"
        );
        let index = http_get(listen, "/").await;
        assert!(index.starts_with("HTTP/1.1 200"), "UI is served");
        assert!(index.contains("service-dashboard-marker"));
        let session = http_get(listen, "/api/v1/session").await;
        assert!(session.starts_with("HTTP/1.1 401"), "sessions are enforced");
        let foreign = {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(listen).await.unwrap();
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: attacker.example\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            response
        };
        assert!(foreign.starts_with("HTTP/1.1 403"), "authority is enforced");
        signed_in_owner_terminal_is_unavailable(listen, &activity_db, "unavailable", None).await;
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(std::time::Duration::from_mins(1), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    // Drain closed the dashboard socket: the fixed address is free again.
    drop(std::net::TcpListener::bind(listen).expect("dashboard listener released"));
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let audits: i64 = db
        .query_row(
            "SELECT count(*) FROM activity WHERE actor_kind='daemon' AND outcome='succeeded' AND tool IN ('service_start','service_stop')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audits, 2);
}

#[tokio::test]
async fn owner_profile_preserves_read_views_and_audits_specific_execution_refusals() {
    Box::pin(owner_profile_case(false)).await;
}

/// ADR 0086 PR 5: with an owner VM config the service lists the forwarded VM
/// tools and serves VM views only through the worker. A disarmed or absent
/// worker refuses both surfaces with its specific reason, while inventory and
/// activity stay served. No VM refusal adds a service activity row.
#[tokio::test]
async fn owner_profile_forwards_vm_tools_and_views_with_specific_refusals() {
    Box::pin(owner_profile_case(true)).await;
}

async fn owner_profile_case(vm: bool) {
    use crate::service::owner_worker::tests::Fake;
    use rmcp::{ServiceExt, model::CallToolRequestParams, transport::async_rw::AsyncRwTransport};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = private_temp();
    let listen = free_loopback();
    let mut hooks = injected(dir.path(), None);
    hooks.dashboard = Some(dashboard_fixture(dir.path(), listen, true));
    let fake = Fake::owner_in(2);
    hooks.owner = Some(fake.clone());
    (hooks.owner_profile, hooks.owner_vm) = (true, vm);
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let stop = request.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let db_path = dir.path().join("activity.sqlite3");
    let client = async {
        ready.notified().await;
        let mut stream = crate::local::fixture_connect(endpoint).await;
        stream
            .write_all(format!("ARX1 {}\n", "a".repeat(64)).as_bytes())
            .await
            .unwrap();
        let mut ack = [0; 3];
        stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK\n");
        let (r, w) = tokio::io::split(stream);
        let peer = ().serve(AsyncRwTransport::new_client(r, w)).await.unwrap();
        assert_vm_listing(&peer, vm).await;
        for (reason, dashboard_reason) in [
            (
                "owner_dispatch_unverified",
                "owner_dashboard_isolation_unverified",
            ),
            ("owner_session_absent", "owner_session_absent"),
        ] {
            loop {
                let result = peer
                    .call_tool(CallToolRequestParams::new("list_hosts"))
                    .await
                    .unwrap();
                let text = &result.content[0].as_text().unwrap().text;
                let value: Value = serde_json::from_str(text).unwrap();
                let execution = &value["hosts"][0]["execution"];
                assert_eq!(execution["mode"], "current_user");
                assert_eq!(execution["available"], false);
                if execution["reason"] == reason {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            for (tool, args) in [
                ("run_command", json!({"tool":"cargo"})),
                ("discover_tools", json!({})),
            ] {
                let error = peer
                    .call_tool(
                        CallToolRequestParams::new(tool)
                            .with_arguments(args.as_object().unwrap().clone()),
                    )
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(reason), "{error}");
            }
            let activity = peer
                .call_tool(CallToolRequestParams::new("list_activity"))
                .await
                .unwrap();
            assert!(
                activity.content[0]
                    .as_text()
                    .unwrap()
                    .text
                    .contains("current_user")
            );
            let vm_reason = vm.then_some(reason);
            assert_vm_tools_refused(&peer, vm_reason).await;
            signed_in_owner_terminal_is_unavailable(listen, &db_path, dashboard_reason, vm_reason)
                .await;
            fake.sessions.lock().unwrap().0.clear();
        }
        peer.cancel().await.unwrap();
        stop.cancel();
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(result, ExitCode::Clean);
    assert_owner_refusal_rows(&db_path);
    assert_eq!(fake.alive(), 0);
}

/// ADR 0086 PR 5: the forwarded VM tools are listed only with an owner VM
/// config, beside the service's own inventory tools, and no listed route
/// deletes a static VM or a backup.
async fn assert_vm_listing(peer: &rmcp::service::RunningService<rmcp::RoleClient, ()>, vm: bool) {
    let listing = peer.list_tools(None).await.unwrap().tools;
    let offered = |name: &str| listing.iter().any(|entry| entry.name == name);
    assert_eq!(offered("vm_catalog"), vm);
    assert_eq!(offered("static_vm_create"), vm);
    assert!(offered("list_hosts") && offered("list_activity"));
    assert!(!offered("static_vm_delete") && !offered("compose_backup_delete"));
}

/// ADR 0086 PR 5: forwarded VM tools refuse with the worker's reason; bad
/// arguments and unforwarded names refuse before any worker request.
async fn assert_vm_tools_refused(
    peer: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    reason: Option<&str>,
) {
    use rmcp::model::CallToolRequestParams;
    use serde_json::json;
    let Some(reason) = reason else { return };
    for (tool, args) in [
        ("vm_catalog", json!({})),
        ("static_vm_list", json!({})),
        (
            "vm_snapshot_delete",
            json!({"vm_id":"ab".repeat(16),
            "snapshot_id":"cd".repeat(16),"request_id":"ef".repeat(16)}),
        ),
    ] {
        let error = peer
            .call_tool(
                CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone()),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(reason), "{tool}: {error}");
    }
    // Out-of-bound arguments are invalid before any worker state.
    let mut deep = json!(1);
    for _ in 0..20 {
        deep = json!([deep]);
    }
    let error = peer
        .call_tool(
            CallToolRequestParams::new("vm_list")
                .with_arguments(json!({ "cursor": deep }).as_object().unwrap().clone()),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid VM arguments"), "{error}");
    for tool in ["static_vm_delete", "compose_backup_delete"] {
        let error = peer
            .call_tool(CallToolRequestParams::new(tool))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown tool"), "{tool}: {error}");
    }
}

fn assert_owner_refusal_rows(db_path: &std::path::Path) {
    let db = rusqlite::Connection::open(db_path).unwrap();
    for (actor, count) in [("agent", 4), ("owner", 2)] {
        let rows: i64 = db.query_row(
            "SELECT count(*) FROM activity WHERE actor_kind=?1 AND tool IN ('run_command','discover_tools') AND identity_mode='current_user' AND outcome='refused' AND reason='unavailable'",
            [actor],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(rows, count);
    }
}
/// How a failure case alters the UI tree before startup.
#[derive(Clone, Copy)]
enum Tree {
    Intact,
    /// A descendant whose own protection grants Users write access.
    WritableDescendant,
    /// A descendant name the asset rules refuse.
    HiddenEntry,
}
#[tokio::test]
async fn dashboard_bind_observation_or_credential_failure_never_reports_ready() {
    // (dashboard failure, occupied address, password record, tree, expected code)
    for (failure, occupied, password, tree, expected) in [
        (
            Some("dashboard"),
            false,
            true,
            Tree::Intact,
            ExitCode::Layout,
        ),
        (None, true, true, Tree::Intact, ExitCode::Endpoint),
        (None, false, false, Tree::Intact, ExitCode::Config),
        // A protected root does not vouch for its descendants: each served
        // object passes the integrity policy on its own handle or nothing
        // is served (ADR 0086, finding 1 of the #448 review).
        (
            None,
            false,
            true,
            Tree::WritableDescendant,
            ExitCode::Permissions,
        ),
        (None, false, true, Tree::HiddenEntry, ExitCode::Layout),
    ] {
        let dir = private_temp();
        let blocker = occupied.then(|| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let listen = blocker
            .as_ref()
            .map_or_else(free_loopback, |b| b.local_addr().unwrap());
        let mut hooks = injected(dir.path(), failure);
        let mut fixture = dashboard_fixture(dir.path(), listen, password);
        match tree {
            Tree::Intact => {}
            Tree::WritableDescendant => {
                std::fs::create_dir(fixture.dist.join("assets")).unwrap();
                let injected = fixture.dist.join("assets").join("app.js");
                std::fs::write(&injected, "fetch('/api/v1/session')").unwrap();
                fixture.untrusted.push(injected);
            }
            Tree::HiddenEntry => std::fs::write(fixture.dist.join(".app.js"), "1").unwrap(),
        }
        hooks.dashboard = Some(fixture);
        let events = hooks.events.clone();
        let mut app = ServiceApplication::new(hooks);
        let mut reporter = Ordered {
            events: events.clone(),
            ready: Arc::default(),
        };
        let code = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            Host::run(&mut app, Shutdown::default(), &mut reporter),
        )
        .await
        .unwrap();
        assert_eq!(code, expected);
        assert_eq!(
            *events.lock().unwrap(),
            ["config", "layout", "store", "bind", "dashboard"],
            "no preflight and no readiness after a dashboard failure"
        );
        drop(blocker);
        drop(std::net::TcpListener::bind(listen).expect("no dashboard socket is left bound"));
    }
}
/// Runs the service profile on `listen` until `client` returns, then stops.
async fn with_running_dashboard<F, Fut>(listen: std::net::SocketAddr, client: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.dashboard = Some(dashboard_fixture(dir.path(), listen, true));
    let events = hooks.events.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let stop = request.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let mut reporter = Ordered {
        events,
        ready: ready.clone(),
    };
    let client = async move {
        ready.notified().await;
        client().await;
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(std::time::Duration::from_mins(1), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
}
#[tokio::test]
async fn dashboard_answers_only_the_literal_socket_it_holds() {
    // A foreign listener holds the other address family on the same port,
    // as a local process could. `localhost` might reach it, so the service
    // answers only to the literal address of the socket it bound.
    let listen = free_loopback();
    let squatter = std::net::TcpListener::bind(("::1", listen.port())).ok();
    with_running_dashboard(listen, || async move {
        let index = http_get(listen, "/").await;
        assert!(
            index.starts_with("HTTP/1.1 200"),
            "literal authority serves"
        );
        assert!(index.contains("service-dashboard-marker"));
        let ambiguous = http(
            listen,
            format!(
                "GET / HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
                listen.port()
            ),
        )
        .await;
        assert!(
            ambiguous.starts_with("HTTP/1.1 403"),
            "localhost is refused"
        );
        let other = http(
            listen,
            format!("GET / HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n", listen.port()),
        )
        .await;
        assert!(other.starts_with("HTTP/1.1 403"), "other family is refused");
        if let Some(squatter) = &squatter {
            // The other family really belongs to someone else.
            let addr = squatter.local_addr().unwrap();
            assert_ne!(addr, listen);
            assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
        }
    })
    .await;
    // An IPv6 profile answers to `[::1]:port` and never to `127.0.0.1`.
    let Some(listen6) = std::net::TcpListener::bind("[::1]:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
    else {
        return; // No IPv6 loopback on this host.
    };
    with_running_dashboard(listen6, || async move {
        assert_eq!(authority(listen6), format!("[::1]:{}", listen6.port()));
        let index = http_get(listen6, "/").await;
        assert!(index.starts_with("HTTP/1.1 200"), "IPv6 literal serves");
        let v4 = http(
            listen6,
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                listen6.port()
            ),
        )
        .await;
        assert!(v4.starts_with("HTTP/1.1 403"));
    })
    .await;
}
#[tokio::test]
async fn production_refuses_normal_user_before_fixed_config_access() {
    // No native account lookup, service manager or owner mutation is performed.
    if native::require_service_identity().is_err() {
        assert!(matches!(
            Native {
                #[cfg(target_os = "linux")]
                entry_rights: super::super::config::Rights::Standard,
                #[cfg(target_os = "linux")]
                release: crate::service::release_manifest::Verified {
                    manifest: crate::service::release_manifest::Manifest {
                        b1: [1; 32],
                        lookup: [2; 32],
                        arxd: [3; 32],
                    },
                    release: [4; 32],
                },
                #[cfg(windows)]
                session_changes: Arc::default(),
            }
            .load(),
            Err(ExitCode::Permissions)
        ));
    }
}
#[tokio::test]
async fn prerequisites_fail_without_readiness_and_partial_start_audits_are_durable() {
    for stage in ["config", "layout", "store", "bind"] {
        let dir = private_temp();
        let hooks = injected(dir.path(), Some(stage));
        let events = hooks.events.clone();
        let mut app = ServiceApplication::new(hooks);
        let mut reporter = Report {
            ready: Arc::default(),
            running: false,
        };
        assert_eq!(
            Host::run(&mut app, Shutdown::default(), &mut reporter).await,
            ExitCode::Layout
        );
        assert!(!reporter.running);
        let expected = ["config", "layout", "store", "bind"];
        let end = expected.iter().position(|s| *s == stage).unwrap();
        assert_eq!(*events.lock().unwrap(), expected[..=end]);
        if stage == "bind" {
            let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
            let count:i64 = db.query_row("SELECT count(*) FROM activity WHERE actor_kind='daemon' AND outcome='succeeded' AND tool IN ('service_start','service_stop')",[],|r| r.get(0)).unwrap();
            assert_eq!(count, 2);
        }
    }
}
#[tokio::test]
async fn cancelled_native_wait_stays_tracked_and_drain_does_not_claim_cancellation() {
    let blocking = Arc::<Blocking>::default();
    let (tx, rx) = std::sync::mpsc::channel();
    let (started, wait_started) = tokio::sync::oneshot::channel();
    let work = blocking.clone();
    let task = tokio::spawn(async move {
        work.run(move || {
            let _ = started.send(());
            rx.recv().unwrap();
            Ok(())
        })
        .await
    });
    wait_started.await.unwrap();
    task.abort();
    let _ = task.await;
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), blocking.drain())
            .await
            .is_err()
    );
    tx.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), blocking.drain())
        .await
        .unwrap();
}
#[tokio::test]
async fn real_normal_user_endpoint_inventory_and_shutdown_audit() {
    let dir = private_temp();
    let hooks = injected(dir.path(), None);
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let stop = request.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let client = async move {
        use rmcp::{ServiceExt, transport::async_rw::AsyncRwTransport};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        ready.notified().await;
        let mut stream = crate::local::fixture_connect(endpoint).await;
        stream
            .write_all(format!("ARX1 {}\n", "a".repeat(64)).as_bytes())
            .await
            .unwrap();
        let mut ack = [0; 3];
        stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK\n");
        let (r, w) = tokio::io::split(stream);
        let peer = ().serve(AsyncRwTransport::new_client(r, w)).await.unwrap();
        let result = peer
            .call_tool(rmcp::model::CallToolRequestParams::new("list_hosts"))
            .await
            .unwrap();
        let text = serde_json::to_string(&result).unwrap();
        assert!(text.contains("preflight_failed"));
        assert!(!text.contains("development_current_user"));
        peer.cancel().await.unwrap();
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    assert!(reporter.running);
    let activity = Activity::open(dir.path()).unwrap();
    let id = activity.start("other", "list_hosts").unwrap();
    activity.finish(id, "succeeded").unwrap();
    let read = activity.start("test", "list_activity").unwrap();
    let page = activity
        .list(
            "test",
            read,
            &serde_json::from_value(serde_json::json!({"include_reads":true})).unwrap(),
        )
        .unwrap();
    assert!(page.activities.iter().all(|r| r.id != id
        && r.tool != crate::store::Tool::ServiceStart
        && r.tool != crate::store::Tool::ServiceStop));
    activity.finish(read, "succeeded").unwrap();
    let host_id = activity.host_id().unwrap();
    let interrupted = activity.start("test", "list_hosts").unwrap();
    drop(activity);
    let reopened = Activity::open_service_fixture(dir.path()).unwrap();
    assert_eq!(reopened.host_id().unwrap(), host_id);
    drop(reopened);
    assert!(dir.path().join("activity.sqlite3-journal").is_file());
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let rows: i64 = db
        .query_row(
            "SELECT count(*) FROM activity WHERE actor_kind='daemon' AND outcome='succeeded'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 2);
    let recovered: String = db
        .query_row(
            "SELECT outcome FROM activity WHERE id=?1",
            [interrupted],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(recovered, "interrupted");
    let stopped: i64 = db.query_row("SELECT count(*) FROM activity WHERE principal='abandoned' AND outcome='failed' AND reason='shutdown' AND stop_reason='shutdown'", [], |r|r.get(0)).unwrap();
    assert_eq!(stopped, 1);

    let pending: i64 = db
        .query_row(
            "SELECT count(*) FROM activity WHERE outcome='started'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending, 0);
}

#[tokio::test]
async fn linux_owner_profile_starts_stops_and_reports_session_absent() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let stop = request.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let client = async move {
        use rmcp::{ServiceExt, transport::async_rw::AsyncRwTransport};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        ready.notified().await;
        let mut stream = crate::local::fixture_connect(endpoint).await;
        stream
            .write_all(format!("ARX1 {}\n", "a".repeat(64)).as_bytes())
            .await
            .unwrap();
        let mut ack = [0; 3];
        stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK\n");
        let (read, write) = tokio::io::split(stream);
        let peer = ().serve(AsyncRwTransport::new_client(read, write)).await.unwrap();
        let result = peer
            .call_tool(rmcp::model::CallToolRequestParams::new("list_hosts"))
            .await
            .unwrap();
        let text = serde_json::to_string(&result).unwrap();
        assert!(text.contains("owner_session_absent"));
        peer.cancel().await.unwrap();
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    assert!(reporter.running);
}

#[tokio::test]
async fn response_only_reason_table_completes_and_reads_back_without_private_data() {
    use rmcp::{ServiceExt, model::CallToolRequestParams};
    use serde_json::{Value, json};
    let dir = private_temp();
    let activity = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let inventory = crate::mcp::Inventory {
        execution: None,
        activity: activity.clone(),
        principal: Some(crate::mcp::Principal("fixture-agent".into())),
    };
    let (server_io, client_io) = tokio::io::duplex(65536);
    let server =
        tokio::spawn(async move { inventory.serve(server_io).await.unwrap().waiting().await });
    let client = ().serve(client_io).await.unwrap();
    let table = response_only_reason_table();
    for (detail, token, stored) in table {
        activity.set_service_reason(detail);
        let hosts = client
            .call_tool(CallToolRequestParams::new("list_hosts"))
            .await
            .unwrap();
        let hosts: Value = serde_json::from_str(&hosts.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(hosts["hosts"][0]["execution"]["reason"], token);
        assert_eq!(hosts["hosts"][0]["execution"]["available"], false);
        for tool in ["run_command", "discover_tools"] {
            let args = if tool == "run_command" {
                json!({"tool":"cargo", "args":["--version", "private-argument-marker"]})
            } else {
                json!({})
            };
            let result = client
                .call_tool(
                    CallToolRequestParams::new(tool)
                        .with_arguments(args.as_object().unwrap().clone()),
                )
                .await;
            let error = result.unwrap_err().to_string();
            assert!(error.contains(token));
            let page = client
                .call_tool(CallToolRequestParams::new("list_activity"))
                .await
                .unwrap();
            let page: Value =
                serde_json::from_str(&page.content[0].as_text().unwrap().text).unwrap();
            let row = page["activities"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["tool"] == tool)
                .unwrap();
            assert_eq!(row["reason"], stored.as_str());
            assert_eq!(row["outcome"], "refused");
            assert!(!page.to_string().contains("private-argument-marker"));
            assert_response_only_activity_db(dir.path(), tool, stored);
        }
    }
    client.cancel().await.unwrap();
    server.await.unwrap().unwrap();
    drop(activity);
    let bytes = std::fs::read(dir.path().join("activity.sqlite3")).unwrap();
    for token in [
        "account_missing",
        "account_identity_changed",
        "rights_mismatch",
        "admin_unsupported_on_platform",
        "batch_right_missing",
        "mechanism_unavailable",
        "service_reconfiguration_required",
        "platform_unsupported",
        "service_mode_required",
        "not_configured",
        "os_code",
        "private-argument-marker",
    ] {
        assert!(!bytes.windows(token.len()).any(|w| w == token.as_bytes()));
    }
}

fn response_only_reason_table() -> [(
    crate::service::preflight::ExecutionUnavailable,
    &'static str,
    crate::store::Reason,
); 15] {
    use crate::service::preflight::ExecutionUnavailable::*;
    use crate::store::Reason;
    [
        (NotConfigured, "not_configured", Reason::Unavailable),
        (
            ServiceModeRequired,
            "service_mode_required",
            Reason::Unavailable,
        ),
        (
            PlatformUnsupported,
            "platform_unsupported",
            Reason::Unavailable,
        ),
        (AccountMissing, "account_missing", Reason::PreflightFailed),
        (
            AccountIdentityChanged,
            "account_identity_changed",
            Reason::PreflightFailed,
        ),
        (RightsMismatch, "rights_mismatch", Reason::PreflightFailed),
        (
            AdminUnsupportedOnPlatform,
            "admin_unsupported_on_platform",
            Reason::PreflightFailed,
        ),
        (
            BatchRightMissing,
            "batch_right_missing",
            Reason::PreflightFailed,
        ),
        (
            MechanismUnavailable,
            "mechanism_unavailable",
            Reason::PreflightFailed,
        ),
        (
            ServiceReconfigurationRequired,
            "service_reconfiguration_required",
            Reason::PreflightFailed,
        ),
        (PreflightFailed, "preflight_failed", Reason::PreflightFailed),
        (Quarantined, "quarantined", Reason::Quarantined),
        (Busy, "busy", Reason::Busy),
        (Stopping, "stopping", Reason::Shutdown),
        (
            OwnerSessionAbsent,
            "owner_session_absent",
            Reason::Unavailable,
        ),
    ]
}

fn assert_response_only_activity_db(
    dir: &std::path::Path,
    tool: &str,
    stored: crate::store::Reason,
) {
    let db = rusqlite::Connection::open(dir.join("activity.sqlite3")).unwrap();
    let row: (String, String) = db
        .query_row(
            "SELECT outcome, reason FROM activity WHERE principal='fixture-agent' AND tool=?1 ORDER BY id DESC LIMIT 1",
            [tool],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row, ("refused".into(), stored.as_str().into()));
    assert_eq!(
        db.pragma_query_value::<u32, _>(None, "user_version", |r| r.get(0))
            .unwrap(),
        6
    );
    let columns: Vec<String> = db
        .prepare("PRAGMA table_info(activity)")
        .unwrap()
        .query_map([], |r| r.get(1))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        !columns
            .iter()
            .any(|s| s == "execution_reason" || s == "os_code")
    );
}

/// ADR 0086 PR 3: the supervisor starts after readiness and its drain sends
/// shutdown and closes the worker's Job before the stop audit.
#[tokio::test]
async fn owner_worker_starts_after_readiness_and_drains_before_stop_audit() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    let fake = crate::service::owner_worker::tests::Fake::owner_in(2);
    hooks.owner = Some(fake.clone());
    let events = hooks.events.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let stop = request.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let mut reporter = Ordered {
        events: events.clone(),
        ready: ready.clone(),
    };
    let worker = fake.clone();
    let client = async move {
        ready.notified().await;
        while worker.alive() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(std::time::Duration::from_mins(1), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    let order = events.lock().unwrap().clone();
    let at = |name| order.iter().position(|e| *e == name).unwrap();
    assert!(at("running") < at("owner_worker"), "{order:?}");
    assert_eq!(fake.alive(), 0, "drain closed the worker's Job");
    let result = fake.worker_results.lock().unwrap().pop().unwrap();
    assert_eq!(result.await.unwrap(), Ok(()), "the worker saw shutdown");
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let stops: i64 = db
        .query_row(
            "SELECT count(*) FROM activity WHERE tool='service_stop'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stops, 1);
}

/// ADR 0086 PR 3: a worker whose exit cannot be confirmed fails the drain,
/// the exit code and the stop audit instead of reporting a clean stop.
#[tokio::test]
async fn owner_worker_unconfirmed_release_fails_the_drain_and_stop_audit() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    let fake = crate::service::owner_worker::tests::Fake::owner_in(2);
    fake.stuck.store(true, std::sync::atomic::Ordering::SeqCst);
    hooks.owner = Some(fake.clone());
    let events = hooks.events.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let stop = request.clone();
    let ready = Arc::new(tokio::sync::Notify::new());
    let mut reporter = Ordered {
        events,
        ready: ready.clone(),
    };
    let worker = fake.clone();
    let client = async move {
        ready.notified().await;
        while worker.alive() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(std::time::Duration::from_mins(1), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Store, "never a clean stop");
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let outcome: String = db
        .query_row(
            "SELECT outcome FROM activity WHERE tool='service_stop'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(outcome, "failed");
}

/// ADR 0086 PR 5: a worker that reports its VM teardown forced or
/// unconfirmed fails the drain, the exit code and the stop audit even though
/// its own exit is confirmed: a normal stop that may have cut a running guest
/// is never audited clean.
#[tokio::test]
async fn owner_worker_vm_teardown_not_clean_fails_the_drain_and_stop_audit() {
    use crate::service::owner_worker::{tests::execution::ShutdownReply, vm::Teardown};
    for teardown in [Teardown::Forced, Teardown::Unconfirmed] {
        let dir = private_temp();
        let mut hooks = injected(dir.path(), None);
        let fake = crate::service::owner_worker::tests::Fake::owner_in(2);
        fake.answer_shutdown(ShutdownReply::Report(teardown));
        hooks.owner = Some(fake.clone());
        let events = hooks.events.clone();
        let mut app = ServiceApplication::new(hooks);
        let request = Shutdown::default();
        let stop = request.clone();
        let ready = Arc::new(tokio::sync::Notify::new());
        let mut reporter = Ordered {
            events,
            ready: ready.clone(),
        };
        let worker = fake.clone();
        let client = async move {
            ready.notified().await;
            while worker.alive() == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            stop.cancel();
        };
        let (code, ()) = tokio::time::timeout(std::time::Duration::from_mins(1), async {
            tokio::join!(Host::run(&mut app, request, &mut reporter), client)
        })
        .await
        .unwrap();
        assert_eq!(code, ExitCode::Store, "{teardown:?}: never a clean stop");
        assert_eq!(fake.alive(), 0, "{teardown:?}: the worker's Job closed");
        let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        let outcome: String = db
            .query_row(
                "SELECT outcome FROM activity WHERE tool='service_stop'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(outcome, "failed", "{teardown:?}");
    }
}

/// ADR 0086 PR 3: a launch that fails after the worker process was created
/// (outside its Job, or not resumable) stops cleanly only once that process's
/// exit is confirmed; otherwise the exit code and the stop audit fail.
#[tokio::test]
async fn owner_worker_post_creation_failure_stops_clean_only_on_a_confirmed_exit() {
    use crate::service::owner_worker::tests::{Fake, Step};
    for step in [Step::Contained, Step::Resume] {
        for stuck in [false, true] {
            let dir = private_temp();
            let mut hooks = injected(dir.path(), None);
            let fake = Fake::owner_in(2);
            *fake.fail.lock().unwrap() = Some(step);
            fake.stuck.store(stuck, std::sync::atomic::Ordering::SeqCst);
            hooks.owner = Some(fake.clone());
            let events = hooks.events.clone();
            let mut app = ServiceApplication::new(hooks);
            let request = Shutdown::default();
            let stop = request.clone();
            let ready = Arc::new(tokio::sync::Notify::new());
            let mut reporter = Ordered {
                events,
                ready: ready.clone(),
            };
            let created = fake.clone();
            let client = async move {
                ready.notified().await;
                // The created process's release has run by the time the
                // launch is visible: the launch has no await after creation.
                while created.launched.lock().unwrap().is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                stop.cancel();
            };
            let (code, ()) = tokio::time::timeout(std::time::Duration::from_mins(1), async {
                tokio::join!(Host::run(&mut app, request, &mut reporter), client)
            })
            .await
            .unwrap();
            let (want_code, want_outcome) = if stuck {
                (ExitCode::Store, "failed")
            } else {
                (ExitCode::Clean, "succeeded")
            };
            assert_eq!(code, want_code, "{step:?} stuck={stuck}");
            assert_eq!(fake.alive(), usize::from(stuck));
            let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
            let outcome: String = db
                .query_row(
                    "SELECT outcome FROM activity WHERE tool='service_stop'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(outcome, want_outcome, "{step:?} stuck={stuck}");
        }
    }
}

#[tokio::test]
async fn endpoint_failure_still_drains_dedicated_worker_before_stop_audit() {
    use crate::service::executor::tests::{Gate, GatedBackend, default_fixture as backend_fixture};
    use std::sync::atomic::AtomicUsize;
    let dir = private_temp();
    let mut app = ServiceApplication::new(injected(dir.path(), None));
    let gate = Gate::new();
    let executor = backend_fixture(Arc::new(GatedBackend {
        gate: gate.clone(),
        preflight_gate: false,
        calls: Arc::new(AtomicUsize::new(0)),
    }));
    let mut store = Activity::open_service_fixture(dir.path()).unwrap();
    store.dedicated = Some(executor.clone());
    let activity = Arc::new(store);
    app.activity = Some(activity.clone());
    let id = activity.start("alpha", "run_command").unwrap();
    let work = executor.dispatch(None, activity.clone(), id);
    gate.entered.notified().await;
    app.serving = Some(tokio::spawn(async { Err(ExitCode::Endpoint) }));
    while !app.serving.as_ref().unwrap().is_finished() {
        tokio::task::yield_now().await;
    }
    app.stop_accepting().unwrap();
    let mut drain = Box::pin(app.drain());
    let pending =
        std::future::poll_fn(|cx| std::task::Poll::Ready(drain.as_mut().poll(cx).is_pending()))
            .await;
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    assert_eq!(
        db.query_row::<String, _, _>("SELECT outcome FROM activity WHERE id=?", [id], |r| r
            .get(0))
            .unwrap(),
        "started"
    );
    assert_eq!(
        db.query_row::<i64, _, _>(
            "SELECT count(*) FROM activity WHERE tool='service_stop'",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        0
    );
    gate.release();
    assert!(pending, "application drain returned before backend cleanup");
    assert_eq!(drain.await, Err(ExitCode::Endpoint));
    let result = work.await.ok().unwrap();
    assert_eq!(result["metadata"]["stop_reason"], "shutdown");
    app.service_stop().await.unwrap();
    assert_eq!(
        db.query_row::<i64, _, _>(
            "SELECT count(*) FROM activity WHERE outcome='started'",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        0
    );
}

#[tokio::test]
async fn endpoint_error_survives_shutdown_pending_failure() {
    let dir = private_temp();
    let mut app = ServiceApplication::new(injected(dir.path(), None));
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    a.start("alpha", "list_hosts").unwrap();
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE; CREATE TRIGGER fail_pending BEFORE UPDATE ON activity BEGIN SELECT RAISE(FAIL,'synthetic'); END;").unwrap();
    app.activity = Some(a);
    app.serving = Some(tokio::spawn(async { Err(ExitCode::Endpoint) }));
    assert_eq!(app.drain().await, Err(ExitCode::Endpoint));
}

#[derive(Clone)]
struct HttpPrincipal(crate::mcp::Inventory);
impl rmcp::ServerHandler for HttpPrincipal {
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        mut context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        let (mut parts, ()) = axum::http::Request::new(()).into_parts();
        parts
            .extensions
            .insert(crate::mcp::Principal("fixture-agent".into()));
        context.extensions.insert(parts);
        self.0.call_tool(request, context).await
    }
}
#[tokio::test]
async fn dedicated_http_principal_rejected_and_audited() {
    use rmcp::ServiceExt;
    let dir = private_temp();
    let (e, calls) = crate::service::executor::tests::fake(false, true);
    let mut a = Activity::open_service_fixture(dir.path()).unwrap();
    a.dedicated = Some(e);
    let handler = HttpPrincipal(crate::mcp::Inventory {
        execution: None,
        activity: Arc::new(a),
        principal: None,
    });
    let (s, c) = tokio::io::duplex(65536);
    let server = tokio::spawn(async move { handler.serve(s).await.unwrap().waiting().await });
    let client = ().serve(c).await.unwrap();
    for tool in ["run_command", "discover_tools"] {
        let args = if tool == "run_command" {
            serde_json::json!({"tool":"cargo"})
        } else {
            serde_json::json!({})
        };
        assert!(
            client
                .call_tool(
                    rmcp::model::CallToolRequestParams::new(tool)
                        .with_arguments(args.as_object().unwrap().clone())
                )
                .await
                .is_err()
        );
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    assert_eq!(db.query_row::<i64,_,_>("SELECT count(*) FROM activity WHERE outcome='rejected' AND reason='invalid_arguments' AND identity_mode='dedicated_account'",[],|r|r.get(0)).unwrap(),2);
    client.cancel().await.unwrap();
    server.await.unwrap().unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn dedicated_start_mode_precedes_development_and_survives_refusal() {
    use rmcp::ServiceExt;
    use serde_json::{Value, json};
    let dir = private_temp();
    let (_fixture, settings) = crate::development::fixture_settings("echo");
    let development = Arc::new(crate::development::Execution::policy_fixture(settings));
    let mut act = Activity::open_service_fixture(dir.path()).unwrap();
    let dedicated = act.dedicated.as_ref().unwrap().clone();
    act.dedicated = Some(dedicated.clone());
    let activity = Arc::new(act);
    let inventory = crate::mcp::Inventory {
        execution: Some(development),
        activity: activity.clone(),
        principal: Some(crate::mcp::Principal("fixture-agent".into())),
    };
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE; CREATE TRIGGER check_mode BEFORE INSERT ON activity WHEN NEW.tool IN ('run_command','discover_tools') AND NEW.identity_mode IS NOT 'dedicated_account' BEGIN SELECT RAISE(FAIL,'wrong start mode'); END;").unwrap();
    let (server_io, client_io) = tokio::io::duplex(65536);
    let server =
        tokio::spawn(async move { inventory.serve(server_io).await.unwrap().waiting().await });
    let client = ().serve(client_io).await.unwrap();
    for tool in ["run_command", "discover_tools"] {
        let args = if tool == "run_command" {
            json!({"tool":"cargo"})
        } else {
            json!({})
        };
        let err = client
            .call_tool(
                rmcp::model::CallToolRequestParams::new(tool)
                    .with_arguments(args.as_object().unwrap().clone()),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("preflight_failed"), "{err}");
    }
    assert!(
        client
            .call_tool(
                rmcp::model::CallToolRequestParams::new("discover_tools")
                    .with_arguments(json!({"unexpected":true}).as_object().unwrap().clone())
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("invalid execution arguments")
    );
    assert_eq!(db.query_row::<i64,_,_>("SELECT count(*) FROM activity WHERE identity_mode='dedicated_account' AND ((outcome='refused' AND reason='preflight_failed') OR (outcome='rejected' AND reason='invalid_arguments'))",[],|r|r.get(0)).unwrap(),3);
    let hosts = client
        .call_tool(rmcp::model::CallToolRequestParams::new("list_hosts"))
        .await
        .unwrap();
    let text = hosts.content[0].as_text().unwrap();
    let value: Value = serde_json::from_str(&text.text).unwrap();
    let h = &value["hosts"][0];
    assert_eq!(h["tools"], json!([]));
    assert_eq!(h.get("tools_observed_at"), Some(&Value::Null));
    assert_eq!(h.get("last_observed_identity"), Some(&Value::Null));
    assert_eq!(h["tool_discovery"], "unavailable");
    client.cancel().await.unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn dedicated_started_row_is_authoritative_even_on_refusal() {
    use crate::store::{IdentityMode, Metadata, Outcome, Reason};
    let dir = private_temp();
    let a = Activity::open_service_fixture(dir.path()).unwrap();
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    for tool in ["run_command", "discover_tools"] {
        let id = a.start_dedicated("alpha", tool).unwrap();
        let read = || {
            db.query_row::<(String, String), _, _>(
                "SELECT outcome,identity_mode FROM activity WHERE id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        assert_eq!(read(), ("started".into(), "dedicated_account".into()));
        assert!(
            a.finish_typed(
                id,
                Outcome::Refused,
                &Metadata {
                    identity_mode: Some(IdentityMode::DevelopmentCurrentUser),
                    reason: Some(Reason::PreflightFailed),
                    ..Default::default()
                },
            )
            .is_err()
        );
        assert_eq!(read(), ("started".into(), "dedicated_account".into()));
        a.finish_typed(
            id,
            Outcome::Refused,
            &Metadata {
                reason: Some(Reason::PreflightFailed),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(read(), ("refused".into(), "dedicated_account".into()));
        assert!(a.finish(id, "failed").is_err());
    }
}

#[tokio::test]
async fn dedicated_report_mcp_privacy_in_memory() {
    use crate::service::executor::{
        self,
        tests::{
            OUTPUT_MARKER, OnceReport, SID_A, SID_B, assert_output_release, assert_private,
            backend_fixture, completed, good,
        },
    };
    use crate::store::Rights;
    use rmcp::ServiceExt;
    use serde_json::{Value, json};
    use std::sync::Mutex;
    // A matching positive control uses the same real MCP path.
    for case in [
        "out_sid_b",
        "out_no_observation",
        "out_ok",
        "out_sid_a_cleanup_null",
    ] {
        let released = ["out_ok", "out_sid_a_cleanup_null"].contains(&case);
        let sid = if case == "out_sid_b" { SID_B } else { SID_A };
        let dir = private_temp();
        let mut evidence = good(super::super::layout::Platform::Windows, Rights::Standard);
        if let Some(executor::Observation::Windows { sid: observed, .. }) =
            &mut evidence.observation
        {
            *observed = sid.into();
        }
        if case == "out_no_observation" {
            evidence.observation = None;
            evidence.point = None;
        }
        if case == "out_sid_a_cleanup_null" {
            evidence.cleanup_confirmed = None;
        }
        let e = backend_fixture(
            Arc::new(OnceReport(Mutex::new(Some(completed(evidence))))),
            Ok(executor::Pin::for_test(
                super::super::layout::Platform::Windows,
                SID_A,
                None,
                Rights::Standard,
            )),
        );
        let mut activity = Activity::open_service_fixture(dir.path()).unwrap();
        activity.dedicated = Some(e.clone());
        let inventory = crate::mcp::Inventory {
            execution: None,
            activity: Arc::new(activity),
            principal: Some(crate::mcp::Principal("fixture-agent".into())),
        };
        let (s, c) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move { inventory.serve(s).await.unwrap().waiting().await });
        let client = ().serve(c).await.unwrap();
        for tool in ["run_command", "list_activity", "list_hosts"] {
            let args = if tool == "run_command" {
                json!({"tool":"cargo"})
            } else {
                json!({})
            };
            let response = client
                .call_tool(
                    rmcp::model::CallToolRequestParams::new(tool)
                        .with_arguments(args.as_object().unwrap().clone()),
                )
                .await
                .unwrap();
            assert_eq!(response.content.len(), 1, "{case} {tool} one text envelope");
            assert!(response.content[0].as_text().is_some());
            for content in &response.content {
                if let Some(text) = content.as_text() {
                    if !released || tool != "run_command" {
                        assert!(!text.text.contains(SID_B), "{case} {tool} raw SID privacy");
                        assert!(
                            !text.text.contains(OUTPUT_MARKER),
                            "{case} {tool} raw marker privacy"
                        );
                    }
                    let value: Value = serde_json::from_str(&text.text).unwrap();
                    if tool == "run_command" {
                        assert_output_release(&value, released, case);
                    } else {
                        assert!(!text.text.contains(SID_B));
                        assert!(!text.text.contains(OUTPUT_MARKER));
                        assert_private(&value);
                    }
                    assert_dedicated_report_tool_payload(tool, case, released, &value);
                }
            }
        }
        client.cancel().await.unwrap();
        server.await.unwrap().unwrap();
        e.drain().await.unwrap();
    }
}

fn assert_dedicated_report_tool_payload(
    tool: &str,
    case: &str,
    released: bool,
    value: &serde_json::Value,
) {
    use crate::service::executor::tests::SID_A;
    use serde_json::{Value, json};
    match tool {
        "run_command" => {
            assert_eq!(
                value["reason"],
                match case {
                    "out_sid_b" => json!("identity_mismatch"),
                    "out_no_observation" => json!("execution_failed"),
                    "out_sid_a_cleanup_null" => json!("cleanup_unconfirmed"),
                    "out_ok" => Value::Null,
                    _ => unreachable!(),
                }
            );
            assert_eq!(
                value["observed_identity"]["id"],
                if released { json!(SID_A) } else { Value::Null }
            );
            assert_eq!(
                value["metadata"]["observed_id"],
                if released { json!(SID_A) } else { Value::Null }
            );
            assert_eq!(
                value["outcome"],
                if case == "out_ok" {
                    "succeeded"
                } else {
                    "failed"
                }
            );
        }
        "list_activity" => assert_eq!(
            value["activities"][0]["observed_id"],
            if released { json!(SID_A) } else { Value::Null }
        ),
        "list_hosts" => {
            assert_eq!(value["hosts"][0]["last_observed_identity"], Value::Null);
        }
        _ => unreachable!(),
    }
}

#[test]
fn state_store_errors_keep_permissions_separate_from_storage_failures() {
    for error in [Error::Permissions, Error::OwnerRequired] {
        let error = anyhow::Error::new(error).context("fixed test context");
        assert_eq!(store_category(&error), ExitCode::Permissions);
    }
    for error in [
        Error::Config,
        Error::Identity,
        Error::AccountMissing,
        Error::Rights,
        Error::Workspace,
        Error::Layout,
        Error::Manager,
        Error::NativeAdapterMissing,
        Error::NotInstalled,
        Error::Foreign,
        Error::Active,
    ] {
        assert_eq!(store_category(&anyhow::Error::new(error)), ExitCode::Store);
    }
    assert_eq!(
        store_category(&anyhow::anyhow!("synthetic store failure")),
        ExitCode::Store
    );
    assert_eq!(
        store_category(&anyhow::Error::new(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        ))),
        ExitCode::Store
    );
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(crate) mod perf;
