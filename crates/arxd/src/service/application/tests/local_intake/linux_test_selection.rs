use super::{call, connect, exchange};
use crate::{
    local::LinuxTestEndpoint,
    service::{
        Host, Shutdown,
        application::{ExitCode, Hooks, ServiceApplication, category, tests::Ordered},
        config::ServiceConfig,
        layout::Layout,
        linux_test_installed::InstalledLinuxSelection,
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        native::{LinuxTestConfigFixture, Observed},
        preflight::ExecutionUnavailable,
    },
    store::Activity,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Notify;

struct Startup {
    config: LinuxTestConfigFixture,
    events: Arc<Mutex<Vec<&'static str>>>,
    peer: (u32, u32),
}

impl Startup {
    fn record(&self, event: &'static str) {
        self.events.lock().unwrap().push(event);
    }

    fn reporter(&self) -> Ordered {
        Ordered {
            events: self.events.clone(),
            ready: Arc::new(Notify::new()),
        }
    }
}

impl Hooks for Startup {
    fn load(&self) -> Result<(Layout, ServiceConfig), ExitCode> {
        panic!("installed Linux startup must load the paired configuration");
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
        self.record("config");
        let (config, selection) = self.config.read().map_err(category)?;
        Ok((self.config.layout.clone(), config, selection))
    }

    fn layout(&self, _: &Layout) -> Result<Vec<Observed>, ExitCode> {
        self.record("layout");
        Ok(Vec::new())
    }

    fn store(&self, layout: &Layout) -> Result<Activity, ExitCode> {
        self.record("store");
        Activity::open_service_fixture(layout.state()).map_err(|_| ExitCode::Store)
    }

    fn bind(&self, _: &Layout, _: String) -> Result<crate::local::Listener, ExitCode> {
        panic!("installed Linux startup must bind the shared selection");
    }

    fn bind_linux_test(
        &self,
        layout: &Layout,
        client: String,
        selection: Arc<InstalledLinuxSelection>,
    ) -> Result<crate::local::Listener, ExitCode> {
        self.record("bind");
        crate::local::Listener::bind_linux_test_service(
            layout,
            client,
            selection,
            Some(LinuxTestEndpoint {
                address: layout.endpoint().to_str().unwrap(),
                peer: Some(self.peer),
            }),
        )
        .map_err(|_| ExitCode::Endpoint)
    }

    fn preflight(&self, _: &Layout, _: &ServiceConfig) -> ExecutionUnavailable {
        ExecutionUnavailable::PreflightFailed
    }
}

fn startup(selection: Option<&[u8]>) -> Startup {
    use crate::service::linux_test_vm_enrollment::tests::{GID, UID};
    let config = LinuxTestConfigFixture::new();
    if let Some(bytes) = selection {
        config.write_selection(bytes);
    }
    Startup {
        config,
        events: Arc::default(),
        peer: (UID, GID),
    }
}

fn entries(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn malformed_selection_stops_before_running_or_opening_a_store() {
    let hooks = startup(Some(br#"{"enabled":"true"}"#));
    let layout = hooks.config.layout.clone();
    let mut reporter = hooks.reporter();
    let mut app = ServiceApplication::new(hooks);
    let code = Host::run(&mut app, Shutdown::default(), &mut reporter).await;
    assert_eq!(code, ExitCode::Config);
    assert_eq!(*reporter.events.lock().unwrap(), ["config"]);
    assert!(entries(layout.state()).is_empty());
    assert_eq!(
        entries(layout.state().parent().unwrap()),
        ["arxcovo", "state"]
    );
}

#[cfg(target_arch = "x86_64")]
#[tokio::test]
async fn valid_selection_enables_strict_intake_on_the_host_listener() {
    use crate::service::linux_test_vm_enrollment::tests::enabled;
    let selection = serde_json::to_vec(&enabled()).unwrap();
    assert_running_intake(Some(&selection), true).await;
}

#[tokio::test]
async fn absent_selection_keeps_pristine_startup_ordinary() {
    assert_running_intake(None, false).await;
}

#[tokio::test]
async fn disabled_selection_keeps_pristine_startup_ordinary() {
    assert_running_intake(Some(br#"{"enabled":false}"#), false).await;
}

async fn assert_running_intake(selection: Option<&[u8]>, strict: bool) {
    let hooks = startup(selection);
    let layout = hooks.config.layout.clone();
    let endpoint = crate::local::Endpoint {
        address: layout.endpoint().to_str().unwrap().into(),
        client_identity: hooks.peer.0.to_string(),
    };
    let mut reporter = hooks.reporter();
    let ready = reporter.ready.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let client = async {
        ready.notified().await;
        let mut raw = connect(&endpoint).await;
        let listed = exchange(
            &mut raw,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .await;
        let names: Vec<_> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "list_hosts",
                "list_activity",
                "run_command",
                "discover_tools"
            ]
        );
        let response = exchange(&mut raw, call("list_hosts", &Value::Null)).await;
        if strict {
            super::assert_invalid(&response);
            let ordinary = exchange(&mut raw, call("list_hosts", &json!({}))).await;
            assert!(ordinary["result"].is_object());
        } else {
            assert!(response["result"].is_object());
        }
        let vm_list = exchange(&mut raw, call("vm_list", &json!({}))).await;
        super::assert_invalid(&vm_list);
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(
        *reporter.events.lock().unwrap(),
        ["config", "layout", "store", "bind", "running"]
    );
    assert_ordinary_store(layout.state());
}

fn assert_ordinary_store(state: &Path) {
    assert_eq!(entries(state.parent().unwrap()), ["arxcovo", "state"]);
    let names = entries(state);
    assert!(
        names == ["activity.lock", "activity.sqlite3"]
            || names
                == [
                    "activity.lock",
                    "activity.sqlite3",
                    "activity.sqlite3-journal"
                ]
    );
    let db = Connection::open_with_flags(
        state.join("activity.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let version: u32 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 6);
    let mut tables = db
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap();
    let names: Vec<String> = tables
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        names,
        [
            "activity",
            "delegated_build",
            "local_host_identity",
            "sqlite_sequence"
        ]
    );
    let calls: u32 = db
        .query_row(
            "SELECT count(*) FROM activity WHERE principal='test' AND tool='list_hosts' AND outcome='succeeded'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(calls, 1);
}
