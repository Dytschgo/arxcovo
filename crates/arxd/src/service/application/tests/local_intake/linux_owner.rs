use super::{
    ExitCode, FramePolicy, Host, Report, ServiceApplication, Shutdown, call, connect, connect_as,
    exchange, injected, private_temp,
};
use crate::service::owner_linux::backend::{Installed, Scenario};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Notify,
};

fn value(response: &Value) -> Value {
    serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

async fn with_service<F, Fut>(scenario: Scenario, client: F) -> ExitCode
where
    F: FnOnce(crate::local::Endpoint, Installed, std::path::PathBuf) -> Fut,
    Fut: Future<Output = ()>,
{
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner_hardware = Some(Installed::new(scenario));
    hooks.local_frames = FramePolicy::StrictTools;
    let endpoint = hooks.endpoint.clone();
    let hardware = hooks.linux_owner_hardware.clone().unwrap();
    let mut app = ServiceApplication::new(hooks);
    let stop = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let client = async {
        ready.notified().await;
        client(endpoint, hardware, dir.path().into()).await;
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Host::run(&mut app, stop.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert!(reporter.running);
    if matches!(
        scenario,
        Scenario::Cancel { cleanup: false } | Scenario::CleanupUnconfirmed
    ) {
        let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        let outcome: String = db
            .query_row(
                "SELECT outcome FROM activity WHERE tool='service_stop'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(outcome, "failed");
    }
    code
}

#[tokio::test]
async fn installed_linux_owner_executes_and_persists_authenticated_v6_receipts() {
    let code = with_service(Scenario::Ready, |endpoint, hardware, path| async move {
        let mut raw = connect(&endpoint).await;
        let hosts = value(&exchange(&mut raw, call("list_hosts", &json!({}))).await);
        let capability = &hosts["hosts"][0]["execution"];
        assert_eq!(capability["available"], true);
        assert_eq!(capability["mode"], "installed_linux_owner");
        assert_eq!(capability["rights"], "standard");
        assert_eq!(capability["no_new_privileges"], true);
        let owner = json!({"kind":"unix_uid","id":"1901","gid":2902});
        assert_eq!(capability["identity"], owner);
        let command = value(
            &exchange(
                &mut raw,
                call(
                    "run_command",
                    &json!({
                        "tool":"cargo","args":["--version"]
                    }),
                ),
            )
            .await,
        );
        assert_eq!(command["outcome"], "succeeded");
        assert_eq!(command["observed_identity"], owner);
        assert_eq!(command["cleanup_confirmed"], true);
        assert_eq!(command["tree_boundary"], "linux_cgroup");
        assert_eq!(command["stdout"]["head"], "ARX-PRIVATE-OWNER-stdout-head");
        let id = command["activity_id"].as_i64().unwrap();
        let page =
            value(&exchange(&mut raw, call("list_activity", &json!({"activity_id":id}))).await);
        let row = &page["activities"][0];
        assert_eq!(row["execution_mode"], "installed_linux_owner");
        assert_eq!(row["observed_kind"], "unix_uid");
        assert_eq!(row["observed_id"], "1901");
        assert_eq!(row["observed_gid"], 2902);
        assert_eq!(row["observation_point"], "pre_exec");
        assert_eq!(row["rights"], "standard");
        assert_eq!(row["cleanup_confirmed"], true);
        assert!(!page.to_string().contains("ARX-PRIVATE-OWNER"));
        assert_receipt(&path, id);
        let mut other = connect_as(&endpoint, 'b').await;
        let page = value(
            &exchange(
                &mut other,
                call("list_activity", &json!({"activity_id":id})),
            )
            .await,
        );
        assert_eq!(page["activities"], json!([]));
        let discovery = value(&exchange(&mut raw, call("discover_tools", &json!({}))).await);
        assert_eq!(discovery["observed_identity"], owner);
        assert!(
            discovery["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == "cargo" && tool["found"] == true)
        );
        assert_receipt(&path, discovery["activity_id"].as_i64().unwrap());
        let hosts = value(&exchange(&mut raw, call("list_hosts", &json!({}))).await);
        assert_eq!(hosts["hosts"][0]["last_observed_identity"], owner);
        assert_eq!(
            hardware
                .invocations
                .load(std::sync::atomic::Ordering::Acquire),
            2
        );
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

fn assert_receipt(path: &Path, id: i64) {
    let db = rusqlite::Connection::open(path.join("activity.sqlite3")).unwrap();
    let version: i64 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 6);
    let actor: (String, String, String) = db
        .query_row(
            "SELECT actor_kind, principal, identity_mode FROM activity WHERE id=?",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        actor,
        (
            "agent".into(),
            "test".into(),
            "installed_linux_owner".into()
        )
    );
}

#[tokio::test]
async fn installed_linux_owner_handler_records_already_cancelled_call() {
    use crate::{
        config::{Agent, Config},
        mcp::{Inventory, Principal, linux_owner::Local},
        service::{
            layout::{Layout, Platform},
            linux_owner_execution::Execution,
        },
        store::Activity,
    };
    use rmcp::{
        ServerHandler, ServiceExt,
        model::{CallToolRequestParams, RequestId},
        service::RequestContext,
    };
    use std::sync::atomic::Ordering;

    let dir = private_temp();
    let layout = Layout::for_test(Platform::Linux);
    let hardware = Installed::new(Scenario::Ready);
    let config = hardware.configuration(&layout);
    let transport = Config {
        agents: config
            .agents()
            .map(|(principal, hash)| Agent {
                principal: principal.into(),
                token_sha256: hash.into(),
            })
            .collect(),
        ..Config::default()
    };
    let agent = transport.authenticate_agent(&"a".repeat(64)).unwrap();
    let execution = Arc::new(Execution::default());
    execution.preflight(&layout, &config, |stop| {
        hardware.qualify(&layout, &config, stop)
    });
    assert_eq!(execution.capability().await["available"], true);
    let mut activity = Activity::open_service_fixture(dir.path()).unwrap();
    activity.dedicated = None;
    activity.linux_owner_execution = Some(execution.clone());
    let inventory = Inventory {
        activity: Arc::new(activity),
        execution: None,
        principal: Some(Principal(agent.principal().into())),
    };
    let (server_io, client_io) = tokio::io::duplex(4096);
    let (server, client) = tokio::join!(inventory.clone().serve(server_io), ().serve(client_io));
    let server = server.unwrap();
    let client = client.unwrap();
    let handler = Local {
        inventory,
        agent: Arc::new(agent),
    };
    let context = RequestContext::new(RequestId::Number(1), server.peer().clone());
    context.ct.cancel();
    let request = CallToolRequestParams::new("run_command")
        .with_arguments(json!({"tool":"cargo"}).as_object().unwrap().clone());
    let error = handler.call_tool(request, context).await.unwrap_err();
    assert_eq!(error.message, "cancelled");
    assert!(execution.drain().await);
    assert_eq!(hardware.invocations.load(Ordering::Acquire), 0);

    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let (count, id): (i64, i64) = db
        .query_row(
            "SELECT count(*), coalesce(max(id), 0) FROM activity WHERE tool='run_command'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(count, 1);
    let terminal: (String, String, String, bool) = db
        .query_row(
            "SELECT outcome, reason, stop_reason, finished_at_ms IS NOT NULL
               FROM activity WHERE id=? AND observed_id IS NULL AND cleanup_confirmed IS NULL",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        terminal,
        (
            "failed".into(),
            "execution_failed".into(),
            "cancelled".into(),
            true
        )
    );
    assert_receipt(dir.path(), id);
    server.cancel().await.unwrap();
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn installed_linux_owner_refusal_write_failure_fails_stop_audit() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.local_frames = FramePolicy::StrictTools;
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let stop = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let db_path = dir.path().join("activity.sqlite3");
    let client = async {
        ready.notified().await;
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=TRUNCATE;
             CREATE TRIGGER fail_owner_refusal BEFORE UPDATE OF outcome ON activity
             WHEN OLD.tool='run_command' AND OLD.outcome='started' AND NEW.outcome='refused'
             BEGIN SELECT RAISE(FAIL, 'fixture'); END;",
        )
        .unwrap();
        let mut raw = connect(&endpoint).await;
        let response = exchange(&mut raw, call("run_command", &json!({"tool":"cargo"}))).await;
        assert_eq!(response["error"]["message"], "activity unavailable");
        assert!(response["error"]["data"]["activity_id"].is_null());
        let (id, outcome, pending): (i64, String, bool) = db
            .query_row(
                "SELECT id, outcome, finished_at_ms IS NULL FROM activity WHERE tool='run_command'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(outcome, "started");
        assert!(pending);
        assert_receipt(dir.path(), id);
        stop.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Host::run(&mut app, stop.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert!(reporter.running);
    assert_eq!(code, ExitCode::Store);
    let db = rusqlite::Connection::open(&db_path).unwrap();
    let outcome: String = db
        .query_row(
            "SELECT outcome FROM activity WHERE tool='service_stop'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(outcome, "failed");
}

#[tokio::test]
async fn installed_linux_owner_refuses_root_mismatched_client_and_failed_confinement() {
    for (scenario, reason) in [
        (Scenario::Root, "preflight_failed"),
        (Scenario::ClientMismatch, "account_identity_changed"),
        (Scenario::Elevated, "rights_mismatch"),
        (Scenario::Workspace, "preflight_failed"),
    ] {
        let code = with_service(scenario, |endpoint, hardware, path| async move {
            let mut raw = connect(&endpoint).await;
            let hosts = value(&exchange(&mut raw, call("list_hosts", &json!({}))).await);
            let capability = &hosts["hosts"][0]["execution"];
            assert_eq!(capability["available"], false);
            assert_eq!(capability["reason"], reason);
            assert!(capability["identity"].is_null());
            let refusal = exchange(&mut raw, call("run_command", &json!({"tool":"cargo"}))).await;
            let error = &refusal["error"]["data"];
            assert_eq!(error["execution_reason"], reason);
            assert_eq!(error["outcome"], "refused");
            assert_receipt(&path, error["activity_id"].as_i64().unwrap());
            assert_eq!(
                hardware
                    .invocations
                    .load(std::sync::atomic::Ordering::Acquire),
                0
            );
        })
        .await;
        assert_eq!(code, ExitCode::Clean);
    }
}

#[tokio::test]
async fn installed_linux_owner_cancellation_persists_tree_cleanup_or_quarantines() {
    for cleanup in [true, false] {
        let code = with_service(
            Scenario::Cancel { cleanup },
            |endpoint, hardware, path| async move {
                let mut raw = connect(&endpoint).await;
                start_command(&mut raw).await;
                hardware.entered.notified().await;
                cancel_command(&mut raw).await;

                let mut other = connect(&endpoint).await;
                let row = failed_command(&mut other).await;
                assert_eq!(row["stop_reason"], "cancelled");
                assert_eq!(row["cleanup_confirmed"], cleanup);
                assert_eq!(row["tree_boundary"], "linux_cgroup");
                assert_receipt(&path, row["id"].as_i64().unwrap());
                // The worker can commit the receipt before releasing the backend lock.
                let hosts = loop {
                    let hosts = value(&exchange(&mut other, call("list_hosts", &json!({}))).await);
                    if hosts["hosts"][0]["execution"]["reason"] != "busy" {
                        break hosts;
                    }
                    tokio::task::yield_now().await;
                };
                assert_eq!(hosts["hosts"][0]["execution"]["available"], cleanup);
                if !cleanup {
                    assert_eq!(row["reason"], "cleanup_unconfirmed");
                    let refusal =
                        exchange(&mut other, call("run_command", &json!({"tool":"cargo"}))).await;
                    let error = &refusal["error"]["data"];
                    assert_eq!(error["execution_reason"], "quarantined");
                    assert_eq!(error["outcome"], "refused");
                }
                assert_eq!(
                    hardware
                        .invocations
                        .load(std::sync::atomic::Ordering::Acquire),
                    1
                );
            },
        )
        .await;
        assert_eq!(
            code,
            if cleanup {
                ExitCode::Clean
            } else {
                ExitCode::Store
            }
        );
    }
}

async fn start_command(raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>) {
    let request = call("run_command", &json!({"tool":"cargo"}));
    raw.get_mut()
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
}

async fn cancel_command(raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>) {
    raw.get_mut().write_all(
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n",
    ).await.unwrap();
}

async fn failed_command(raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>) -> Value {
    loop {
        let page = value(&exchange(raw, call("list_activity", &json!({}))).await);
        if let Some(row) = page["activities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["tool"] == "run_command" && row["outcome"] == "failed")
        {
            return row.clone();
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn installed_linux_owner_records_cancellation_before_any_child_starts() {
    let code = with_service(
        Scenario::CancelBeforeSpawn,
        |endpoint, hardware, path| async move {
            let mut raw = connect(&endpoint).await;
            start_command(&mut raw).await;
            hardware.entered.notified().await;

            let mut other = connect(&endpoint).await;
            let page = value(&exchange(&mut other, call("list_activity", &json!({}))).await);
            let started = &page["activities"][0];
            assert_eq!(started["tool"], "run_command");
            assert_eq!(started["outcome"], "started");
            cancel_command(&mut raw).await;

            let row = failed_command(&mut other).await;
            assert_eq!(row["id"], started["id"]);
            assert_eq!(row["stop_reason"], "cancelled");
            assert_eq!(row["reason"], "execution_failed");
            for field in [
                "observed_kind",
                "observed_id",
                "observed_gid",
                "observation_point",
                "identity_matches_pin",
                "rights",
                "exit_code",
                "tree_boundary",
                "cleanup_confirmed",
            ] {
                assert_eq!(row[field], Value::Null, "{field}");
            }
            assert_receipt(&path, row["id"].as_i64().unwrap());
            assert_eq!(
                hardware
                    .invocations
                    .load(std::sync::atomic::Ordering::Acquire),
                0
            );
        },
    )
    .await;
    assert_eq!(code, ExitCode::Clean);
}

#[tokio::test]
async fn installed_linux_owner_withholds_live_payload_when_cleanup_is_unconfirmed() {
    let code = with_service(
        Scenario::CleanupUnconfirmed,
        |endpoint, hardware, path| async move {
            let mut raw = connect(&endpoint).await;
            let response = exchange(&mut raw, call("run_command", &json!({"tool":"cargo"}))).await;
            assert!(response.get("result").is_none());
            let error = &response["error"]["data"];
            assert_eq!(error["execution_reason"], "quarantined");
            assert_eq!(error["outcome"], "failed");
            for field in ["stdout", "stderr", "tools"] {
                assert!(error.get(field).is_none(), "{field}");
            }
            assert!(!response.to_string().contains("ARX-PRIVATE-OWNER"));
            let id = error["activity_id"].as_i64().unwrap();
            let page =
                value(&exchange(&mut raw, call("list_activity", &json!({"activity_id":id}))).await);
            let row = &page["activities"][0];
            assert_eq!(row["reason"], "cleanup_unconfirmed");
            assert_eq!(row["cleanup_confirmed"], false);
            assert_receipt(&path, id);
            assert_eq!(
                hardware
                    .invocations
                    .load(std::sync::atomic::Ordering::Acquire),
                1
            );
        },
    )
    .await;
    assert_eq!(code, ExitCode::Store);
}
