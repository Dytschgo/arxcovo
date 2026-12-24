use super::{
    ExitCode, FramePolicy, Host, Report, ServiceApplication, Shutdown, injected, private_temp,
};
use crate::local::{self, Endpoint, FRAME_LIMIT};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Notify,
};

async fn connect(endpoint: &Endpoint) -> BufReader<impl AsyncRead + AsyncWrite + Unpin> {
    connect_as(endpoint, 'a').await
}

async fn connect_as(
    endpoint: &Endpoint,
    token: char,
) -> BufReader<impl AsyncRead + AsyncWrite + Unpin> {
    let mut stream = local::fixture_connect(endpoint.clone()).await;
    stream
        .write_all(format!("ARX1 {}\n", token.to_string().repeat(64)).as_bytes())
        .await
        .unwrap();
    let mut ack = [0; 3];
    stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"OK\n");
    let mut raw = BufReader::new(stream);
    let result = exchange(&mut raw, json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}
    }})).await;
    assert!(result["result"]["capabilities"]["tools"].is_object());
    raw.get_mut()
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    raw
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    frame: Value,
) -> Value {
    raw.get_mut()
        .write_all(format!("{frame}\n").as_bytes())
        .await
        .unwrap();
    receive(raw, &frame["id"]).await
}

async fn receive<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>, id: &Value) -> Value {
    let mut line = String::new();
    assert!(
        raw.read_line(&mut line).await.unwrap() > 0,
        "session closed"
    );
    let result: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(&result["id"], id);
    result
}

pub(crate) mod installed_vm;
mod linux_owner;
#[cfg(target_os = "linux")]
mod linux_test_selection;
#[cfg(target_os = "linux")]
mod ordinary_restart;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod unbound_owner;

fn call(name: &str, arguments: &Value) -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}})
}

fn assert_invalid(response: &Value) {
    assert_eq!(response["error"]["code"], -32602);
    assert_eq!(response["error"]["message"], "unknown tool or arguments");
}

#[tokio::test]
async fn installed_strict_intake_refuses_and_audits_without_vm_dispatch() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.local_frames = FramePolicy::StrictTools;
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let forbidden = crate::mcp::vm::forwarded_tools();
    let client = async {
        ready.notified().await;
        let mut wrong_token = local::fixture_connect(endpoint.clone()).await;
        wrong_token
            .write_all(format!("ARX1 {}\n", "b".repeat(64)).as_bytes())
            .await
            .unwrap();
        assert!(wrong_token.read_exact(&mut [0]).await.is_err());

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

        // Even well-formed calls to the planned TEST surface are refused.
        let id = "a".repeat(32);
        let test_calls = [
            ("vm_catalog", json!({})),
            ("vm_list", json!({})),
            ("vm_create", json!({"template_id":id,"request_id":id})),
            ("vm_get", json!({"vm_id":id})),
            ("vm_operation", json!({"operation_id":id})),
            ("vm_start", json!({"vm_id":id,"request_id":id})),
            ("vm_stop", json!({"vm_id":id,"request_id":id})),
        ];
        for (name, args) in &test_calls {
            assert!(forbidden.iter().any(|tool| tool.name == *name));
            assert_invalid(&exchange(&mut raw, call(name, args)).await);
        }
        for name in forbidden.iter().map(|tool| tool.name.as_ref()) {
            if !test_calls.iter().any(|(test_name, _)| *test_name == name) {
                assert_invalid(
                    &exchange(&mut raw, call(name, &json!({"principal":"other-agent"}))).await,
                );
            }
        }
        for (name, args) in [
            ("run_command", json!({"tool":"git","args":["--version"]})),
            ("discover_tools", json!({})),
        ] {
            let response = exchange(&mut raw, call(name, &args)).await;
            assert_eq!(
                response["error"]["data"]["execution_reason"],
                "owner_session_absent"
            );
        }
        // Absent arguments are valid for this tool. A present null is refused.
        assert_invalid(&exchange(&mut raw, call("list_hosts", &Value::Null)).await);
        drop(raw);

        assert_strict_frame_boundaries(&endpoint).await;

        let mut raw = connect(&endpoint).await;
        let result = exchange(&mut raw, call("list_hosts", &json!({}))).await;
        let hosts: Value =
            serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let execution = &hosts["hosts"][0]["execution"];
        assert_eq!(execution["available"], false);
        assert_eq!(execution["reason"], "owner_session_absent");
        assert!(execution["identity"].is_null());
        request.cancel();
        assert!(matches!(raw.read(&mut [0]).await, Ok(0) | Err(_)));
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    assert!(reporter.running);

    assert_strict_intake_audit(dir.path(), forbidden.len());
}

async fn assert_strict_frame_boundaries(endpoint: &Endpoint) {
    // A one-byte non-object value is the maximum permitted decoder growth.
    let mut largest = call("vm_create", &json!(0));
    largest["id"] = json!("");
    largest["id"] = json!("x".repeat(FRAME_LIMIT - largest.to_string().len() - 1));
    assert_eq!(largest.to_string().len() + 1, FRAME_LIMIT);
    let mut raw = connect(endpoint).await;
    assert_invalid(&exchange(&mut raw, largest.clone()).await);
    drop(raw);

    let valid = call("list_hosts", &json!({})).to_string();
    let malformed = [
        format!("{largest} \n").into_bytes(),
        concat!(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vm_list","arguments":{"limit":1,"l\u0069mit":2}}}"#, "\n").as_bytes().to_vec(),
        [b"{\"text\":\"".as_slice(), &[255], b"\"}\n"].concat(),
        [vec![b'['; 17], vec![b']'; 17], vec![b'\n']].concat(),
        format!("{valid} {{}}\n").into_bytes(),
    ];
    for frame in malformed {
        let mut raw = connect(endpoint).await;
        let _ = raw.get_mut().write_all(&frame).await;
        assert!(matches!(raw.read(&mut [0]).await, Ok(0) | Err(_)));
    }

    // Disconnect with a complete JSON text lacking its terminating newline.
    let mut raw = connect(endpoint).await;
    raw.get_mut().write_all(valid.as_bytes()).await.unwrap();
    drop(raw);
}

fn assert_strict_intake_audit(state_dir: &Path, forbidden_count: usize) {
    // Read the durable terminal rows after shutdown. Wire failures produce no
    // rows. Direct refusals bind the authenticated actor and redact tool names.
    let db = rusqlite::Connection::open(state_dir.join("activity.sqlite3")).unwrap();
    let mut statement = db.prepare(
        "SELECT principal,tool,outcome FROM activity WHERE principal != 'abandoned' AND actor_kind='agent' ORDER BY id",
    ).unwrap();
    let rows: Vec<(String, String, String)> = statement
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    // Closed calls to the seven installed Linux TEST VM tools (including the
    // boundary-sized `vm_create` frame) return -32602 directly BEFORE normal
    // activity insert, producing zero public activity rows. Unrelated unknown
    // tool names retain sanitized `unknown_tool/rejected` auditing.
    let unrelated_forbidden = forbidden_count - 7;
    assert_eq!(rows.len(), unrelated_forbidden + 4);
    assert!(rows.iter().all(|row| row.0 == "test"));
    let expected = std::iter::repeat_n(("unknown_tool", "rejected"), unrelated_forbidden).chain([
        ("run_command", "refused"),
        ("discover_tools", "refused"),
        ("list_hosts", "rejected"),
        ("list_hosts", "succeeded"),
    ]);
    assert!(
        rows.iter()
            .map(|row| (row.1.as_str(), row.2.as_str()))
            .eq(expected)
    );
    let vm_tables: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name GLOB 'vm_*'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(vm_tables, 0);
}

#[tokio::test]
async fn installed_legacy_intake_retains_null_as_absent() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let client = async {
        ready.notified().await;
        let mut raw = connect(&endpoint).await;
        assert!(exchange(&mut raw, call("list_hosts", &Value::Null)).await["result"].is_object());
        assert_invalid(&exchange(&mut raw, call("vm_list", &json!({}))).await);
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
}
