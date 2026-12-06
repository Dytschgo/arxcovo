use anyhow::Result;
use rmcp::{ServiceExt, transport::async_rw::AsyncRwTransport};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

#[cfg(target_os = "linux")]
use super::FramePolicy;
#[cfg(windows)]
use super::platform;
use super::{
    AUTH_TIMEOUT, Acceptor, ConnectionProfile, Endpoint, FRAME_LIMIT, FRAME_TIMEOUT,
    INVALID_ARGUMENTS_JSON, INVALID_TOOL_ARGUMENTS, LinuxPeer, Listener, RESPONSE_LIMIT,
    REWRITE_GROWTH, fixture_connect, forward, forward_bounded, joined_task, run_listener,
    run_listener_with, strict_tool_frame, verified_peer,
};
use crate::service::linux_test_installed::InstalledLinuxSelection;
use crate::service::linux_test_vm_enrollment::{
    ValidatedLinuxTestVmEnrollment, tests as enrollment,
};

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
    selection: Arc<InstalledLinuxSelection>,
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
        let slot = Arc::new(InstalledLinuxSelection::default());
        slot.replace(selection.map(Arc::new)).unwrap();
        Self::start_with(
            slot,
            open_activity,
            move |endpoint, config, activity, stop, slot| {
                let listener = Listener::bind(endpoint).unwrap();
                tokio::spawn(run_listener_with(
                    FixturePeerListener(listener, peer),
                    config,
                    Some(activity),
                    stop,
                    ConnectionProfile {
                        linux_test_vm: Some(slot),
                        ..ConnectionProfile::default()
                    },
                ))
            },
        )
    }

    #[cfg(target_os = "linux")]
    fn start_kernel(selection: Option<ValidatedLinuxTestVmEnrollment>) -> Self {
        use crate::service::layout::{Layout, Platform};
        let slot = Arc::new(InstalledLinuxSelection::default());
        // Retain the established wrong-kernel-UID fixture: it binds to the
        // selected UID, which cannot be reached by the test login.
        let client = selection.as_ref().map(ValidatedLinuxTestVmEnrollment::uid);
        slot.replace(selection.map(Arc::new)).unwrap();
        Self::start_with(
            slot,
            crate::store::Activity::open,
            move |endpoint, config, activity, stop, slot| {
                let listener = Listener::bind_linux_test_service(
                    &Layout::for_test(Platform::Linux),
                    client.map_or_else(|| endpoint.client_identity.clone(), |uid| uid.to_string()),
                    slot,
                    Some(super::LinuxTestEndpoint {
                        address: &endpoint.address,
                        peer: None,
                    }),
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
        selection: Arc<InstalledLinuxSelection>,
        open_activity: fn(&Path) -> Result<crate::store::Activity>,
        serve: impl FnOnce(
            &Endpoint,
            Arc<crate::config::Config>,
            Arc<crate::store::Activity>,
            crate::service::Shutdown,
            Arc<InstalledLinuxSelection>,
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
            selection.clone(),
        );
        Self {
            stop,
            task,
            endpoint,
            dir,
            selection,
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
async fn installed_connections_keep_their_ack_binding_across_selection_changes() {
    let fixture = EnrollmentFixture::start(false, Some(ENROLLED_PEER));
    let mut ordinary = fixture.initialize_as('b').await;
    let candidate = Arc::new(enrollment::selection(true).unwrap());
    fixture.selection.replace(Some(candidate.clone())).unwrap();

    let mut strict = fixture.initialize().await;
    let bad_arguments = json!({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"list_hosts","arguments":null}
    });
    assert!(exchange_fixture(&mut ordinary, bad_arguments.clone()).await["result"].is_object());
    assert_redacted_invalid(&exchange_fixture(&mut strict, bad_arguments.clone()).await);

    fixture.selection.replace(Some(candidate)).unwrap();
    assert_fixture_closed(strict).await;
    assert!(exchange_fixture(&mut ordinary, bad_arguments.clone()).await["result"].is_object());
    let mut reauthenticated = fixture.initialize().await;
    assert_redacted_invalid(&exchange_fixture(&mut reauthenticated, bad_arguments).await);
    fixture.finish().await;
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
    assert_fixture_closed(fixture.connect('c').await).await;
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
    let foreign_uid = if uid == 1000 { 1001 } else { 1000 };
    let alternate_group = if gid == 1002 { 1003 } else { 1002 };
    let fixture =
        EnrollmentFixture::start_kernel(Some(enrollment::active_for_peer(foreign_uid, gid)));
    fixture.assert_uid_rejected().await;
    fixture.finish().await;
    let fixture =
        EnrollmentFixture::start_kernel(Some(enrollment::active_for_peer(uid, alternate_group)));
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
    let failure = crate::service::Shutdown::default();
    let listener = ObserveFailedDrop {
        failure: failure.clone(),
    };
    let result = tokio::time::timeout(
        AUTH_TIMEOUT,
        run_listener_with(
            listener,
            cfg,
            Some(activity),
            crate::service::Shutdown::default(),
            ConnectionProfile {
                endpoint_failure: Some(failure.clone()),
                ..ConnectionProfile::default()
            },
        ),
    )
    .await
    .unwrap();
    assert!(
        result.is_err(),
        "unrecoverable listener errors must terminate, never spin"
    );
    failure.cancelled().await;
}

struct ObserveFailedDrop {
    failure: crate::service::Shutdown,
}

impl Acceptor for ObserveFailedDrop {
    type Stream = tokio::io::DuplexStream;

    async fn accept(&mut self) -> Result<Option<Self::Stream>> {
        anyhow::bail!("injected listener failure");
    }
}

impl Drop for ObserveFailedDrop {
    fn drop(&mut self) {
        assert!(
            self.failure.is_cancelled(),
            "publish failure before teardown"
        );
    }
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
        format!(
            "{{\"method\":\"tools/call\",\"params\":{{\"arguments\":{INVALID_ARGUMENTS_JSON}}}}}\n"
        )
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
