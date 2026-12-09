//! F-3f staged composition on the installed listener: pristine startup does no TEST I/O, the
//! staged peer is authenticated only after kernel peer credentials, an explicit qualify opens
//! the runtime once and leaves dispatch closed, and a control stream authenticated before a
//! turnover cannot act. (A stage exchanged after `ACK` is covered in `control.rs`.)
#![forbid(unsafe_code)]

use super::*;

/// Runs one service session with the staged-peer and lazy hooks set as given.
async fn run_staged<F, Fut>(
    dir: &Path,
    staged: bool,
    lazy: Option<Arc<ControlledEffects>>,
    drive: F,
) -> ExitCode
where
    F: FnOnce(Endpoint, Shutdown) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut hooks = injected(dir, None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    if staged {
        hooks.linux_test_staged_peer = Some((UID, GID, PRINCIPAL));
    }
    if let Some(fx) = lazy {
        hooks.linux_test_lazy_effects = Some(fx);
    }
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
        drive(endpoint, request.clone()).await;
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    code
}

/// Opens a control stream and returns it once the service sent `ACK`, or `None` when it
/// closed before `ACK`.
async fn acked(endpoint: &Endpoint) -> Option<impl AsyncRead + AsyncWrite + Unpin> {
    let mut stream = local::fixture_connect(endpoint.clone()).await;
    stream
        .write_all(format!("ARXQ {}\n", "a".repeat(64)).as_bytes())
        .await
        .ok()?;
    let mut ack = [0u8; 3];
    stream.read_exact(&mut ack).await.ok()?;
    (&ack == ACK).then_some(stream)
}

/// Sends one request on an already acknowledged stream and reads its outcome.
async fn finish(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    payload: &[u8],
) -> Option<Outcome> {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    stream.write_all(&len).await.ok()?;
    stream.write_all(payload).await.ok()?;
    #[cfg(unix)]
    stream.shutdown().await.ok()?;
    #[cfg(windows)]
    stream.flush().await.ok()?;
    let mut rlen = [0u8; 4];
    stream.read_exact(&mut rlen).await.ok()?;
    let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(rlen)).unwrap()];
    stream.read_exact(&mut body).await.ok()?;
    let reply: Value = serde_json::from_slice(&body).ok()?;
    serde_json::from_value(reply["outcome"].clone()).ok()
}

#[tokio::test]
async fn pristine_absent_and_disabled_do_no_test_io() {
    // Absent (no stage at all) and disabled (a stage exists but no lazy composition can open)
    // both answer only the ordinary surface and leave zero TEST state.
    for staged in [false, true] {
        let dir = private_temp();
        let dir_path = dir.path().to_path_buf();
        let code = run_staged(dir.path(), staged, None, |endpoint, request| async move {
            assert!(!dir_path.join("linux-test").exists());
            let mut raw = connect(&endpoint).await;
            assert_all_seven_closed_zero_audit(&mut raw, &dir_path).await;
            let qualify = send_arxq(&endpoint, 'a', br#"{"verb":"qualify"}"#).await;
            // Without a stage ARXQ is refused before ACK; a staged peer is ACKed but no
            // composition opens, so it is refused without effects.
            assert_eq!(qualify, staged.then_some(Outcome::Refused));
            assert_all_seven_closed_zero_audit(&mut raw, &dir_path).await;
            assert!(!dir_path.join("linux-test").exists(), "staged={staged}");
            request.cancel();
        })
        .await;
        assert_eq!(code, ExitCode::Clean);
        assert!(!dir.path().join("linux-test").exists(), "staged={staged}");
    }
}

#[tokio::test]
async fn staged_qualify_opens_once_and_leaves_dispatch_closed() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa1));
    fx.stage_candidate();
    let dir_path = dir.path().to_path_buf();
    let code = run_staged(
        dir.path(),
        true,
        Some(fx.clone()),
        |endpoint, request| async move {
            let mut before = connect(&endpoint).await;
            assert_all_seven_closed_zero_audit(&mut before, &dir_path).await;
            assert!(
                !dir_path.join("linux-test").exists(),
                "presence starts no work"
            );
            assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
            assert!(dir_path.join("linux-test/release.sqlite3").exists());
            // Qualification alone opens nothing: old and new connections stay ordinary.
            assert_all_seven_closed_zero_audit(&mut before, &dir_path).await;
            let mut after = connect(&endpoint).await;
            assert_all_seven_closed_zero_audit(&mut after, &dir_path).await;
            // A second qualify reuses the one registered runtime (no second open).
            assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
            assert_eq!(fx.counters.clones.load(Ordering::SeqCst), 0);
            request.cancel();
        },
    )
    .await;
    assert_eq!(code, ExitCode::Clean);
}

#[tokio::test]
async fn preconnected_control_and_mcp_clients_are_refused_after_turnover() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa3));
    fx.stage_candidate();
    let dir_path = dir.path().to_path_buf();
    let signer = fx.clone();
    let code = run_staged(dir.path(), true, Some(fx), |endpoint, request| async move {
        let mut early_mcp = connect(&endpoint).await;
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        // ACKed under the qualified incarnation, then a re-qualification turns it over.
        let stale = acked(&endpoint).await.expect("ACK");
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let (act, _) = signer.sign_activate(0xe1, 600_000);
        assert_eq!(finish(stale, &act).await, Some(Outcome::Refused));
        assert_all_seven_closed_zero_audit(&mut early_mcp, &dir_path).await;
        // The same record on a fresh stream activates; only fresh MCP connections see it.
        assert_eq!(send_arxq(&endpoint, 'a', &act).await, Some(Outcome::Active));
        assert_all_seven_closed_zero_audit(&mut early_mcp, &dir_path).await;
        let mut fresh = connect(&endpoint).await;
        assert_eq!(tool_names(&mut fresh).await, EXPECTED_ELEVEN);
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}
