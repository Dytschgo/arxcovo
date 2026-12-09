//! F-3f restart recovery: an activation committed by one service process is never revived by
//! the next. The second boot reconciles the release journal default-closed, owes and settles
//! the inverse, keeps every spent nonce spent and answers only the ordinary surface until a
//! fresh qualification and a fresh signed activation.
#![forbid(unsafe_code)]

use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::*;

fn spent_nonces(dir: &Path) -> i64 {
    let db = read_only_db(&dir.join("linux-test/release.sqlite3"));
    db.query_row("SELECT count(*) FROM release_nonce_use_v2", [], |r| {
        r.get(0)
    })
    .unwrap()
}

/// Whether the peer has ended this session: a frame cannot be written or reads EOF/error.
async fn session_ended(raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>) -> bool {
    let frame = b"{\"jsonrpc\":\"2.0\",\"id\":91,\"method\":\"tools/list\"}\n";
    if raw.get_mut().write_all(frame).await.is_err() {
        return true;
    }
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(10), raw.read_line(&mut line)).await;
    matches!(read.expect("bounded read"), Ok(0) | Err(_))
}

#[tokio::test]
async fn second_boot_defaults_closed_and_never_revives_or_reuses_a_nonce() {
    let dir = private_temp();
    let dir_path = dir.path().to_path_buf();
    let first = Arc::new(ControlledEffects::new(0xd1));
    let code = run_installed_session(dir.path(), first, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xd5).await;
        let mut live = connect(&endpoint).await;
        assert_eq!(tool_names(&mut live).await, EXPECTED_ELEVEN);
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    let spent = spent_nonces(&dir_path);
    assert!(spent >= 1);

    // Boot two: same state root, a new service invocation.
    let second = Arc::new(ControlledEffects::new(0xd2));
    let path = dir_path.clone();
    let code = run_installed_session(dir.path(), second, |endpoint, fx, request| async move {
        let mut raw = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut raw, &path).await;
        wait_until("startup inverse settles", || {
            release_inverse_committed(&path)
        })
        .await;
        assert_all_seven_closed_zero_audit(&mut raw, &path).await;
        // Yesterday's record (boot one's invocation and nonce) cannot activate again.
        let yesterday = ControlledEffects::new(0xd1);
        let (old, _) = yesterday.sign_activate(0xd5, 600_000);
        assert_eq!(
            send_arxq(&endpoint, 'a', &old).await,
            Some(Outcome::Refused)
        );
        // Fresh qualification and a fresh nonce under this invocation open a fresh connection.
        qualify_and_activate(&endpoint, &fx, 0xd6).await;
        let mut fresh = connect(&endpoint).await;
        assert_eq!(tool_names(&mut fresh).await, EXPECTED_ELEVEN);
        // The pre-restart ordinary session never rides into the new release: turnover ends it.
        assert!(
            session_ended(&mut raw).await,
            "stale session survived turnover"
        );
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert!(spent_nonces(&dir_path) > spent, "nonces only accumulate");
}

#[tokio::test]
async fn restore_failure_on_restart_stays_owed_and_closed() {
    let dir = private_temp();
    let dir_path = dir.path().to_path_buf();
    let first = Arc::new(ControlledEffects::new(0xd3));
    let code = run_installed_session(dir.path(), first, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xd7).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);

    let second = Arc::new(ControlledEffects::new(0xd4));
    second.state.lock().unwrap().restore_fail = true;
    let path = dir_path.clone();
    let code = run_installed_session(dir.path(), second, |endpoint, fx, request| async move {
        let mut raw = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut raw, &path).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The preimage cannot be restored: the inverse stays owed, nothing reopens.
        assert!(!release_inverse_committed(&path));
        let (act, _) = fx.sign_activate(0xd8, 600_000);
        assert_eq!(
            send_arxq(&endpoint, 'a', &act).await,
            Some(Outcome::Refused)
        );
        assert_all_seven_closed_zero_audit(&mut raw, &path).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}
