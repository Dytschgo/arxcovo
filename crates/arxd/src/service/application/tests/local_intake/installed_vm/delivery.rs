//! F-3f release authority at the listener: only the enrolled control role with a record signed
//! for this invocation revokes; authoritative loss closes surviving and fresh connections and
//! settles the inverse; a revocation that lands while a public Start waits at its transfer
//! fence refuses the action, so no effect runs.
#![forbid(unsafe_code)]

use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::*;

#[tokio::test]
async fn wrong_role_foreign_signer_or_yesterdays_record_cannot_revoke() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xb1));
    let dir_path = dir.path().to_path_buf();
    let code = run_installed_session(dir.path(), fx, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xc1).await;
        let (_, digest) = fx.sign_activate(0xc1, 600_000);
        let mut live = connect(&endpoint).await;
        assert_eq!(tool_names(&mut live).await, EXPECTED_ELEVEN);
        let revoke = fx.sign_revoke(digest, 0xc2);
        // The ordinary (second) role is closed before ACK.
        assert_eq!(send_arxq(&endpoint, 'b', &revoke).await, None);
        // A record from another invocation (yesterday's service) or another key refuses.
        let yesterday = ControlledEffects::new(0xb2);
        let stale = yesterday.sign_revoke(digest, 0xc3);
        assert_eq!(
            send_arxq(&endpoint, 'a', &stale).await,
            Some(Outcome::Refused)
        );
        assert_eq!(tool_names(&mut live).await, EXPECTED_ELEVEN, "still active");
        // The enrolled role with this invocation's record revokes, replay is the same result.
        assert_eq!(
            send_arxq(&endpoint, 'a', &revoke).await,
            Some(Outcome::Revoked)
        );
        assert_eq!(
            send_arxq(&endpoint, 'a', &revoke).await,
            Some(Outcome::Revoked)
        );
        assert_all_seven_closed_zero_audit(&mut live, &dir_path).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

#[tokio::test]
async fn authoritative_loss_closes_surviving_and_fresh_connections_and_settles() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xb3));
    let dir_path = dir.path().to_path_buf();
    let code = run_installed_session(dir.path(), fx, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xc4).await;
        let mut surviving = connect(&endpoint).await;
        assert_eq!(tool_names(&mut surviving).await, EXPECTED_ELEVEN);
        // Authoritative loss of the deployment custody (the storage writer witness moves).
        fx.state.lock().unwrap().witnesses.writer_identity = [0x5e; 32];
        assert_all_seven_closed_zero_audit(&mut surviving, &dir_path).await;
        let mut fresh = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut fresh, &dir_path).await;
        wait_until("loss inverse settles", || {
            release_inverse_committed(&dir_path)
        })
        .await;
        // Restoring the witness never revives the release.
        fx.state.lock().unwrap().witnesses.writer_identity = [0x1b; 32];
        let mut later = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut later, &dir_path).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

/// Whether a revoke has durably closed the active release (inverse owed or completed).
fn release_closed(dir: &Path) -> bool {
    let db = read_only_db(&dir.join("linux-test/release.sqlite3"));
    db.query_row(
        "SELECT (SELECT count(*) FROM release_pending_inverse)
              + (SELECT count(*) FROM release_activations WHERE status='revoked')",
        [],
        |r| r.get::<_, i64>(0),
    )
    .is_ok_and(|n| n > 0)
}

#[tokio::test]
async fn revocation_at_the_transfer_fence_refuses_the_start() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xb4));
    let dir_path = dir.path().to_path_buf();
    let code = run_installed_session(dir.path(), fx, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xc5).await;
        let (_, digest) = fx.sign_activate(0xc5, 600_000);
        let mut raw = connect(&endpoint).await;
        let template = hex::encode(TEMPLATE_ID);
        let create = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": template, "request_id": fx.request_key(1), "ttl_s": 120}),
        )
        .await;
        let done = wait_terminal(&mut raw, create["operation_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "succeeded", "{done}");
        let vm_id = done["vm_id"].as_str().unwrap().to_owned();
        let gate = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        *fx.counters.transfer_gate.lock().unwrap() = Some(gate.clone());
        let start = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
        )
        .await;
        assert_eq!(start["ok"], true, "{start}");
        gate.0.notified().await;
        let (ep, revoke) = (endpoint.clone(), fx.sign_revoke(digest, 0xc6));
        let revoking = tokio::spawn(async move { send_arxq(&ep, 'a', &revoke).await });
        // The release closes (inverse latched or revoked) before the transfer resumes.
        wait_until("revoke closes the release", || release_closed(&dir_path)).await;
        gate.1.notify_one();
        assert_eq!(revoking.await.unwrap(), Some(Outcome::Revoked));
        // `revoked` is recorded only after the held Start drained.
        wait_until("revoke drains the held start", || {
            release_inverse_committed(&dir_path)
        })
        .await;
        assert_eq!(
            fx.counters.starts.load(Ordering::SeqCst),
            0,
            "no start effect"
        );
        assert_all_seven_closed_zero_audit(&mut raw, &dir_path).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}
