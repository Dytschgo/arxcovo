//! F-3f release authority at the listener: only the enrolled control role with a record signed
//! for this invocation revokes; authoritative loss closes surviving and fresh connections and
//! settles the inverse; a revocation that lands while a public Start waits at its transfer
//! fence refuses the action, so no effect runs. One staged journey takes the same clone through
//! two boots between a tracked activation and its signed revoke.
#![forbid(unsafe_code)]

use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::staging::{preparation_rows, run_staged};
use super::*;
use crate::service::owner_cli::linux_test::ReadbackRequest;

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

/// One raw `ARXQ` exchange on role `token`; the decoded reply, or `None` when closed before
/// `ACK` or without a reply.
async fn arxq_reply(endpoint: &Endpoint, token: char, payload: &[u8]) -> Option<Value> {
    let mut stream = local::fixture_connect(endpoint.clone()).await;
    let preamble = format!("ARXQ {}\n", token.to_string().repeat(64));
    stream.write_all(preamble.as_bytes()).await.ok()?;
    let mut ack = [0u8; 3];
    stream.read_exact(&mut ack).await.ok()?;
    if &ack != ACK {
        return None;
    }
    stream
        .write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
        .await
        .ok()?;
    stream.write_all(payload).await.ok()?;
    #[cfg(unix)]
    stream.shutdown().await.ok()?;
    #[cfg(windows)]
    stream.flush().await.ok()?;
    let mut rlen = [0u8; 4];
    stream.read_exact(&mut rlen).await.ok()?;
    let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(rlen)).unwrap()];
    stream.read_exact(&mut body).await.ok()?;
    serde_json::from_slice(&body).ok()
}

impl ControlledEffects {
    /// A recovery-owner readback request signed with the pinned recovery key.
    fn sign_readback(&self, challenge: u8) -> Vec<u8> {
        let (utc, mono) = {
            let st = self.state.lock().unwrap();
            (st.utc_ms + 30_000, st.mono_ms + 30_000)
        };
        let payload = format!(
            r#"{{"purpose":"readback","version":1,"challenge":"{}","expires_utc_ms":{utc},"expires_monotonic_ms":{mono}}}"#,
            hex::encode([challenge; 32])
        );
        let sig = self
            .signer
            .sign(&ReadbackRequest::signing_bytes(payload.as_bytes()).unwrap());
        format!(
            r#"{{"verb":"readback","payload":{payload},"signature":"{}"}}"#,
            hex::encode(sig.as_ref())
        )
        .into_bytes()
    }
}

fn intent_phase(dir: &Path) -> String {
    read_only_db(&dir.join("linux-test/release.sqlite3"))
        .query_row(
            "SELECT i.phase || ':' || p.kind FROM release_activation_intent_v2 i
             JOIN release_public_preimage_v3 p USING(activation_digest)",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

async fn vm_step<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    fx: &ControlledEffects,
    (tool, key, vm_id): (&str, u64, &str),
) -> Value {
    let resp = vm_tool(
        raw,
        tool,
        json!({"vm_id": vm_id, "request_id": fx.request_key(key)}),
    )
    .await;
    assert_eq!(resp["ok"], true, "{tool}: {resp}");
    let done = wait_terminal(raw, resp["operation_id"].as_str().unwrap()).await;
    assert_eq!(done["state"], "succeeded", "{tool}: {done}");
    vm_tool(raw, "vm_get", json!({"vm_id": vm_id})).await
}

/// P9: one genuine two-boot journey of the same clone through the composed listener. Staging,
/// then qualify with v2 provenance (the preparation spent first), activation with the journaled
/// public preimage and a durable `published` phase, recovery readback, create, Boot 1
/// start/ready/stop, Boot 2 restart with a fresh boot id and changed media, stop, charged TTL
/// cleanup, signed revoke (`restored`), and the closed 4-tool / seven `-32602` surface. The
/// fixture stands in for KVM, systemd, storage producers, the clock and the signer: **unverified
/// on real hardware**.
#[tokio::test]
async fn staged_two_boot_journey_of_one_clone_through_signed_revoke() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xb5));
    fx.stage_candidate();
    fx.track();
    let dir_path = dir.path().to_path_buf();
    let lazy = fx.clone();
    let code = run_staged(
        dir.path(),
        true,
        Some(lazy),
        |endpoint, request| async move {
            let mut before = connect(&endpoint).await;
            assert_all_seven_closed_zero_audit(&mut before, &dir_path).await;
            assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
            assert_eq!(
                preparation_rows(&dir_path),
                (1, 2),
                "one spent preparation, one pair"
            );
            let (act, digest) = fx.sign_activate(0xc7, 600_000);
            assert_eq!(send_arxq(&endpoint, 'a', &act).await, Some(Outcome::Active));
            assert_eq!(intent_phase(&dir_path), "published:absent");

            // Recovery readback: the ordinary role is closed before ACK; the recovery owner's
            // signed challenge reads back the receipt ids, phase and activation digest.
            assert_eq!(
                arxq_reply(&endpoint, 'b', &fx.sign_readback(0xd1)).await,
                None
            );
            let read = arxq_reply(&endpoint, 'a', &fx.sign_readback(0xd2))
                .await
                .unwrap();
            let (lh02, lh03) = {
                let st = fx.state.lock().unwrap();
                (st.lh02_id, st.lh03_id)
            };
            assert_eq!(read["outcome"], "read");
            let data = &read["readback"];
            assert_eq!(data["challenge"], hex::encode([0xd2; 32]));
            assert_eq!(data["phase"], "published");
            assert_eq!(data["lh02_receipt_id"], hex::encode(lh02.as_bytes()));
            assert_eq!(data["lh03_receipt_id"], hex::encode(lh03.as_bytes()));
            assert_eq!(data["activation_digest"], hex::encode(digest));

            let mut raw = connect(&endpoint).await;
            assert_eq!(tool_names(&mut raw).await, EXPECTED_ELEVEN);
            let template = hex::encode(TEMPLATE_ID);
            let create = vm_tool(
                &mut raw,
                "vm_create",
                json!({"template_id": template, "request_id": fx.request_key(1), "ttl_s": 120}),
            )
            .await;
            let created = wait_terminal(&mut raw, create["operation_id"].as_str().unwrap()).await;
            assert_eq!(created["state"], "succeeded", "{created}");
            let vm_id = created["vm_id"].as_str().unwrap().to_owned();
            for (tool, key, state, ready) in [
                ("vm_start", 2, "running", true),
                ("vm_stop", 3, "stopped", false),
                ("vm_start", 4, "running", true),
                ("vm_stop", 5, "stopped", false),
            ] {
                let got = vm_step(&mut raw, &fx, (tool, key, &vm_id)).await;
                assert_eq!(
                    (&got["state"], &got["ready"]),
                    (&json!(state), &json!(ready))
                );
            }
            {
                let boots = fx.counters.boot_history.lock().unwrap();
                assert_eq!(boots.len(), 2, "two boots");
                assert_eq!(boots[0].vm, boots[1].vm, "of the same clone");
                assert_ne!(boots[0].boot_id, boots[1].boot_id, "each boot is fresh");
                assert_eq!(*fx.counters.media_versions_on_boot.lock().unwrap(), [1, 2]);
            }

            // Charged cleanup: the TTL reaper disposes the stopped clone and releases its claim.
            fx.advance(120_000);
            wait_until("ttl cleanup", || vm_tombstone_committed(&dir_path, &vm_id)).await;
            assert_eq!(fx.counters.disposes.load(Ordering::SeqCst), 1);

            // The MCP connection that drove the VM may be closed by the inverse; the closed
            // surface is checked on fresh connections.
            drop(raw);
            let revoke = fx.sign_revoke(digest, 0xc8);
            assert_eq!(
                send_arxq(&endpoint, 'a', &revoke).await,
                Some(Outcome::Revoked)
            );
            wait_until("inverse settles", || release_inverse_committed(&dir_path)).await;
            assert_eq!(intent_phase(&dir_path), "restored:absent");
            for _ in 0..2 {
                let mut fresh = connect(&endpoint).await;
                assert_all_seven_closed_zero_audit(&mut fresh, &dir_path).await;
            }
            request.cancel();
        },
    )
    .await;
    assert_eq!(code, ExitCode::Clean);
    let claims: i64 = rusqlite::Connection::open(dir.path().join("linux-test/vm/activity.sqlite3"))
        .unwrap()
        .query_row("SELECT count(*) FROM vm_disk_claims", [], |r| r.get(0))
        .unwrap();
    assert_eq!(claims, 0, "the clone's disk claim was released");
}
