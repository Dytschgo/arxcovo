//! F-3f staged composition on the installed listener: pristine startup does no TEST I/O, the
//! staged peer is authenticated only after kernel peer credentials, an explicit qualify opens
//! the runtime once and leaves dispatch closed, and a control stream authenticated before a
//! turnover cannot act. (A stage exchanged after `ACK` is covered in `control.rs`.)
#![forbid(unsafe_code)]

use super::r2_edges::read_framed_control_request;
use super::*;
use crate::service::{
    linux_test_installed::{Preparation, PublicPreimage},
    owner_cli::linux_test::Request as ControlRequest,
};

/// Runs one service session with the staged-peer and lazy hooks set as given.
pub(super) async fn run_staged<F, Fut>(
    dir: &Path,
    staged: bool,
    lazy: Option<Arc<dyn InstalledTestEffects>>,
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

/// The staged one-use preparation for the witnesses' transaction, invocation and boot.
pub(super) fn tracked_preparation(w: &LiveWitnesses) -> Preparation {
    let far = |t: u64| i64::try_from(t + 86_400_000).unwrap();
    Preparation {
        nonce: [0x5c; 32],
        transaction_id: *w.transaction_id.as_bytes(),
        deployment_id: *w.deployment_id.as_bytes(),
        release_digest: [0x5d; 32],
        candidate_digest: *w.candidate_digest.as_bytes(),
        invocation_id: *w.service_invocation_id.as_bytes(),
        boot_id: *w.host_boot_id.as_bytes(),
        deadline_utc_ms: far(START_UTC_MS),
        deadline_monotonic_ms: far(START_MONO_MS),
    }
}

/// The inactive public selection a tracked activation journals: proven absence.
pub(super) fn absent_public() -> PublicPreimage {
    PublicPreimage {
        parent: [0x3a, 0x3b],
        file: None,
    }
}

impl ControlledEffects {
    /// Qualify through the staged preparation with v2 provenance (see [`tracked_preparation`]).
    pub(super) fn track(&self) {
        let mut state = self.state.lock().unwrap();
        state.tracked = true;
        state.qualification_stage = Some([0x5e; 32]);
    }
}

/// `(spent preparations, recorded receipts)` in the private release DB.
pub(super) fn preparation_rows(dir: &Path) -> (i64, i64) {
    let db = read_only_db(&dir.join("linux-test/release.sqlite3"));
    db.query_row(
        "SELECT (SELECT count(*) FROM release_preparation_v2),
                (SELECT count(*) FROM release_receipt_v2)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

#[tokio::test]
async fn tracked_qualification_without_a_stage_refuses_before_spend() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa4));
    fx.track();
    let stage = fx.state.lock().unwrap().qualification_stage.take();
    let (_selection, runtime) = super::drain_edges::open_direct(dir.path(), &fx);
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();

    let refused = runtime
        .execute_control(&peer, ControlRequest::Qualify)
        .await;
    assert_eq!(refused, Outcome::Refused);
    assert_eq!(preparation_rows(dir.path()), (0, 0));
    assert_eq!(fx.counters.qualifies.load(Ordering::SeqCst), 0);

    fx.state.lock().unwrap().qualification_stage = stage;
    let qualified = runtime
        .execute_control(&peer, ControlRequest::Qualify)
        .await;
    assert_eq!(qualified, Outcome::Qualified);
    assert_eq!(preparation_rows(dir.path()), (1, 2));
    assert_eq!(fx.counters.qualifies.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_preparation_that_differs_from_one_live_witness_is_refused_before_spend() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa4));
    fx.track();
    let (_selection, runtime) = super::drain_edges::open_direct(dir.path(), &fx);
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let edits: [Option<fn(&mut Preparation)>; 8] = [
        Some(|p| p.transaction_id[0] ^= 1),
        Some(|p| p.deployment_id[0] ^= 1),
        Some(|p| p.candidate_digest[0] ^= 1),
        Some(|p| p.invocation_id[0] ^= 1),
        Some(|p| p.boot_id[0] ^= 1),
        Some(|p| p.deadline_utc_ms = i64::try_from(START_UTC_MS).unwrap()),
        Some(|p| p.deadline_monotonic_ms = i64::try_from(START_MONO_MS).unwrap()),
        None,
    ];
    for (field, edit) in edits.into_iter().enumerate() {
        fx.state.lock().unwrap().preparation_edit = edit;
        let outcome = runtime
            .execute_control(&peer, ControlRequest::Qualify)
            .await;
        let (expected, spent) = if edit.is_some() {
            (Outcome::Refused, (0, 0))
        } else {
            (Outcome::Qualified, (1, 2))
        };
        assert_eq!(outcome, expected, "field {field}");
        assert_eq!(preparation_rows(dir.path()), spent, "field {field}");
        let qualifies = fx.counters.qualifies.load(Ordering::SeqCst);
        assert_eq!(qualifies, u64::from(edit.is_none()), "field {field}");
    }
}

/// The private V24 reservation is not the public activation's business, but while one is
/// outstanding no release may activate over it.
#[tokio::test]
async fn an_outstanding_private_reservation_refuses_activation() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa4));
    fx.track();
    let (_selection, runtime) = super::drain_edges::open_direct(dir.path(), &fx);
    let peer = || {
        runtime
            .authenticate_control_peer(UID, GID, PRINCIPAL)
            .unwrap()
    };
    let qualified = runtime
        .execute_control(&peer(), ControlRequest::Qualify)
        .await;
    assert_eq!(qualified, Outcome::Qualified);
    let store = runtime.controller.compose_store();
    store
        .transact(|db| {
            Ok(db.execute_batch(
                "INSERT INTO linux_test_writer_v1
                    VALUES(1,randomblob(32),randomblob(16),randomblob(32),7);
                 INSERT INTO linux_test_qualification_v1
                    (preparation,nonce,stage_digest,deployment,release_digest,candidate_digest,
                     invocation,boot,selection_incarnation,deadline_utc_ms,deadline_monotonic_ms,
                     operation,vm,activity,generation,disk_key,vars_key,claim_bytes,journal,scope,
                     gid,anchor,baseline_objects,baseline_bytes,phase)
                 VALUES(randomblob(16),randomblob(32),randomblob(32),randomblob(16),randomblob(32),
                     randomblob(32),randomblob(16),randomblob(16),1,1,1,randomblob(16),
                     randomblob(16),1,randomblob(16),randomblob(16),randomblob(16),1,
                     randomblob(32),randomblob(16),2500,randomblob(16),1,0,'reserved')",
            )?)
        })
        .unwrap();
    fx.counters
        .require_writer_snapshot
        .store(true, Ordering::SeqCst);
    for (nonce, expected) in [(0xa1, Outcome::Refused), (0xa2, Outcome::Active)] {
        let request = read_framed_control_request(&fx.sign_activate(nonce, 600_000).0).await;
        assert_eq!(runtime.execute_control(&peer(), request).await, expected);
        store
            .transact(|db| {
                Ok(db.execute_batch(
                    "UPDATE linux_test_qualification_v1 SET phase='cancelled',trigger='reopen'",
                )?)
            })
            .unwrap();
    }
}

/// P2: the preparation is spent durably before the producers run. A qualify that dies after
/// the reservation (injected producer failure standing in for a crash) leaves it spent, and
/// neither a retry in the same runtime nor a reopened runtime over the same journal can
/// qualify through it again.
#[tokio::test]
async fn a_qualify_that_dies_after_reservation_can_never_replay_its_preparation() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa4));
    fx.track();
    fx.state.lock().unwrap().qualify_fail = true;
    let (_selection, runtime) = super::drain_edges::open_direct(dir.path(), &fx);
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let died = runtime
        .execute_control(&peer, ControlRequest::Qualify)
        .await;
    assert_eq!(died, Outcome::Refused);
    assert_eq!(
        preparation_rows(dir.path()),
        (1, 0),
        "spent before the producers"
    );
    fx.state.lock().unwrap().qualify_fail = false;
    let retry = runtime
        .execute_control(&peer, ControlRequest::Qualify)
        .await;
    assert_eq!(retry, Outcome::Refused, "same-runtime replay");
    let by = TokioInstant::now() + Duration::from_secs(5);
    runtime.drain_within(by).await.unwrap();
    drop(runtime);
    let (_selection, reopened) = super::drain_edges::open_direct(dir.path(), &fx);
    let peer = reopened
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let replay = reopened
        .execute_control(&peer, ControlRequest::Qualify)
        .await;
    assert_eq!(replay, Outcome::Refused, "replay after reopen");
    assert_eq!(preparation_rows(dir.path()), (1, 0), "never paired");
}

/// P2: qualifies are serialized: a second qualify while one holds the permit refuses without
/// reserving anything, and exactly one pair is recorded under the one spent preparation.
#[tokio::test]
async fn concurrent_qualifies_are_serialized_and_spend_one_preparation() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa5));
    fx.track();
    let (_selection, runtime) = super::drain_edges::open_direct(dir.path(), &fx);
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let (first, second) = tokio::join!(
        runtime.execute_control(&peer, ControlRequest::Qualify),
        runtime.execute_control(&peer, ControlRequest::Qualify),
    );
    let mut outcomes = [first, second];
    outcomes.sort_by_key(|o| o.token());
    assert_eq!(outcomes, [Outcome::Qualified, Outcome::Refused]);
    assert_eq!(preparation_rows(dir.path()), (1, 2));
    assert_eq!(
        fx.counters.qualifies.load(Ordering::SeqCst),
        1,
        "the refused qualify never reached the producers"
    );
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let late = runtime
        .execute_control(&peer, ControlRequest::Qualify)
        .await;
    assert_eq!(
        late,
        Outcome::Refused,
        "the spent preparation never qualifies twice"
    );
}

/// N1: without a tracked preparation (`preparation() == None`) nothing is reserved, so the
/// qualify permit alone serializes: the concurrent qualify refuses before the producers run,
/// and a later qualify takes the released permit.
#[tokio::test]
async fn untracked_concurrent_qualifies_are_serialized_by_the_permit_alone() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xa6));
    let (_selection, runtime) = super::drain_edges::open_direct(dir.path(), &fx);
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let (first, second) = tokio::join!(
        runtime.execute_control(&peer, ControlRequest::Qualify),
        runtime.execute_control(&peer, ControlRequest::Qualify),
    );
    let mut outcomes = [first, second];
    outcomes.sort_by_key(|o| o.token());
    assert_eq!(outcomes, [Outcome::Qualified, Outcome::Refused]);
    assert_eq!(fx.counters.qualifies.load(Ordering::SeqCst), 1);
    assert_eq!(
        preparation_rows(dir.path()),
        (0, 0),
        "no preparation is reserved or receipted without a tracked one"
    );
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let later = runtime
        .execute_control(&peer, ControlRequest::Qualify)
        .await;
    assert_eq!(later, Outcome::Qualified, "the permit was released");
    assert_eq!(fx.counters.qualifies.load(Ordering::SeqCst), 2);
}
