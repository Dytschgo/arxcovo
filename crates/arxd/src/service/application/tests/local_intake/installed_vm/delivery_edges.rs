//! Delivery fences: late custody-loss callbacks (split #3), proof spent at backend transfer
//! (split #5) and pre-reply cancellation owned by the MCP handler (split #6).
#![forbid(unsafe_code)]

use super::r2_edges::read_framed_control_request;
use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::reopen_edges::Driver;
use super::*;
use crate::service::owner_cli::linux_test::Request as ControlRequest;
use crate::store::vm::installed_linux::{OutboxKind, OutboxState};
use crate::vm::{Action, Status};

mod clone_grant;

const WAIT: Duration = Duration::from_secs(5);

async fn control(d: &Driver, bytes: &[u8]) -> Outcome {
    let peer = d
        .runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let request = read_framed_control_request(bytes).await;
    d.runtime.execute_control(&peer, request).await
}

/// Activate a fresh record on the same runtime, re-qualifying first (a new incarnation) or
/// reusing the restored incarnation and its retained receipts; returns a re-bound driver.
async fn reactivate(d: Driver, nonce: u8, qualify: bool) -> Driver {
    if qualify {
        let peer = d
            .runtime
            .authenticate_control_peer(UID, GID, PRINCIPAL)
            .unwrap();
        let qualified = d
            .runtime
            .execute_control(&peer, ControlRequest::Qualify)
            .await;
        assert_eq!(qualified, Outcome::Qualified);
    }
    let (bytes, digest) = d.fx.sign_activate(nonce, 600_000);
    assert_eq!(control(&d, &bytes).await, Outcome::Active);
    let binding = d
        .runtime
        .selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    Driver {
        binding,
        digest,
        ..d
    }
}

/// Start a signed revoke of `d`'s activation on its own task.
async fn spawn_revoke(d: &Driver, nonce: u8) -> tokio::task::JoinHandle<Outcome> {
    let (rt, revoke) = (d.runtime.clone(), d.fx.sign_revoke(d.digest, nonce));
    let peer = rt.authenticate_control_peer(UID, GID, PRINCIPAL).unwrap();
    let request = read_framed_control_request(&revoke).await;
    tokio::spawn(async move { rt.execute_control(&peer, request).await })
}

fn recv(rx: &mpsc::Receiver<()>) {
    rx.recv_timeout(WAIT).expect("barrier reached");
}

async fn parked(gate: &Notify, what: &str) {
    let reached = tokio::time::timeout(WAIT, gate.notified()).await.is_ok();
    assert!(reached, "{what} not reached");
}

fn arm_transfer(fx: &ControlledEffects) -> (Arc<Notify>, Arc<Notify>) {
    let gate = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *fx.counters.transfer_gate.lock().unwrap() = Some(gate.clone());
    gate
}

async fn late_loss_scenario(new_incarnation: bool) {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xe1));
    let d = Driver::open(dir.path(), fx.clone(), Some(0x71)).await;
    let inc_a = d.binding.incarnation();

    // A's gate latches loss immediately; its notification parks right after the latch.
    let (entered, deliver) = fx.park("witness_lost");
    fx.state.lock().unwrap().witnesses.custody_intact = false;
    let (rt, binding) = (d.runtime.clone(), d.binding.clone_for_dispatch());
    let callback = std::thread::spawn(move || rt.check_live_release(&binding).is_err());
    recv(&entered);
    fx.state.lock().unwrap().witnesses.custody_intact = true;

    // The passive observer finishes A's inverse while A's callback is still parked.
    for _ in 0..100 {
        if d.runtime.release.pending_inverse().is_none() {
            break;
        }
        d.runtime.poll_release_health().await;
    }
    assert!(d.runtime.release.pending_inverse().is_none());
    assert_eq!(fx.counters.restores.load(Ordering::SeqCst), 1);

    let b = reactivate(d, 0x72, new_incarnation).await;
    let inc_b = b.binding.incarnation();
    assert_eq!(
        inc_b != inc_a,
        new_incarnation,
        "incarnation reuse matches the case"
    );

    // Deliver A's delayed callback after B is active.
    deliver.send(()).unwrap();
    assert!(callback.join().unwrap(), "A's request itself was refused");
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.runtime.reap_finished_jobs();
    assert_eq!(
        fx.counters.restores.load(Ordering::SeqCst),
        1,
        "no second inverse"
    );
    assert!(b.runtime.release.pending_inverse().is_none());
    let proof = b.runtime.check_live_release_for(&b.binding, Some(b.digest));
    assert_eq!(
        proof.unwrap().activation_digest,
        b.digest,
        "B stays published"
    );

    // B's live gate admits an actual F-1 submission that reaches witnessed readiness.
    let vm = b.create(1).await;
    let op = b.submit(Action::Start, vm, 2).unwrap();
    assert_eq!(b.terminal(op).await.state, Status::Succeeded);
    assert!(b.runtime.live_ready(vm));
    assert_eq!(
        fx.counters.restores.load(Ordering::SeqCst),
        1,
        "B preimage intact"
    );
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_witness_loss_leaves_successor_dispatchable() {
    late_loss_scenario(false).await;
    late_loss_scenario(true).await;
}

/// The create operation reads `Succeeded` as soon as publication commits, before its worker
/// enrolls the clone in the F-1 journal and settles its `Enroll` row. A caller that starts the
/// VM inside either sub-window must complete the exact published enrollment and settle that row
/// first: one dispatch, one readiness, no false `Interrupted` from the boot-epoch guard's
/// unresolved-handoff check, no custody fence, and the resumed create worker settles nothing
/// twice. `journal_enrolled` says whether the worker parks after its own `sessions.enroll`.
async fn start_inside_create_enroll_window(point: &'static str, journal_enrolled: bool) {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xe5));
    let d = Driver::open(dir.path(), fx.clone(), Some(0x87)).await;
    let enroll_rows = || {
        let rows = d
            .runtime
            .controller
            .installed_pending_outbox(&d.runtime.scope);
        let rows = rows.unwrap().into_iter();
        rows.filter(|row| row.kind == OutboxKind::Enroll)
            .map(|row| (row.operation_id, row.state))
            .collect::<Vec<_>>()
    };

    let (entered, resume) = fx.park(point);
    let reply = Driver::reply();
    let created = d
        .runtime
        .admit_create(&d.binding, d.digest, (TEMPLATE_ID, d.key(1), 120), &reply)
        .unwrap()
        .unwrap();
    assert!(reply.finalize());
    recv(&entered);
    let done = d.terminal(created.0).await;
    assert_eq!(done.state, Status::Succeeded, "{done:?}");
    let vm = done.vm.unwrap();
    assert_eq!(enroll_rows(), [(created.0, OutboxState::Dispatched)]);
    let owned = d
        .runtime
        .controller
        .installed_owned_vm(&d.runtime.scope, vm)
        .unwrap()
        .unwrap();
    let observed = d.runtime.sessions.observe_optional(owned).unwrap();
    assert_eq!(
        observed.is_some(),
        journal_enrolled,
        "{point}: {observed:?}"
    );

    // An immediate Start completes the enrollment, settles the `Enroll` row and dispatches once.
    let start = d.submit(Action::Start, vm, 2).unwrap();
    let started = d.terminal(start).await;
    assert_eq!(started.state, Status::Succeeded, "{started:?}");
    assert!(d.runtime.live_ready(vm));
    assert_eq!(fx.counters.starts.load(Ordering::SeqCst), 1);
    assert!(
        enroll_rows().is_empty(),
        "the dispatch settled the Enroll row"
    );

    // The resumed worker re-enrolls idempotently and leaves the settled row alone.
    let settled_jobs = || async {
        for _ in 0..20 {
            d.runtime.reap_finished_jobs();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        d.runtime.tracked_job_count()
    };
    let with_parked_worker = settled_jobs().await;
    resume.send(()).unwrap();
    for _ in 0..500 {
        d.runtime.reap_finished_jobs();
        if d.runtime.tracked_job_count() < with_parked_worker {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        settled_jobs().await < with_parked_worker,
        "the create worker finished"
    );
    assert!(enroll_rows().is_empty());
    assert!(d.runtime.release.pending_inverse().is_none());
    assert!(
        d.runtime
            .check_live_release_for(&d.binding, Some(d.digest))
            .is_ok(),
        "no custody latch"
    );

    // Public submission stays open: a Stop of the same boot still dispatches and settles.
    let stop = d.submit(Action::Stop, vm, 3).unwrap();
    assert_eq!(d.terminal(stop).await.state, Status::Succeeded);
    assert_eq!(fx.counters.starts.load(Ordering::SeqCst), 1);
    d.close().await;
}

/// Sub-window 1: the worker parks between the VM DB publication and `sessions.enroll`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_inside_create_enroll_window_enrolls_once_and_dispatches() {
    start_inside_create_enroll_window("after_create_publish", false).await;
}

/// Sub-window 2: the worker parks after `sessions.enroll` but before settling its `Enroll` row,
/// which the boot-epoch guard would otherwise read as another unresolved handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_after_create_enroll_before_settle_settles_row_and_dispatches() {
    start_inside_create_enroll_window("after_create_enroll_before_settle", true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn historical_signed_revoke_never_inverts_a_successor() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xe2));
    let a = Driver::open(dir.path(), fx.clone(), Some(0x73)).await;
    let digest_a = a.digest;
    let revoke_a = fx.sign_revoke(digest_a, 0x74);
    assert_eq!(control(&a, &revoke_a).await, Outcome::Revoked);
    let b = reactivate(a, 0x75, true).await;
    let restores = fx.counters.restores.load(Ordering::SeqCst);
    // A's settled history answers idempotently and never reaches B's activation.
    assert_eq!(
        control(&b, &fx.sign_revoke(digest_a, 0x76)).await,
        Outcome::Revoked
    );
    assert_eq!(fx.counters.restores.load(Ordering::SeqCst), restores);
    assert!(
        b.runtime
            .check_live_release_for(&b.binding, Some(b.digest))
            .is_ok()
    );
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_and_public_stop_recheck_at_backend_transfer() {
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xe3));
    let d = Driver::open(dir.path(), fx.clone(), Some(0x81)).await;
    let c = fx.counters.clone();
    let count = |n: &AtomicU64| n.load(Ordering::SeqCst);
    let vm = d.create(1).await;

    // Positive controls: one public transfer per authorized Start and Stop.
    for (action, nonce, starts, stops) in [(Action::Start, 2, 1, 0), (Action::Stop, 3, 1, 1)] {
        let op = d.submit(action, vm, nonce).unwrap();
        assert_eq!(d.terminal(op).await.state, Status::Succeeded);
        assert_eq!((count(&c.starts), count(&c.stops)), (starts, stops));
    }

    // A revoke racing a held nonblocking Start transfer linearizes after the transfer.
    let (entered, finish) = fx.park("start_transfer");
    let start = d.submit(Action::Start, vm, 4).unwrap();
    tokio::task::spawn_blocking(move || recv(&entered))
        .await
        .unwrap();
    let revoking = spawn_revoke(&d, 0x82).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!revoking.is_finished(), "revoke waits for the held guard");
    finish.send(()).unwrap();
    assert_eq!(revoking.await.unwrap(), Outcome::Revoked);
    assert_eq!(
        count(&c.starts),
        2,
        "the held transfer completed exactly once"
    );
    let raced = d.terminal(start).await.state;
    assert_ne!(raced, Status::Succeeded, "no false readiness after revoke");

    // Public Stop parks inside the backend before its transfer; a revoke lands; resume.
    let d = reactivate(d, 0x83, true).await;
    let op = d.submit(Action::Start, vm, 5).unwrap();
    assert_eq!(d.terminal(op).await.state, Status::Succeeded);
    assert!(d.runtime.live_ready(vm));
    let (entered, resume) = arm_transfer(&fx);
    let (stops, cleanups) = (count(&c.stops), count(&c.private_cleanups));
    let stop = d.submit(Action::Stop, vm, 6).unwrap();
    parked(&entered, "parked before transfer").await;
    let revoking = spawn_revoke(&d, 0x84).await;
    tokio::time::timeout(WAIT, async {
        while d.runtime.check_live_release(&d.binding).is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    resume.notify_one();
    assert_eq!(revoking.await.unwrap(), Outcome::Revoked);
    assert_ne!(d.terminal(stop).await.state, Status::Succeeded);
    assert_eq!(
        count(&c.stops),
        stops,
        "zero public Stop transfers after revoke"
    );
    assert!(
        count(&c.private_cleanups) > cleanups,
        "private reap has own evidence"
    );
    assert!(!d.runtime.live_ready(vm));

    d.close().await;

    // Start parks before its transfer; the activation expires; resume refuses the transfer.
    // One clone holds the singleton F-2a allocation, so this runs on its own installed root.
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xe4));
    let c = fx.counters.clone();
    let d = Driver::open(dir.path(), fx.clone(), Some(0x85)).await;
    let spare = d.create(8).await;
    let (entered, resume) = arm_transfer(&fx);
    let starts = count(&c.starts);
    let start = d.submit(Action::Start, spare, 7).unwrap();
    parked(&entered, "parked before transfer").await;
    fx.advance(700_000);
    resume.notify_one();
    assert_ne!(d.terminal(start).await.state, Status::Succeeded);
    assert_eq!(
        count(&c.starts),
        starts,
        "zero public Start transfers after expiry"
    );
    assert!(!d.runtime.live_ready(spare));
    d.close().await;
}

/// Lock order: VM store, then release gate. A replay that holds the store waits for a transfer
/// that holds the gate, so nothing inside the transfer may wait for the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_waits_for_a_start_transfer_without_deadlock() {
    // A broken order can never unwind: the runtime's teardown would join the stuck threads.
    let step = |rx: &mpsc::Receiver<()>, what: &str| {
        if rx.recv_timeout(WAIT).is_err() {
            eprintln!("stuck step: {what}");
            std::process::abort();
        }
    };
    let dir = private_temp();
    let fx = Arc::new(ControlledEffects::new(0xe6));
    let d = Arc::new(Driver::open(dir.path(), fx.clone(), Some(0x87)).await);
    let vm = d.create(1).await;
    let (entered, finish) = fx.park("start_transfer");
    let start = d.submit(Action::Start, vm, 2).unwrap();
    step(&entered, "transfer holds the release gate");

    let (replayed_tx, replayed) = mpsc::channel();
    let (read_tx, read) = mpsc::channel();
    let replayer = d.clone();
    std::thread::spawn(move || {
        assert_eq!(replayer.submit(Action::Start, vm, 2), Ok(start));
        let _ = replayed_tx.send(());
    });
    std::thread::sleep(Duration::from_millis(200));
    let reader = d.clone();
    std::thread::spawn(move || {
        reader.status(start);
        let _ = read_tx.send(());
    });
    let blocked = read.recv_timeout(Duration::from_millis(300)).is_err();
    assert!(blocked, "the replay holds the store while the gate is held");

    finish.send(()).unwrap();
    step(&replayed, "replay after the transfer");
    step(&read, "store read after the replay");
    assert_eq!(d.terminal(start).await.state, Status::Succeeded);
    assert_eq!(fx.counters.starts.load(Ordering::SeqCst), 1);
}

/// Write one frame and read responses until `id` answers, skipping any other ids.
async fn answer<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>, frame: Value) -> Value {
    raw.get_mut()
        .write_all(format!("{frame}\n").as_bytes())
        .await
        .unwrap();
    loop {
        let mut line = String::new();
        assert!(
            raw.read_line(&mut line).await.unwrap() > 0,
            "session closed"
        );
        let reply: Value = serde_json::from_str(&line).unwrap();
        if reply["id"] == frame["id"] {
            return reply;
        }
    }
}

fn start_frame(id: u64, vm: &str, key: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
        "name":"vm_start","arguments":{"vm_id":vm,"request_id":key}}})
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>, frame: Value) {
    raw.get_mut()
        .write_all(format!("{frame}\n").as_bytes())
        .await
        .unwrap();
}

fn cancel_frame(id: u64) -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id}})
}

/// A restart re-attests changed writable bytes; a refused Start leaves the clone disk as is.
fn change_media(fx: &ControlledEffects, vm: &str) {
    let vm: Id = hex::decode(vm).unwrap().try_into().unwrap();
    let ver = fx
        .counters
        .writable_media_version
        .fetch_add(1, Ordering::SeqCst)
        + 1;
    let mut payload = [0xaa_u8; 64];
    payload[..8].copy_from_slice(&ver.to_le_bytes());
    std::fs::write(&fx.counters.clone_files.lock().unwrap()[&vm].0, payload).unwrap();
}

/// Replay `key` on a fresh request and return the original operation's terminal row.
async fn replay<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    id: u64,
    vm: &str,
    key: &str,
) -> (String, Value) {
    let replayed = answer(raw, start_frame(id, vm, key)).await;
    let row = &replayed["result"]["structuredContent"];
    let op = row["operation_id"]
        .as_str()
        .expect("replayed receipt")
        .to_owned();
    let done = wait_terminal(raw, &op).await;
    (op, done)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_after_dispatch_before_reply_construction() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xe4));
    let state = dir.path().to_path_buf();
    let code = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0x91).await;
        let mut raw = connect(&endpoint).await;
        let template = hex::encode(TEMPLATE_ID);
        let create = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": template, "request_id": fx.request_key(1), "ttl_s": 120}),
        )
        .await;
        let created = wait_terminal(&mut raw, create["operation_id"].as_str().unwrap()).await;
        let vm = created["vm_id"].as_str().unwrap().to_owned();
        let starts = || fx.counters.starts.load(Ordering::SeqCst);

        // Cancelled after durable dispatch returns, before the handler builds its response.
        for (case, point, nonce) in [
            ("after dispatch", "handler_after_dispatch", 20),
            ("during construction", "handler_reply_built", 30),
        ] {
            let key = fx.request_key(nonce);
            let (entered, release) = fx.park(point);
            let (worker_in, worker_go) = arm_transfer(&fx);
            send(&mut raw, start_frame(70, &vm, &key)).await;
            tokio::task::spawn_blocking(move || recv(&entered))
                .await
                .unwrap();
            parked(&worker_in, "worker before transfer").await;
            send(&mut raw, cancel_frame(70)).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            worker_go.notify_one();
            tokio::time::sleep(Duration::from_millis(50)).await;
            release.send(()).unwrap();
            let (op, done) = replay(&mut raw, 71, &vm, &key).await;
            assert_ne!(done["state"], "succeeded", "{case}: no GuestReady");
            assert_eq!(starts(), 0, "{case}: zero public transfers");
            let (again, _) = replay(&mut raw, 72, &vm, &key).await;
            assert_eq!(again, op, "{case}: stable original operation ID");
            change_media(&fx, &vm);
        }

        // Handler dropped (connection closed) while dispatch is parked after the F-1 commit.
        let key = fx.request_key(40);
        let (entered, release) = fx.park("after_live_commit");
        let (worker_in, worker_go) = arm_transfer(&fx);
        let mut doomed = connect(&endpoint).await;
        send(&mut doomed, start_frame(80, &vm, &key)).await;
        tokio::task::spawn_blocking(move || recv(&entered))
            .await
            .unwrap();
        drop(doomed);
        tokio::time::sleep(Duration::from_millis(200)).await;
        release.send(()).unwrap();
        parked(&worker_in, "worker before transfer").await;
        worker_go.notify_one();
        let (_, done) = replay(&mut raw, 81, &vm, &key).await;
        assert_ne!(
            done["state"], "succeeded",
            "handler drop latched cancellation"
        );
        assert_eq!(starts(), 0);
        change_media(&fx, &vm);

        // Cancelled before admission: no operation, no live journal row, no effect.
        let before = vm_and_live_counts(&state);
        let key = fx.request_key(50);
        let (entered, release) = fx.park("dispatch_entry");
        send(&mut raw, start_frame(90, &vm, &key)).await;
        tokio::task::spawn_blocking(move || recv(&entered))
            .await
            .unwrap();
        send(&mut raw, cancel_frame(90)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        release.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(vm_and_live_counts(&state).2, before.2, "no F-1 submission");

        // Post-reply: the committed, still-authorized worker may finish; replay is stable.
        let key = fx.request_key(60);
        let (worker_in, worker_go) = arm_transfer(&fx);
        let reply = answer(&mut raw, start_frame(100, &vm, &key)).await;
        let op = reply["result"]["structuredContent"]["operation_id"].clone();
        parked(&worker_in, "worker before transfer").await;
        worker_go.notify_one();
        let (replayed, done) = replay(&mut raw, 101, &vm, &key).await;
        assert_eq!((json!(replayed), &done["state"]), (op, &json!("succeeded")));
        assert_eq!(starts(), 1, "exactly one effect after the reply");
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}
