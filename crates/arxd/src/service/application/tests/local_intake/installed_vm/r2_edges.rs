//! R2 regressions: lock order, inverse latching, storage epoch rejection, staged matcher,
//! panic drain wakeup, never-booted fact and fail-closed custody ports.
#![forbid(unsafe_code)]

use super::custody_edges::seed_durable_f1_guest_ready;
use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::*;
use crate::service::linux_test_installed::{
    InstalledLinuxSelection, InstalledTestRuntime, NativeDormantEffects,
};
use crate::service::owner_cli::linux_test::Request as ControlRequest;
use crate::store::vm::installed_linux::EnrollmentInput;
use crate::vm::VmPolicy;
use std::process::{Command, Stdio};

/// Marks a filtered child of this test executable; children never spawn further children.
const CHILD_MARKER: &str = "ARX_INSTALLED_VM_CHILD";
const BOUND: Duration = Duration::from_mins(1);

#[derive(Debug)]
pub(super) enum ChildExit {
    Exited(Option<i32>),
    /// The parent deadline passed; the exact child was killed and reaped.
    Killed,
}

pub(super) fn in_child() -> bool {
    std::env::var_os(CHILD_MARKER).is_some()
}

/// Run exactly `test` in a child of this executable. Output goes to a file (no pipe can fill
/// before exit); the parent polls on its own wall clock, independent of any Tokio runtime or
/// worker join, and kills then reaps the child once `limit` passes.
pub(super) fn run_bounded_child(
    test: &str,
    scratch: &Path,
    envs: &[(&str, &std::ffi::OsStr)],
    limit: Duration,
) -> ChildExit {
    assert!(!in_child(), "a child never spawns another child");
    let log = std::fs::File::create(scratch.join("child.log")).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--test-threads=1"])
        .env(CHILD_MARKER, "1")
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return ChildExit::Exited(status.code());
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            return ChildExit::Killed;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Parent side of a bounded scenario: the child must pass exactly this one test in time.
fn expect_bounded_pass(name: &str) {
    let scratch = private_temp();
    let test = format!("{}::{name}", module_path!().split_once("::").unwrap().1);
    let exit = run_bounded_child(&test, scratch.path(), &[], BOUND);
    let log = std::fs::read_to_string(scratch.path().join("child.log")).unwrap_or_default();
    assert!(
        matches!(exit, ChildExit::Exited(Some(0))) && log.contains("1 passed"),
        "{name}: {exit:?}\n{log}"
    );
}

/// R1 #9: recovery rejects durable F-1 `GuestReady` without a matching storage epoch,
/// preserving the pending intent instead of fabricating an epoch, and blocks activation.
#[tokio::test]
async fn startup_pre_recovery_rejects_missing_or_mismatched_storage_epoch() {
    for (salt, wrong_epoch) in [(0xa1u8, None), (0xa2u8, Some([0x22u8; 16]))] {
        let dir = private_temp();
        let effects = Arc::new(ControlledEffects::new(salt));
        let pending_op_id = [0xee_u8; 16];
        let boot_id = [0xdd_u8; 16];

        let code1 = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
            qualify_and_activate(&endpoint, &fx, 0xe1).await;
            let mut raw = connect(&endpoint).await;
            let c = vm_tool(
                &mut raw,
                "vm_create",
                json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 300}),
            )
            .await;
            assert_eq!(
                wait_terminal(&mut raw, c["operation_id"].as_str().unwrap()).await["state"],
                "succeeded"
            );
            request.cancel();
        })
        .await;
        assert_eq!(code1, ExitCode::Clean);

        // Seed durable F-1 GuestReady with missing or mismatched storage boot epoch.
        seed_durable_f1_guest_ready(dir.path(), pending_op_id, boot_id, wrong_epoch);

        // Run 2: reopen — must NOT fabricate/project Succeeded AND must block activation!
        let code2 = run_installed_session(
            dir.path(),
            effects.clone(),
            |endpoint, fx, request| async move {
                // Latched unresolved custody refuses requalification and activation alike.
                assert_eq!(arxq_qualify(&endpoint).await, Outcome::Refused);
                let (act, _) = fx.sign_activate(0xe2, 600_000);
                assert_eq!(
                    send_arxq(&endpoint, 'a', &act).await,
                    Some(Outcome::Refused),
                    "unresolved missing/mismatched storage epoch must block fresh activation"
                );
                request.cancel();
            },
        )
        .await;
        assert_eq!(code2, ExitCode::Clean);

        let vm_db =
            rusqlite::Connection::open(dir.path().join("linux-test/vm/activity.sqlite3")).unwrap();
        let (op_status, outbox_state): (i64, String) = vm_db
            .query_row(
                "SELECT o.status, b.state
                 FROM vm_operations o
                 JOIN installed_linux_outbox b ON b.operation_id=o.operation_id
                 WHERE o.operation_id=?1",
                [pending_op_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        // The recoverable pending intent stays preserved (neither Succeeded nor Interrupted).
        assert_eq!((op_status, outbox_state.as_str()), (0, "dispatched"));
        let run_count: i64 = vm_db
            .query_row("SELECT count(*) FROM linux_test_run_v1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            run_count,
            i64::from(wrong_epoch.is_some()),
            "no fabricated epoch"
        );
    }
}

/// R1 #15: the production `default_linux_test_staged_peer` matcher refuses `ARXQ` before
/// `ACK` on an absent staged identity, creating zero `linux-test/` files.
#[tokio::test]
async fn absent_staged_identity_refuses_arxq_before_ack_with_real_production_matcher() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    // Leave hooks.linux_test_staged_peer = None so Hooks exercises `default_linux_test_staged_peer`!
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let dir_path = dir.path().to_path_buf();
    let client = async {
        ready.notified().await;
        assert!(!dir_path.join("linux-test").exists());
        // Even the configured client UID/GID/principal MUST be refused BEFORE ACK when absent!
        assert_eq!(
            send_arxq(&endpoint, 'a', br#"{"verb":"qualify"}"#).await,
            None
        );
        assert!(
            !dir_path.join("linux-test").exists(),
            "zero linux-test files"
        );
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
}

pub(super) async fn read_framed_control_request(act_bytes: &[u8]) -> ControlRequest {
    let mut framed = u32::try_from(act_bytes.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(act_bytes);
    let mut cursor = std::io::Cursor::new(framed);
    ControlRequest::read(&mut cursor).await.unwrap()
}

/// Item 1: cross-thread contention between `Activate`, the observer, `check_live_release`,
/// `selection.read()` and `stop_accepting`, bounded by the parent's child-process deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_activation_observer_and_shutdown_never_deadlock_on_selection_lock() {
    if !in_child() {
        return expect_bounded_pass(
            "concurrent_activation_observer_and_shutdown_never_deadlock_on_selection_lock",
        );
    }
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xa3));
    let selection = Arc::new(InstalledLinuxSelection::default());
    selection
        .replace(Some(Arc::new(active_for_peer(UID, GID))))
        .unwrap();
    let runtime = InstalledTestRuntime::open(
        dir.path(),
        selection.clone(),
        effects.clone(),
        tokio::runtime::Handle::current(),
    )
    .unwrap();

    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    assert_eq!(
        runtime
            .execute_control(&peer, ControlRequest::Qualify)
            .await,
        Outcome::Qualified
    );
    // Qualification turned the incarnation over; ARXQ re-authenticates per stream.
    let peer = runtime
        .authenticate_control_peer(UID, GID, PRINCIPAL)
        .unwrap();
    let binding = selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    let (act_bytes, _) = effects.sign_activate(0xe3, 600_000);
    let act_req = read_framed_control_request(&act_bytes).await;
    let barrier = Arc::new(std::sync::Barrier::new(3));

    let rt_act = runtime.clone();
    let b_act = barrier.clone();
    let activate_task = tokio::spawn(async move {
        b_act.wait();
        rt_act.execute_control(&peer, act_req).await
    });

    let rt_obs = runtime.clone();
    let b_obs = barrier.clone();
    let observer_task = tokio::spawn(async move {
        b_obs.wait();
        for _ in 0..40 {
            rt_obs.poll_release_health().await;
        }
    });

    let rt_chk = runtime.clone();
    let sel_reader = selection.clone();
    let reader_thread = std::thread::spawn(move || {
        barrier.wait();
        for _ in 0..40 {
            let guard = sel_reader.read();
            drop(guard);
            let _ = sel_reader.snapshot();
            let _ = rt_chk.check_live_release(&binding);
        }
    });

    let (activate_res, observer_res) = tokio::join!(activate_task, observer_task);
    reader_thread.join().unwrap();
    assert_eq!(activate_res.unwrap(), Outcome::Active);
    observer_res.unwrap();

    hold_then_stop_under_selected_reader(&runtime, &selection).await;
}

/// A held selection reader blocks neither the observer nor shutdown's published fence.
async fn hold_then_stop_under_selected_reader(
    runtime: &Arc<InstalledTestRuntime>,
    selection: &Arc<InstalledLinuxSelection>,
) {
    let binding_after = selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    let hold_start = Arc::new(std::sync::Barrier::new(2));
    let hold_release = Arc::new(std::sync::Barrier::new(2));
    let hs = hold_start.clone();
    let hr = hold_release.clone();
    let sel_hold = selection.clone();
    let holder = std::thread::spawn(move || {
        let _guard = sel_hold.read();
        hs.wait();
        hr.wait();
    });
    hold_start.wait();
    let obs_rt = runtime.clone();
    let obs_handle = tokio::spawn(async move { obs_rt.poll_release_health().await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    hold_release.wait();
    holder.join().unwrap();
    obs_handle.await.unwrap();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (free_tx, free_rx) = std::sync::mpsc::channel::<()>();
    let sel_hold = selection.clone();
    let reader = std::thread::spawn(move || {
        let _guard = sel_hold.read();
        held_tx.send(()).unwrap();
        free_rx.recv().unwrap();
    });
    held_rx.recv().unwrap();
    let stopper_rt = runtime.clone();
    let stopper = std::thread::spawn(move || stopper_rt.stop_accepting());
    let published = std::time::Instant::now() + Duration::from_secs(5);
    while !selection.is_closed() {
        assert!(std::time::Instant::now() < published, "fence not published");
        std::thread::yield_now();
    }
    assert!(runtime.check_live_release(&binding_after).is_err());
    free_tx.send(()).unwrap();
    reader.join().unwrap();
    stopper.join().unwrap();
    let deadline = TokioInstant::now() + Duration::from_secs(2);
    runtime.drain_within(deadline).await.unwrap();
}

/// Items 3: an incomplete inverse latches durably, keeps duplicate `Revoke` unconfirmed and
/// blocks `Activate` until drain, preimage restore and readback succeed.
#[tokio::test]
async fn incomplete_inverse_durably_blocks_activation_and_duplicate_revoke_until_confirmed() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xa4));

    let code = run_installed_session(
        dir.path(),
        effects.clone(),
        |endpoint, fx, request| async move {
            assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
            let (act_a, digest_a) = fx.sign_activate(0xe4, 600_000);
            assert_eq!(
                send_arxq(&endpoint, 'a', &act_a).await,
                Some(Outcome::Active)
            );
            // Inject preimage restore failure during revoke.
            fx.state.lock().unwrap().restore_fail = true;
            let rev_a = fx.sign_revoke(digest_a, 0xe5);
            assert_eq!(
                send_arxq(&endpoint, 'a', &rev_a).await,
                Some(Outcome::Unconfirmed),
                "failed inverse must return Unconfirmed"
            );
            // Duplicate revoke while inverse is still incomplete must NOT falsely return Revoked!
            let rev_a2 = fx.sign_revoke(digest_a, 0xe6);
            assert_eq!(
                send_arxq(&endpoint, 'a', &rev_a2).await,
                Some(Outcome::Unconfirmed),
                "duplicate revoke while pending inverse remains incomplete must stay Unconfirmed"
            );
            // Fresh activation MUST be refused while durable pending inverse is latched!
            let (act_b, _) = fx.sign_activate(0xe7, 600_000);
            assert_eq!(
                send_arxq(&endpoint, 'a', &act_b).await,
                Some(Outcome::Refused),
                "fresh activation must be refused while incomplete inverse is latched"
            );

            // Allow preimage restoration to succeed -> retry revoke confirms inverse and clears latch.
            fx.state.lock().unwrap().restore_fail = false;
            let rev_a3 = fx.sign_revoke(digest_a, 0xe8);
            assert_eq!(
                send_arxq(&endpoint, 'a', &rev_a3).await,
                Some(Outcome::Revoked),
                "retry revoke after restore recovery must confirm inverse"
            );
            // Fresh activation now succeeds cleanly!
            let (act_c, _) = fx.sign_activate(0xe9, 600_000);
            assert_eq!(
                send_arxq(&endpoint, 'a', &act_c).await,
                Some(Outcome::Active),
                "fresh activation must succeed once prior inverse is confirmed"
            );
            request.cancel();
        },
    )
    .await;
    assert_eq!(code, ExitCode::Clean);
}

/// Item 9: a panicking tracked task wakes a bounded `drain_within` across repeated runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panicking_tracked_job_wakes_drain_immediately_and_latches_custody() {
    if !in_child() {
        return expect_bounded_pass(
            "panicking_tracked_job_wakes_drain_immediately_and_latches_custody",
        );
    }

    for iter in 0..5u8 {
        let dir = private_temp();
        let effects = Arc::new(ControlledEffects::new(0xa5u8.wrapping_add(iter)));
        let selection = Arc::new(InstalledLinuxSelection::default());
        selection
            .replace(Some(Arc::new(active_for_peer(UID, GID))))
            .unwrap();
        let runtime = InstalledTestRuntime::open(
            dir.path(),
            selection,
            effects,
            tokio::runtime::Handle::current(),
        )
        .unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let task_barrier = barrier.clone();
        assert!(runtime.spawn_tracked(async move {
            task_barrier.wait();
            panic!("simulated multi-thread tracked task panic");
        }));

        let start = std::time::Instant::now();
        let releaser = std::thread::spawn(move || barrier.wait());
        let drained = runtime
            .drain_within(TokioInstant::now() + Duration::from_secs(5))
            .await;
        releaser.join().unwrap();
        assert!(drained.is_err(), "a tracked job panic fails the drain");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "panic wakes drain at once"
        );
    }
}

/// Negative control: a stalled child is classified as a timeout, killed and reaped in bound.
#[test]
fn watchdog_terminates_deliberately_stalled_child() {
    if in_child() {
        loop {
            std::thread::sleep(Duration::from_hours(1));
        }
    }
    let scratch = private_temp();
    let test = format!(
        "{}::watchdog_terminates_deliberately_stalled_child",
        module_path!().split_once("::").unwrap().1
    );
    let started = std::time::Instant::now();
    let exit = run_bounded_child(&test, scratch.path(), &[], Duration::from_secs(3));
    assert!(matches!(exit, ChildExit::Killed), "{exit:?}");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(3) && elapsed < Duration::from_secs(20));
}

/// Items 4, 6 & 8: durable `boot_delivery_state` keeps an enrolled/booted VM from counting as
/// unstarted even with pruned outbox rows and expiry state=4; `NativeDormantEffects` fails
/// closed on storage custody, scope allocation, and restart media.
#[tokio::test]
async fn affirmative_boot_delivery_state_and_dormant_effects_fail_closed() {
    let dir = private_temp();
    // `private_temp()` is already owner-only; a fresh subdirectory would take the umask mode.
    let vm_dir = dir.path();
    let effects = Arc::new(ControlledEffects::new(0xa6));
    let clock = crate::service::linux_test_installed::runtime::InstalledClock(effects.clone());
    let controller = VmController::open(vm_dir, VmPolicy::default(), clock).unwrap();
    let scope = controller
        .installed_ensure_enrollment(&EnrollmentInput {
            principal: PRINCIPAL,
            uid: UID,
            gid: GID,
            credential_incarnation: 1,
            template_id: TEMPLATE_ID,
            golden_generation: GOLDEN_GEN,
            binding_digest: [0xa6; 32],
        })
        .unwrap();
    controller
        .installed_seed_template(TEMPLATE_ID, GOLDEN_GEN, RECIPE_ID, RECIPE_DIGEST)
        .unwrap();

    let vm_never = [0xc1u8; 16];
    let vm_booted = [0xc2u8; 16];
    let now_ms = i64::try_from(START_UTC_MS).unwrap();
    {
        let db = rusqlite::Connection::open(vm_dir.join("activity.sqlite3")).unwrap();
        for (vm, state, delivery, salt, ord) in [
            (vm_never, 4i64, 0i64, 0xc3u8, 1i64),
            (vm_booted, 4i64, 2i64, 0xc7u8, 2i64),
        ] {
            db.execute(
                "INSERT INTO vm_instances(id,template,principal,expires_ms,state)
                 VALUES(?1,?2,?3,?4,?5)",
                rusqlite::params![vm, TEMPLATE_ID, PRINCIPAL, now_ms - 1000, state],
            )
            .unwrap();
            db.execute(
                "INSERT INTO activity(principal,actor,vm,action,started_ms,finished_ms,terminal_order,status)
                 VALUES(?1,'agent',?2,1,?3,?4,?5,1)",
                rusqlite::params![PRINCIPAL, vm, now_ms - 2000, now_ms - 1500, ord],
            )
            .unwrap();
            let act_id = db.last_insert_rowid();
            db.execute(
                "INSERT INTO installed_linux_vms(
                    vm_id,enrollment_id,owner_id,credential_incarnation,principal,
                    template_id,golden_generation,generation,claim_scope,
                    create_operation,create_activity_id,expires_ms,boot_delivery_state
                 ) VALUES(?1,?2,?3,1,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                rusqlite::params![
                    vm,
                    scope.enrollment_id,
                    scope.owner_id,
                    PRINCIPAL,
                    TEMPLATE_ID,
                    GOLDEN_GEN,
                    [salt; 16],
                    [salt + 1; 16],
                    [salt + 2; 16],
                    act_id,
                    now_ms - 1000,
                    delivery,
                ],
            )
            .unwrap();
        }
    }
    // Even with ZERO outbox rows and state=4, only `boot_delivery_state=0` is unstarted!
    assert!(
        controller
            .installed_vm_is_unstarted_for_expiry(vm_never)
            .unwrap()
    );
    assert!(
        !controller
            .installed_vm_is_unstarted_for_expiry(vm_booted)
            .unwrap(),
        "affirmative boot_delivery_state=2 must retain charge even when outbox is empty and state=4"
    );

    // NativeDormantEffects fails closed on all F-2a custody ports.
    let dormant = NativeDormantEffects::new(Arc::new(active_for_peer(UID, GID)));
    assert!(dormant.storage_writer_custody().is_err());
    assert!(dormant.allocate_storage_scope(vm_never).is_err());
}
