use super::super::{
    GuardedContHandoff, dispatch_cont_and_enter_guarded, monitor_cont_and_enter_guarded,
};
use super::{
    BOUND, ExpireAxis, MockClocks, RecordingPipe, WakeSignal, finish_worker,
    park_before_guarded_write, spawn_cleanly_exited_fixture_child,
};
use crate::{
    service::Shutdown,
    vm::{
        qmp::{
            ChannelError, Qmp,
            guarded_stdin::{
                ClockSource, GuardedStdinQueue, GuardedWorkerHooks, GuardedWriteError, TrialCutoff,
            },
            refusal_trace::{DriftArm, DriftHold, DriftRetry},
        },
        runtime::{InstallerFailureReason, NativeRefusal, StopDisposition},
        windows::{
            DispatchGate, ReleaseChild, WorkerSet, attach_stdio_with_guarded, monitor_running,
            release_checked_child,
            tests::{fixture_stdio, queued},
        },
    },
};
use std::{
    fs::File,
    future::Future,
    io::{BufRead, BufReader, Write as _},
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, time::Instant};

const GREETING: &str = "{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n";

fn sample_arm() -> DriftArm {
    let peer = Ipv4Addr::new(192, 168, 1, 10);
    let holds = [
        DriftHold {
            row: 3,
            flow: 7,
            target: SocketAddrV4::new(peer, 80),
            retry: DriftRetry::Tcp {
                source_port: NonZeroU16::new(40_002).unwrap(),
            },
        },
        DriftHold {
            row: 5,
            flow: 8,
            target: SocketAddrV4::new(peer, 53),
            retry: DriftRetry::Udp {
                tag: [0x7a; 16],
                source_port: None,
            },
        },
    ];
    DriftArm::new([0xd1; 32], &holds, Duration::from_mins(1)).unwrap()
}

/// End-to-end Windows anonymous pipe test: startup handshake -> prelaunch
/// `refusal_trace` -> `release_startup_hold` -> `enter_guarded_mode` ->
/// `drift_arm` -> `drift_release` -> post-`cont` `refusal_trace` -> `powerdown_by`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_arm_and_release_over_real_windows_guarded_worker_and_pipes() {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(10), 10_000);
    let clocks = MockClocks::new(now, 1_000);
    let (child_io, parent_io) = fixture_stdio();
    let gate = Arc::new(DispatchGate::default());
    let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&clocks) as Arc<dyn ClockSource>);
    let poisoned = Arc::clone(&queue.poisoned);
    let mut workers = WorkerSet::default();
    let (read, write) =
        attach_stdio_with_guarded(parent_io, Arc::clone(&gate), Some(queue), &mut workers).unwrap();

    let arm = sample_arm();
    let peer = std::thread::spawn(move || {
        let mut from_host = BufReader::new(File::from(child_io.input));
        let mut to_host = File::from(child_io.output);
        let _child_err = File::from(child_io.error);

        let mut send = |line: &str| {
            to_host.write_all(line.as_bytes()).unwrap();
            to_host.flush().unwrap();
        };
        let mut expect_cmd = |needle: &str| {
            let mut line = String::new();
            let count = from_host.read_line(&mut line).unwrap();
            assert!(count > 0, "unexpected EOF waiting for {needle}");
            assert!(line.contains(needle), "expected {needle}, got {line}");
            line
        };

        send(GREETING);
        expect_cmd("qmp_capabilities");
        send("{\"return\":{},\"id\":1}\r\n");

        // Prelaunch refusal_trace (still in startup mode).
        expect_cmd("x-query-arx-refusal-trace");
        send("{\"return\":{\"version\":2,\"records\":\"\",\"schedule\":\"\"},\"id\":2}\r\n");

        // Startup `cont` via `release_startup_hold`.
        expect_cmd("query-status");
        send("{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":3}\r\n");
        expect_cmd("cont");
        send("{\"return\":{},\"id\":4}\r\n");

        // Guarded `x-arx-drift-arm`.
        let arm_line = expect_cmd("x-arx-drift-arm");
        assert!(arm_line.contains("\"ttl-ms\":60000"));
        send("{\"return\":{},\"id\":5}\r\n");

        // Guarded `drift_release` (`query-status` -> `x-arx-drift-release`).
        expect_cmd("query-status");
        send("{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":6}\r\n");
        expect_cmd("x-arx-drift-release");
        send("{\"return\":{},\"id\":7}\r\n");

        // Guarded post-`cont` `refusal_trace`.
        expect_cmd("x-query-arx-refusal-trace");
        send("{\"return\":{\"version\":2,\"records\":\"\",\"schedule\":\"\"},\"id\":8}\r\n");

        // Guarded `powerdown_by`.
        expect_cmd("system_powerdown");
        send("{\"return\":{},\"id\":9}\r\n");
        send(
            "{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
        );
    });

    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(read, write, &cancel).await.unwrap();
    let initial = qmp.refusal_trace(&cancel, cutoff).await.unwrap();
    assert!(initial.is_empty() && initial.schedule().is_none());
    qmp.release_startup_hold(&cancel, || true).await.unwrap();
    qmp.enter_guarded_mode(stdin, &cancel, cutoff)
        .await
        .unwrap();
    qmp.drift_arm(&cancel, cutoff, &arm).await.unwrap();
    qmp.drift_release(&cancel, cutoff).await.unwrap();
    let after = qmp.refusal_trace(&cancel, cutoff).await.unwrap();
    assert!(after.is_empty());
    qmp.powerdown_by(&cancel, cutoff).await.unwrap();
    assert!(!poisoned.load(Ordering::Acquire));

    workers.stop();
    workers.join_all(Instant::now() + BOUND).await.unwrap();
    tokio::task::spawn_blocking(move || peer.join().expect("peer thread"))
        .await
        .unwrap();
}

/// Real Windows guarded stdin worker + real anonymous pipes: `query-status`
/// succeeds, then the worker is parked before writing `x-arx-drift-release` and
/// the clock expires on either axis (`Tokio` or `Uptime`). Zero bytes of
/// `x-arx-drift-release` reach the Windows pipe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_release_expiry_in_windows_worker_writes_zero_bytes_between_status_and_release() {
    for axis in [ExpireAxis::Tokio, ExpireAxis::Uptime] {
        let now = Instant::now();
        let cutoff = TrialCutoff::capture(now + Duration::from_secs(10), 5_000);
        let clocks = MockClocks::new(now, 1_000);
        let (child_io, parent_io) = fixture_stdio();
        let gate = Arc::new(DispatchGate::default());
        let hooks = Arc::new(GuardedWorkerHooks::default());
        let (stdin, queue) = GuardedStdinQueue::pair_with_hooks(
            Arc::clone(&clocks) as Arc<dyn ClockSource>,
            Arc::clone(&hooks),
        );
        let poisoned = Arc::clone(&queue.poisoned);
        let mut workers = WorkerSet::default();
        let (read, write) =
            attach_stdio_with_guarded(parent_io, Arc::clone(&gate), Some(queue), &mut workers)
                .unwrap();

        let (status_done_tx, status_done_rx) = mpsc::channel();
        let peer_out_handle = child_io.output;
        let peer_in_handle = child_io.input;
        let _child_err = child_io.error;

        let peer = std::thread::spawn(move || {
            let mut from_host = BufReader::new(File::from(peer_in_handle));
            let mut to_host = File::from(peer_out_handle);
            let mut send = |line: &str| {
                to_host.write_all(line.as_bytes()).unwrap();
                to_host.flush().unwrap();
            };
            let mut read_cmd = || {
                let mut line = String::new();
                let count = from_host.read_line(&mut line).unwrap();
                assert!(count > 0);
                line
            };
            send(GREETING);
            assert!(read_cmd().contains("qmp_capabilities"));
            send("{\"return\":{},\"id\":1}\r\n");
            assert!(read_cmd().contains("query-status"));
            send("{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":2}\r\n");
            assert!(read_cmd().contains("cont"));
            send("{\"return\":{},\"id\":3}\r\n");

            // Guarded `query-status` from `drift_release`.
            assert!(read_cmd().contains("query-status"));
            status_done_tx.send(()).unwrap();
            send("{\"return\":{\"running\":false,\"status\":\"paused\"},\"id\":4}\r\n");
            from_host.into_inner()
        });

        let cancel = Shutdown::default();
        let mut qmp = Qmp::handshake(read, write, &cancel).await.unwrap();
        qmp.release_startup_hold(&cancel, || true).await.unwrap();
        qmp.enter_guarded_mode(stdin, &cancel, cutoff)
            .await
            .unwrap();

        // Park the worker on the SECOND guarded frame (`x-arx-drift-release`).
        let (parked_tx, parked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let seen = AtomicUsize::new(0);
        hooks.set_before_guarded_write(Some(Arc::new(move || {
            if seen.fetch_add(1, Ordering::AcqRel) == 1 {
                let _ = parked_tx.send(());
                release_rx
                    .lock()
                    .expect("release lock")
                    .recv_timeout(BOUND)
                    .expect("worker unpark");
            }
        })));

        let release_task = tokio::spawn(async move {
            let result = qmp.drift_release(&cancel, cutoff).await;
            (result, qmp)
        });

        status_done_rx
            .recv_timeout(BOUND)
            .expect("query-status received");
        parked_rx
            .recv_timeout(BOUND)
            .expect("worker parked before drift-release");
        axis.expire(&clocks, cutoff);
        release_tx.send(()).unwrap();

        let (result, qmp) = release_task.await.unwrap();
        assert_eq!(result, Err(ChannelError::Timeout));
        assert!(!poisoned.load(Ordering::Acquire));
        drop(qmp);

        workers.stop();
        workers.join_all(Instant::now() + BOUND).await.unwrap();
        let child_in_file = tokio::task::spawn_blocking(move || peer.join().expect("peer thread"))
            .await
            .unwrap();
        // Zero unread bytes of `x-arx-drift-release` were written to the pipe.
        assert_eq!(queued(&child_in_file.into()), 0);
    }
}

/// Unconsumed ack during `Qmp::drift_release` over the real Windows guarded
/// stdin worker latches the shared poison flag via `PoisonOnUnconsumedAck`,
/// preventing any subsequent write AND forcing `release_checked_child` to
/// refuse `CleanRelease` through that exact shared latch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_release_unconsumed_ack_poisons_worker_and_refuses_clean_child_release() {
    let Some((mut child, mut child_workers)) = spawn_cleanly_exited_fixture_child().await else {
        return;
    };
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(10), 10_000);
    let clocks = MockClocks::new(now, 1_000);
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let (writer, input, startup_gate) = super::super::startup_stdin_pair();
    let gate = Arc::new(DispatchGate::default());
    let hooks = Arc::new(GuardedWorkerHooks::default());
    let (stdin, queue) = GuardedStdinQueue::pair_with_hooks(
        Arc::clone(&clocks) as Arc<dyn ClockSource>,
        Arc::clone(&hooks),
    );
    let shared_poisoned = Arc::clone(&queue.poisoned);
    let runtime = tokio::runtime::Handle::current();
    let worker_gate = Arc::clone(&gate);
    let worker_cancel = Shutdown::default();
    let pipe = RecordingPipe {
        written: Arc::clone(&written),
        calls: Arc::clone(&calls),
    };
    let handle = crate::vm::windows::Worker::start("arx-test-drift-unconsumed", move || {
        super::super::run_guarded_stdin_worker(
            pipe,
            input,
            &startup_gate,
            queue,
            &worker_gate,
            &worker_cancel,
            &runtime,
        )
    })
    .expect("spawn guarded worker");

    let (host_read, mut peer_tx) = tokio::io::duplex(512);
    let cancel = Shutdown::default();
    peer_tx
        .write_all(
            b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n\
              {\"return\":{},\"id\":1}\r\n\
              {\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":2}\r\n\
              {\"return\":{},\"id\":3}\r\n",
        )
        .await
        .unwrap();
    let mut qmp = Qmp::handshake(host_read, writer, &cancel).await.unwrap();
    qmp.release_startup_hold(&cancel, || true).await.unwrap();
    // Wait until the startup worker drains `cont` before entering guarded mode.
    tokio::time::timeout(BOUND, async {
        while !String::from_utf8_lossy(&written.lock().unwrap()).contains("\"cont\"") {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    qmp.enter_guarded_mode(stdin, &cancel, cutoff)
        .await
        .unwrap();
    assert!(!shared_poisoned.load(Ordering::Acquire));

    // Park the worker on `drift_release`'s first guarded frame (`query-status`).
    let (parked, release) = park_before_guarded_write(&hooks);
    let (wake_tx, wake_rx) = mpsc::channel();
    let waker = Waker::from(Arc::new(WakeSignal(wake_tx)));
    let mut release_fut = Box::pin(qmp.drift_release(&cancel, cutoff));
    assert_eq!(
        release_fut.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    );
    parked.recv_timeout(BOUND).expect("worker parked");
    release.send(()).unwrap();
    // Worker wrote the frame and sent `Ok(())` on `ack`, waking the future.
    wake_rx
        .recv_timeout(BOUND)
        .expect("worker published guarded ack");
    // Drop `drift_release` BEFORE polling the ready ack -> `PoisonOnUnconsumedAck` fires!
    drop(release_fut);

    assert!(shared_poisoned.load(Ordering::Acquire));
    let arm = sample_arm();
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff, &arm).await,
        Err(ChannelError::Closed)
    );
    drop(qmp);
    finish_worker(handle).await;

    // Pass the EXACT shared poison latch into `release_checked_child`: it must
    // refuse `CleanRelease` and yield `DirtyRelease`.
    let mut workers_ended = None;
    let (disposition, held) = release_checked_child(
        ReleaseChild {
            child: &mut child,
            workers: &mut child_workers,
            workers_ended: &mut workers_ended,
            guarded_poisoned: Some(&shared_poisoned),
        },
        true,
        true,
        Instant::now() + Duration::from_secs(3),
        || Ok((Arc::new([]), Vec::new())),
        || true,
    )
    .await;
    assert_eq!(disposition, StopDisposition::DirtyRelease);
    assert!(held.is_some());
}

/// Blocker 1 regression: boot uptime expires WHILE the Windows guarded stdin
/// worker is processing `EnterGuarded` (after the pre-check passed and while
/// the Tokio monotonic deadline is still open). Even though the worker sends
/// `Ok(())`, `Qmp::enter_guarded_mode` must refuse with `Timeout`, poison
/// `GuardedStdin`, and consume the QMP stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enter_guarded_mode_uptime_expiry_during_worker_ack_poisons_and_consumes_stream() {
    let now = Instant::now();
    // Tokio deadline is far open (+30s); uptime cutoff is 5_000 ms.
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(30), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let (writer, input, startup_gate) = super::super::startup_stdin_pair();
    let gate = Arc::new(DispatchGate::default());
    let hooks = Arc::new(GuardedWorkerHooks::default());
    let (stdin, queue) = GuardedStdinQueue::pair_with_hooks(
        Arc::clone(&clocks) as Arc<dyn ClockSource>,
        Arc::clone(&hooks),
    );
    let shared_poisoned = Arc::clone(&queue.poisoned);
    let runtime = tokio::runtime::Handle::current();
    let worker_gate = Arc::clone(&gate);
    let worker_cancel = Shutdown::default();
    let pipe = RecordingPipe {
        written: Arc::clone(&written),
        calls: Arc::clone(&calls),
    };
    let handle = crate::vm::windows::Worker::start("arx-test-enter-uptime-expiry", move || {
        super::super::run_guarded_stdin_worker(
            pipe,
            input,
            &startup_gate,
            queue,
            &worker_gate,
            &worker_cancel,
            &runtime,
        )
    })
    .expect("spawn guarded worker");

    let (host_read, mut peer_tx) = tokio::io::duplex(512);
    let cancel = Shutdown::default();
    peer_tx
        .write_all(
            b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n\
              {\"return\":{},\"id\":1}\r\n\
              {\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":2}\r\n\
              {\"return\":{},\"id\":3}\r\n",
        )
        .await
        .unwrap();
    let mut qmp = Qmp::handshake(host_read, writer, &cancel).await.unwrap();
    qmp.release_startup_hold(&cancel, || true).await.unwrap();
    tokio::time::timeout(BOUND, async {
        while !String::from_utf8_lossy(&written.lock().unwrap()).contains("\"cont\"") {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();

    // Park the worker inside `enter_guarded` after the caller pre-check passed.
    let (parked_tx, parked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    hooks.set_before_drop_startup_input(Some(Arc::new(move || {
        let _ = parked_tx.send(());
        release_rx
            .lock()
            .expect("release lock")
            .recv_timeout(BOUND)
            .expect("unpark enter_guarded");
    })));

    let enter_task = tokio::spawn(async move {
        let result = qmp.enter_guarded_mode(stdin, &cancel, cutoff).await;
        (result, qmp)
    });
    parked_rx
        .recv_timeout(BOUND)
        .expect("worker reached enter_guarded");
    // Expire ONLY boot uptime; Tokio monotonic deadline stays ~30s in the future.
    clocks.set_uptime(5_000);
    release_tx.send(()).unwrap();

    let (result, mut qmp) = enter_task.await.unwrap();
    assert_eq!(result, Err(ChannelError::Timeout));
    assert!(shared_poisoned.load(Ordering::Acquire));
    assert!(qmp.is_stream_closed());
    assert_eq!(
        qmp.status(&Shutdown::default()).await,
        Err(ChannelError::Closed)
    );
    drop(qmp);
    finish_worker(handle).await;
}

#[derive(Clone, Copy)]
enum ContSettleFailure {
    CancelDuringSettle,
    TimeoutDuringSettle,
    OuterObserveDropDuringSettle,
    PrePollCancel,
}

fn spawn_cont_peer(
    child_io: crate::vm::windows::Stdio,
    pre_poll: bool,
    cont_replied_tx: mpsc::Sender<()>,
) -> std::thread::JoinHandle<()> {
    let peer_in_handle = child_io.input;
    let peer_out_handle = child_io.output;
    let _child_err = child_io.error;
    std::thread::spawn(move || {
        let mut from_host = BufReader::new(File::from(peer_in_handle));
        let mut to_host = File::from(peer_out_handle);
        let mut send = |line: &str| {
            to_host.write_all(line.as_bytes()).unwrap();
            to_host.flush().unwrap();
        };
        let mut read_cmd = || {
            let mut line = String::new();
            let count = from_host.read_line(&mut line).unwrap();
            assert!(count > 0);
            line
        };
        send(GREETING);
        assert!(read_cmd().contains("qmp_capabilities"));
        send("{\"return\":{},\"id\":1}\r\n");
        if pre_poll {
            return;
        }
        assert!(read_cmd().contains("query-status"));
        send("{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":2}\r\n");
        assert!(read_cmd().contains("cont"));
        // Reply to `cont` so `release_startup_hold` restores `qmp.stream`
        // and `dispatch_cont_and_enter_guarded` enters `gate.settle`.
        send("{\"return\":{},\"id\":3}\r\n");
        let _ = cont_replied_tx.send(());
    })
}

async fn assert_pre_poll_cont_cancel(
    gate: &Arc<DispatchGate>,
    mut handoff: GuardedContHandoff<crate::vm::windows::PipeOutput, crate::vm::windows::PipeInput>,
    cancel: &Shutdown,
    cutoff: TrialCutoff,
    shared_poisoned: &Arc<std::sync::atomic::AtomicBool>,
) {
    cancel.cancel();
    let result = monitor_running(
        async {
            dispatch_cont_and_enter_guarded(
                gate,
                &mut handoff,
                cancel,
                &mut || Ok(std::time::Instant::now()),
                cutoff,
            )
            .await
            .map_err(|_| NativeRefusal::QmpUnverified)
        },
        || Ok(()),
        cancel,
        cutoff.deadline(),
        |_| NativeRefusal::QmpUnverified,
    )
    .await;
    assert_eq!(result, Err(NativeRefusal::QmpUnverified));
    drop(handoff);
    assert!(shared_poisoned.load(Ordering::Acquire));
}

fn park_cont_settlement(
    gate: &DispatchGate,
    cont_replied_rx: mpsc::Receiver<()>,
) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (at_settle_tx, at_settle_rx) = mpsc::channel();
    let (unpark_tx, unpark_rx) = mpsc::channel::<()>();
    let unpark_rx = Mutex::new(unpark_rx);
    let cont_replied_rx = Mutex::new(cont_replied_rx);
    let after_write_count = AtomicUsize::new(0);
    *gate.test.checkpoint.lock().unwrap() = Some(Box::new(move |before_write| {
        if !before_write && after_write_count.fetch_add(1, Ordering::AcqRel) == 1 {
            cont_replied_rx
                .lock()
                .expect("replied lock")
                .recv_timeout(BOUND)
                .expect("peer replied to cont");
            let _ = at_settle_tx.send(());
            let _ = unpark_rx.lock().expect("unpark lock").recv_timeout(BOUND);
        }
    }));
    (at_settle_rx, unpark_tx)
}

async fn assert_cont_settlement_failure(mode: ContSettleFailure) {
    let now = Instant::now();
    let cutoff = match mode {
        ContSettleFailure::TimeoutDuringSettle => {
            TrialCutoff::capture(now + Duration::from_millis(250), 10_000)
        }
        _ => TrialCutoff::capture(now + Duration::from_secs(10), 10_000),
    };
    let clocks = MockClocks::new(now, 1_000);
    let (child_io, parent_io) = fixture_stdio();
    let gate = Arc::new(DispatchGate::default());
    let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&clocks) as Arc<dyn ClockSource>);
    let shared_poisoned = Arc::clone(&queue.poisoned);
    let mut workers = WorkerSet::default();
    let (read, write) =
        attach_stdio_with_guarded(parent_io, Arc::clone(&gate), Some(queue), &mut workers).unwrap();

    let (cont_replied_tx, cont_replied_rx) = mpsc::channel();
    let pre_poll = matches!(mode, ContSettleFailure::PrePollCancel);
    let peer = spawn_cont_peer(child_io, pre_poll, cont_replied_tx);

    let cancel = Shutdown::default();
    let qmp = Qmp::handshake(read, write, &cancel).await.unwrap();
    let mut handoff = GuardedContHandoff::new(qmp, stdin);

    if pre_poll {
        assert_pre_poll_cont_cancel(&gate, handoff, &cancel, cutoff, &shared_poisoned).await;
        workers.stop();
        workers.join_all(Instant::now() + BOUND).await.unwrap();
        tokio::task::spawn_blocking(move || peer.join().expect("peer thread"))
            .await
            .unwrap();
        return;
    }

    // Park the stdin worker right AFTER writing `cont` and BEFORE calling
    // `gate.end_write`, holding `gate.settle` open after the `cont` reply.
    let (at_settle_rx, unpark_tx) = park_cont_settlement(&gate, cont_replied_rx);

    let fail_observe = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_observe_cb = Arc::clone(&fail_observe);
    let trigger_cancel = cancel.clone();
    let trigger_observe = Arc::clone(&fail_observe);
    let trigger = tokio::task::spawn_blocking(move || {
        at_settle_rx
            .recv_timeout(BOUND)
            .expect("worker parked in cont settlement");
        std::thread::sleep(Duration::from_millis(30));
        match mode {
            ContSettleFailure::CancelDuringSettle => trigger_cancel.cancel(),
            ContSettleFailure::TimeoutDuringSettle => {}
            ContSettleFailure::OuterObserveDropDuringSettle => {
                trigger_observe.store(true, Ordering::Release);
            }
            ContSettleFailure::PrePollCancel => unreachable!(),
        }
    });

    let result = monitor_running(
        async {
            dispatch_cont_and_enter_guarded(
                &gate,
                &mut handoff,
                &cancel,
                &mut || Ok(std::time::Instant::now()),
                cutoff,
            )
            .await
            .map_err(|error| match error {
                InstallerFailureReason::Native(reason) => reason,
                _ => NativeRefusal::QmpUnverified,
            })
        },
        || {
            if fail_observe_cb.load(Ordering::Acquire) {
                Err(NativeRefusal::JobUnverified)
            } else {
                Ok(())
            }
        },
        &cancel,
        cutoff.deadline(),
        |_| NativeRefusal::QmpUnverified,
    )
    .await;

    match mode {
        ContSettleFailure::OuterObserveDropDuringSettle => {
            assert_eq!(result, Err(NativeRefusal::JobUnverified));
        }
        ContSettleFailure::CancelDuringSettle | ContSettleFailure::TimeoutDuringSettle => {
            assert_eq!(result, Err(NativeRefusal::QmpUnverified));
        }
        ContSettleFailure::PrePollCancel => unreachable!(),
    }
    assert!(shared_poisoned.load(Ordering::Acquire));
    assert!(handoff.is_stream_closed());

    let _ = unpark_tx.send(());
    drop(handoff);
    trigger.await.unwrap();
    workers.stop();
    workers.join_all(Instant::now() + BOUND).await.unwrap();
    tokio::task::spawn_blocking(move || peer.join().expect("peer thread"))
        .await
        .unwrap();
}

/// Blocker 2 regression: cancellation, timeout, or outer monitor drop AFTER
/// QEMU replies to `cont` (when `release_startup_hold` has restored `qmp.stream`)
/// and WHILE `dispatch_cont_and_enter_guarded` awaits `DispatchGate::settle`
/// must immediately poison `GuardedStdin` and consume the QMP stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cont_settlement_cancellation_timeout_and_outer_drop_poison_and_consume_stream() {
    for mode in [
        ContSettleFailure::CancelDuringSettle,
        ContSettleFailure::TimeoutDuringSettle,
        ContSettleFailure::OuterObserveDropDuringSettle,
        ContSettleFailure::PrePollCancel,
    ] {
        assert_cont_settlement_failure(mode).await;
    }
}

/// Early attach failure (`PoisonOnEarlyAttach`) poisons the `GuardedStdin`
/// handle so `Qmp::enter_guarded_mode` immediately fails with `ChannelError::Io`
/// and consumes the channel.
#[tokio::test]
async fn early_attach_error_prevents_qmp_guarded_entry_and_drift_commands() {
    let clocks = MockClocks::new(Instant::now(), 1_000);
    let (stdin, queue) = GuardedStdinQueue::pair(clocks);
    let poisoned = Arc::clone(&queue.poisoned);
    let attach_err = std::thread::spawn(move || {
        let (_child_io, parent_io) = fixture_stdio();
        let mut workers = WorkerSet::default();
        attach_stdio_with_guarded(
            parent_io,
            Arc::new(DispatchGate::default()),
            Some(queue),
            &mut workers,
        )
        .is_err()
    })
    .join()
    .unwrap();
    assert!(attach_err);
    assert!(poisoned.load(Ordering::Acquire));

    let cancel = Shutdown::default();
    let replies = b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n\
{\"return\":{},\"id\":1}\r\n\
{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":2}\r\n\
{\"return\":{},\"id\":3}\r\n";
    let mut writes = Vec::new();
    let mut qmp = Qmp::handshake(replies.as_slice(), &mut writes, &cancel)
        .await
        .unwrap();
    qmp.release_startup_hold(&cancel, || true).await.unwrap();
    let cutoff = TrialCutoff::monotonic(Instant::now() + Duration::from_secs(5));
    assert_eq!(
        qmp.enter_guarded_mode(stdin, &cancel, cutoff).await,
        Err(ChannelError::Io)
    );
    let arm = sample_arm();
    assert_eq!(
        qmp.drift_arm(&cancel, cutoff, &arm).await,
        Err(ChannelError::Unexpected)
    );
    assert_eq!(
        qmp.drift_release(&cancel, cutoff).await,
        Err(ChannelError::Unexpected)
    );
}

/// Dropping a `release_checked_child` future mid-await after guarded drift
/// commands latches `PoisonOnDroppedRelease`, so both a retry of
/// `release_checked_child` (never `CleanRelease`) and any further `drift_arm` /
/// `drift_release` on the poisoned guarded channel fail closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_checked_release_poisons_guarded_drift_channel_and_prevents_clean_retry() {
    let Some((mut child, mut workers)) = spawn_cleanly_exited_fixture_child().await else {
        return;
    };
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(10), 10_000);
    let clocks = MockClocks::new(now, 1_000);
    let (stdin, queue) = GuardedStdinQueue::pair(clocks);
    let poisoned = Arc::clone(&queue.poisoned);
    drop(queue);

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let mut workers_ended = None;
    {
        let mut release_fut = Box::pin(release_checked_child(
            ReleaseChild {
                child: &mut child,
                workers: &mut workers,
                workers_ended: &mut workers_ended,
                guarded_poisoned: Some(&poisoned),
            },
            true,
            true,
            Instant::now() + Duration::from_secs(3),
            move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(BOUND);
                Ok((Arc::new([]), Vec::new()))
            },
            || true,
        ));
        let (wake_tx, _wake_rx) = mpsc::channel();
        let waker = Waker::from(Arc::new(WakeSignal(wake_tx)));
        tokio::time::timeout(BOUND, async {
            while entered_rx.try_recv().is_err() {
                let poll = release_fut.as_mut().poll(&mut Context::from_waker(&waker));
                assert!(poll.is_pending(), "release future must park in reopen");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("release future reached reopen");
        drop(release_fut);
    }
    let _ = release_tx.send(());
    assert!(stdin.is_poisoned());
    assert_eq!(
        stdin
            .write_guarded(
                b"{\"execute\":\"x-arx-drift-release\",\"id\":9}\r\n".to_vec(),
                cutoff
            )
            .await,
        Err(GuardedWriteError::Poisoned)
    );

    let (disposition, held) = release_checked_child(
        ReleaseChild {
            child: &mut child,
            workers: &mut workers,
            workers_ended: &mut workers_ended,
            guarded_poisoned: Some(&poisoned),
        },
        true,
        true,
        Instant::now() + Duration::from_secs(3),
        || Ok((Arc::new([]), Vec::new())),
        || true,
    )
    .await;
    assert_eq!(disposition, StopDisposition::DirtyRelease);
    assert!(held.is_some());
}

/// Blocker regression (equivalent to Sol's repro): cancellation fires DURING
/// the final post-ack uptime sample in `Qmp::enter_guarded_mode` (after
/// `bounded` has already returned `Ok(())`). QMP must refuse commit, poison
/// `GuardedStdin`, and leave the stream consumed even before `handoff` drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_during_final_entry_uptime_sample_poisons_aborted_handoff() {
    struct CancelOnFinalSample {
        tokio_now: Instant,
        calls: AtomicUsize,
        cancel: Shutdown,
    }
    impl ClockSource for CancelOnFinalSample {
        fn tokio_now(&self) -> Instant {
            self.tokio_now
        }

        fn uptime_ms(&self) -> u64 {
            if self.calls.fetch_add(1, Ordering::AcqRel) == 2 {
                self.cancel.cancel();
            }
            1_000
        }
    }

    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(10), 10_000);
    let cancel = Shutdown::default();
    let clocks = Arc::new(CancelOnFinalSample {
        tokio_now: now,
        calls: AtomicUsize::new(0),
        cancel: cancel.clone(),
    });
    let (child_io, parent_io) = fixture_stdio();
    let gate = Arc::new(DispatchGate::default());
    let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&clocks) as Arc<dyn ClockSource>);
    let shared_poisoned = Arc::clone(&queue.poisoned);
    let mut workers = WorkerSet::default();
    let (read, write) =
        attach_stdio_with_guarded(parent_io, Arc::clone(&gate), Some(queue), &mut workers).unwrap();

    let (cont_replied_tx, _cont_replied_rx) = mpsc::channel();
    let peer = spawn_cont_peer(child_io, false, cont_replied_tx);
    let qmp = Qmp::handshake(read, write, &cancel).await.unwrap();
    let mut handoff = GuardedContHandoff::new(qmp, stdin);

    let result = monitor_running(
        async {
            dispatch_cont_and_enter_guarded(
                &gate,
                &mut handoff,
                &cancel,
                &mut || Ok(std::time::Instant::now()),
                cutoff,
            )
            .await
            .map_err(|error| match error {
                InstallerFailureReason::Native(reason) => reason,
                _ => NativeRefusal::QmpUnverified,
            })
        },
        || Ok(()),
        &cancel,
        cutoff.deadline(),
        |_| NativeRefusal::QmpUnverified,
    )
    .await;

    assert_eq!(result, Err(NativeRefusal::QmpUnverified));
    assert_eq!(clocks.calls.load(Ordering::Acquire), 3);
    assert!(
        shared_poisoned.load(Ordering::Acquire),
        "aborted handoff left poison clear (stream closed before owner drop: {})",
        handoff.is_stream_closed()
    );
    assert!(handoff.is_stream_closed());
    drop(handoff);

    workers.stop();
    workers.join_all(Instant::now() + BOUND).await.unwrap();
    tokio::task::spawn_blocking(move || peer.join().expect("peer thread"))
        .await
        .unwrap();
}

/// Blocker regression: `Qmp::enter_guarded_mode` succeeds cleanly, then the
/// outer `monitor_running` refuses at its terminal check (either terminal
/// `observe()` error or terminal `check()` cancellation). Because
/// `GuardedContHandoff` stays armed until `finish()` AFTER `monitor_running`
/// returns `Ok`, dropping the refused handoff poisons `GuardedStdin` before
/// closing the stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_terminal_refusal_after_successful_entry_poisons_and_closes_stream() {
    for terminal_cancel in [false, true] {
        let now = Instant::now();
        let cutoff = TrialCutoff::capture(now + Duration::from_secs(10), 10_000);
        let clocks = MockClocks::new(now, 1_000);
        let (child_io, parent_io) = fixture_stdio();
        let gate = Arc::new(DispatchGate::default());
        let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&clocks) as Arc<dyn ClockSource>);
        let shared_poisoned = Arc::clone(&queue.poisoned);
        let mut workers = WorkerSet::default();
        let (read, write) =
            attach_stdio_with_guarded(parent_io, Arc::clone(&gate), Some(queue), &mut workers)
                .unwrap();

        let (cont_replied_tx, _cont_replied_rx) = mpsc::channel();
        let peer = spawn_cont_peer(child_io, false, cont_replied_tx);
        let cancel = Shutdown::default();
        let qmp = Qmp::handshake(read, write, &cancel).await.unwrap();
        let handoff = GuardedContHandoff::new(qmp, stdin);

        let observe_calls = AtomicUsize::new(0);
        let obs_cancel = cancel.clone();
        let result = monitor_cont_and_enter_guarded(
            &gate,
            handoff,
            &cancel,
            &mut || Ok(std::time::Instant::now()),
            || {
                // Call 0 is the pre-work check; call 1 is `monitor_running`'s
                // terminal sample after guarded entry already succeeded.
                if observe_calls.fetch_add(1, Ordering::AcqRel) == 0 {
                    Ok(())
                } else if terminal_cancel {
                    obs_cancel.cancel();
                    Ok(())
                } else {
                    Err(NativeRefusal::JobUnverified)
                }
            },
            cutoff,
        )
        .await;

        let expected = if terminal_cancel {
            NativeRefusal::QmpUnverified
        } else {
            NativeRefusal::JobUnverified
        };
        assert_eq!(result.err(), Some(expected));
        assert!(shared_poisoned.load(Ordering::Acquire));

        workers.stop();
        workers.join_all(Instant::now() + BOUND).await.unwrap();
        tokio::task::spawn_blocking(move || peer.join().expect("peer thread"))
            .await
            .unwrap();
    }
}
