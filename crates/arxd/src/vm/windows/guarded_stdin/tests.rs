use super::{StartupStdinWriter, run_guarded_stdin_worker, startup_stdin_pair};
use crate::{
    service::Shutdown,
    vm::{
        qmp::guarded_stdin::{
            ClockSource, GuardedStdin, GuardedStdinQueue, GuardedWorkerHooks, GuardedWriteError,
            TrialCutoff,
        },
        runtime::{FRESHNESS, NativeRefusal, StopDisposition, StopEvidence},
        windows::{
            Dispatch, DispatchGate, Job, Worker, WorkerSet, attach_stdio_with_guarded,
            tests::{fixture_stdio, queued},
        },
    },
};
use std::{
    io::{self, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, time::Instant};

const BOUND: Duration = Duration::from_secs(10);
const QUERY_STATUS: &[u8] = b"{\"execute\":\"query-status\",\"id\":1}\r\n";
const CONT_CMD: &[u8] = b"{\"execute\":\"cont\",\"id\":2}\r\n";
const POWERDOWN_CMD: &[u8] = b"{\"execute\":\"system_powerdown\",\"id\":3}\r\n";

struct MockClocks {
    tokio_now: Mutex<Instant>,
    uptime_ms: AtomicU64,
}

impl MockClocks {
    fn new(now: Instant, uptime_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            tokio_now: Mutex::new(now),
            uptime_ms: AtomicU64::new(uptime_ms),
        })
    }

    fn set_tokio(&self, now: Instant) {
        *self.tokio_now.lock().expect("tokio clock") = now;
    }

    fn set_uptime(&self, uptime_ms: u64) {
        self.uptime_ms.store(uptime_ms, Ordering::Release);
    }
}

impl ClockSource for MockClocks {
    fn tokio_now(&self) -> Instant {
        *self.tokio_now.lock().expect("tokio clock")
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_ms.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy)]
enum ExpireAxis {
    Tokio,
    Uptime,
}

impl ExpireAxis {
    fn expire(self, clocks: &MockClocks, cutoff: TrialCutoff) {
        match self {
            Self::Tokio => clocks.set_tokio(cutoff.deadline()),
            Self::Uptime => clocks.set_uptime(cutoff.uptime_ms().expect("dual clock cutoff")),
        }
    }
}

struct RecordingPipe {
    written: Arc<Mutex<Vec<u8>>>,
    calls: Arc<AtomicUsize>,
}

impl Write for RecordingPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.written.lock().expect("written").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct SpawnedFakeWorker {
    writer: StartupStdinWriter,
    stdin: GuardedStdin,
    gate: Arc<DispatchGate>,
    hooks: Arc<GuardedWorkerHooks>,
    written: Arc<Mutex<Vec<u8>>>,
    write_calls: Arc<AtomicUsize>,
    handle: Worker,
}

fn spawn_fake_worker<P: Write + Send + 'static>(
    pipe: P,
    clocks: Arc<MockClocks>,
    cancel: Shutdown,
    written: Arc<Mutex<Vec<u8>>>,
    write_calls: Arc<AtomicUsize>,
) -> SpawnedFakeWorker {
    let (writer, input, startup_gate) = startup_stdin_pair();
    let gate = Arc::new(DispatchGate::default());
    let hooks = Arc::new(GuardedWorkerHooks::default());
    let clock_source: Arc<dyn ClockSource> = clocks;
    let (stdin, queue) = GuardedStdinQueue::pair_with_hooks(clock_source, Arc::clone(&hooks));
    let runtime = tokio::runtime::Handle::current();
    let worker_gate = Arc::clone(&gate);
    let handle = Worker::start("arx-test-guarded-stdin", move || {
        run_guarded_stdin_worker(
            pipe,
            input,
            &startup_gate,
            queue,
            &worker_gate,
            &cancel,
            &runtime,
        )
    })
    .expect("spawn fake guarded stdin worker");
    SpawnedFakeWorker {
        writer,
        stdin,
        gate,
        hooks,
        written,
        write_calls,
        handle,
    }
}

fn park_before_guarded_write(hooks: &GuardedWorkerHooks) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    hooks.set_before_guarded_write(Some(Arc::new(move || {
        let _ = reached_tx.send(());
        release_rx
            .lock()
            .expect("release lock")
            .recv_timeout(BOUND)
            .expect("worker release");
    })));
    (reached_rx, release_tx)
}

async fn finish_worker(handle: Worker) {
    tokio::task::spawn_blocking(move || handle.0.join().expect("worker join").expect("worker ok"))
        .await
        .expect("blocking join");
}

async fn wait_written_in_time(gate: &DispatchGate) {
    let mut watch = gate.state.subscribe();
    tokio::time::timeout(
        BOUND,
        watch.wait_for(|state| matches!(state, Dispatch::WrittenInTime(_))),
    )
    .await
    .expect("startup write did not complete in time")
    .unwrap();
}

async fn assert_queued_frame_expired_direct(axis: ExpireAxis) {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        Arc::clone(&clocks),
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();
    // Second enter_guarded_mode while cleanly guarded stays accepted.
    worker.stdin.enter_guarded_mode().await.unwrap();
    let (parked, release) = park_before_guarded_write(&worker.hooks);
    let enqueue = tokio::spawn({
        let stdin = worker.stdin;
        async move {
            let res = stdin.write_guarded(CONT_CMD.to_vec(), cutoff).await;
            (res, stdin)
        }
    });
    parked.recv_timeout(BOUND).expect("worker parked");
    axis.expire(&clocks, cutoff);
    release.send(()).unwrap();
    let (result, stdin) = enqueue.await.unwrap();
    assert_eq!(result, Err(GuardedWriteError::Expired));
    assert!(worker.written.lock().unwrap().is_empty());
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 0);
    drop((stdin, worker.writer));
    finish_worker(worker.handle).await;
}

async fn assert_queued_frame_expired_after_idle_and_unguarded_write(axis: ExpireAxis) {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        Arc::clone(&clocks),
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    let boot_now = std::time::Instant::now();
    *worker.gate.test.clock.lock().unwrap() = Some(boot_now);
    worker.gate.arm(boot_now).unwrap();
    worker.writer.write_all(CONT_CMD).await.unwrap();
    wait_written_in_time(&worker.gate).await;
    worker.gate.settle(BOUND).await.unwrap();
    assert_eq!(worker.gate.current(), Dispatch::Idle);
    assert_eq!(*worker.written.lock().unwrap(), CONT_CMD);
    let startup_calls = worker.write_calls.load(Ordering::Acquire);

    worker.stdin.enter_guarded_mode().await.unwrap();
    // Attempted unguarded write AFTER entering guarded mode must fail with 0 bytes.
    assert!(worker.writer.write_all(POWERDOWN_CMD).await.is_err());
    assert_eq!(*worker.written.lock().unwrap(), CONT_CMD);

    let (parked, release) = park_before_guarded_write(&worker.hooks);
    let enqueue = tokio::spawn({
        let stdin = worker.stdin;
        async move {
            let res = stdin.write_guarded(POWERDOWN_CMD.to_vec(), cutoff).await;
            (res, stdin)
        }
    });
    parked.recv_timeout(BOUND).expect("worker parked");
    axis.expire(&clocks, cutoff);
    release.send(()).unwrap();
    let (result, stdin) = enqueue.await.unwrap();
    assert_eq!(result, Err(GuardedWriteError::Expired));
    assert_eq!(*worker.written.lock().unwrap(), CONT_CMD);
    assert_eq!(worker.write_calls.load(Ordering::Acquire), startup_calls);
    drop((stdin, worker.writer));
    finish_worker(worker.handle).await;
}

async fn assert_queued_frame_dropped_caller_future(expire_before_release: bool, axis: ExpireAxis) {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        Arc::clone(&clocks),
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();
    let (parked, release) = park_before_guarded_write(&worker.hooks);
    let stdin = Arc::new(worker.stdin);
    let stdin_task = Arc::clone(&stdin);
    let caller = tokio::spawn(async move {
        stdin_task
            .write_guarded(QUERY_STATUS.to_vec(), cutoff)
            .await
    });
    parked.recv_timeout(BOUND).expect("worker parked");
    caller.abort();
    let _ = caller.await;
    if expire_before_release {
        axis.expire(&clocks, cutoff);
    }
    release.send(()).unwrap();
    drop((stdin, worker.writer));
    finish_worker(worker.handle).await;
    assert!(worker.written.lock().unwrap().is_empty());
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 0);
}

/// Queued frame crosses either clock while parked after enqueue and before
/// pipe I/O -> zero bytes at the pipe. Repeats after startup settles to
/// `Idle`, after dropping the caller future, and with an attempted unguarded
/// write after entering guarded mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_frame_crossing_cutoff_writes_zero_bytes() {
    for axis in [ExpireAxis::Tokio, ExpireAxis::Uptime] {
        assert_queued_frame_expired_direct(axis).await;
        assert_queued_frame_expired_after_idle_and_unguarded_write(axis).await;
        assert_queued_frame_dropped_caller_future(true, axis).await;
    }
    // Dropping the caller future even before the cutoff still writes zero bytes.
    assert_queued_frame_dropped_caller_future(false, ExpireAxis::Tokio).await;
}

/// Real Windows anonymous pipes via `attach_stdio_with_guarded`: entering
/// guarded mode permanently closes unguarded `DuplexStream` writes, and an
/// expired queued frame leaves zero bytes in the OS pipe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_windows_stdin_pipe_disables_unguarded_writes_and_drops_expired_frames() {
    let (child, parent) = fixture_stdio();
    let gate = Arc::new(DispatchGate::default());
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let hooks = Arc::new(GuardedWorkerHooks::default());
    let clock_source: Arc<dyn ClockSource> = clocks.clone();
    let (stdin, queue) = GuardedStdinQueue::pair_with_hooks(clock_source, Arc::clone(&hooks));
    let mut workers = WorkerSet::default();
    let (_read, mut write) =
        attach_stdio_with_guarded(parent, Arc::clone(&gate), Some(queue), &mut workers).unwrap();

    stdin.enter_guarded_mode().await.unwrap();
    assert!(write.write_all(CONT_CMD).await.is_err());
    assert_eq!(queued(&child.input), 0);

    let (parked, release) = park_before_guarded_write(&hooks);
    let send = tokio::spawn(async move {
        let res = stdin.write_guarded(CONT_CMD.to_vec(), cutoff).await;
        (res, stdin)
    });
    parked.recv_timeout(BOUND).expect("worker parked");
    clocks.set_uptime(cutoff.uptime_ms().unwrap());
    release.send(()).unwrap();
    let (result, stdin) = send.await.unwrap();
    assert_eq!(result, Err(GuardedWriteError::Expired));
    assert_eq!(queued(&child.input), 0);
    drop((stdin, write));
    workers.join(Instant::now() + BOUND).await.unwrap();
}

/// An unsettled startup gate or buffered unguarded bytes at `enter_guarded_mode`
/// are never written to the pipe; the transition rejects and poisons.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_unguarded_state_at_guarded_entry_poisons_without_writing() {
    // Case 1: Armed (unsettled) startup DispatchGate.
    let now = Instant::now();
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        Arc::clone(&clocks),
        cancel.clone(),
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    let boot_now = std::time::Instant::now();
    *worker.gate.test.clock.lock().unwrap() = Some(boot_now);
    worker.gate.arm(boot_now).unwrap();
    assert_eq!(
        worker.stdin.enter_guarded_mode().await,
        Err(GuardedWriteError::Poisoned)
    );
    assert!(worker.stdin.is_poisoned());
    assert!(worker.writer.write_all(CONT_CMD).await.is_err());
    assert!(worker.written.lock().unwrap().is_empty());
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 0);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;

    // Case 2: Idle gate, but unguarded bytes are already buffered in DuplexStream
    // when EnterGuarded arrives: worker drops input without writing them and poisons.
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        clocks,
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let parked_once = AtomicBool::new(false);
    *worker.gate.test.checkpoint.lock().unwrap() = Some(Box::new(move |before_write| {
        if !before_write && !parked_once.swap(true, Ordering::AcqRel) {
            let _ = reached_tx.send(());
            release_rx
                .lock()
                .expect("release lock")
                .recv_timeout(BOUND)
                .expect("release checkpoint");
        }
    }));
    worker.writer.write_all(QUERY_STATUS).await.unwrap();
    reached_rx
        .recv_timeout(BOUND)
        .expect("parked after 1st write");
    // Buffer unguarded bytes and synchronously enqueue EnterGuarded before unparking.
    worker.writer.write_all(CONT_CMD).await.unwrap();
    let reply = worker.stdin.enqueue_enter_guarded();
    release_tx.send(()).unwrap();
    assert_eq!(reply.await.unwrap(), Err(GuardedWriteError::Poisoned));
    assert!(worker.stdin.is_poisoned());
    assert_eq!(*worker.written.lock().unwrap(), QUERY_STATUS);
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 1);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

#[derive(Clone, Copy)]
enum PendingFault {
    ShortWrite,
    Interrupted,
    LateBlockedWrite,
}

struct FaultingPipe {
    fault: PendingFault,
    axis: ExpireAxis,
    clocks: Arc<MockClocks>,
    cutoff: TrialCutoff,
    written: Arc<Mutex<Vec<u8>>>,
    calls: Arc<AtomicUsize>,
    blocked_entered: Option<mpsc::Sender<()>>,
    blocked_release: Option<mpsc::Receiver<()>>,
}

impl Write for FaultingPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        match self.fault {
            PendingFault::ShortWrite => {
                let partial = buf.len().min(5);
                self.written
                    .lock()
                    .expect("written")
                    .extend_from_slice(&buf[..partial]);
                self.axis.expire(&self.clocks, self.cutoff);
                Ok(partial)
            }
            PendingFault::Interrupted => {
                self.axis.expire(&self.clocks, self.cutoff);
                Err(io::ErrorKind::Interrupted.into())
            }
            PendingFault::LateBlockedWrite => {
                if let Some(entered) = self.blocked_entered.take() {
                    let _ = entered.send(());
                }
                if let Some(release) = self.blocked_release.take() {
                    release.recv_timeout(BOUND).expect("release blocked write");
                }
                self.written.lock().expect("written").extend_from_slice(buf);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn assert_pending_write_fault(fault: PendingFault, axis: ExpireAxis) {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let pipe = FaultingPipe {
        fault,
        axis,
        clocks: Arc::clone(&clocks),
        cutoff,
        written: Arc::clone(&written),
        calls: Arc::clone(&calls),
        blocked_entered: matches!(fault, PendingFault::LateBlockedWrite).then_some(entered_tx),
        blocked_release: matches!(fault, PendingFault::LateBlockedWrite).then_some(release_rx),
    };
    let worker = spawn_fake_worker(
        pipe,
        Arc::clone(&clocks),
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();
    let stdin = Arc::new(worker.stdin);
    let stdin_send = Arc::clone(&stdin);
    let send_task = tokio::spawn(async move {
        stdin_send
            .write_guarded(QUERY_STATUS.to_vec(), cutoff)
            .await
    });

    if matches!(fault, PendingFault::LateBlockedWrite) {
        entered_rx
            .recv_timeout(BOUND)
            .expect("blocked write entered");
        axis.expire(&clocks, cutoff);
        release_tx.send(()).unwrap();
    }

    assert_eq!(send_task.await.unwrap(), Err(GuardedWriteError::Poisoned));
    assert!(stdin.is_poisoned(), "channel must be poisoned");
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 1);
    let bytes = worker.written.lock().unwrap().clone();
    match fault {
        PendingFault::ShortWrite => assert_eq!(bytes, QUERY_STATUS[..5]),
        PendingFault::Interrupted => assert!(bytes.is_empty()),
        PendingFault::LateBlockedWrite => assert_eq!(bytes, QUERY_STATUS),
    }
    // Subsequent guarded write and re-entry refuse without touching the pipe.
    assert_eq!(
        stdin.write_guarded(CONT_CMD.to_vec(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
    assert_eq!(
        stdin.enter_guarded_mode().await,
        Err(GuardedWriteError::Poisoned)
    );
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 1);

    // Checked Job termination after poisoned write yields DirtyRelease.
    let job = Job::with_process_limit(64 << 20, None, Some(1)).unwrap();
    job.terminate().unwrap();
    let job_empty = matches!(job.active(), Ok(0));
    assert!(job_empty);
    let disposition = StopEvidence {
        guest_shutdown: false,
        clean_process_exit: false,
        process_exited: true,
        job_empty,
        workers_joined: true,
        artifacts_reopened: true,
    }
    .disposition();
    assert_eq!(disposition, StopDisposition::DirtyRelease);
    drop((stdin, worker.writer));
    finish_worker(worker.handle).await;
}

/// Pending write crosses either clock via short write, interruption, or a
/// blocked write that completes late: assert no retry, no next command, no
/// clean acknowledgement, channel poisoned, and dirty teardown disposition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_write_crossing_cutoff_poisons_with_no_retry_and_no_next_command() {
    for fault in [
        PendingFault::ShortWrite,
        PendingFault::Interrupted,
        PendingFault::LateBlockedWrite,
    ] {
        for axis in [ExpireAxis::Tokio, ExpireAxis::Uptime] {
            assert_pending_write_fault(fault, axis).await;
        }
    }
}

/// Control: an `Interrupted` OS write while all clocks remain open retries and
/// acknowledges cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_write_before_cutoff_retries_and_acknowledges_cleanly() {
    struct OnceInterrupted {
        calls: Arc<AtomicUsize>,
        written: Arc<Mutex<Vec<u8>>>,
    }
    impl Write for OnceInterrupted {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.calls.fetch_add(1, Ordering::AcqRel) == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.written.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker(
        OnceInterrupted {
            calls: Arc::clone(&calls),
            written: Arc::clone(&written),
        },
        clocks,
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();
    assert_eq!(
        worker
            .stdin
            .write_guarded(QUERY_STATUS.to_vec(), cutoff)
            .await,
        Ok(())
    );
    assert!(!worker.stdin.is_poisoned());
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 2);
    assert_eq!(*worker.written.lock().unwrap(), QUERY_STATUS);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

/// Blocker 2: if poison latches on the sender (e.g. an empty frame) while a
/// valid frame is already queued or parked in the worker, zero bytes are
/// written and every queued frame is refused with `Poisoned`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_frame_refuses_with_zero_bytes_after_sender_poisons_channel() {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        clocks,
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();

    // Park the worker right before writing frame 1, queue frame 2 behind it,
    // then poison the channel via an invalid empty guarded write on the sender.
    let (reached, release) = park_before_guarded_write(&worker.hooks);
    let reply1 = worker
        .stdin
        .enqueue_write_guarded(QUERY_STATUS.to_vec(), cutoff);
    reached
        .recv_timeout(BOUND)
        .expect("worker parked before frame 1");
    let reply2 = worker
        .stdin
        .enqueue_write_guarded(CONT_CMD.to_vec(), cutoff);
    assert_eq!(
        worker.stdin.write_guarded(Vec::new(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
    assert!(worker.stdin.is_poisoned());
    release.send(()).unwrap();

    assert_eq!(reply1.await.unwrap(), Err(GuardedWriteError::Poisoned));
    assert_eq!(reply2.await.unwrap(), Err(GuardedWriteError::Poisoned));
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 0);
    assert!(worker.written.lock().unwrap().is_empty());
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

struct OpenClocksShortWorkerPipe {
    written: Arc<Mutex<Vec<u8>>>,
    calls: Arc<AtomicUsize>,
}

impl Write for OpenClocksShortWorkerPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let partial = buf.len().min(5);
        self.written
            .lock()
            .expect("written")
            .extend_from_slice(&buf[..partial]);
        Ok(partial)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Blocker 3: a short OS pipe write while both clocks are open immediately
/// poisons the channel with no continuation write and refuses the next command.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_write_with_open_clocks_poisons_immediately_and_refuses_next_command() {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker(
        OpenClocksShortWorkerPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        clocks,
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();
    assert_eq!(
        worker
            .stdin
            .write_guarded(QUERY_STATUS.to_vec(), cutoff)
            .await,
        Err(GuardedWriteError::Poisoned)
    );
    assert!(worker.stdin.is_poisoned());
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 1);
    assert_eq!(*worker.written.lock().unwrap(), QUERY_STATUS[..5]);
    assert_eq!(
        worker.stdin.write_guarded(CONT_CMD.to_vec(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 1);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

/// Blocker 4: `enter_guarded_mode` closes unguarded startup writers atomically
/// BEFORE probing and dropping the startup reader, so a concurrent write
/// attempting to land between the empty-buffer check and reader drop gets
/// `BrokenPipe` and is never silently discarded after returning `Ok(())`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guarded_entry_closes_startup_writes_atomically_before_dropping_input() {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        clocks,
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );

    // Park enter_guarded right between `has_pending_input` and `drop(input.take())`.
    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    worker
        .hooks
        .set_before_drop_startup_input(Some(Arc::new(move || {
            let _ = reached_tx.send(());
            release_rx
                .lock()
                .expect("release lock")
                .recv_timeout(BOUND)
                .expect("release before drop");
        })));
    let enter_reply = worker.stdin.enqueue_enter_guarded();
    reached_rx
        .recv_timeout(BOUND)
        .expect("worker parked before dropping startup input");

    // A concurrent startup write attempted in the window MUST fail immediately
    // with BrokenPipe rather than returning Ok(()) and being silently dropped.
    let err = worker
        .writer
        .write_all(CONT_CMD)
        .await
        .expect_err("startup write in transition window must fail with BrokenPipe");
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    release_tx.send(()).unwrap();
    assert_eq!(enter_reply.await.unwrap(), Ok(()));
    assert!(worker.written.lock().unwrap().is_empty());

    // Subsequent guarded write succeeds cleanly.
    assert_eq!(
        worker
            .stdin
            .write_guarded(QUERY_STATUS.to_vec(), cutoff)
            .await,
        Ok(())
    );
    assert_eq!(*worker.written.lock().unwrap(), QUERY_STATUS);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

/// Control: `FRESHNESS` startup gate rejection stays intact alongside the
/// guarded stdin worker.
#[test]
fn startup_gate_freshness_refusal_stays_intact() {
    let base = std::time::Instant::now();
    let gate = DispatchGate::default();
    *gate.test.clock.lock().unwrap() = Some(base + FRESHNESS);
    assert_eq!(gate.arm(base), Err(NativeRefusal::ReservesUnverified));
}
