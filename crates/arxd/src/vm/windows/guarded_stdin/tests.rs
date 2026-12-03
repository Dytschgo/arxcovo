use super::{StartupStdinWriter, run_guarded_stdin_worker, startup_stdin_pair};
use crate::{
    service::Shutdown,
    vm::{
        qmp::guarded_stdin::{
            ClockSource, GuardedStdin, GuardedStdinQueue, GuardedWorkerHooks, GuardedWriteError,
            PipeCancellation, TrialCutoff,
        },
        runtime::{FRESHNESS, NativeRefusal, StopDisposition, StopEvidence},
        windows::{
            Dispatch, DispatchGate, Job, PipeInput, ReleaseChild, Worker, WorkerSet,
            attach_stdio_with_guarded, release_checked_child, start_stdio,
            tests::{fixture_launch, fixture_sleeper_launch, fixture_stdio, queued},
        },
    },
};
use std::{
    future::{Future, poll_fn},
    io::{self, IoSlice, Write},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex},
    time::Instant,
};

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
    spawn_fake_worker_with_clocks(pipe, clocks, cancel, written, write_calls)
}

fn spawn_fake_worker_with_clocks<P: Write + Send + 'static>(
    pipe: P,
    clocks: Arc<dyn ClockSource>,
    cancel: Shutdown,
    written: Arc<Mutex<Vec<u8>>>,
    write_calls: Arc<AtomicUsize>,
) -> SpawnedFakeWorker {
    let (writer, input, startup_gate) = startup_stdin_pair();
    let gate = Arc::new(DispatchGate::default());
    let hooks = Arc::new(GuardedWorkerHooks::default());
    let (stdin, queue) = GuardedStdinQueue::pair_with_hooks(clocks, Arc::clone(&hooks));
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

struct ParkOnPostWriteTokioClocks {
    tokio_now: Instant,
    uptime_ms: u64,
    tokio_calls: AtomicUsize,
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl ClockSource for ParkOnPostWriteTokioClocks {
    fn tokio_now(&self) -> Instant {
        let call = self.tokio_calls.fetch_add(1, Ordering::AcqRel) + 1;
        // Call 1 is pre-write; call 2 is post-write AFTER post-write
        // `caller_closed()` returned false, right before `ack.send(Ok(()))`.
        if call == 2 {
            if let Some(tx) = self.entered.lock().expect("entered").take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().expect("release").take() {
                rx.recv_timeout(BOUND)
                    .expect("release post-write tokio check");
            }
        }
        self.tokio_now
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_ms
    }
}

/// If the caller drops its acknowledgement channel while the worker is in the
/// post-write recheck so `ack.send(Ok(()))` fails, the worker must latch poison,
/// reject every queued/future frame with zero further OS writes, and exit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_ack_during_post_write_check_poisons_channel_and_refuses_next_frame() {
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let clocks = Arc::new(ParkOnPostWriteTokioClocks {
        tokio_now: now,
        uptime_ms: 1_000,
        tokio_calls: AtomicUsize::new(0),
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
    });
    let cancel = Shutdown::default();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker_with_clocks(
        RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        Arc::clone(&clocks) as Arc<dyn ClockSource>,
        cancel,
        Arc::clone(&written),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();

    let reply1 = worker
        .stdin
        .enqueue_write_guarded(QUERY_STATUS.to_vec(), cutoff);
    entered_rx
        .recv_timeout(BOUND)
        .expect("worker parked inside post-write uptime_ms");
    // Caller disappears AFTER post-write `caller_closed()` returned false.
    drop(reply1);
    let reply2 = worker
        .stdin
        .enqueue_write_guarded(CONT_CMD.to_vec(), cutoff);
    release_tx.send(()).unwrap();

    assert_eq!(reply2.await.unwrap(), Err(GuardedWriteError::Poisoned));
    assert!(worker.stdin.is_poisoned());
    assert_eq!(
        worker
            .stdin
            .write_guarded(POWERDOWN_CMD.to_vec(), cutoff)
            .await,
        Err(GuardedWriteError::Poisoned)
    );
    assert_eq!(worker.write_calls.load(Ordering::Acquire), 1);
    assert_eq!(*worker.written.lock().unwrap(), QUERY_STATUS);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

struct ExpireOnUptimeCall {
    tokio_now: Instant,
    open_uptime_ms: u64,
    expired_uptime_ms: u64,
    expire_on_call: usize,
    calls: AtomicUsize,
}

impl ClockSource for ExpireOnUptimeCall {
    fn tokio_now(&self) -> Instant {
        self.tokio_now
    }

    fn uptime_ms(&self) -> u64 {
        let call = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
        if call >= self.expire_on_call {
            self.expired_uptime_ms
        } else {
            self.open_uptime_ms
        }
    }
}

fn report_nested_job_skip() {
    assert!(
        std::env::var_os("CI").is_none_or(|value| value != "true"),
        "nested Job creation is required when CI=true"
    );
    eprintln!("SKIPPED: nested Job unsupported");
}

/// Real live `fixture_sleeper` child held in a real Windows Job: a post-write
/// cutoff poison on its guarded stdin pipe leads `release_checked_child` to
/// terminate the live owning Job, verify exit + empty Job + joined workers,
/// and return `DirtyRelease` (never `CleanRelease`), even if the caller passes
/// `guest_shutdown = true, clean_process_exit = true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poisoned_guarded_worker_terminates_owning_live_job_through_checked_release() {
    let Some((mut child, parent_io)) = fixture_sleeper_launch() else {
        report_nested_job_skip();
        return;
    };
    let pid = child.verify_live().unwrap();
    assert_eq!(child.job.active().unwrap(), 1);
    child.resume().unwrap();

    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = Arc::new(ExpireOnUptimeCall {
        tokio_now: now,
        open_uptime_ms: 1_000,
        expired_uptime_ms: 5_000,
        expire_on_call: 2,
        calls: AtomicUsize::new(0),
    });
    let gate = Arc::new(DispatchGate::default());
    let (stdin, queue) = GuardedStdinQueue::pair(Arc::clone(&clocks) as Arc<dyn ClockSource>);
    let poisoned = Arc::clone(&queue.poisoned);
    let mut workers = WorkerSet::default();
    let (mut read, write) =
        attach_stdio_with_guarded(parent_io, Arc::clone(&gate), Some(queue), &mut workers).unwrap();

    let mut seen = Vec::new();
    let mut chunk = [0u8; 256];
    tokio::time::timeout(BOUND, async {
        while !seen.windows(13).any(|window| window == b"ARX_JOB_READY") {
            let count = read.read(&mut chunk).await.expect("read sleeper stdout");
            assert!(count > 0 && seen.len() < 4096, "sleeper readiness absent");
            seen.extend_from_slice(&chunk[..count]);
        }
    })
    .await
    .expect("sleeper ready within bound");
    assert!(
        !child.exited().unwrap(),
        "sleeper must be live before poison"
    );
    assert_eq!(child.verify_live().unwrap(), pid);
    assert!(child.job.active().unwrap() >= 1);

    stdin.enter_guarded_mode().await.unwrap();
    assert_eq!(
        stdin.write_guarded(CONT_CMD.to_vec(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
    assert!(stdin.is_poisoned());
    assert_eq!(clocks.calls.load(Ordering::Acquire), 2);
    assert!(
        !child.exited().unwrap(),
        "sleeper must remain live until checked release terminates its Job"
    );
    assert_eq!(child.verify_live().unwrap(), pid);
    assert!(child.job.active().unwrap() >= 1);

    drop((stdin, read, write));
    let mut workers_ended = None;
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
    assert!(
        child.exited().unwrap(),
        "checked release must terminate live sleeper"
    );
    assert_eq!(child.job.active().unwrap(), 0, "owning Job must be empty");
    assert!(workers_ended.is_some());
}

/// `PipeInput::Direct` preserves `is_write_vectored` / `poll_write_vectored`
/// passthrough identically to `DuplexStream`, and `PipeInput::Guarded` rejects
/// vectored writes with `BrokenPipe` once guarded mode closes the startup gate.
#[tokio::test]
async fn pipe_input_direct_preserves_vectored_write_passthrough() {
    let (client, mut server) = duplex(256);
    let expected_vectored = client.is_write_vectored();
    let mut direct = PipeInput::Direct(client);
    assert_eq!(direct.is_write_vectored(), expected_vectored);

    let slices = [IoSlice::new(b"hello "), IoSlice::new(b"vectored")];
    let written = poll_fn(|cx| Pin::new(&mut direct).poll_write_vectored(cx, &slices))
        .await
        .expect("vectored write on PipeInput::Direct");
    assert!(written > 0);
    let mut got = vec![0u8; written];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, &b"hello vectored"[..written]);

    let (writer, mut startup_reader, gate) = startup_stdin_pair();
    let mut guarded = PipeInput::Guarded(writer);
    assert_eq!(guarded.is_write_vectored(), expected_vectored);
    let written = poll_fn(|cx| Pin::new(&mut guarded).poll_write_vectored(cx, &slices))
        .await
        .expect("startup vectored write before guarded mode");
    assert!(written > 0);
    let mut startup_got = vec![0u8; written];
    startup_reader.read_exact(&mut startup_got).await.unwrap();
    assert_eq!(startup_got, &b"hello vectored"[..written]);

    gate.close();
    let err = poll_fn(|cx| Pin::new(&mut guarded).poll_write_vectored(cx, &slices))
        .await
        .expect_err("vectored write after guarded close must fail");
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

struct ParkFirstWritePipe {
    release: Option<mpsc::Receiver<()>>,
    written: Arc<Mutex<Vec<Vec<u8>>>>,
    calls: Arc<AtomicUsize>,
}

impl Write for ParkFirstWritePipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(release) = self.release.take() {
            release
                .recv_timeout(BOUND)
                .expect("release parked first write");
        }
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.written.lock().expect("written").push(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct WakeSignal(mpsc::Sender<()>);

impl Wake for WakeSignal {
    fn wake(self: Arc<Self>) {
        let _ = self.0.send(());
    }
}

/// Blocker 2: if the worker publishes `Ok(())` on the ack channel and the
/// caller future is dropped BEFORE polling and consuming that ack, the caller's
/// drop guard must latch poison so every subsequent frame is refused with zero
/// bytes written (covered for both `write_guarded` and `enter_guarded_mode`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_ack_dropped_before_polling_poisons_channel_and_refuses_next_frame() {
    let now = Instant::now();
    let cutoff = TrialCutoff::monotonic(now + Duration::from_secs(5));
    let clocks = MockClocks::new(now, 1_000);
    let (release_tx, release_rx) = mpsc::channel();
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker(
        ParkFirstWritePipe {
            release: Some(release_rx),
            written: Arc::clone(&written),
            calls: Arc::clone(&calls),
        },
        clocks,
        Shutdown::default(),
        Arc::new(Mutex::new(Vec::new())),
        Arc::clone(&calls),
    );
    worker.stdin.enter_guarded_mode().await.unwrap();

    let (wake_tx, wake_rx) = mpsc::channel();
    let waker = Waker::from(Arc::new(WakeSignal(wake_tx)));
    let mut pending = Box::pin(worker.stdin.write_guarded(b"first".to_vec(), cutoff));
    assert_eq!(
        pending.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    );
    release_tx.send(()).unwrap();
    // Wait until the worker publishes `ack.send(Ok(()))` and wakes the future.
    wake_rx.recv_timeout(BOUND).expect("ack published wake");
    // Drop the future WITHOUT polling or consuming the published `Ok(())`.
    drop(pending);

    assert!(worker.stdin.is_poisoned());
    assert_eq!(
        worker.stdin.write_guarded(b"second".to_vec(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(*written.lock().unwrap(), vec![b"first".to_vec()]);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

/// Blocker 2 (`enter_guarded_mode`): dropping `enter_guarded_mode()` after the
/// worker published `Ok(())` without polling poisons the channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_enter_guarded_ack_dropped_before_polling_poisons_channel() {
    let now = Instant::now();
    let cutoff = TrialCutoff::monotonic(now + Duration::from_secs(5));
    let clocks = MockClocks::new(now, 1_000);
    let written_buf = Arc::new(Mutex::new(Vec::new()));
    let enter_calls = Arc::new(AtomicUsize::new(0));
    let worker = spawn_fake_worker(
        RecordingPipe {
            written: Arc::clone(&written_buf),
            calls: Arc::clone(&enter_calls),
        },
        clocks,
        Shutdown::default(),
        Arc::clone(&written_buf),
        Arc::clone(&enter_calls),
    );
    let (enter_park_tx, enter_park_rx) = mpsc::channel();
    let (enter_rel_tx, enter_rel_rx) = mpsc::channel::<()>();
    let enter_rel_rx = Mutex::new(enter_rel_rx);
    worker
        .hooks
        .set_before_drop_startup_input(Some(Arc::new(move || {
            let _ = enter_park_tx.send(());
            enter_rel_rx
                .lock()
                .expect("rel lock")
                .recv_timeout(BOUND)
                .expect("release enter");
        })));
    let (wake_tx, wake_rx) = mpsc::channel();
    let waker = Waker::from(Arc::new(WakeSignal(wake_tx)));
    let mut enter_fut = Box::pin(worker.stdin.enter_guarded_mode());
    assert_eq!(
        enter_fut.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    );
    enter_park_rx
        .recv_timeout(BOUND)
        .expect("worker parked in enter_guarded");
    enter_rel_tx.send(()).unwrap();
    wake_rx
        .recv_timeout(BOUND)
        .expect("enter_guarded ack published wake");
    drop(enter_fut);
    assert!(worker.stdin.is_poisoned());
    assert_eq!(
        worker.stdin.write_guarded(CONT_CMD.to_vec(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
    assert_eq!(enter_calls.load(Ordering::Acquire), 0);
    drop((worker.stdin, worker.writer));
    finish_worker(worker.handle).await;
}

async fn spawn_cleanly_exited_fixture_child() -> Option<(crate::vm::windows::Child, WorkerSet)> {
    let Some((mut child, parent_io)) = fixture_launch(0) else {
        report_nested_job_skip();
        return None;
    };
    let (mut read, mut write, workers) =
        start_stdio(parent_io, Arc::new(DispatchGate::default())).unwrap();
    child.resume().unwrap();
    let mut seen = Vec::new();
    let mut chunk = [0u8; 256];
    tokio::time::timeout(BOUND, async {
        while !seen.windows(13).any(|window| window == b"ARX_JOB_READY") {
            let count = read.read(&mut chunk).await.expect("read fixture stdout");
            assert!(count > 0 && seen.len() < 4096, "fixture readiness absent");
            seen.extend_from_slice(&chunk[..count]);
        }
    })
    .await
    .expect("fixture ready");
    write.write_all(&[42]).await.unwrap();
    child.reap(Instant::now() + BOUND).await.unwrap();
    assert_eq!(child.job.active().unwrap(), 0);
    drop((read, write));
    Some((child, workers))
}

// Exercise the actual launch owner and field destructors, with a real Job and
// pipe workers. The temporary directory stands in for launch inventory.
async fn with_guarded_owner(
    exit_cleanly: bool,
    exercise: impl AsyncFnOnce(crate::vm::windows::CheckedLaunchCore<'_>, GuardedStdin),
) {
    use crate::vm::windows::{
        CheckedLaunchCore, LocalPath, PathPin, PlanKind, StockLaunch, VmToken, WorkspaceCustody,
        qualification::inventory::Bundle,
    };

    let Some((child, pipes)) = fixture_launch(0) else {
        report_nested_job_skip();
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let slot = std::fs::File::create(dir.path().join("slot")).unwrap();
    let path = LocalPath::parse(dir.path().to_str().unwrap()).unwrap();
    let bundle = Bundle::empty_fixture(&path);
    let token = VmToken::test_current_user();
    let gate = Arc::new(DispatchGate::default());
    let (stdin, queue) = GuardedStdinQueue::pair(MockClocks::new(Instant::now(), 1_000));
    let flag = Arc::clone(&queue.poisoned);
    let mut workers = WorkerSet::default();
    let (_output, mut input) =
        attach_stdio_with_guarded(pipes, Arc::clone(&gate), Some(queue), &mut workers).unwrap();
    let mut core = CheckedLaunchCore {
        child,
        workers,
        shutdown_observed: None,
        workers_ended: None,
        gate,
        guarded_poisoned: Some(flag),
        pins: Arc::new([]),
        setup_vars_handoff: None,
        writers: Vec::new(),
        memory: 0,
        cpu_rate: 0,
        stock: StockLaunch {
            bundle: &bundle,
            token: &token,
            cwd: PathPin::open(&path, true, false).unwrap(),
        },
        workspace: WorkspaceCustody::production(&bundle.root, &slot).unwrap(),
        finalization: None,
        kind: PlanKind::PublicEgressBoot,
        installer: None,
    };
    core.child.resume().unwrap();
    if exit_cleanly {
        input.write_all(&[42]).await.unwrap();
        core.child.reap(Instant::now() + BOUND).await.unwrap();
        assert_eq!(core.child.exit_code(), Ok(0));
    }
    exercise(core, stdin).await;
}

#[tokio::test]
async fn dropping_owner_after_checked_release_preserves_clean_disposition() {
    with_guarded_owner(true, async |mut core, stdin| {
        let (release, writers) = core
            .release_evidence_held(true, true, Instant::now() + BOUND, || true)
            .await;
        drop(core);
        assert!(!stdin.is_poisoned());
        assert!(writers.is_some());
        assert_eq!(release, StopDisposition::CleanRelease);
    })
    .await;
}

#[tokio::test]
async fn dropping_live_guarded_owner_poisons_terminates_and_wakes_idle_workers() {
    with_guarded_owner(false, async |core, stdin| {
        let job = Job(core.child.job.0.try_clone().unwrap());
        assert_eq!(job.active().unwrap(), 1);
        let stopped = crate::vm::windows::WorkerShutdown::from(&core.workers.cancel);
        // Retain both the Job and the channel across owner Drop.
        stdin.enter_guarded_mode().await.unwrap();
        drop(core);
        assert!(stdin.is_poisoned());
        assert!(stopped.is_cancelled());
        tokio::time::timeout(BOUND, async {
            stopped.cancelled().await;
            while job.active().unwrap() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn dropping_quarantined_owner_poisons_without_waiting_for_watch_reader() {
    with_guarded_owner(true, async |mut core, stdin| {
        let (release, writers) = core
            .release_evidence_held(true, true, Instant::now() + BOUND, || false)
            .await;
        assert_eq!(release, StopDisposition::ChargedQuarantine);
        assert!(writers.is_none());
        assert!(!stdin.is_poisoned());
        let observer = core.workers.cancel.subscribe();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let _read = observer.borrow();
            ready_tx.send(()).unwrap();
            done_rx.recv_timeout(BOUND).is_ok()
        });
        ready_rx.recv_timeout(BOUND).unwrap();
        drop(core);
        let _ = done_tx.send(());
        assert!(
            reader.join().unwrap(),
            "owner Drop blocked on a watch reader"
        );
        assert!(stdin.is_poisoned());
    })
    .await;
}

/// Blocker 1: poison latched DURING async writer verification (after `reap`
/// and `workers.join_all` already succeeded on a cleanly exited child) MUST
/// still prevent `CleanRelease` and yield `DirtyRelease` (or `ChargedQuarantine`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poison_latched_during_release_verification_refuses_clean_release() {
    let Some((mut child, mut workers)) = spawn_cleanly_exited_fixture_child().await else {
        return;
    };
    let clocks = MockClocks::new(Instant::now(), 1_000);
    let (stdin, queue) = GuardedStdinQueue::pair(clocks);
    let poisoned = Arc::clone(&queue.poisoned);
    drop(queue);

    let mut workers_ended = None;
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
        move || {
            // Latch poison inside the async writer-verification callback.
            stdin.poison();
            true
        },
    )
    .await;

    assert!(poisoned.load(Ordering::Acquire));
    assert_eq!(disposition, StopDisposition::DirtyRelease);
    assert!(held.is_some());
}

/// Dropping a `release_checked_child` future mid-await latches guarded poison
/// so any subsequent retry on the same launch can never return `CleanRelease`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_release_future_poisons_guarded_channel_and_prevents_clean_retry() {
    let Some((mut child, mut workers)) = spawn_cleanly_exited_fixture_child().await else {
        return;
    };
    let clocks = MockClocks::new(Instant::now(), 1_000);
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
        // Drop the release future mid-await while reopen worker is parked.
        drop(release_fut);
    }
    let _ = release_tx.send(());
    assert!(stdin.is_poisoned());

    // Any subsequent release retry must see poison and refuse `CleanRelease`.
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

/// Early error in `attach_stdio_with_guarded` (before ownership transfers)
/// latches poison on the shared guarded-stdin handle.
#[test]
fn early_attach_error_poisons_guarded_channel() {
    let clocks = {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let now = rt.block_on(async { Instant::now() });
        MockClocks::new(now, 1_000)
    };
    let (stdin, queue) = GuardedStdinQueue::pair(clocks);
    let (_child_io, parent_io) = fixture_stdio();
    let mut workers = WorkerSet::default();
    // Outside any Tokio runtime, `attach_stdio_with_guarded` returns an error
    // immediately and must poison the shared handle before returning.
    assert!(
        attach_stdio_with_guarded(
            parent_io,
            Arc::new(DispatchGate::default()),
            Some(queue),
            &mut workers
        )
        .is_err()
    );
    assert!(stdin.is_poisoned());
}

#[derive(Clone, Copy, Debug)]
enum PostWriteVerifierAxis {
    MonotonicDeadline,
    BootUptime,
    Cancellation,
    Poison,
    CallerClosed,
}

/// Regression test on the real `GuardedStdin` worker path: closing any guard
/// (both clocks, cancel, poison, or caller-closed) during the post-write route
/// verifier must poison the worker channel and never acknowledge `Ok(())`.
#[tokio::test]
async fn guard_closing_during_post_write_verifier_poisons_worker_channel() {
    let frame = b"{\"execute\":\"cont\",\"id\":2}\r\n";
    let now = Instant::now();
    let deadline = now + Duration::from_secs(5);
    let cutoff = TrialCutoff::capture(deadline, 5_000);

    for axis in [
        PostWriteVerifierAxis::MonotonicDeadline,
        PostWriteVerifierAxis::BootUptime,
        PostWriteVerifierAxis::Cancellation,
        PostWriteVerifierAxis::Poison,
        PostWriteVerifierAxis::CallerClosed,
    ] {
        let clocks = MockClocks::new(now, 1_000);
        let cancel = Shutdown::default();
        let written = Arc::new(Mutex::new(Vec::new()));
        let write_calls = Arc::new(AtomicUsize::new(0));
        let pipe = RecordingPipe {
            written: Arc::clone(&written),
            calls: Arc::clone(&write_calls),
        };
        let spawned = spawn_fake_worker(
            pipe,
            Arc::clone(&clocks),
            cancel.clone(),
            written,
            write_calls,
        );
        spawned.stdin.enter_guarded_mode().await.unwrap();
        let poison_flag = spawned.stdin.poison_flag();
        let verifier_calls = Arc::new(AtomicUsize::new(0));
        let ack_slot = Arc::new(Mutex::new(None));
        let calls_in_verifier = Arc::clone(&verifier_calls);
        let clocks_in_verifier = Arc::clone(&clocks);
        let cancel_in_verifier = cancel.clone();
        let poison_in_verifier = Arc::clone(&poison_flag);
        let ack_in_verifier = Arc::clone(&ack_slot);
        let verifier: Box<crate::vm::qmp::guarded_stdin::WriteVerifier> = Box::new(move || {
            if calls_in_verifier.fetch_add(1, Ordering::AcqRel) == 1 {
                match axis {
                    PostWriteVerifierAxis::MonotonicDeadline => {
                        clocks_in_verifier.set_tokio(deadline);
                    }
                    PostWriteVerifierAxis::BootUptime => clocks_in_verifier.set_uptime(5_000),
                    PostWriteVerifierAxis::Cancellation => cancel_in_verifier.cancel(),
                    PostWriteVerifierAxis::Poison => {
                        poison_in_verifier.store(true, Ordering::Release);
                    }
                    PostWriteVerifierAxis::CallerClosed => {
                        drop(ack_in_verifier.lock().expect("ack slot").take());
                    }
                }
            }
            true
        });

        if matches!(axis, PostWriteVerifierAxis::CallerClosed) {
            let (reached_rx, release_tx) = park_before_guarded_write(&spawned.hooks);
            let reply = spawned.stdin.enqueue_write_guarded_verified(
                frame.to_vec(),
                cutoff,
                Some(verifier),
            );
            *ack_slot.lock().expect("ack slot") = Some(reply);
            let queued = spawned
                .stdin
                .enqueue_write_guarded(b"{}\r\n".to_vec(), cutoff);
            reached_rx
                .recv_timeout(BOUND)
                .expect("worker reached write");
            let _ = release_tx.send(());
            assert_eq!(queued.await.unwrap(), Err(GuardedWriteError::Poisoned));
        } else {
            let result = spawned
                .stdin
                .write_guarded_verified(frame.to_vec(), cutoff, Some(verifier))
                .await;
            assert_eq!(
                result,
                Err(GuardedWriteError::Poisoned),
                "{axis:?} closing during post-write verifier must return Poisoned"
            );
        }

        assert!(
            spawned.stdin.is_poisoned(),
            "{axis:?} closing during post-write verifier must poison channel"
        );
        assert_eq!(verifier_calls.load(Ordering::Acquire), 2);
        assert_eq!(spawned.write_calls.load(Ordering::Acquire), 1);
        assert_eq!(*spawned.written.lock().expect("written"), frame);
        assert_eq!(
            spawned
                .stdin
                .write_guarded(b"{}\r\n".to_vec(), cutoff)
                .await,
            Err(GuardedWriteError::Poisoned)
        );
        drop(spawned.writer);
        drop(spawned.stdin);
        finish_worker(spawned.handle).await;
    }
}

mod drift_tests;
