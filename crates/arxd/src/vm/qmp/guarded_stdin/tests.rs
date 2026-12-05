use super::{
    ClockSource, GuardedStdinCmd, GuardedStdinQueue, GuardedWriteError, GuardedWriteOutcome,
    MAX_GUARDED_FRAME_BYTES, TrialCutoff, write_guarded_pipe,
};
use crate::service::Shutdown;
use std::{
    cell::Cell,
    io::{self, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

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

#[tokio::test(start_paused = true)]
async fn trial_cutoff_projects_tokio_before_uptime_and_closes_on_either_clock() {
    let t0 = Instant::now();
    let u0 = 10_000u64;
    let cutoff_uptime = u0 + 500;
    let gap_ms = 200u64;
    let step = Cell::new(0u8);
    let projected = TrialCutoff::project(
        || {
            assert_eq!(step.get(), 0);
            step.set(1);
            t0
        },
        || {
            assert_eq!(step.get(), 1);
            step.set(2);
            u0 + gap_ms
        },
        cutoff_uptime,
    );
    assert_eq!(step.get(), 2);
    assert_eq!(projected.uptime_ms(), Some(cutoff_uptime));
    assert_eq!(projected.deadline(), t0 + Duration::from_millis(300));
    assert!(projected.deadline() <= t0 + Duration::from_millis(500));

    let clocks = MockClocks::new(t0, u0);
    assert!(projected.open(t0, u0));
    assert!(!projected.open(projected.deadline(), u0));
    assert!(!projected.open(t0, cutoff_uptime));
    assert!(projected.is_open(&*clocks));
    // Equality on Tokio clock closes even while uptime is open.
    clocks.set_tokio(projected.deadline());
    assert!(!projected.is_open(&*clocks));
    // Equality on uptime clock closes even while Tokio clock is open.
    clocks.set_tokio(t0);
    clocks.set_uptime(cutoff_uptime);
    assert!(!projected.is_open(&*clocks));

    // Monotonic-only cutoff checks Tokio clock alone when uptime is absent.
    let mono = TrialCutoff::monotonic(t0 + Duration::from_millis(200));
    assert_eq!(mono.uptime_ms(), None);
    assert!(mono.is_open(&*clocks));
    clocks.set_tokio(mono.deadline());
    assert!(!mono.is_open(&*clocks));

    // Restrict never extends either clock and preserves a carried uptime bound.
    let longer = TrialCutoff::capture(t0 + Duration::from_secs(30), u0 + 30_000);
    assert_eq!(projected.restrict(longer), projected);
    assert_eq!(projected.restrict(mono).uptime_ms(), Some(cutoff_uptime));
    assert_eq!(projected.restrict(mono).deadline(), mono.deadline());
    assert_eq!(
        projected.restrict_deadline(t0 + Duration::from_secs(30)),
        projected
    );
}

#[tokio::test(start_paused = true)]
async fn write_guarded_pipe_rejects_expired_dropped_and_oversized_before_write() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(1), 2_000);
    let cancel = Shutdown::default();
    let poisoned = AtomicBool::new(false);

    // Expired before first write -> 0 OS calls, 0 bytes.
    let clocks = MockClocks::new(cutoff.deadline(), 1_000);
    let mut buf = Vec::new();
    assert_eq!(
        write_guarded_pipe(
            &mut buf,
            frame,
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::ExpiredBeforeWrite
    );
    assert!(buf.is_empty());

    // Uptime expired before first write -> 0 OS calls, 0 bytes.
    clocks.set_tokio(t0);
    clocks.set_uptime(cutoff.uptime_ms().unwrap());
    assert_eq!(
        write_guarded_pipe(
            &mut buf,
            frame,
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::ExpiredBeforeWrite
    );
    assert!(buf.is_empty());

    // Caller dropped before first write -> 0 bytes.
    clocks.set_uptime(1_000);
    assert_eq!(
        write_guarded_pipe(
            &mut buf,
            frame,
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || true,
        ),
        GuardedWriteOutcome::CancelledBeforeWrite
    );
    assert!(buf.is_empty());

    // Oversized frame is refused with zero bytes.
    let big = vec![b'a'; MAX_GUARDED_FRAME_BYTES + 1];
    assert_eq!(
        write_guarded_pipe(&mut buf, &big, cutoff, &*clocks, &poisoned, &cancel, || {
            false
        },),
        GuardedWriteOutcome::Poisoned
    );
    assert!(buf.is_empty());
}

struct ShortPipe {
    clocks: Arc<MockClocks>,
    cutoff: TrialCutoff,
    calls: AtomicUsize,
    written: Vec<u8>,
}

impl Write for ShortPipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.written.extend_from_slice(&data[..4]);
        self.clocks.set_uptime(self.cutoff.uptime_ms().unwrap());
        Ok(4)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct InterruptedPipe {
    clocks: Arc<MockClocks>,
    cutoff: TrialCutoff,
    calls: AtomicUsize,
}

impl Write for InterruptedPipe {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.clocks.set_tokio(self.cutoff.deadline());
        Err(io::ErrorKind::Interrupted.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct LateFullPipe {
    clocks: Arc<MockClocks>,
    cutoff: TrialCutoff,
    written: Vec<u8>,
}

impl Write for LateFullPipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(data);
        self.clocks.set_uptime(self.cutoff.uptime_ms().unwrap());
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn write_guarded_pipe_poisons_on_short_interrupted_and_late_writes() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(1), 2_000);
    let cancel = Shutdown::default();
    let poisoned = AtomicBool::new(false);
    let clocks = MockClocks::new(t0, 1_000);

    let mut short = ShortPipe {
        clocks: Arc::clone(&clocks),
        cutoff,
        calls: AtomicUsize::new(0),
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut short,
            frame,
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(short.calls.load(Ordering::Acquire), 1);
    assert_eq!(short.written, &frame[..4]);

    clocks.set_tokio(t0);
    clocks.set_uptime(1_000);
    let mut interrupted = InterruptedPipe {
        clocks: Arc::clone(&clocks),
        cutoff,
        calls: AtomicUsize::new(0),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut interrupted,
            frame,
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(interrupted.calls.load(Ordering::Acquire), 1);

    clocks.set_tokio(t0);
    clocks.set_uptime(1_000);
    let mut late = LateFullPipe {
        clocks: Arc::clone(&clocks),
        cutoff,
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut late,
            frame,
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(late.written, frame);
}

/// Advances the monotonic clock to `expire_at` during `uptime_ms()` to prove
/// `is_open` samples the monotonic clock LAST (and skips `uptime_ms()` for
/// monotonic-only cutoffs).
struct UptimeAdvancesMonotonicClocks {
    tokio_now: Mutex<Instant>,
    expire_at: Instant,
    uptime_ms: u64,
    uptime_calls: AtomicUsize,
}

impl ClockSource for UptimeAdvancesMonotonicClocks {
    fn tokio_now(&self) -> Instant {
        *self.tokio_now.lock().expect("clock mutex")
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_calls.fetch_add(1, Ordering::AcqRel);
        *self.tokio_now.lock().expect("clock mutex") = self.expire_at;
        self.uptime_ms
    }
}

/// Blocker 1: the pre-write decision samples uptime (only when carried) BEFORE
/// sampling the monotonic clock LAST, immediately before `pipe.write`, and
/// runs `caller_closed` before the final clock check.
#[tokio::test(start_paused = true)]
async fn pre_write_samples_monotonic_clock_last_and_skips_uptime_for_monotonic_only() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(1);
    let dual = TrialCutoff::capture(deadline, 2_000);
    let cancel = Shutdown::default();
    let poisoned = AtomicBool::new(false);

    // Case 1 (dual-clock): monotonic reaches `deadline` during `uptime_ms()`.
    // Final monotonic read must see `deadline` and refuse with 0 bytes written.
    let clocks = UptimeAdvancesMonotonicClocks {
        tokio_now: Mutex::new(deadline - Duration::from_millis(1)),
        expire_at: deadline,
        uptime_ms: 1_999,
        uptime_calls: AtomicUsize::new(0),
    };
    let mut buf = Vec::new();
    assert_eq!(
        write_guarded_pipe(&mut buf, frame, dual, &clocks, &poisoned, &cancel, || false,),
        GuardedWriteOutcome::ExpiredBeforeWrite
    );
    assert!(buf.is_empty(), "must write zero bytes at monotonic cutoff");
    assert_eq!(clocks.uptime_calls.load(Ordering::Acquire), 1);

    // Case 2 (monotonic-only): `uptime_ms()` is never called at all.
    let mono = TrialCutoff::monotonic(deadline);
    let mono_clocks = UptimeAdvancesMonotonicClocks {
        tokio_now: Mutex::new(deadline - Duration::from_millis(1)),
        expire_at: deadline,
        uptime_ms: 9_999,
        uptime_calls: AtomicUsize::new(0),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut buf,
            frame,
            mono,
            &mono_clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Written
    );
    assert_eq!(mono_clocks.uptime_calls.load(Ordering::Acquire), 0);
    assert_eq!(buf, frame);

    // Case 3: monotonic clock expires during `caller_closed()` before final clock check.
    buf.clear();
    let edge_clocks = MockClocks::new(t0, 1_999);
    assert_eq!(
        write_guarded_pipe(
            &mut buf,
            frame,
            dual,
            &*edge_clocks,
            &poisoned,
            &cancel,
            || {
                edge_clocks.set_tokio(deadline);
                false
            }
        ),
        GuardedWriteOutcome::ExpiredBeforeWrite
    );
    assert!(buf.is_empty());
}

struct OpenClocksShortPipe {
    calls: AtomicUsize,
    written: Vec<u8>,
}

impl Write for OpenClocksShortPipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let partial = data.len().min(5);
        self.written.extend_from_slice(&data[..partial]);
        Ok(partial)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Blocker 3: ANY short write poisons immediately even while both clocks stay
/// wide open, with zero continuation writes and zero clean acknowledgement.
#[tokio::test(start_paused = true)]
async fn short_write_with_open_clocks_immediately_poisons_without_continuation() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(t0, 1_000);
    let cancel = Shutdown::default();
    let poisoned = AtomicBool::new(false);
    let mut pipe = OpenClocksShortPipe {
        calls: AtomicUsize::new(0),
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut pipe,
            frame,
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(pipe.calls.load(Ordering::Acquire), 1);
    assert_eq!(pipe.written, &frame[..5]);
}

struct PoisonDuringWritePipe {
    poisoned: Arc<AtomicBool>,
    written: Vec<u8>,
}

impl Write for PoisonDuringWritePipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(data);
        self.poisoned.store(true, Ordering::Release);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Blocker 2: `write_guarded_pipe` checks `poisoned` before writing (zero bytes)
/// and again after writing (refusing clean acknowledgement).
#[tokio::test(start_paused = true)]
async fn write_guarded_pipe_stops_when_poisoned_before_or_after_write() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(t0, 1_000);
    let cancel = Shutdown::default();

    let pre_poisoned = AtomicBool::new(true);
    let mut buf = Vec::new();
    assert_eq!(
        write_guarded_pipe(
            &mut buf,
            frame,
            cutoff,
            &*clocks,
            &pre_poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert!(buf.is_empty());

    let mid_poisoned = Arc::new(AtomicBool::new(false));
    let mut pipe = PoisonDuringWritePipe {
        poisoned: Arc::clone(&mid_poisoned),
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut pipe,
            frame,
            cutoff,
            &*clocks,
            &mid_poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(pipe.written, frame);
}

struct PoisonDuringUptimeClocks {
    tokio_now: Instant,
    uptime_ms: u64,
    poisoned: Arc<AtomicBool>,
    uptime_calls: AtomicUsize,
}

impl ClockSource for PoisonDuringUptimeClocks {
    fn tokio_now(&self) -> Instant {
        self.tokio_now
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_calls.fetch_add(1, Ordering::AcqRel);
        self.poisoned.store(true, Ordering::Release);
        self.uptime_ms
    }
}

struct CancelDuringUptimeClocks {
    tokio_now: Instant,
    uptime_ms: u64,
    cancel: Shutdown,
    uptime_calls: AtomicUsize,
}

impl ClockSource for CancelDuringUptimeClocks {
    fn tokio_now(&self) -> Instant {
        self.tokio_now
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_calls.fetch_add(1, Ordering::AcqRel);
        self.cancel.cancel();
        self.uptime_ms
    }
}

struct CountingPipe {
    calls: AtomicUsize,
    written: Vec<u8>,
}

impl Write for CountingPipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.written.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Poison or cancellation latching while the worker is inside the pre-write
/// `uptime_ms()` read must abort before `pipe.write` with zero bytes written.
#[tokio::test(start_paused = true)]
async fn poison_or_cancel_latched_during_uptime_read_writes_zero_bytes() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(5), 5_000);

    let poisoned = Arc::new(AtomicBool::new(false));
    let cancel = Shutdown::default();
    let poison_clocks = PoisonDuringUptimeClocks {
        tokio_now: t0,
        uptime_ms: 1_000,
        poisoned: Arc::clone(&poisoned),
        uptime_calls: AtomicUsize::new(0),
    };
    let mut pipe = CountingPipe {
        calls: AtomicUsize::new(0),
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut pipe,
            frame,
            cutoff,
            &poison_clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(poison_clocks.uptime_calls.load(Ordering::Acquire), 1);
    assert_eq!(pipe.calls.load(Ordering::Acquire), 0);
    assert!(pipe.written.is_empty());

    let cancel_probe = Shutdown::default();
    let clean_poison = AtomicBool::new(false);
    let cancel_clocks = CancelDuringUptimeClocks {
        tokio_now: t0,
        uptime_ms: 1_000,
        cancel: cancel_probe.clone(),
        uptime_calls: AtomicUsize::new(0),
    };
    let mut cancel_pipe = CountingPipe {
        calls: AtomicUsize::new(0),
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut cancel_pipe,
            frame,
            cutoff,
            &cancel_clocks,
            &clean_poison,
            &cancel_probe,
            || false,
        ),
        GuardedWriteOutcome::CancelledBeforeWrite
    );
    assert_eq!(cancel_clocks.uptime_calls.load(Ordering::Acquire), 1);
    assert_eq!(cancel_pipe.calls.load(Ordering::Acquire), 0);
    assert!(cancel_pipe.written.is_empty());
}

struct CallerClosedDuringUptimeClocks {
    tokio_now: Instant,
    uptime_ms: u64,
    closed: Arc<AtomicBool>,
    uptime_calls: AtomicUsize,
}

impl ClockSource for CallerClosedDuringUptimeClocks {
    fn tokio_now(&self) -> Instant {
        self.tokio_now
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_calls.fetch_add(1, Ordering::AcqRel);
        self.closed.store(true, Ordering::Release);
        self.uptime_ms
    }
}

/// Caller disappearing during the pre-write `uptime_ms()` read must be caught
/// before `pipe.write` with zero bytes written (`CancelledBeforeWrite`).
#[tokio::test(start_paused = true)]
async fn caller_closed_during_pre_write_uptime_read_writes_zero_bytes() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(5), 5_000);
    let closed = Arc::new(AtomicBool::new(false));
    let clocks = CallerClosedDuringUptimeClocks {
        tokio_now: t0,
        uptime_ms: 1_000,
        closed: Arc::clone(&closed),
        uptime_calls: AtomicUsize::new(0),
    };
    let poisoned = AtomicBool::new(false);
    let cancel = Shutdown::default();
    let mut pipe = CountingPipe {
        calls: AtomicUsize::new(0),
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(
            &mut pipe,
            frame,
            cutoff,
            &clocks,
            &poisoned,
            &cancel,
            || closed.load(Ordering::Acquire),
        ),
        GuardedWriteOutcome::CancelledBeforeWrite
    );
    assert_eq!(clocks.uptime_calls.load(Ordering::Acquire), 1);
    assert_eq!(pipe.calls.load(Ordering::Acquire), 0);
    assert!(pipe.written.is_empty());
}

#[tokio::test(start_paused = true)]
async fn guarded_stdin_handle_tracks_mode_poison_and_frame_bounds() {
    use super::super::ChannelError;

    let t0 = Instant::now();
    let clocks = MockClocks::new(t0, 1_000);
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(2), 3_000);
    let (stdin, mut queue) = GuardedStdinQueue::pair(clocks.clone());
    assert!(!stdin.is_poisoned());
    let worker = tokio::spawn(async move {
        let Some(GuardedStdinCmd::EnterGuarded { ack }) = queue.rx.recv().await else {
            panic!("expected EnterGuarded");
        };
        let _ = ack.send(Ok(()));
        let Some(GuardedStdinCmd::WriteGuarded {
            frame,
            cutoff: got,
            ack,
            ..
        }) = queue.rx.recv().await
        else {
            panic!("expected WriteGuarded");
        };
        assert_eq!(frame, b"{\"execute\":\"cont\",\"id\":1}\r\n");
        assert_eq!(got, cutoff);
        assert!(got.is_open(&*queue.clocks));
        assert!(!queue.poisoned.load(Ordering::Acquire));
        let _ = ack.send(Ok(()));
        let Some(GuardedStdinCmd::WriteGuarded { ack, .. }) = queue.rx.recv().await else {
            panic!("expected expired WriteGuarded");
        };
        let _ = ack.send(Err(GuardedWriteError::Expired));
        let Some(GuardedStdinCmd::WriteGuarded { ack, .. }) = queue.rx.recv().await else {
            panic!("expected cancelled WriteGuarded");
        };
        let _ = ack.send(Err(GuardedWriteError::Cancelled));
    });
    stdin.enter_guarded_mode().await.unwrap();
    stdin
        .write_guarded(b"{\"execute\":\"cont\",\"id\":1}\r\n".to_vec(), cutoff)
        .await
        .unwrap();
    assert_eq!(
        stdin.write_guarded(b"{}\r\n".to_vec(), cutoff).await,
        Err(GuardedWriteError::Expired)
    );
    assert_eq!(
        stdin.write_guarded(b"{}\r\n".to_vec(), cutoff).await,
        Err(GuardedWriteError::Cancelled)
    );
    worker.await.unwrap();
    assert_eq!(
        ChannelError::from(GuardedWriteError::Expired),
        ChannelError::Timeout
    );
    assert_eq!(
        ChannelError::from(GuardedWriteError::Cancelled),
        ChannelError::Cancelled
    );
    assert_eq!(
        ChannelError::from(GuardedWriteError::Poisoned),
        ChannelError::Io
    );
    // Poisoned handle refuses subsequent writes and transitions immediately.
    stdin.poison();
    assert!(stdin.is_poisoned());
    assert_eq!(
        stdin.enter_guarded_mode().await,
        Err(GuardedWriteError::Poisoned)
    );
    assert_eq!(
        stdin.write_guarded(b"{}\r\n".to_vec(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
}

#[derive(Clone, Copy, Debug)]
enum DriftPhase {
    Uptime,
    Liveness,
    Cancel,
    Monotonic,
}

struct DriftClock {
    now: Instant,
    uptime: u64,
    phase: DriftPhase,
    restored: Arc<AtomicBool>,
}

impl ClockSource for DriftClock {
    fn tokio_now(&self) -> Instant {
        if matches!(self.phase, DriftPhase::Monotonic) {
            self.restored.store(false, Ordering::Release);
        }
        self.now
    }

    fn uptime_ms(&self) -> u64 {
        if matches!(self.phase, DriftPhase::Uptime) {
            self.restored.store(false, Ordering::Release);
        }
        self.uptime
    }
}

struct DriftCancel {
    phase: DriftPhase,
    restored: Arc<AtomicBool>,
}

impl super::PipeCancellation for DriftCancel {
    fn is_cancelled(&self) -> bool {
        if matches!(self.phase, DriftPhase::Cancel) {
            self.restored.store(false, Ordering::Release);
        }
        false
    }
}

struct DriftDuringWritePipe {
    restored: Arc<AtomicBool>,
    written: Vec<u8>,
}

impl Write for DriftDuringWritePipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(data);
        self.restored.store(false, Ordering::Release);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct DriftInterruptedPipe {
    restored: Arc<AtomicBool>,
    calls: AtomicUsize,
}

impl Write for DriftInterruptedPipe {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.restored.store(false, Ordering::Release);
        Err(io::ErrorKind::Interrupted.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Regression probe for Blocker 1: route drift injected during ANY earlier
/// pre-write check (uptime, caller liveness, cancellation, or monotonic clock)
/// must be caught by the final route sample immediately before `pipe.write`,
/// yielding zero bytes written, zero OS write calls, and `Poisoned`.
#[tokio::test(start_paused = true)]
async fn route_drift_during_any_earlier_check_writes_zero_bytes_and_poisons() {
    use super::write_guarded_pipe_verified;

    let frame = b"{\"execute\":\"cont\",\"id\":2}\r\n";
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);

    for phase in [
        DriftPhase::Uptime,
        DriftPhase::Liveness,
        DriftPhase::Cancel,
        DriftPhase::Monotonic,
    ] {
        let restored = Arc::new(AtomicBool::new(true));
        let clocks = DriftClock {
            now,
            uptime: 1_000,
            phase,
            restored: Arc::clone(&restored),
        };
        let cancel = DriftCancel {
            phase,
            restored: Arc::clone(&restored),
        };
        let poisoned = AtomicBool::new(false);
        let liveness_restored = Arc::clone(&restored);
        let verifier_restored = Arc::clone(&restored);
        let verifier = move || verifier_restored.load(Ordering::Acquire);
        let mut pipe = CountingPipe {
            calls: AtomicUsize::new(0),
            written: Vec::new(),
        };
        let outcome = write_guarded_pipe_verified(
            &mut pipe,
            (frame, Some(&verifier)),
            cutoff,
            &clocks,
            &poisoned,
            &cancel,
            || {
                if matches!(phase, DriftPhase::Liveness) {
                    liveness_restored.store(false, Ordering::Release);
                }
                false
            },
        );
        assert_eq!(
            outcome,
            GuardedWriteOutcome::Poisoned,
            "route drift during {phase:?} must poison"
        );
        assert_eq!(
            pipe.calls.load(Ordering::Acquire),
            0,
            "route drift during {phase:?} must not invoke pipe.write"
        );
        assert!(
            pipe.written.is_empty(),
            "route drift during {phase:?} wrote {} stale bytes",
            pipe.written.len()
        );
    }
}

/// Route drift in the residual window (during `pipe.write`), across an
/// `Interrupted` retry, or via `GuardedStdin::write_guarded_verified` must
/// poison the channel and reject subsequent writes.
#[tokio::test(start_paused = true)]
async fn route_drift_post_write_on_retry_and_in_worker_poisons_channel() {
    use super::write_guarded_pipe_verified;

    let frame = b"{\"execute\":\"cont\",\"id\":2}\r\n";
    let now = Instant::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = MockClocks::new(now, 1_000);
    let cancel = Shutdown::default();
    let poisoned = AtomicBool::new(false);

    let restored = Arc::new(AtomicBool::new(true));
    let verifier_restored = Arc::clone(&restored);
    let verifier = move || verifier_restored.load(Ordering::Acquire);
    let mut mid_write_pipe = DriftDuringWritePipe {
        restored,
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe_verified(
            &mut mid_write_pipe,
            (frame, Some(&verifier)),
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(mid_write_pipe.written, frame);

    let retry_restored = Arc::new(AtomicBool::new(true));
    let retry_verifier_restored = Arc::clone(&retry_restored);
    let retry_verifier = move || retry_verifier_restored.load(Ordering::Acquire);
    let mut interrupted_pipe = DriftInterruptedPipe {
        restored: retry_restored,
        calls: AtomicUsize::new(0),
    };
    assert_eq!(
        write_guarded_pipe_verified(
            &mut interrupted_pipe,
            (frame, Some(&retry_verifier)),
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || false,
        ),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(interrupted_pipe.calls.load(Ordering::Acquire), 1);
    assert_worker_drift_poisons_guarded_stdin(frame, now, cutoff).await;
}

async fn assert_worker_drift_poisons_guarded_stdin(
    frame: &[u8],
    now: Instant,
    cutoff: TrialCutoff,
) {
    use super::write_guarded_pipe_verified;

    let drift_flag = Arc::new(AtomicBool::new(true));
    let worker_clocks = Arc::new(DriftClock {
        now,
        uptime: 1_000,
        phase: DriftPhase::Uptime,
        restored: Arc::clone(&drift_flag),
    });
    let (stdin, mut queue) = GuardedStdinQueue::pair(worker_clocks);
    let pipe_calls = Arc::new(AtomicUsize::new(0));
    let worker_calls = Arc::clone(&pipe_calls);
    let worker_cancel = Shutdown::default();
    let worker = tokio::spawn(async move {
        let Some(GuardedStdinCmd::EnterGuarded { ack }) = queue.rx.recv().await else {
            panic!("expected EnterGuarded");
        };
        let _ = ack.send(Ok(()));
        let Some(GuardedStdinCmd::WriteGuarded {
            frame,
            cutoff,
            verifier,
            ack,
        }) = queue.rx.recv().await
        else {
            panic!("expected WriteGuarded");
        };
        let mut pipe = CountingPipe {
            calls: AtomicUsize::new(0),
            written: Vec::new(),
        };
        let outcome = write_guarded_pipe_verified(
            &mut pipe,
            (&frame, verifier.as_deref()),
            cutoff,
            &*queue.clocks,
            &queue.poisoned,
            &worker_cancel,
            || ack.is_closed(),
        );
        worker_calls.store(pipe.calls.load(Ordering::Acquire), Ordering::Release);
        assert_eq!(outcome, GuardedWriteOutcome::Poisoned);
        assert!(pipe.written.is_empty());
        queue.poisoned.store(true, Ordering::Release);
        let _ = ack.send(Err(GuardedWriteError::Poisoned));
    });
    stdin.enter_guarded_mode().await.unwrap();
    let check_flag = Arc::clone(&drift_flag);
    assert_eq!(
        stdin
            .write_guarded_verified(
                frame.to_vec(),
                cutoff,
                Some(Box::new(move || check_flag.load(Ordering::Acquire))),
            )
            .await,
        Err(GuardedWriteError::Poisoned)
    );
    assert!(stdin.is_poisoned());
    assert_eq!(pipe_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        stdin.write_guarded(b"{}\r\n".to_vec(), cutoff).await,
        Err(GuardedWriteError::Poisoned)
    );
    worker.await.unwrap();
}

#[derive(Clone, Copy, Debug)]
enum VerifierCloseAxis {
    MonotonicDeadline,
    BootUptime,
    CallerClosed,
    Cancellation,
    Poison,
}

/// Regression probe for #532 + #525 combined boundary: if deadline, uptime,
/// caller liveness, cancellation, or poison closes while a successful route
/// verifier is running, the post-verifier guard recheck must refuse before
/// `pipe.write` with zero OS write attempts (and zero additional OS write
/// attempts on `Interrupted` retry), zero bytes written, and `Poisoned`.
#[tokio::test(start_paused = true)]
async fn guard_closing_during_route_verifier_writes_zero_bytes_and_poisons() {
    use super::write_guarded_pipe_verified;

    let frame = b"{\"execute\":\"cont\",\"id\":2}\r\n";
    let now = Instant::now();
    let deadline = now + Duration::from_secs(5);
    let cutoff = TrialCutoff::capture(deadline, 5_000);

    for axis in [
        VerifierCloseAxis::MonotonicDeadline,
        VerifierCloseAxis::BootUptime,
        VerifierCloseAxis::CallerClosed,
        VerifierCloseAxis::Cancellation,
        VerifierCloseAxis::Poison,
    ] {
        let clocks = MockClocks::new(now, 1_000);
        let cancel = Shutdown::default();
        let poisoned = Arc::new(AtomicBool::new(false));
        let caller_closed = Arc::new(AtomicBool::new(false));
        let verifier_clocks = Arc::clone(&clocks);
        let verifier_cancel = cancel.clone();
        let verifier_poison = Arc::clone(&poisoned);
        let verifier_closed = Arc::clone(&caller_closed);
        let verifier = move || {
            match axis {
                VerifierCloseAxis::MonotonicDeadline => verifier_clocks.set_tokio(deadline),
                VerifierCloseAxis::BootUptime => verifier_clocks.set_uptime(5_000),
                VerifierCloseAxis::CallerClosed => verifier_closed.store(true, Ordering::Release),
                VerifierCloseAxis::Cancellation => verifier_cancel.cancel(),
                VerifierCloseAxis::Poison => verifier_poison.store(true, Ordering::Release),
            }
            true
        };
        let mut pipe = CountingPipe {
            calls: AtomicUsize::new(0),
            written: Vec::new(),
        };
        let outcome = write_guarded_pipe_verified(
            &mut pipe,
            (frame, Some(&verifier)),
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || caller_closed.load(Ordering::Acquire),
        );
        assert_eq!(
            outcome,
            GuardedWriteOutcome::Poisoned,
            "{axis:?} closing during verifier must poison"
        );
        assert_eq!(
            pipe.calls.load(Ordering::Acquire),
            0,
            "{axis:?} closing during verifier must attempt zero OS writes"
        );
        assert!(
            pipe.written.is_empty(),
            "{axis:?} closing during verifier wrote {} bytes",
            pipe.written.len()
        );
    }
}

/// Regression probe for post-write recheck symmetry: if any guard (both clocks,
/// caller liveness, cancellation, or poison) closes while the post-write route
/// verifier is running, `write_guarded_pipe_verified` must return `Poisoned`,
/// never `Written`.
#[tokio::test(start_paused = true)]
async fn guard_closing_during_post_write_route_verifier_returns_poisoned() {
    use super::write_guarded_pipe_verified;

    let frame = b"{\"execute\":\"cont\",\"id\":2}\r\n";
    let now = Instant::now();
    let deadline = now + Duration::from_secs(5);
    let cutoff = TrialCutoff::capture(deadline, 5_000);

    for axis in [
        VerifierCloseAxis::MonotonicDeadline,
        VerifierCloseAxis::BootUptime,
        VerifierCloseAxis::CallerClosed,
        VerifierCloseAxis::Cancellation,
        VerifierCloseAxis::Poison,
    ] {
        let clocks = MockClocks::new(now, 1_000);
        let cancel = Shutdown::default();
        let poisoned = Arc::new(AtomicBool::new(false));
        let caller_closed = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let verifier_calls = Arc::clone(&calls);
        let verifier_clocks = Arc::clone(&clocks);
        let verifier_cancel = cancel.clone();
        let verifier_poison = Arc::clone(&poisoned);
        let verifier_closed = Arc::clone(&caller_closed);
        let verifier = move || {
            if verifier_calls.fetch_add(1, Ordering::AcqRel) == 1 {
                match axis {
                    VerifierCloseAxis::MonotonicDeadline => verifier_clocks.set_tokio(deadline),
                    VerifierCloseAxis::BootUptime => verifier_clocks.set_uptime(5_000),
                    VerifierCloseAxis::CallerClosed => {
                        verifier_closed.store(true, Ordering::Release);
                    }
                    VerifierCloseAxis::Cancellation => verifier_cancel.cancel(),
                    VerifierCloseAxis::Poison => verifier_poison.store(true, Ordering::Release),
                }
            }
            true
        };
        let mut pipe = CountingPipe {
            calls: AtomicUsize::new(0),
            written: Vec::new(),
        };
        let outcome = write_guarded_pipe_verified(
            &mut pipe,
            (frame, Some(&verifier)),
            cutoff,
            &*clocks,
            &poisoned,
            &cancel,
            || caller_closed.load(Ordering::Acquire),
        );
        assert_eq!(
            outcome,
            GuardedWriteOutcome::Poisoned,
            "{axis:?} closing during post-write verifier must poison"
        );
        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(pipe.calls.load(Ordering::Acquire), 1);
        assert_eq!(pipe.written, frame);
    }
}
