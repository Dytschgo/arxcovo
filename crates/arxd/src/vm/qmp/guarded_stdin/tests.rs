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
        atomic::{AtomicU64, AtomicUsize, Ordering},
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

    // Expired before first write -> 0 OS calls, 0 bytes.
    let clocks = MockClocks::new(cutoff.deadline(), 1_000);
    let mut buf = Vec::new();
    assert_eq!(
        write_guarded_pipe(&mut buf, frame, cutoff, &*clocks, &cancel, || false),
        GuardedWriteOutcome::ExpiredBeforeWrite
    );
    assert!(buf.is_empty());

    // Uptime expired before first write -> 0 OS calls, 0 bytes.
    clocks.set_tokio(t0);
    clocks.set_uptime(cutoff.uptime_ms().unwrap());
    assert_eq!(
        write_guarded_pipe(&mut buf, frame, cutoff, &*clocks, &cancel, || false),
        GuardedWriteOutcome::ExpiredBeforeWrite
    );
    assert!(buf.is_empty());

    // Caller dropped before first write -> 0 bytes.
    clocks.set_uptime(1_000);
    assert_eq!(
        write_guarded_pipe(&mut buf, frame, cutoff, &*clocks, &cancel, || true),
        GuardedWriteOutcome::CancelledBeforeWrite
    );
    assert!(buf.is_empty());

    // Oversized frame is refused with zero bytes.
    let big = vec![b'a'; MAX_GUARDED_FRAME_BYTES + 1];
    assert_eq!(
        write_guarded_pipe(&mut buf, &big, cutoff, &*clocks, &cancel, || false),
        GuardedWriteOutcome::Poisoned
    );
    assert!(buf.is_empty());
}

#[tokio::test(start_paused = true)]
async fn write_guarded_pipe_poisons_on_short_interrupted_and_late_writes() {
    let frame = b"{\"execute\":\"cont\",\"id\":1}\r\n";
    let t0 = Instant::now();
    let cutoff = TrialCutoff::capture(t0 + Duration::from_secs(1), 2_000);
    let cancel = Shutdown::default();
    let clocks = MockClocks::new(t0, 1_000);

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
    let mut short = ShortPipe {
        clocks: Arc::clone(&clocks),
        cutoff,
        calls: AtomicUsize::new(0),
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(&mut short, frame, cutoff, &*clocks, &cancel, || false),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(short.calls.load(Ordering::Acquire), 1);
    assert_eq!(short.written, &frame[..4]);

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
    clocks.set_tokio(t0);
    clocks.set_uptime(1_000);
    let mut interrupted = InterruptedPipe {
        clocks: Arc::clone(&clocks),
        cutoff,
        calls: AtomicUsize::new(0),
    };
    assert_eq!(
        write_guarded_pipe(&mut interrupted, frame, cutoff, &*clocks, &cancel, || false),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(interrupted.calls.load(Ordering::Acquire), 1);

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
    clocks.set_tokio(t0);
    clocks.set_uptime(1_000);
    let mut late = LateFullPipe {
        clocks: Arc::clone(&clocks),
        cutoff,
        written: Vec::new(),
    };
    assert_eq!(
        write_guarded_pipe(&mut late, frame, cutoff, &*clocks, &cancel, || false),
        GuardedWriteOutcome::Poisoned
    );
    assert_eq!(late.written, frame);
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
