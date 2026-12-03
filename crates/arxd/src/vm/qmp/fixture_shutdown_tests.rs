use super::{
    ChannelError, POWERDOWN, Qmp, Stream,
    guarded_stdin::{
        ClockSource, GuardedStdin, GuardedStdinCmd, GuardedStdinQueue, GuardedWriteError,
        GuardedWriteOutcome, TrialCutoff, write_guarded_pipe_verified,
    },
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
use tokio::{
    io::{AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf},
    time::Instant,
};

/// Uses Tokio's runtime clock (including paused virtual time) for `tokio_now`
/// and an injected `AtomicU64` for the boot-uptime clock.
struct PausedClocks {
    uptime_ms: AtomicU64,
}

impl PausedClocks {
    fn new(uptime_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            uptime_ms: AtomicU64::new(uptime_ms),
        })
    }

    fn set_uptime(&self, uptime_ms: u64) {
        self.uptime_ms.store(uptime_ms, Ordering::Release);
    }
}

impl ClockSource for PausedClocks {
    fn tokio_now(&self) -> Instant {
        Instant::now()
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_ms.load(Ordering::Acquire)
    }
}

/// Fully injected dual clocks for skew and independent expiry tests.
struct InjectedClocks {
    tokio_now: Mutex<Instant>,
    uptime_ms: AtomicU64,
}

impl InjectedClocks {
    fn new(now: Instant, uptime_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            tokio_now: Mutex::new(now),
            uptime_ms: AtomicU64::new(uptime_ms),
        })
    }

    fn set_tokio(&self, now: Instant) {
        *self.tokio_now.lock().expect("tokio clock mutex") = now;
    }

    fn set_uptime(&self, uptime_ms: u64) {
        self.uptime_ms.store(uptime_ms, Ordering::Release);
    }
}

impl ClockSource for InjectedClocks {
    fn tokio_now(&self) -> Instant {
        *self.tokio_now.lock().expect("tokio clock mutex")
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_ms.load(Ordering::Acquire)
    }
}

struct RecordingPipe {
    written: Arc<Mutex<Vec<u8>>>,
    forward: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
}

impl Write for RecordingPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written
            .lock()
            .expect("written mutex")
            .extend_from_slice(buf);
        if let Some(forward) = &self.forward {
            let _ = forward.send(buf.to_vec());
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FakeFixtureChannel {
    qmp: Qmp<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>,
    stdin: GuardedStdin,
    peer_out: WriteHalf<DuplexStream>,
    peer_in: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    written: Arc<Mutex<Vec<u8>>>,
    worker: tokio::task::JoinHandle<()>,
}

/// Builds a QMP channel paired with an in-process fake stdin worker driving
/// `write_guarded_pipe` under `clocks`.
fn fake_fixture_channel(clocks: Arc<dyn ClockSource>, cancel: Shutdown) -> FakeFixtureChannel {
    let (host, simulator) = tokio::io::duplex(2048);
    let (reader, writer) = tokio::io::split(host);
    let (_sim_read, peer_out) = tokio::io::split(simulator);
    let (stdin, queue) = GuardedStdinQueue::pair(clocks);
    let written = Arc::new(Mutex::new(Vec::new()));
    let (fwd_tx, peer_in) = tokio::sync::mpsc::unbounded_channel();
    let mut pipe = RecordingPipe {
        written: Arc::clone(&written),
        forward: Some(fwd_tx),
    };
    let worker = tokio::spawn(async move {
        let GuardedStdinQueue {
            mut rx,
            poisoned,
            clocks,
            ..
        } = queue;
        let mut entered = false;
        while let Some(cmd) = rx.recv().await {
            match cmd {
                GuardedStdinCmd::EnterGuarded { ack } => {
                    if cancel.is_cancelled() {
                        let _ = ack.send(Err(GuardedWriteError::Cancelled));
                        break;
                    }
                    if poisoned.load(Ordering::Acquire) {
                        let _ = ack.send(Err(GuardedWriteError::Poisoned));
                        break;
                    }
                    entered = true;
                    let _ = ack.send(Ok(()));
                }
                GuardedStdinCmd::WriteGuarded {
                    frame,
                    cutoff,
                    verifier,
                    ack,
                } => {
                    if !entered {
                        poisoned.store(true, Ordering::Release);
                        let _ = ack.send(Err(GuardedWriteError::Poisoned));
                        break;
                    }
                    match write_guarded_pipe_verified(
                        &mut pipe,
                        (&frame, verifier.as_deref()),
                        cutoff,
                        &*clocks,
                        &poisoned,
                        &cancel,
                        || ack.is_closed(),
                    ) {
                        GuardedWriteOutcome::Written => {
                            let _ = ack.send(Ok(()));
                        }
                        GuardedWriteOutcome::ExpiredBeforeWrite => {
                            let _ = ack.send(Err(GuardedWriteError::Expired));
                            break;
                        }
                        GuardedWriteOutcome::CancelledBeforeWrite => {
                            let _ = ack.send(Err(GuardedWriteError::Cancelled));
                            break;
                        }
                        GuardedWriteOutcome::Poisoned => {
                            poisoned.store(true, Ordering::Release);
                            let _ = ack.send(Err(GuardedWriteError::Poisoned));
                            break;
                        }
                    }
                }
            }
        }
    });
    let qmp = Qmp {
        stream: Some(Stream {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    FakeFixtureChannel {
        qmp,
        stdin,
        peer_out,
        peer_in,
        written,
        worker,
    }
}

async fn recv_frame(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) -> Option<String> {
    rx.recv()
        .await
        .map(|bytes| String::from_utf8(bytes).expect("utf8 qmp frame"))
}

#[tokio::test(start_paused = true)]
async fn fixture_resume_sends_cont_then_powerdown_and_requires_guest_shutdown() {
    for guest_shutdown in [false, true] {
        let cancel = Shutdown::default();
        let clocks = PausedClocks::new(100);
        let mut fixture = fake_fixture_channel(clocks.clone(), cancel.clone());
        let trial = TrialCutoff::capture(Instant::now() + POWERDOWN, 30_100);
        let stdin = fixture.stdin;
        let mut qmp = fixture.qmp;
        qmp.enter_guarded_mode(stdin, &cancel, trial).await.unwrap();
        let simulate = async {
            for (i, (operation, response)) in [
                ("query-status", r#"{"status":"paused","running":false}"#),
                ("cont", "{}"),
                ("system_powerdown", "{}"),
            ]
            .into_iter()
            .enumerate()
            {
                let id = i + 1;
                let command = recv_frame(&mut fixture.peer_in)
                    .await
                    .expect("expected command");
                assert_eq!(
                    command,
                    format!("{{\"execute\":\"{operation}\",\"id\":{id}}}\r\n")
                );
                fixture
                    .peer_out
                    .write_all(format!("{{\"return\":{response},\"id\":{id}}}\r\n").as_bytes())
                    .await
                    .unwrap();
            }
            if guest_shutdown {
                fixture
                    .peer_out
                    .write_all(
                        b"{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
                    )
                    .await
                    .unwrap();
            } else {
                assert_eq!(recv_frame(&mut fixture.peer_in).await, None);
            }
        };
        let ((), shutdown) = tokio::join!(
            simulate,
            qmp.resume_for_fixture_shutdown(&cancel, trial, || true)
        );
        let _ = fixture.worker.await;
        assert_eq!(
            shutdown,
            guest_shutdown.then_some(()).ok_or(ChannelError::Timeout)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn fixture_resume_never_sends_cont_after_the_trial_cutoff() {
    let cancel = Shutdown::default();
    let clocks = PausedClocks::new(100);
    let mut fixture = fake_fixture_channel(clocks.clone(), cancel.clone());
    let trial = TrialCutoff::capture(Instant::now() + Duration::from_secs(1), 1_100);
    let stdin = fixture.stdin;
    let mut qmp = fixture.qmp;
    qmp.enter_guarded_mode(stdin, &cancel, trial).await.unwrap();
    let simulate = async {
        let command = recv_frame(&mut fixture.peer_in)
            .await
            .expect("query-status");
        assert_eq!(command, "{\"execute\":\"query-status\",\"id\":1}\r\n");
        tokio::time::sleep(Duration::from_millis(1001)).await;
        let _ = fixture
            .peer_out
            .write_all(b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n")
            .await;
        assert_eq!(recv_frame(&mut fixture.peer_in).await, None);
    };
    let ((), resumed) = tokio::join!(
        simulate,
        qmp.resume_for_fixture_shutdown(&cancel, trial, || true)
    );
    let _ = fixture.worker.await;
    assert_eq!(resumed, Err(ChannelError::Timeout));
    let wire = String::from_utf8(fixture.written.lock().unwrap().clone()).unwrap();
    assert!(!wire.contains("\"cont\""), "{wire}");
    assert!(!wire.contains("system_powerdown"), "{wire}");
}

#[tokio::test(start_paused = true)]
async fn a_cont_reply_ready_with_the_cutoff_leads_to_no_powerdown_write() {
    let cancel = Shutdown::default();
    let clocks = PausedClocks::new(100);
    let mut fixture = fake_fixture_channel(clocks.clone(), cancel.clone());
    let trial = TrialCutoff::capture(Instant::now() + Duration::from_secs(1), 1_100);
    let stdin = fixture.stdin;
    let mut qmp = fixture.qmp;
    qmp.enter_guarded_mode(stdin, &cancel, trial).await.unwrap();
    let simulate = async {
        assert_eq!(
            recv_frame(&mut fixture.peer_in).await.as_deref(),
            Some("{\"execute\":\"query-status\",\"id\":1}\r\n")
        );
        fixture
            .peer_out
            .write_all(b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n")
            .await
            .unwrap();
        assert_eq!(
            recv_frame(&mut fixture.peer_in).await.as_deref(),
            Some("{\"execute\":\"cont\",\"id\":2}\r\n")
        );
        // Reply arrives ready at the exact cutoff together with the timer.
        tokio::time::sleep_until(trial.deadline()).await;
        let _ = fixture
            .peer_out
            .write_all(b"{\"return\":{},\"id\":2}\r\n")
            .await;
        assert_eq!(recv_frame(&mut fixture.peer_in).await, None);
    };
    let ((), resumed) = tokio::join!(
        simulate,
        qmp.resume_for_fixture_shutdown(&cancel, trial, || true)
    );
    let _ = fixture.worker.await;
    assert_eq!(resumed, Err(ChannelError::Timeout));
    let wire = String::from_utf8(fixture.written.lock().unwrap().clone()).unwrap();
    assert!(!wire.contains("system_powerdown"), "{wire}");
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReadyAt {
    Status,
    Cont,
    Shutdown,
    OneTickBeforeControl,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExpireClock {
    Tokio,
    Uptime,
}

async fn expire_at_stage(
    stage: ReadyAt,
    target: ReadyAt,
    clock_kind: ExpireClock,
    trial: TrialCutoff,
    clocks: &PausedClocks,
) {
    if stage != target {
        return;
    }
    match clock_kind {
        ExpireClock::Tokio => tokio::time::sleep_until(trial.deadline()).await,
        ExpireClock::Uptime => {
            // Tokio's timer wheel has 1 ms resolution; sleep to 1 ms before
            // the Tokio deadline so only the uptime clock expires.
            tokio::time::sleep_until(trial.deadline() - Duration::from_millis(1)).await;
            assert!(Instant::now() < trial.deadline());
            clocks.set_uptime(trial.uptime_ms().expect("dual clock"));
        }
    }
}

async fn run_ready_at_case(stage: ReadyAt, clock_kind: ExpireClock) {
    let cancel = Shutdown::default();
    let clocks = PausedClocks::new(500);
    let mut fixture = fake_fixture_channel(clocks.clone(), cancel.clone());
    let cutoff_uptime = 1_500;
    let trial = TrialCutoff::capture(Instant::now() + Duration::from_secs(1), cutoff_uptime);
    let stdin = fixture.stdin;
    let mut qmp = fixture.qmp;
    qmp.enter_guarded_mode(stdin, &cancel, trial).await.unwrap();
    let simulate = async {
        assert_eq!(
            recv_frame(&mut fixture.peer_in).await.as_deref(),
            Some("{\"execute\":\"query-status\",\"id\":1}\r\n")
        );
        expire_at_stage(stage, ReadyAt::Status, clock_kind, trial, &clocks).await;
        let _ = fixture
            .peer_out
            .write_all(b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n")
            .await;
        if stage == ReadyAt::Status {
            assert_eq!(recv_frame(&mut fixture.peer_in).await, None);
            return;
        }
        assert_eq!(
            recv_frame(&mut fixture.peer_in).await.as_deref(),
            Some("{\"execute\":\"cont\",\"id\":2}\r\n")
        );
        expire_at_stage(stage, ReadyAt::Cont, clock_kind, trial, &clocks).await;
        let _ = fixture
            .peer_out
            .write_all(b"{\"return\":{},\"id\":2}\r\n")
            .await;
        if stage == ReadyAt::Cont {
            assert_eq!(recv_frame(&mut fixture.peer_in).await, None);
            return;
        }
        assert_eq!(
            recv_frame(&mut fixture.peer_in).await.as_deref(),
            Some("{\"execute\":\"system_powerdown\",\"id\":3}\r\n")
        );
        let _ = fixture
            .peer_out
            .write_all(b"{\"return\":{},\"id\":3}\r\n")
            .await;
        if stage == ReadyAt::OneTickBeforeControl {
            tokio::time::sleep_until(trial.deadline() - Duration::from_millis(1)).await;
            assert!(Instant::now() < trial.deadline());
            clocks.set_uptime(cutoff_uptime - 1);
        } else {
            expire_at_stage(stage, ReadyAt::Shutdown, clock_kind, trial, &clocks).await;
        }
        let _ = fixture
            .peer_out
            .write_all(
                b"{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
            )
            .await;
    };
    let ((), resumed) = tokio::join!(
        simulate,
        qmp.resume_for_fixture_shutdown(&cancel, trial, || true)
    );
    let _ = fixture.worker.await;
    let wire = String::from_utf8(fixture.written.lock().unwrap().clone()).unwrap();
    match stage {
        ReadyAt::Status => {
            assert_eq!(resumed, Err(ChannelError::Timeout));
            assert!(!wire.contains("\"cont\""), "{wire}");
            assert!(!wire.contains("system_powerdown"), "{wire}");
        }
        ReadyAt::Cont => {
            assert_eq!(resumed, Err(ChannelError::Timeout));
            assert!(!wire.contains("system_powerdown"), "{wire}");
        }
        ReadyAt::Shutdown => {
            assert_eq!(resumed, Err(ChannelError::Timeout));
        }
        ReadyAt::OneTickBeforeControl => {
            assert_eq!(resumed, Ok(()));
            assert!(wire.contains("\"query-status\""), "{wire}");
            assert!(wire.contains("\"cont\""), "{wire}");
            assert!(wire.contains("\"system_powerdown\""), "{wire}");
        }
    }
}

/// With paused Tokio time, the paused-status reply, `cont` reply, and
/// `SHUTDOWN` event arrive ready at the exact cutoff on either clock, so no
/// next command is sent and no clean completion is returned. Includes a
/// one-tick-before control for the full valid sequence.
#[tokio::test(start_paused = true)]
async fn ready_at_cutoff_refuses_status_cont_and_shutdown_with_one_tick_before_control() {
    let cases = [
        (ReadyAt::Status, ExpireClock::Tokio),
        (ReadyAt::Cont, ExpireClock::Tokio),
        (ReadyAt::Shutdown, ExpireClock::Tokio),
        (ReadyAt::Status, ExpireClock::Uptime),
        (ReadyAt::Cont, ExpireClock::Uptime),
        (ReadyAt::Shutdown, ExpireClock::Uptime),
        (ReadyAt::OneTickBeforeControl, ExpireClock::Tokio),
    ];
    for (stage, clock_kind) in cases {
        run_ready_at_case(stage, clock_kind).await;
    }
}

/// Every check refuses at and after the captured cutoff on EITHER clock
/// independently (equality means closed).
#[tokio::test(start_paused = true)]
async fn the_trial_gate_refuses_at_and_after_the_captured_cutoff() {
    let base = Instant::now();
    let trial = TrialCutoff::capture(base + Duration::from_secs(1), 2_000);
    let cancel = Shutdown::default();
    let clocks = InjectedClocks::new(base, 1_000);
    let (stdin, _queue) = GuardedStdinQueue::pair(clocks.clone());
    let check =
        || Qmp::<tokio::io::Empty, tokio::io::Sink>::guarded_entry_open(&stdin, &cancel, trial);

    assert_eq!(check(), Ok(()));
    clocks.set_tokio(trial.deadline() - Duration::from_nanos(1));
    clocks.set_uptime(trial.uptime_ms().unwrap() - 1);
    assert_eq!(check(), Ok(()));

    // Expire Tokio clock alone while uptime is still open: closed.
    clocks.set_tokio(trial.deadline());
    assert_eq!(check(), Err(ChannelError::Timeout));

    // Reset Tokio clock before deadline, expire uptime clock alone: closed.
    clocks.set_tokio(base);
    clocks.set_uptime(trial.uptime_ms().unwrap());
    assert_eq!(check(), Err(ChannelError::Timeout));

    // Cancelled overrides even when both clocks are open.
    clocks.set_uptime(1_000);
    cancel.cancel();
    assert_eq!(check(), Err(ChannelError::Cancelled));
}

/// Injecting a scheduling gap between the two clock reads must never cause
/// `TrialCutoff::project` to overestimate time remaining, and restricting by a
/// fresh 30 s release budget cannot extend either clock.
#[tokio::test(start_paused = true)]
async fn clock_skew_projection_and_release_restriction_never_extend_trial_cutoff() {
    let t0 = Instant::now();
    let u0 = 10_000u64;
    let cutoff_uptime = u0 + 500;
    let true_tokio_cutoff = t0 + Duration::from_millis(500);
    let gap_ms = 200u64;

    let step = Cell::new(0u8);
    let projected = TrialCutoff::project(
        || {
            assert_eq!(
                step.get(),
                0,
                "Tokio time must be sampled BEFORE boot uptime"
            );
            step.set(1);
            t0
        },
        || {
            assert_eq!(
                step.get(),
                1,
                "boot uptime must be sampled AFTER Tokio time"
            );
            step.set(2);
            u0 + gap_ms
        },
        cutoff_uptime,
    );
    assert_eq!(step.get(), 2);
    assert_eq!(projected.uptime_ms(), Some(cutoff_uptime));
    assert!(
        projected.deadline() <= true_tokio_cutoff,
        "projected deadline {:?} overestimated true cutoff {:?}",
        projected.deadline(),
        true_tokio_cutoff
    );
    assert_eq!(projected.deadline(), t0 + Duration::from_millis(300));

    // A fresh 30 s release budget cannot extend either clock of `projected`.
    let fresh_release = TrialCutoff::capture(t0 + Duration::from_secs(30), u0 + 30_000);
    assert_eq!(projected.restrict(fresh_release), projected);

    // A shorter release budget restricts both clocks further.
    let shorter = TrialCutoff::capture(t0 + Duration::from_millis(100), u0 + 100);
    assert_eq!(projected.restrict(shorter), shorter);
}

#[derive(Clone, Copy)]
enum PoisonFault {
    Short,
    Interrupted,
    Late,
}

struct PoisonFaultPipe {
    fault: PoisonFault,
    clocks: Arc<InjectedClocks>,
    cutoff: TrialCutoff,
    calls: Arc<AtomicUsize>,
    written: Arc<Mutex<Vec<u8>>>,
}

impl Write for PoisonFaultPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        match self.fault {
            PoisonFault::Short => {
                let n = buf.len().min(5);
                self.written.lock().unwrap().extend_from_slice(&buf[..n]);
                self.clocks.set_uptime(self.cutoff.uptime_ms().unwrap());
                Ok(n)
            }
            PoisonFault::Interrupted => {
                self.clocks.set_tokio(self.cutoff.deadline());
                Err(io::ErrorKind::Interrupted.into())
            }
            PoisonFault::Late => {
                self.written.lock().unwrap().extend_from_slice(buf);
                self.clocks.set_uptime(self.cutoff.uptime_ms().unwrap());
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// When the guarded stdin worker poisons on a short write, interruption, or
/// late write during `resume_for_fixture_shutdown`, QMP returns `Io`, issues
/// no retry and no next command (`cont`/`system_powerdown`), and leaves the
/// channel poisoned.
#[tokio::test(start_paused = true)]
async fn qmp_fixture_resume_stops_on_poisoned_short_interrupted_or_late_write() {
    for fault in [
        PoisonFault::Short,
        PoisonFault::Interrupted,
        PoisonFault::Late,
    ] {
        let now = Instant::now();
        let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
        let clocks = InjectedClocks::new(now, 1_000);
        let cancel = Shutdown::default();
        let (host, simulator) = tokio::io::duplex(1024);
        let (reader, writer) = tokio::io::split(host);
        let (_sim_read, mut sim_out) = tokio::io::split(simulator);
        // Preload paused status reply so only worker poison stops QMP from sending `cont`.
        sim_out
            .write_all(b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n")
            .await
            .unwrap();
        let (stdin, queue) = GuardedStdinQueue::pair(clocks.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let written = Arc::new(Mutex::new(Vec::new()));
        let mut pipe = PoisonFaultPipe {
            fault,
            clocks: Arc::clone(&clocks),
            cutoff,
            calls: Arc::clone(&calls),
            written: Arc::clone(&written),
        };
        let worker_cancel = cancel.clone();
        let worker = tokio::spawn(async move {
            let GuardedStdinQueue {
                mut rx,
                poisoned,
                clocks,
                ..
            } = queue;
            let Some(GuardedStdinCmd::EnterGuarded { ack }) = rx.recv().await else {
                return;
            };
            let _ = ack.send(Ok(()));
            let Some(GuardedStdinCmd::WriteGuarded {
                frame,
                cutoff,
                verifier,
                ack,
            }) = rx.recv().await
            else {
                return;
            };
            let outcome = write_guarded_pipe_verified(
                &mut pipe,
                (&frame, verifier.as_deref()),
                cutoff,
                &*clocks,
                &poisoned,
                &worker_cancel,
                || ack.is_closed(),
            );
            assert_eq!(outcome, GuardedWriteOutcome::Poisoned);
            poisoned.store(true, Ordering::Release);
            let _ = ack.send(Err(GuardedWriteError::Poisoned));
        });
        let mut qmp = Qmp {
            stream: Some(Stream {
                reader: BufReader::new(reader),
                writer,
                next_id: 1,
                pending: Vec::new(),
            }),
            started: true,
            installer: None,
            guarded: None,
        };
        let poisoned = stdin.poison_flag();
        qmp.enter_guarded_mode(stdin, &cancel, cutoff)
            .await
            .unwrap();
        let result = qmp
            .resume_for_fixture_shutdown(&cancel, cutoff, || true)
            .await;
        assert_eq!(result, Err(ChannelError::Io));
        assert!(poisoned.load(Ordering::Acquire));
        assert_eq!(calls.load(Ordering::Acquire), 1);
        let wire = String::from_utf8(written.lock().unwrap().clone()).unwrap();
        assert!(!wire.contains("\"cont\""), "{wire}");
        assert!(!wire.contains("system_powerdown"), "{wire}");
        worker.await.unwrap();
    }
}

#[tokio::test]
async fn fixture_resume_refuses_an_unguarded_qmp_channel_before_any_write() {
    use tokio::io::AsyncReadExt;

    let cancel = Shutdown::default();
    let (host, mut peer) = tokio::io::duplex(2048);
    let (reader, writer) = tokio::io::split(host);
    let qmp = Qmp {
        stream: Some(Stream {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            pending: Vec::new(),
        }),
        started: true,
        installer: None,
        guarded: None,
    };
    let cutoff = TrialCutoff::monotonic(Instant::now() + POWERDOWN);
    assert_eq!(
        qmp.resume_for_fixture_shutdown(&cancel, cutoff, || true)
            .await,
        Err(ChannelError::Unexpected)
    );
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert!(bytes.is_empty());
}

#[tokio::test(start_paused = true)]
async fn dropping_fixture_resume_after_guarded_write_poisons_the_worker() {
    let cancel = Shutdown::default();
    let clocks = PausedClocks::new(100);
    let mut fixture = fake_fixture_channel(clocks, cancel.clone());
    let cutoff = TrialCutoff::monotonic(Instant::now() + POWERDOWN);
    let poison = fixture.stdin.poison_flag();
    fixture
        .qmp
        .enter_guarded_mode(fixture.stdin, &cancel, cutoff)
        .await
        .unwrap();
    let mut operation = Box::pin(
        fixture
            .qmp
            .resume_for_fixture_shutdown(&cancel, cutoff, || true),
    );
    tokio::select! {
        biased;
        _ = &mut operation => panic!("resume settled before the peer replied"),
        frame = recv_frame(&mut fixture.peer_in) => {
            assert_eq!(frame.as_deref(), Some("{\"execute\":\"query-status\",\"id\":1}\r\n"));
        }
    }
    drop(operation);
    assert!(poison.load(Ordering::Acquire));
    assert_eq!(recv_frame(&mut fixture.peer_in).await, None);
    fixture.worker.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fixture_route_change_during_status_writes_only_the_status_frame() {
    let cancel = Shutdown::default();
    let restored = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let clocks = PausedClocks::new(100);
    let mut fixture = fake_fixture_channel(clocks, cancel.clone());
    let cutoff = TrialCutoff::monotonic(Instant::now() + POWERDOWN);
    let poisoned = fixture.stdin.poison_flag();
    fixture
        .qmp
        .enter_guarded_mode(fixture.stdin, &cancel, cutoff)
        .await
        .unwrap();

    let route_at_write = Arc::clone(&restored);
    let (result, ()) = tokio::join!(
        fixture
            .qmp
            .resume_for_fixture_shutdown(&cancel, cutoff, move || {
                route_at_write.load(Ordering::Acquire)
            }),
        async {
            assert_eq!(
                recv_frame(&mut fixture.peer_in).await.as_deref(),
                Some("{\"execute\":\"query-status\",\"id\":1}\r\n")
            );
            restored.store(false, Ordering::Release);
            fixture
                .peer_out
                .write_all(b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n")
                .await
                .unwrap();
            assert!(recv_frame(&mut fixture.peer_in).await.is_none());
        }
    );
    fixture.worker.await.unwrap();
    assert_eq!(result, Err(ChannelError::Io));
    assert!(poisoned.load(Ordering::Acquire));
    assert_eq!(
        *fixture.written.lock().unwrap(),
        b"{\"execute\":\"query-status\",\"id\":1}\r\n"
    );
}

#[tokio::test(start_paused = true)]
async fn fixture_route_verifier_failure_writes_no_cont_and_poisons_channel() {
    for failure in ["lookup_error", "route_mismatch"] {
        let cancel = Shutdown::default();
        let clocks = PausedClocks::new(100);
        let mut fixture = fake_fixture_channel(clocks, cancel.clone());
        let cutoff = TrialCutoff::monotonic(Instant::now() + POWERDOWN);
        let poisoned = fixture.stdin.poison_flag();
        fixture
            .qmp
            .enter_guarded_mode(fixture.stdin, &cancel, cutoff)
            .await
            .unwrap();

        let (result, ()) = tokio::join!(
            fixture
                .qmp
                .resume_for_fixture_shutdown(&cancel, cutoff, move || {
                    let result: Result<(), &str> = Err(failure);
                    result.is_ok()
                }),
            async {
                assert_eq!(
                    recv_frame(&mut fixture.peer_in).await.as_deref(),
                    Some("{\"execute\":\"query-status\",\"id\":1}\r\n")
                );
                fixture
                    .peer_out
                    .write_all(
                        b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n",
                    )
                    .await
                    .unwrap();
                assert!(recv_frame(&mut fixture.peer_in).await.is_none());
            }
        );
        fixture.worker.await.unwrap();
        assert_eq!(result, Err(ChannelError::Io), "{failure}");
        assert!(poisoned.load(Ordering::Acquire), "{failure}");
        let wire = String::from_utf8(fixture.written.lock().unwrap().clone()).unwrap();
        assert_eq!(
            wire, "{\"execute\":\"query-status\",\"id\":1}\r\n",
            "{failure}"
        );
    }
}
