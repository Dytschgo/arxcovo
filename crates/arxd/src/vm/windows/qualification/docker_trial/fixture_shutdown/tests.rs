use super::super::{Challenge, FileIdentity, Scope};
use super::*;
use tokio::time::Instant as Deadline;

fn ticket(phase: Phase, run: u8) -> Ticket {
    Ticket {
        scope: Scope {
            run: [run; 16],
            evidence: [3; 32],
            workspace: FileIdentity {
                volume: 1,
                file: [2; 16],
            },
        },
        phase,
        challenge: Challenge {
            generation: 5,
            nonce: [6; 16],
        },
    }
}

#[test]
fn resume_is_single_use_same_fixture_run_and_process_only() {
    let peer = PeerId {
        pid: 11,
        boot: [12; 16],
    };
    let other = PeerId { pid: 13, ..peer };
    let fixture = ticket(Phase::PublicFixture, 1);
    let wrong_run = ticket(Phase::PublicFixture, 2);
    for phase in [Phase::Install, Phase::Detached, Phase::Endpoint] {
        assert!(ShutdownResume::new(ticket(phase, 1), peer, true).is_err());
    }
    assert!(ShutdownResume::new(fixture, peer, false).is_err());
    let mut guard = ShutdownResume::new(fixture, peer, true).unwrap();
    assert!(guard.allow_probe(fixture, peer).is_ok());
    assert!(guard.allow_probe(wrong_run, peer).is_err());
    assert!(guard.allow_probe(fixture, other).is_err());
    assert!(guard.consume(fixture, peer, trial(), || Ok(())).is_err());
    assert!(guard.restored_route().is_err());
    assert!(guard.verified_report().is_err());
    guard.recorded_refusals().unwrap();
    assert!(guard.consume(fixture, peer, trial(), || Ok(())).is_err());
    assert!(guard.verified_report().is_err());
    guard.restored_route().unwrap();
    assert!(guard.consume(fixture, peer, trial(), || Ok(())).is_err());
    guard.verified_report().unwrap();
    assert!(guard.consume(wrong_run, peer, trial(), || Ok(())).is_err());
    assert!(guard.consume(fixture, other, trial(), || Ok(())).is_err());
    assert!(!guard.authorized());
    guard.consume(fixture, peer, trial(), || Ok(())).unwrap();
    assert!(guard.authorized());
    assert!(guard.consume(fixture, peer, trial(), || Ok(())).is_err());
    assert!(guard.allow_probe(fixture, peer).is_err());
}

type Prerequisite = fn(&mut ShutdownResume) -> Result<(), NativeRefusal>;

const TRIAL_UPTIME_MS: u64 = 500;

fn trial_deadline() -> Deadline {
    // A fixed instant so every capture in a test is the same value.
    static AT: std::sync::OnceLock<Deadline> = std::sync::OnceLock::new();
    *AT.get_or_init(|| Deadline::now() + std::time::Duration::from_mins(1))
}

fn trial() -> TrialCutoff {
    TrialCutoff::capture(trial_deadline(), TRIAL_UPTIME_MS)
}

#[test]
fn drain_resumes_a_fixture_only_after_every_prerequisite_and_never_powers_it_down() {
    let peer = PeerId {
        pid: 11,
        boot: [12; 16],
    };
    let fixture = ticket(Phase::PublicFixture, 1);
    // Ordinary boots keep their existing paths.
    assert_eq!(
        drain_path(true, false, None, |_| true),
        DrainPath::Installer
    );
    assert_eq!(
        drain_path(false, true, None, |_| true),
        DrainPath::Powerdown
    );
    assert_eq!(
        drain_path(false, false, None, |_| true),
        DrainPath::Uncertain
    );

    // A fixture that failed before or after the backend paused it, at any
    // prerequisite, gets no guest shutdown and so no clean release.
    let mut guard = ShutdownResume::new(fixture, peer, true).unwrap();
    let steps: [Prerequisite; 3] = [
        ShutdownResume::recorded_refusals,
        ShutdownResume::restored_route,
        ShutdownResume::verified_report,
    ];
    for step in steps {
        assert_eq!(
            drain_path(false, true, Some(&guard), |_| true),
            DrainPath::Uncertain
        );
        assert_eq!(
            drain_path(false, false, Some(&guard), |_| true),
            DrainPath::Uncertain
        );
        step(&mut guard).unwrap();
    }
    // All three passed but the resume was never consumed.
    assert_eq!(
        drain_path(false, true, Some(&guard), |_| true),
        DrainPath::Uncertain
    );
    guard.consume(fixture, peer, trial(), || Ok(())).unwrap();
    assert_eq!(
        drain_path(false, true, Some(&guard), |_| true),
        DrainPath::FixtureResume
    );
    // The consumed resume carries this trial's cutoff, and an expired trial
    // gets no resume even though every prerequisite passed.
    let mut checked = None;
    assert_eq!(
        drain_path(false, true, Some(&guard), |cutoff| {
            checked = Some(cutoff);
            false
        }),
        DrainPath::Uncertain
    );
    assert_eq!(checked, Some(trial()));
    assert_eq!(
        drain_path(false, false, Some(&guard), |_| true),
        DrainPath::Uncertain
    );
}

#[test]
fn the_captured_cutoff_closes_on_either_clock_and_is_never_re_derived() {
    use std::time::Duration;
    let cutoff = trial();
    let deadline = trial_deadline();
    let before = deadline - Duration::from_millis(1);
    assert!(cutoff.open(before, TRIAL_UPTIME_MS - 1));
    // The captured monotonic deadline is reached. A deadline derived again
    // now from the uptime remainder could land later and still look open.
    assert!(!cutoff.open(deadline, TRIAL_UPTIME_MS - 1));
    let rederived = deadline + Duration::from_millis(15);
    assert!(TrialCutoff::capture(rederived, TRIAL_UPTIME_MS).open(deadline, TRIAL_UPTIME_MS - 1));
    // The uptime cutoff the collector uses has passed while the monotonic
    // instant still looks open: closed.
    assert!(!cutoff.open(deadline - Duration::from_secs(1), TRIAL_UPTIME_MS));
    assert_eq!(cutoff.deadline(), deadline);
}

#[test]
fn a_release_finishing_after_the_trial_cutoff_is_dirty() {
    let peer = PeerId {
        pid: 11,
        boot: [12; 16],
    };
    let fixture = ticket(Phase::PublicFixture, 1);
    // Ordinary boots keep the release-budget rule alone.
    assert!(release_within_trial(None, |_| false));
    let mut guard = ShutdownResume::new(fixture, peer, true).unwrap();
    guard.recorded_refusals().unwrap();
    guard.restored_route().unwrap();
    guard.verified_report().unwrap();
    // Not consumed: never clean, whatever the clock says.
    assert!(!release_within_trial(Some(&guard), |_| true));
    guard.consume(fixture, peer, trial(), || Ok(())).unwrap();
    // QMP shutdown and every custody check finished before the cutoff.
    assert!(release_within_trial(Some(&guard), |cutoff| cutoff == trial()));
    // The custody checks finished after the captured cutoff: dirty, so the
    // drain refuses and the collector records TeardownUncertain with the
    // charge retained, even inside the separate release budget.
    let deadline = trial_deadline();
    assert!(!release_within_trial(Some(&guard), |cutoff| {
        cutoff.open(deadline, TRIAL_UPTIME_MS - 1)
    }));
    assert!(!release_within_trial(Some(&guard), |cutoff| {
        cutoff.open(
            deadline - std::time::Duration::from_secs(1),
            TRIAL_UPTIME_MS,
        )
    }));
}

#[test]
fn drain_bounds_never_extend_trial_and_keep_failure_teardown_available() {
    use std::time::Duration;

    let now = Deadline::now();
    let u0 = 10_000u64;
    // Trial has 200 ms left; drain enters with a fresh 30 s release budget.
    let trial = TrialCutoff::capture(now + Duration::from_millis(200), u0 + 200);
    let fresh_release = TrialCutoff::capture(now + Duration::from_secs(30), u0 + 30_000);
    let bounds = drain_bounds(trial, fresh_release, now);
    // Fresh 30 s budget must NOT extend `trial` on either clock.
    assert_eq!(bounds.qmp_dispatch, trial);
    assert_eq!(bounds.clean_bound, trial.deadline());
    assert_eq!(bounds.reap_by, trial.deadline());
    // Bounded failure teardown keeps the full 30 s release budget after trial expiry.
    assert_eq!(bounds.failure_bound, fresh_release.deadline());
    assert!(bounds.failure_bound > trial.deadline());

    // Trial has 60 s left; shorter 30 s release budget restricts dispatch further.
    let long_trial = TrialCutoff::capture(now + Duration::from_mins(1), u0 + 60_000);
    let restricted = drain_bounds(long_trial, fresh_release, now);
    assert_eq!(
        restricted.qmp_dispatch.deadline(),
        fresh_release.deadline() - Duration::from_secs(3)
    );
    assert_eq!(restricted.qmp_dispatch.uptime_ms(), Some(u0 + 27_000));
    assert_eq!(restricted.clean_bound, fresh_release.deadline());
    assert_eq!(
        restricted.reap_by,
        fresh_release.deadline() - Duration::from_secs(2)
    );
    assert_eq!(restricted.failure_bound, fresh_release.deadline());
}

struct WorkerTestClocks {
    tokio_now: std::sync::Mutex<Deadline>,
    uptime_ms: std::sync::atomic::AtomicU64,
}

impl crate::vm::qmp::guarded_stdin::ClockSource for WorkerTestClocks {
    fn tokio_now(&self) -> Deadline {
        *self.tokio_now.lock().expect("clock mutex")
    }

    fn uptime_ms(&self) -> u64 {
        self.uptime_ms.load(std::sync::atomic::Ordering::Acquire)
    }
}

struct LateWritePipe {
    written: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    clocks: std::sync::Arc<WorkerTestClocks>,
    cutoff_ms: u64,
}

impl std::io::Write for LateWritePipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.written.lock().expect("written").extend_from_slice(buf);
        self.clocks
            .uptime_ms
            .store(self.cutoff_ms, std::sync::atomic::Ordering::Release);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qmp_resume_drives_windows_guarded_worker_and_poisons_to_dirty_release() {
    use crate::{
        service::Shutdown,
        vm::{
            qmp::{
                ChannelError, Qmp,
                guarded_stdin::{ClockSource, GuardedStdinQueue},
            },
            windows::{
                DispatchGate, Job, StopDisposition, StopEvidence,
                guarded_stdin::{run_guarded_stdin_worker, startup_stdin_pair},
            },
        },
    };
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::io::AsyncWriteExt;

    let now = Deadline::now();
    let cutoff = TrialCutoff::capture(now + Duration::from_secs(5), 5_000);
    let clocks = Arc::new(WorkerTestClocks {
        tokio_now: Mutex::new(now),
        uptime_ms: AtomicU64::new(1_000),
    });
    let cancel = Shutdown::default();
    let (stdin_tx, stdin_rx, startup_gate) = startup_stdin_pair();
    let (mut stdout_tx, stdout_rx) = tokio::io::duplex(4096);
    let clock_source: Arc<dyn ClockSource> = clocks.clone();
    let (stdin, queue) = GuardedStdinQueue::pair(clock_source);
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let pipe = LateWritePipe {
        written: Arc::clone(&written),
        calls: Arc::clone(&calls),
        clocks: Arc::clone(&clocks),
        cutoff_ms: 5_000,
    };
    let gate = Arc::new(DispatchGate::default());
    let worker_cancel = cancel.clone();
    let handle = tokio::runtime::Handle::current();
    let thread = std::thread::spawn(move || {
        run_guarded_stdin_worker(
            pipe,
            stdin_rx,
            &startup_gate,
            queue,
            &gate,
            &worker_cancel,
            &handle,
        )
    });
    stdout_tx
        .write_all(b"{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n")
        .await
        .unwrap();
    let mut qmp = Qmp::for_fixture_test(stdout_rx, stdin_tx);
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
    assert!(wire.contains("\"query-status\""), "{wire}");
    assert!(!wire.contains("\"cont\""), "{wire}");
    assert!(!wire.contains("system_powerdown"), "{wire}");
    let worker_res = tokio::task::spawn_blocking(move || thread.join().unwrap())
        .await
        .unwrap();
    assert!(worker_res.is_ok());
    let job = Job::with_process_limit(64 << 20, None, Some(1)).unwrap();
    job.terminate().unwrap();
    let job_empty = matches!(job.active(), Ok(0));
    assert!(job_empty);
    assert_eq!(
        StopEvidence {
            guest_shutdown: false,
            clean_process_exit: false,
            process_exited: true,
            job_empty,
            workers_joined: true,
            artifacts_reopened: true,
        }
        .disposition(),
        StopDisposition::DirtyRelease
    );
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DescheduleTarget {
    Cont,
    Powerdown,
}

/// Models an OS thread deschedule between the worker's final monotonic check
/// and the start of `pipe.write` on the target command (`cont` or
/// `system_powerdown`): clocks are strictly open before `write` is entered,
/// then advance to the exact cutoff right as `write` begins.
struct DescheduleEdgePipe {
    target_call: usize,
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    written: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    write_uptime_at_target: std::sync::Arc<std::sync::Mutex<Option<u64>>>,
    clocks: std::sync::Arc<WorkerTestClocks>,
    cutoff: TrialCutoff,
}

impl std::io::Write for DescheduleEdgePipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use std::sync::atomic::Ordering;
        let call = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
        if call == self.target_call {
            // Simulate OS deschedule after the final pre-write check: both
            // carried clocks reach the cutoff right as `WriteFile` begins.
            *self.clocks.tokio_now.lock().expect("clock mutex") = self.cutoff.deadline();
            if let Some(ms) = self.cutoff.uptime_ms() {
                self.clocks.uptime_ms.store(ms, Ordering::Release);
            }
            *self
                .write_uptime_at_target
                .lock()
                .expect("write uptime mutex") = Some(self.clocks.uptime_ms.load(Ordering::Acquire));
        }
        self.written.lock().expect("written").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn consumed_fixture_guard(trial: TrialCutoff) -> Result<ShutdownResume, NativeRefusal> {
    let peer = PeerId {
        pid: 41,
        boot: [42; 16],
    };
    let fixture = ticket(Phase::PublicFixture, 9);
    let mut guard = ShutdownResume::new(fixture, peer, true)?;
    guard.recorded_refusals()?;
    guard.restored_route()?;
    guard.verified_report()?;
    guard.consume(fixture, peer, trial, || Ok(()))?;
    Ok(guard)
}

async fn assert_descheduled_wire_boundary(target: DescheduleTarget) {
    use crate::{
        service::Shutdown,
        vm::{
            qmp::{
                Qmp,
                guarded_stdin::{ClockSource, GuardedStdinQueue},
            },
            windows::{
                DispatchGate,
                guarded_stdin::{run_guarded_stdin_worker, startup_stdin_pair},
            },
        },
    };
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::io::AsyncWriteExt;

    let now = Deadline::now();
    let cutoff_ms = 5_000u64;
    let trial = TrialCutoff::capture(now + Duration::from_secs(5), cutoff_ms);
    let fresh_release = TrialCutoff::capture(now + Duration::from_secs(30), 30_000);
    let clocks = Arc::new(WorkerTestClocks {
        tokio_now: Mutex::new(now),
        uptime_ms: AtomicU64::new(4_999),
    });
    let guard = consumed_fixture_guard(trial).unwrap();
    assert_eq!(
        drain_path(false, true, Some(&guard), |c| c.is_open(&*clocks)),
        DrainPath::FixtureResume
    );
    let bounds = drain_bounds(trial, fresh_release, clocks.tokio_now());
    assert_eq!(bounds.qmp_dispatch, trial);

    let cancel = Shutdown::default();
    let (stdin_tx, stdin_rx, startup_gate) = startup_stdin_pair();
    let (mut stdout_tx, stdout_rx) = tokio::io::duplex(4096);
    let clock_source: Arc<dyn ClockSource> = clocks.clone();
    let (stdin, queue) = GuardedStdinQueue::pair(clock_source);
    let written = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let write_uptime_at_target = Arc::new(Mutex::new(None));
    let target_call = match target {
        DescheduleTarget::Cont => 2,
        DescheduleTarget::Powerdown => 3,
    };
    let pipe = DescheduleEdgePipe {
        target_call,
        calls: Arc::clone(&calls),
        written: Arc::clone(&written),
        write_uptime_at_target: Arc::clone(&write_uptime_at_target),
        clocks: Arc::clone(&clocks),
        cutoff: bounds.qmp_dispatch,
    };
    let gate = Arc::new(DispatchGate::default());
    let worker_cancel = cancel.clone();
    let handle = tokio::runtime::Handle::current();
    let thread = std::thread::spawn(move || {
        run_guarded_stdin_worker(
            pipe,
            stdin_rx,
            &startup_gate,
            queue,
            &gate,
            &worker_cancel,
            &handle,
        )
    });

    let replies = concat!(
        "{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n",
        "{\"return\":{},\"id\":2}\r\n",
        "{\"return\":{},\"id\":3}\r\n",
        "{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
    );
    stdout_tx.write_all(replies.as_bytes()).await.unwrap();

    let mut qmp = Qmp::for_fixture_test(stdout_rx, stdin_tx);
    let poisoned = stdin.poison_flag();
    qmp.enter_guarded_mode(stdin, &cancel, bounds.qmp_dispatch)
        .await
        .unwrap();
    let shutdown = execute_fixture_resume(qmp, &cancel, trial, bounds, &*clocks, || true).await;
    assert!(!shutdown);
    assert!(poisoned.load(Ordering::Acquire));
    assert_eq!(*write_uptime_at_target.lock().unwrap(), Some(cutoff_ms));
    assert_eq!(calls.load(Ordering::Acquire), target_call);
    let wire = String::from_utf8(written.lock().unwrap().clone()).unwrap();
    assert!(wire.contains("\"query-status\""), "{wire}");
    assert!(wire.contains("\"cont\""), "{wire}");
    assert_eq!(
        wire.contains("system_powerdown"),
        target == DescheduleTarget::Powerdown
    );
    let worker_res = tokio::task::spawn_blocking(move || thread.join().unwrap())
        .await
        .unwrap();
    assert!(worker_res.is_ok());
}

/// Wire-level boundary proof: an OS deschedule right as `pipe.write` starts on
/// `cont` or `system_powerdown` is bounded to that single frame, poisons the
/// channel, and never dispatches any subsequent command.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn descheduled_write_wire_boundary_is_bounded_to_single_frame() {
    for target in [DescheduleTarget::Cont, DescheduleTarget::Powerdown] {
        assert_descheduled_wire_boundary(target).await;
    }
}

/// Dual-clock source for live-child acceptance tests: keeps both clocks open
/// until the target guarded command (`cont` or `system_powerdown`) finishes its
/// real OS pipe write, then advances both clocks to the exact cutoff on the
/// post-write recheck.
struct DescheduleLiveClocks {
    open_now: Deadline,
    cutoff: TrialCutoff,
    open_uptime_ms: u64,
    armed: std::sync::atomic::AtomicBool,
    armed_uptime_calls: std::sync::atomic::AtomicUsize,
    expired: std::sync::atomic::AtomicBool,
}

impl DescheduleLiveClocks {
    fn arm(&self) {
        use std::sync::atomic::Ordering;
        self.armed_uptime_calls.store(0, Ordering::Release);
        self.armed.store(true, Ordering::Release);
    }
}

impl crate::vm::qmp::guarded_stdin::ClockSource for DescheduleLiveClocks {
    fn tokio_now(&self) -> Deadline {
        if self.expired.load(std::sync::atomic::Ordering::Acquire) {
            self.cutoff.deadline()
        } else {
            self.open_now
        }
    }

    fn uptime_ms(&self) -> u64 {
        use std::sync::atomic::Ordering;
        let cutoff_ms = self.cutoff.uptime_ms().expect("dual cutoff");
        if self.expired.load(Ordering::Acquire) {
            return cutoff_ms;
        }
        if self.armed.load(Ordering::Acquire) {
            // Call 1 is pre-write (stays open so OS WriteFile runs);
            // call 2 is post-write right after WriteFile returns.
            if self.armed_uptime_calls.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                self.expired.store(true, Ordering::Release);
                return cutoff_ms;
            }
        }
        self.open_uptime_ms
    }
}

async fn wait_sleeper_ready(read: &mut crate::vm::windows::PipeOutput) {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let mut seen = Vec::new();
    let mut chunk = [0u8; 256];
    tokio::time::timeout(Duration::from_secs(10), async {
        while !seen.windows(13).any(|window| window == b"ARX_JOB_READY") {
            let count = read.read(&mut chunk).await.expect("read sleeper stdout");
            assert!(count > 0 && seen.len() < 4096, "sleeper readiness absent");
            seen.extend_from_slice(&chunk[..count]);
        }
    })
    .await
    .expect("sleeper ready within bound");
}

struct LiveGuardedSleeper {
    child: crate::vm::windows::Child,
    pid: u32,
    workers: crate::vm::windows::WorkerSet,
    read: crate::vm::windows::PipeOutput,
    write: crate::vm::windows::PipeInput,
    stdin: crate::vm::qmp::guarded_stdin::GuardedStdin,
    poisoned: std::sync::Arc<std::sync::atomic::AtomicBool>,
    clocks: std::sync::Arc<DescheduleLiveClocks>,
    guarded_writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

async fn spawn_live_guarded_sleeper(
    now: Deadline,
    qmp_dispatch: TrialCutoff,
    target_write: usize,
) -> Option<LiveGuardedSleeper> {
    use crate::vm::{
        qmp::guarded_stdin::{ClockSource, GuardedStdinQueue, GuardedWorkerHooks},
        windows::{
            DispatchGate, WorkerSet, attach_stdio_with_guarded, tests::fixture_sleeper_launch,
        },
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let (mut child, parent_io) = fixture_sleeper_launch()?;
    let pid = child.verify_live().unwrap();
    assert_eq!(child.job.active().unwrap(), 1);
    child.resume().unwrap();

    let clocks = Arc::new(DescheduleLiveClocks {
        open_now: now,
        cutoff: qmp_dispatch,
        open_uptime_ms: 4_999,
        armed: AtomicBool::new(false),
        armed_uptime_calls: AtomicUsize::new(0),
        expired: AtomicBool::new(false),
    });
    let guarded_writes = Arc::new(AtomicUsize::new(0));
    let hooks = Arc::new(GuardedWorkerHooks::default());
    let hook_writes = Arc::clone(&guarded_writes);
    let hook_clocks = Arc::clone(&clocks);
    hooks.set_before_guarded_write(Some(Arc::new(move || {
        if hook_writes.fetch_add(1, Ordering::AcqRel) + 1 == target_write {
            hook_clocks.arm();
        }
    })));

    let (stdin, queue) =
        GuardedStdinQueue::pair_with_hooks(Arc::clone(&clocks) as Arc<dyn ClockSource>, hooks);
    let poisoned = Arc::clone(&queue.poisoned);
    let mut workers = WorkerSet::default();
    let (mut read, write) = attach_stdio_with_guarded(
        parent_io,
        Arc::new(DispatchGate::default()),
        Some(queue),
        &mut workers,
    )
    .unwrap();
    wait_sleeper_ready(&mut read).await;
    assert!(!child.exited().unwrap());
    assert_eq!(child.verify_live().unwrap(), pid);
    assert!(child.job.active().unwrap() >= 1);
    Some(LiveGuardedSleeper {
        child,
        pid,
        workers,
        read,
        write,
        stdin,
        poisoned,
        clocks,
        guarded_writes,
    })
}

#[derive(Clone, Copy)]
enum LiveDrainFault {
    LateWrite(DescheduleTarget),
    RouteChangedDuringStatus,
}

struct FixtureStatusReply {
    replies: std::io::Cursor<&'static [u8]>,
    route_to_change: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl FixtureStatusReply {
    fn new(route_to_change: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>) -> Self {
        let replies = concat!(
            "{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n",
            "{\"return\":{},\"id\":2}\r\n",
            "{\"return\":{},\"id\":3}\r\n",
            "{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
        );
        Self {
            replies: std::io::Cursor::new(replies.as_bytes()),
            route_to_change,
        }
    }
}

impl tokio::io::AsyncRead for FixtureStatusReply {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // QMP only starts reading after the real worker acknowledges the
        // status write. Invalidate the route before exposing its paused reply.
        if let Some(route) = self.route_to_change.take() {
            route.store(false, std::sync::atomic::Ordering::Release);
        }
        tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.replies), cx, buffer)
    }
}

async fn run_live_fixture_drain_case(
    fault: LiveDrainFault,
    claim_shutdown_on_finalize: bool,
) -> Option<Result<(), NativeRefusal>> {
    use super::super::native::{
        DrainFinalizeSpec, DrainFinalizeTarget, drain_release_outcome, finalize_drain_child,
    };
    use crate::{
        service::Shutdown,
        vm::{qmp::Qmp, windows::StopDisposition},
    };
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    let now = Deadline::now();
    let trial = TrialCutoff::capture(now + Duration::from_secs(1), 5_000);
    let fresh_release = TrialCutoff::capture(now + Duration::from_secs(5), 30_000);
    let guard = consumed_fixture_guard(trial).unwrap();
    let bounds = drain_bounds(trial, fresh_release, now);
    assert_eq!(bounds.qmp_dispatch, trial);

    let late_write = match fault {
        LiveDrainFault::LateWrite(DescheduleTarget::Cont) => Some(2),
        LiveDrainFault::LateWrite(DescheduleTarget::Powerdown) => Some(3),
        LiveDrainFault::RouteChangedDuringStatus => None,
    };
    let mut live =
        spawn_live_guarded_sleeper(now, bounds.qmp_dispatch, late_write.unwrap_or(usize::MAX))
            .await?;
    let restored = Arc::new(AtomicBool::new(true));
    let peer = FixtureStatusReply::new(late_write.is_none().then(|| Arc::clone(&restored)));
    assert!(restored.load(Ordering::Acquire));
    let cancel = Shutdown::default();
    let mut qmp = Qmp::for_fixture_test(peer, live.write);
    let poisoned = live.stdin.poison_flag();
    qmp.enter_guarded_mode(live.stdin, &cancel, bounds.qmp_dispatch)
        .await
        .unwrap();
    let shutdown = execute_fixture_resume(qmp, &cancel, trial, bounds, &*live.clocks, {
        let restored = Arc::clone(&restored);
        move || restored.load(Ordering::Acquire)
    })
    .await;
    assert!(!shutdown);
    assert!(poisoned.load(Ordering::Acquire));
    assert_eq!(
        live.clocks.expired.load(Ordering::Acquire),
        late_write.is_some()
    );
    assert_eq!(restored.load(Ordering::Acquire), late_write.is_some());
    assert_eq!(
        live.guarded_writes.load(Ordering::Acquire),
        late_write.unwrap_or(2)
    );
    assert!(
        !live.child.exited().unwrap(),
        "live sleeper must stay alive until production finalize_drain terminates its Job"
    );
    assert_eq!(live.child.verify_live().unwrap(), live.pid);
    assert!(live.child.job.active().unwrap() >= 1);

    drop(live.read);
    let mut workers_ended = None;
    let (release, within_trial) = finalize_drain_child(
        DrainFinalizeTarget {
            child: &mut live.child,
            workers: &mut live.workers,
            workers_ended: &mut workers_ended,
            guarded_poisoned: Some(&live.poisoned),
            fixture_shutdown: Some(&guard),
        },
        DrainFinalizeSpec {
            shutdown: shutdown || claim_shutdown_on_finalize,
            trial: Some(trial),
            bounds: Some(bounds),
            release_cutoff: fresh_release,
            clocks: &*live.clocks,
        },
        || Ok((Arc::new([]), Vec::new())),
        || true,
    )
    .await;

    assert_eq!(release, StopDisposition::DirtyRelease);
    assert_eq!(within_trial, late_write.is_none());
    assert!(
        live.child.exited().unwrap(),
        "production finalize_drain must terminate the live child on poison"
    );
    assert_eq!(
        live.child.job.active().unwrap(),
        0,
        "owning Job must be empty"
    );
    assert!(workers_ended.is_some());
    Some(drain_release_outcome(release, within_trial))
}

fn report_nested_job_skip() {
    assert!(
        std::env::var_os("CI").is_none_or(|value| value != "true"),
        "SKIPPED: nested Job unsupported (CI=true requires the live-child Job path)"
    );
    eprintln!("SKIPPED: nested Job unsupported");
}

/// Live-child production-finalization acceptance test: spawns a real harmless
/// `fixture_sleeper` child held in a real Windows Job (never QEMU), drives the
/// real guarded stdin worker + `execute_fixture_resume` into a late write at
/// the cutoff on `cont` or `system_powerdown`, and runs production
/// `native::finalize_drain_child` to prove checked termination of the live
/// child, empty owning Job, joined workers, `DirtyRelease`, and refused clean
/// release (`JobUnverified`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn descheduled_write_at_cutoff_poisons_terminates_live_child_through_finalize_drain() {
    for (target, claim_shutdown) in [
        (DescheduleTarget::Cont, false),
        (DescheduleTarget::Powerdown, false),
        (DescheduleTarget::Cont, true),
    ] {
        let Some(outcome) =
            run_live_fixture_drain_case(LiveDrainFault::LateWrite(target), claim_shutdown).await
        else {
            report_nested_job_skip();
            return;
        };
        assert_eq!(outcome, Err(NativeRefusal::JobUnverified));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_route_change_during_status_runs_checked_failure_drain() {
    let Some(outcome) =
        run_live_fixture_drain_case(LiveDrainFault::RouteChangedDuringStatus, false).await
    else {
        report_nested_job_skip();
        return;
    };
    assert_eq!(outcome, Err(NativeRefusal::JobUnverified));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm::windows::qualification) enum FixtureDrainCase {
    LateWrite,
    RouteChangedDuringStatus,
}

/// Run the actual guarded worker and checked Job drain inside the collector's
/// synthetic host. The caller verifies the persisted diagnostic and charge.
pub(in crate::vm::windows::qualification) fn run_fixture_drain_probe(
    case: FixtureDrainCase,
) -> Result<(), NativeRefusal> {
    let fault = match case {
        FixtureDrainCase::LateWrite => LiveDrainFault::LateWrite(DescheduleTarget::Cont),
        FixtureDrainCase::RouteChangedDuringStatus => LiveDrainFault::RouteChangedDuringStatus,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .expect("probe runtime");
    runtime
        .block_on(run_live_fixture_drain_case(fault, false))
        .unwrap_or_else(|| {
            report_nested_job_skip();
            Err(NativeRefusal::JobUnverified)
        })
}

#[test]
fn fixture_route_change_during_report_wait_refuses_resume_and_keeps_paused_drain() {
    let fixture = ticket(Phase::PublicFixture, 1);
    let peer = PeerId {
        pid: 11,
        boot: [12; 16],
    };
    for current_route in [11, 12] {
        let mut guard = ShutdownResume::new(fixture, peer, true).unwrap();
        let baseline = 11;
        let route = std::cell::Cell::new(baseline);
        let verify = || (route.get() == baseline).then_some(()).ok_or(REFUSED);
        guard.recorded_refusals().unwrap();
        verify().unwrap();
        guard.restored_route().unwrap();
        // Simulate the route changing while the observer finishes the report.
        route.set(current_route);
        guard.verified_report().unwrap();
        let result = guard.consume(fixture, peer, trial(), verify);
        if current_route == baseline {
            assert_eq!(result, Ok(()));
            assert_eq!(
                drain_path(false, true, Some(&guard), |_| true),
                DrainPath::FixtureResume
            );
        } else {
            assert_eq!(result, Err(REFUSED));
            assert_eq!(
                drain_path(false, true, Some(&guard), |_| true),
                DrainPath::Uncertain
            );
            assert!(guard.trial().is_none());
            route.set(baseline);
            assert_eq!(guard.consume(fixture, peer, trial(), verify), Err(REFUSED));
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RouteVerifierFailure {
    LookupError,
    Mismatch,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixture_route_verifier_error_and_mismatch_refuse_cont_and_run_paused_teardown() {
    use super::super::native::{
        DrainFinalizeSpec, DrainFinalizeTarget, drain_release_outcome, finalize_drain_child,
        verify_restored_route_with,
    };
    use super::super::witness::ObservedRoute;
    use crate::{
        service::Shutdown,
        vm::{qmp::Qmp, windows::StopDisposition},
    };
    use std::{net::Ipv4Addr, sync::atomic::Ordering, time::Duration};

    let receiver = Ipv4Addr::new(198, 51, 100, 7);
    let baseline = ObservedRoute {
        interface_index: 7,
        interface_luid: 700,
        source: Ipv4Addr::new(10, 8, 0, 4),
        gateway: Ipv4Addr::new(10, 8, 0, 1),
        default_route: true,
    };
    let drifted = ObservedRoute {
        interface_index: 9,
        interface_luid: 900,
        source: Ipv4Addr::new(10, 9, 0, 4),
        gateway: Ipv4Addr::new(10, 9, 0, 1),
        default_route: false,
    };

    for failure in [
        RouteVerifierFailure::LookupError,
        RouteVerifierFailure::Mismatch,
    ] {
        let now = Deadline::now();
        let trial = TrialCutoff::capture(now + Duration::from_secs(1), 5_000);
        let fresh_release = TrialCutoff::capture(now + Duration::from_secs(5), 30_000);
        let guard = consumed_fixture_guard(trial).unwrap();
        let bounds = drain_bounds(trial, fresh_release, now);
        let Some(mut live) = spawn_live_guarded_sleeper(now, bounds.qmp_dispatch, usize::MAX).await
        else {
            report_nested_job_skip();
            return;
        };
        let cancel = Shutdown::default();
        let mut qmp = Qmp::for_fixture_test(FixtureStatusReply::new(None), live.write);
        let poisoned = live.stdin.poison_flag();
        qmp.enter_guarded_mode(live.stdin, &cancel, bounds.qmp_dispatch)
            .await
            .unwrap();
        let shutdown =
            execute_fixture_resume(qmp, &cancel, trial, bounds, &*live.clocks, move || {
                verify_restored_route_with(receiver, Some(baseline), |_| match failure {
                    RouteVerifierFailure::LookupError => Err(REFUSED),
                    RouteVerifierFailure::Mismatch => Ok(drifted),
                })
                .is_ok()
            })
            .await;
        assert!(!shutdown, "{failure:?} must refuse fixture resume");
        assert!(poisoned.load(Ordering::Acquire), "{failure:?} must poison");
        assert_eq!(live.guarded_writes.load(Ordering::Acquire), 2);
        assert!(!live.child.exited().unwrap());

        drop(live.read);
        let mut workers_ended = None;
        let (release, within_trial) = finalize_drain_child(
            DrainFinalizeTarget {
                child: &mut live.child,
                workers: &mut live.workers,
                workers_ended: &mut workers_ended,
                guarded_poisoned: Some(&live.poisoned),
                fixture_shutdown: Some(&guard),
            },
            DrainFinalizeSpec {
                shutdown,
                trial: Some(trial),
                bounds: Some(bounds),
                release_cutoff: fresh_release,
                clocks: &*live.clocks,
            },
            || Ok((std::sync::Arc::new([]), Vec::new())),
            || true,
        )
        .await;
        assert_eq!(release, StopDisposition::DirtyRelease);
        assert!(within_trial);
        assert!(live.child.exited().unwrap());
        assert_eq!(live.child.job.active().unwrap(), 0);
        assert!(workers_ended.is_some());
        assert_eq!(
            drain_release_outcome(release, within_trial),
            Err(NativeRefusal::JobUnverified)
        );
    }
}
