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
    assert!(guard.consume(fixture, peer, trial()).is_err());
    assert!(guard.restored_route().is_err());
    assert!(guard.verified_report().is_err());
    guard.recorded_refusals().unwrap();
    assert!(guard.consume(fixture, peer, trial()).is_err());
    assert!(guard.verified_report().is_err());
    guard.restored_route().unwrap();
    assert!(guard.consume(fixture, peer, trial()).is_err());
    guard.verified_report().unwrap();
    assert!(guard.consume(wrong_run, peer, trial()).is_err());
    assert!(guard.consume(fixture, other, trial()).is_err());
    assert!(!guard.authorized());
    guard.consume(fixture, peer, trial()).unwrap();
    assert!(guard.authorized());
    assert!(guard.consume(fixture, peer, trial()).is_err());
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
    guard.consume(fixture, peer, trial()).unwrap();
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
    guard.consume(fixture, peer, trial()).unwrap();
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
    let qmp = Qmp::for_fixture_test(stdout_rx, stdin_tx);
    let result = qmp
        .resume_for_fixture_shutdown(&cancel, cutoff, &stdin, &*clocks)
        .await;
    assert_eq!(result, Err(ChannelError::Io));
    assert!(stdin.is_poisoned());
    assert_eq!(calls.load(Ordering::Acquire), 1);
    let wire = String::from_utf8(written.lock().unwrap().clone()).unwrap();
    assert!(wire.contains("\"query-status\""), "{wire}");
    assert!(!wire.contains("\"cont\""), "{wire}");
    assert!(!wire.contains("system_powerdown"), "{wire}");
    drop(stdin);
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
    guard.consume(fixture, peer, trial)?;
    Ok(guard)
}

fn terminate_dirty_fixture_job(
    guard: &ShutdownResume,
    clocks: &dyn crate::vm::qmp::guarded_stdin::ClockSource,
) -> Result<(), NativeRefusal> {
    use crate::vm::windows::{Job, StopDisposition, StopEvidence};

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
    let within_trial = release_within_trial(Some(guard), |c| c.is_open(clocks));
    assert!(!within_trial);
    if disposition != StopDisposition::CleanRelease || !within_trial {
        return Err(NativeRefusal::JobUnverified);
    }
    Ok(())
}

async fn run_descheduled_fixture_drain_case(target: DescheduleTarget) -> Result<(), NativeRefusal> {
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
    let guard = consumed_fixture_guard(trial)?;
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

    // Even if QEMU replies to every command and emits guest SHUTDOWN right
    // after the descheduled write, the drain MUST still fail closed.
    let replies = concat!(
        "{\"return\":{\"status\":\"paused\",\"running\":false},\"id\":1}\r\n",
        "{\"return\":{},\"id\":2}\r\n",
        "{\"return\":{},\"id\":3}\r\n",
        "{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"}}\r\n",
    );
    stdout_tx.write_all(replies.as_bytes()).await.unwrap();

    let qmp = Qmp::for_fixture_test(stdout_rx, stdin_tx);
    let shutdown = execute_fixture_resume(qmp, &cancel, trial, bounds, &stdin, &*clocks).await;
    assert!(
        !shutdown,
        "descheduled late write must never yield clean shutdown"
    );
    assert!(
        stdin.is_poisoned(),
        "descheduled late write must poison channel"
    );
    assert_eq!(*write_uptime_at_target.lock().unwrap(), Some(cutoff_ms));
    assert_eq!(calls.load(Ordering::Acquire), target_call);
    let wire = String::from_utf8(written.lock().unwrap().clone()).unwrap();
    assert!(wire.contains("\"query-status\""), "{wire}");
    assert!(wire.contains("\"cont\""), "{wire}");
    if target == DescheduleTarget::Cont {
        assert!(!wire.contains("system_powerdown"), "{wire}");
    } else {
        assert!(wire.contains("system_powerdown"), "{wire}");
    }
    drop(stdin);
    let worker_res = tokio::task::spawn_blocking(move || thread.join().unwrap())
        .await
        .unwrap();
    assert!(worker_res.is_ok());
    terminate_dirty_fixture_job(&guard, &*clocks)
}

/// Residual user-space deschedule window test: advancing clocks to the cutoff
/// between the worker's final monotonic check and `pipe.write` on either `cont`
/// or `system_powerdown` is bounded to that single frame, poisons the channel,
/// refuses subsequent commands, terminates the Job, yields `DirtyRelease`, and
/// fails the drain (`JobUnverified`) so the charge stays retained.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn descheduled_write_at_cutoff_poisons_terminates_job_and_gives_dirty_release() {
    for target in [DescheduleTarget::Cont, DescheduleTarget::Powerdown] {
        assert_eq!(
            run_descheduled_fixture_drain_case(target).await,
            Err(NativeRefusal::JobUnverified)
        );
    }
}

/// Synchronous entry point for `docker_collector_tests` to drive the real
/// guarded worker + QMP fixture resume + Job termination inside `Host::drain`.
pub(in crate::vm::windows::qualification) fn run_descheduled_fixture_drain_probe()
-> Result<(), NativeRefusal> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .expect("probe runtime");
    runtime.block_on(run_descheduled_fixture_drain_case(DescheduleTarget::Cont))
}
