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
