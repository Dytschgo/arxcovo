use super::super::{Challenge, FileIdentity, Scope};
use super::*;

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
    assert!(guard.consume(fixture, peer).is_err());
    assert!(guard.restored_route().is_err());
    assert!(guard.verified_report().is_err());
    guard.recorded_refusals().unwrap();
    assert!(guard.consume(fixture, peer).is_err());
    assert!(guard.verified_report().is_err());
    guard.restored_route().unwrap();
    assert!(guard.consume(fixture, peer).is_err());
    guard.verified_report().unwrap();
    assert!(guard.consume(wrong_run, peer).is_err());
    assert!(guard.consume(fixture, other).is_err());
    assert!(!guard.authorized());
    guard.consume(fixture, peer).unwrap();
    assert!(guard.authorized());
    assert!(guard.consume(fixture, peer).is_err());
    assert!(guard.allow_probe(fixture, peer).is_err());
}

type Prerequisite = fn(&mut ShutdownResume) -> Result<(), NativeRefusal>;

#[test]
fn drain_resumes_a_fixture_only_after_every_prerequisite_and_never_powers_it_down() {
    let peer = PeerId {
        pid: 11,
        boot: [12; 16],
    };
    let fixture = ticket(Phase::PublicFixture, 1);
    // Ordinary boots keep their existing paths.
    assert_eq!(drain_path(true, false, None), DrainPath::Installer);
    assert_eq!(drain_path(false, true, None), DrainPath::Powerdown);
    assert_eq!(drain_path(false, false, None), DrainPath::Uncertain);

    // A fixture that failed before or after the backend paused it, at any
    // prerequisite, gets no guest shutdown and so no clean release.
    let mut guard = ShutdownResume::new(fixture, peer, true).unwrap();
    let steps: [Prerequisite; 3] = [
        ShutdownResume::recorded_refusals,
        ShutdownResume::restored_route,
        ShutdownResume::verified_report,
    ];
    for step in steps {
        assert_eq!(drain_path(false, true, Some(&guard)), DrainPath::Uncertain);
        assert_eq!(drain_path(false, false, Some(&guard)), DrainPath::Uncertain);
        step(&mut guard).unwrap();
    }
    // All three passed but the resume was never consumed.
    assert_eq!(drain_path(false, true, Some(&guard)), DrainPath::Uncertain);
    guard.consume(fixture, peer).unwrap();
    assert_eq!(
        drain_path(false, true, Some(&guard)),
        DrainPath::FixtureResume
    );
    assert_eq!(drain_path(false, false, Some(&guard)), DrainPath::Uncertain);
}
