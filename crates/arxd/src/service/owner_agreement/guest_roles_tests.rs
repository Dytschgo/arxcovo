//! Synthetic Linux libtests. Never open the production endpoint or invoke NSS.
#[path = "guest_channel_tests.rs"]
mod channel;

use super::*;
use lookup::{Packing, tests::paired::checked};
use roles::{
    Boot, GuestBoot, Outcome, Supervisor, Trial, drive,
    provider::{Live, Observed, Point, Scope, Witness},
    serve_boot,
};

pub(super) struct Observer {
    scope: Scope,
    records: lookup::Records,
    lost: Option<Point>,
    stale: bool,
    repeat: bool,
    packing: [Packing; 2],
}

impl Observer {
    fn new(scope: Scope, changed: bool) -> Self {
        Self {
            scope,
            records: checked(&mut provider(changed)),
            lost: None,
            stale: false,
            repeat: false,
            packing: [Packing::Adjacent; 2],
        }
    }
}

impl Witness for Observer {
    fn current(&mut self, point: Point) -> Observation<(Scope, Point)> {
        if Some(point) == self.lost {
            return Err(Missing);
        }
        Ok((self.scope, if self.repeat { Point::Forward } else { point }))
    }

    fn independent(&mut self) -> Observation<Observed<'_>> {
        let mut scope = self.scope;
        if self.stale {
            scope.call.challenge[0] ^= 1;
        }
        Ok(Observed {
            scope,
            answers: self.records.lookups(),
            packing: self.packing,
        })
    }
}

pub(super) fn live(role: Role, changed: bool, call: Call<'_>) -> Observation<Live<Observer>> {
    let boot = if changed {
        Boot::Changed
    } else {
        Boot::Control
    };
    Live::begin(role, boot, VIEW, [18; 32], call, |scope| {
        Ok(Observer::new(scope, changed))
    })
}

#[test]
fn driver_requires_three_control_calls_then_two_independent_comparison_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().to_str().unwrap();
    let (a, client, host) = paired(usize::MAX);
    let Outcome::Bound(bytes) = drive(&a, Trial::Control, workspace).unwrap() else {
        panic!()
    };
    let pin: Digest = <Sha256 as sha2::Digest>::digest(&bytes).into();
    for trace in [client, host] {
        assert_eq!(trace.watches_dropped.get(), 3);
    }
    let (b, client, host) = paired(1);
    let trial = || Trial::Changed {
        prior: &bytes,
        pin: &pin,
    };
    assert!(matches!(
        drive(&b, trial(), workspace),
        Ok(Outcome::RefusedBoth)
    ));
    for trace in [client, host] {
        assert_eq!(trace.watches_dropped.get(), 2);
    }
    let (wrong, _, _) = paired(1);
    assert_eq!(
        drive(
            &wrong,
            Trial::Changed {
                prior: &bytes,
                pin: &[0; 32]
            },
            workspace
        )
        .err(),
        Some(Stop::Decision)
    );
    let (late, _, _) = paired(2);
    let (result, stage) = diagnostic::track(|| drive(&late, trial(), workspace));
    assert!(result.is_err());
    // The unexpectedly successful bind caused an implicit revalidation.
    assert_eq!(stage, Some(Stage::Revalidate));

    let (third, _, _) = paired(3);
    let (result, stage) = diagnostic::track(|| drive(&third, Trial::Control, workspace));
    assert!(result.is_err());
    assert_eq!(stage, Some(Stage::Preflight));
    let mut count = 0;
    let early = OwnerResolver::for_fixture(move |_| {
        count += 1;
        if count == 1 {
            Err(Stop::Compare(Refusal::Disagreement))
        } else {
            Err(Stop::Manager)
        }
    });
    assert_eq!(drive(&early, trial(), workspace).err(), Some(Stop::Manager));
}

#[derive(Default)]
struct Monitor {
    calls: Vec<Operation>,
    finished: Option<Scope>,
    fail_finish: bool,
}

impl Supervisor for Monitor {
    fn start(&mut self, _: Role, _: Boot, _: View<'_>, _: Backing) -> Observation<()> {
        Err(Missing)
    }
    fn cutoff(&mut self, operation: Operation) -> Observation<Ns> {
        self.calls.push(operation);
        Ok(120)
    }
    fn finish(&mut self, last: Scope) -> Observation<()> {
        if self.fail_finish {
            return Err(Missing);
        }
        self.finished = Some(last);
        Ok(())
    }
}

fn server(boot: Boot, monitor: &mut Monitor, calls: &[Call<'_>]) -> Checked<()> {
    let (mut server, trace) = rig(Role::Service);
    let mut requests = calls.iter();
    let changed = boot == Boot::Changed;
    let outcome = serve_boot(
        boot,
        monitor,
        VIEW,
        [18; 32],
        |scope| Ok(Observer::new(scope, changed)),
        |horizon, qualify| {
            let request = *requests.next().unwrap();
            server.run(horizon, |rt| {
                rt.kernel.reset();
                rt.kernel.incoming = codec::encode_request(request, 5)?;
                rt.serve_inner(horizon, qualify, Some(&mut provider(changed)))?;
                assert_eq!(trace.cutoff.get(), request.deadline_ns);
                let mut raw = [0; codec::GROUPS];
                let facts = codec::decode_reply(&rt.kernel.sent, request, 5, &mut raw)?;
                assert_eq!(facts.primary_lookup_gid, if changed { 1073 } else { 1072 });
                Ok(())
            })
        },
    );
    if outcome.is_ok() {
        assert_eq!(server.runtime.draining.len(), calls.len());
        assert_eq!(trace.watches_dropped.get(), calls.len());
        assert!(
            monitor
                .finished
                .is_some_and(|s| s.call == *calls.last().unwrap())
        );
    } else {
        assert!(monitor.finished.is_none());
    }
    outcome
}

#[test]
fn service_retains_ledger_and_requires_exact_schedule_and_completion() {
    use Operation::{Bind, Preflight, Revalidate};
    let again = Call {
        operation: Revalidate,
        challenge: [8; 32],
        ..CALL
    };
    let prior = Call {
        operation: Preflight,
        challenge: [9; 32],
        ..CALL
    };
    let mut monitor = Monitor::default();
    server(Boot::Control, &mut monitor, &[CALL, again, prior]).unwrap();
    assert_eq!(monitor.calls, [Bind, Revalidate, Preflight]);
    let mut monitor = Monitor::default();
    server(Boot::Changed, &mut monitor, &[CALL, prior]).unwrap();
    assert_eq!(monitor.calls, [Bind, Preflight]);

    for (request, stop) in [
        (CALL, Stop::Replay),
        (again, Stop::Missing),
        (
            Call {
                login: "other",
                ..prior
            },
            Stop::Missing,
        ),
        (
            Call {
                local_gid: 1073,
                ..prior
            },
            Stop::Missing,
        ),
        (
            Call {
                deadline_ns: 121,
                ..prior
            },
            Stop::Clock,
        ),
    ] {
        assert_eq!(
            server(Boot::Changed, &mut Monitor::default(), &[CALL, request]),
            Err(stop)
        );
    }
    let mut lost = Monitor {
        fail_finish: true,
        ..Monitor::default()
    };
    let (result, stage) = diagnostic::track(|| server(Boot::Changed, &mut lost, &[CALL, prior]));
    assert_eq!(result, Err(Stop::Missing));
    assert_eq!(stage, Some(Stage::Finish));
}

#[test]
fn tail_monitor_check_preserves_an_earlier_operation_refusal() {
    for (failure, expected) in [(Err(Stop::Frame), Stage::Bind), (Ok(()), Stage::Monitor)] {
        let (mut resolver, trace) = rig(Role::Candidate);
        let (result, stage) = diagnostic::track(|| {
            Stage::Bind.enter();
            resolver.run(100, |_| {
                trace.expire.set(true);
                failure
            })
        });
        // The final budget check still refuses and still drops the watch.
        assert_eq!(result, Err(Stop::Missing));
        assert_eq!(trace.watches_dropped.get(), 1);
        assert_eq!(stage, Some(expected));
    }
}

#[test]
fn lookup_distinguishes_accept_from_witness_refusal() {
    for (accepted, expected) in [(false, Stage::ServiceAccept), (true, Stage::Witness)] {
        let (result, stage) = diagnostic::track(|| {
            serve_boot(
                Boot::Control,
                &mut Monitor::default(),
                VIEW,
                [18; 32],
                |_| Err::<Observer, _>(Missing),
                |_, qualify| {
                    if accepted {
                        qualify(CALL)?;
                    }
                    Err(Stop::Frame)
                },
            )
        });
        assert_eq!(
            result,
            Err(if accepted { Stop::Missing } else { Stop::Frame })
        );
        assert_eq!(stage, Some(expected));
    }
}

#[test]
fn native_roles_require_guest_launch_evidence_before_any_socket_or_lookup() {
    for role in ROLES {
        let (pins, _, _, source, _) = inputs(role);
        let guest = GuestBoot {
            pins,
            backing: source.backing,
            manager: Unavailable,
            evidence: Unavailable,
            observe: |_: Scope| -> Observation<Observer> { unreachable!() },
        };
        let mut monitor = Monitor::default();
        let result = match role {
            Role::Candidate => guest.candidate(Trial::Control, &mut monitor).map(|_| ()),
            Role::Service => guest.service(Boot::Control, &mut monitor),
        };
        let native = match role {
            Role::Candidate => cfg!(all(target_env = "musl", target_feature = "crt-static")),
            Role::Service => cfg!(all(target_env = "gnu", not(target_feature = "crt-static"))),
        };
        assert_eq!(
            result,
            Err(if native {
                Stop::Missing
            } else {
                Stop::Enrollment
            })
        );
        assert!(monitor.calls.is_empty() && monitor.finished.is_none());
    }
}

#[test]
fn qualified_calls_exclude_files_fallback_stale_witness_and_incomplete_memberships() {
    let refused = Some(lookup::Error::Unverified);
    for fault in 0..12 {
        let mut evidence = Live::begin(
            Role::Service,
            Boot::Control,
            VIEW,
            [18; 32],
            CALL,
            |scope| {
                let mut observer = Observer::new(scope, fault == 3);
                match fault {
                    2 => observer.stale = true,
                    4 => observer.lost = Some(Point::Absence),
                    5 => observer.lost = Some(Point::Membership),
                    6 => observer.packing[1] = Packing::Separated,
                    10 => observer.repeat = true,
                    11 => observer.lost = Some(Point::Complete),
                    _ => {}
                }
                Ok(observer)
            },
        )
        .unwrap();
        let mut host = provider(false);
        match fault {
            0 | 1 => host.packing[fault] = Packing::Separated,
            7 => host.raw = &[1072],
            8 => host.raw = &[1072, 1074, 1074],
            9 => host.raw = &[1072, 0],
            _ => {}
        }
        assert_eq!(host.scripted(LOGIN, &mut evidence).err(), refused);
    }
    let mut evidence = live(Role::Candidate, true, CALL).unwrap();
    provider(false).scripted(LOGIN, &mut evidence).unwrap();
    // Even another well-formed discrepancy cannot substitute for the
    // particular host answer observed on this challenge.
    let mut wrong = provider(true);
    wrong.raw = &[1073, 1074, 42];
    assert_eq!(
        evidence.verify_reply(checked(&mut wrong).lookups()).err(),
        refused
    );
}

#[test]
fn candidate_requires_live_evidence_at_complete_and_reply_even_for_exact_answers() {
    for point in [Point::Complete, Point::Reply] {
        let mut evidence = Live::begin(
            Role::Candidate,
            Boot::Changed,
            VIEW,
            [18; 32],
            CALL,
            |scope| {
                let mut observer = Observer::new(scope, true);
                observer.lost = Some(point);
                Ok(observer)
            },
        )
        .unwrap();
        let collected = provider(false).scripted(LOGIN, &mut evidence);
        if point == Point::Complete {
            assert_eq!(collected.err(), Some(lookup::Error::Unverified));
        } else {
            collected.unwrap();
        }
        let host = checked(&mut provider(true));
        assert_eq!(
            evidence.verify_reply(host.lookups()),
            Err(lookup::Error::Unverified)
        );
    }
}

#[test]
fn complete_local_group_scan_must_establish_the_negative_and_final_member() {
    for prefix in ["wheel:x:10:\n", "root:x:0:fixture\n", "alias:x:27:\n"] {
        let group = [prefix.as_bytes(), VIEW.files.group].concat();
        let mut view = VIEW;
        view.files.group = &group;
        assert!(
            Live::begin(
                Role::Service,
                Boot::Control,
                view,
                [18; 32],
                CALL,
                |_| -> Observation<Observer> { unreachable!() }
            )
            .is_err()
        );
    }
    let group = [VIEW.files.group, b"later:x:1090:\n"].concat();
    let mut view = VIEW;
    view.files.group = &group;
    assert!(
        Live::begin(
            Role::Candidate,
            Boot::Control,
            view,
            [18; 32],
            CALL,
            |_| -> Observation<Observer> { unreachable!() }
        )
        .is_err()
    );
}
