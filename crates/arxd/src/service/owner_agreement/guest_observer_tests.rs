//! Real anonymous byte streams. Synthetic scopes, checkpoints and lookup
//! records only. No NSS, guest launch, live authentication or hardware claim.
use super::super::super::super::super::tests::{CALL, VIEW, pins};
use super::*;
use lookup::tests::{
    Call as LookupCall,
    paired::{checked, provider},
};

fn backing() -> Backing {
    Backing {
        epoch: VIEW.epoch,
        policy: VIEW.policy,
        image: [18; 32],
        objects: [3, 4, 1, 2].map(|ino| Object {
            dev: 1,
            ino,
            mount: 1,
        }),
    }
}

fn plan(boot: Boot) -> Vec<Scope> {
    let deadline_ns = Monotonic.now().unwrap() + 30_000_000_000;
    let mut calls = Vec::new();
    for (i, &operation) in boot.operations().iter().enumerate() {
        for role in [Role::Candidate, Role::Service] {
            calls.push(Scope {
                role,
                call: Call {
                    operation,
                    challenge: [u8::try_from(i + 1).unwrap(); 32],
                    deadline_ns,
                    ..CALL
                },
                policy: VIEW.policy,
                image: backing().image,
            });
        }
    }
    calls
}

struct Proof {
    scope: Scope,
    end: End,
    events: std::vec::IntoIter<Point>,
    lost: Option<Point>,
}

impl Proof {
    fn new(scope: Scope, end: End) -> Self {
        let mut events = STEPS.to_vec();
        events.extend([Point::Absence, Point::Complete]);
        if end == End::Subject && scope.role == Role::Candidate {
            events.push(Point::Reply);
        }
        Self {
            scope,
            end,
            events: events.into_iter(),
            lost: None,
        }
    }
}

impl Attestation for Proof {
    fn authenticate(&mut self, _: &UnixStream, end: End) -> Observation<Scope> {
        if end != self.end {
            return Err(Missing);
        }
        Ok(self.scope)
    }

    fn checkpoint(&mut self) -> Observation<(Scope, Point)> {
        let point = self.events.next().ok_or(Missing)?;
        if Some(point) == self.lost {
            return Err(Missing);
        }
        Ok((self.scope, point))
    }
}

#[test]
fn both_roles_obtain_separate_measurements_for_each_operation_and_boot() {
    for boot in [Boot::Control, Boot::Changed] {
        let changed = boot == Boot::Changed;
        let mut subjects = Vec::new();
        let mut channels = Vec::new();
        for scope in plan(boot) {
            let (a, b) = UnixStream::pair().unwrap();
            subjects.push((scope, a));
            channels.push((b, Proof::new(scope, End::Observer)));
        }
        std::thread::scope(|threads| {
            let worker = threads.spawn(move || {
                let mut channels = channels.into_iter();
                let mut count = 0;
                run(
                    boot,
                    &pins(),
                    backing(),
                    || channels.next().ok_or(Missing),
                    |measurement| {
                        let mut source = provider(changed);
                        let result = source.scripted(LOGIN, measurement)?;
                        let gid = if changed { 1073 } else { 1072 };
                        assert_eq!(
                            source.calls,
                            [
                                LookupCall::Forward(b"fixture".to_vec()),
                                LookupCall::Reverse(1061),
                                LookupCall::Primary(gid),
                                LookupCall::Membership(b"fixture".to_vec(), gid),
                                LookupCall::Named(b"sudo".to_vec()),
                                LookupCall::Named(b"wheel".to_vec()),
                            ]
                        );
                        count += 1;
                        Ok(result)
                    },
                )
                .unwrap();
                assert_eq!(count, 2 * boot.operations().len());
                assert!(channels.next().is_none());
            });
            for (scope, socket) in subjects {
                let mut live = Live::begin(
                    scope.role,
                    boot,
                    VIEW,
                    scope.image,
                    scope.call,
                    |expected| Remote::open(expected, socket, Proof::new(scope, End::Subject)),
                )
                .unwrap();
                provider(changed && scope.role == Role::Service)
                    .scripted(LOGIN, &mut live)
                    .unwrap();
                if scope.role == Role::Candidate {
                    live.verify_reply(checked(&mut provider(changed)).lookups())
                        .unwrap();
                }
            }
            worker.join().unwrap();
        });
    }
}

#[test]
fn native_observer_cannot_begin_without_independent_authorization() {
    // No stream or operation exists. Neither target can reach the resolver.
    let result = observe_boot::<Proof>(Boot::Control, &pins(), backing(), || Err(Missing));
    let native = cfg!(all(target_env = "gnu", not(target_feature = "crt-static")));
    assert_eq!(
        result,
        Err(if native {
            Stop::Missing
        } else {
            Stop::Enrollment
        })
    );
}

fn queued(bytes: &[u8]) -> (UnixStream, UnixStream) {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.write_all(bytes).unwrap();
    writer.shutdown(Shutdown::Write).unwrap();
    (writer, reader)
}

#[test]
fn observer_refuses_unbound_input_before_dispatch_and_burns_the_first_challenge() {
    for fault in 0..9 {
        let mut scopes = plan(Boot::Control);
        let mut first = scopes[0];
        let (stop, dispatched) = match fault {
            0 => {
                first.call.operation = Operation::Preflight;
                (Stop::Frame, 0)
            }
            1 => {
                first.call.challenge = [99; 32];
                (Stop::Frame, 0)
            }
            // Oversize fails in Link::receive before frame comparison.
            2 => (Stop::Missing, 0),
            3 => {
                scopes[1].call.challenge = [99; 32];
                (Stop::Replay, 1)
            }
            4 => {
                scopes[2].call.challenge = first.call.challenge;
                (Stop::Replay, 2)
            }
            5 => {
                scopes[0].image[0] ^= 1;
                (Stop::Enrollment, 0)
            }
            6 => {
                scopes[0].call.login = "other";
                (Stop::Missing, 0)
            }
            7 => {
                scopes[0].call.deadline_ns = Monotonic.now().unwrap();
                (Stop::Missing, 0)
            }
            _ => {
                scopes[0].call.challenge = [0; 32];
                (Stop::Missing, 0)
            }
        };
        let mut peers = Vec::new();
        let mut channels = Vec::new();
        for (index, scope) in scopes.into_iter().enumerate() {
            let mut bytes = request(if index == 0 { first } else { scope }, 5).unwrap();
            if index == 0 && fault == 2 {
                bytes.push(0);
            }
            let (peer, stream) = queued(&bytes);
            peers.push(peer);
            channels.push((stream, Proof::new(scope, End::Observer)));
        }
        let mut channels = channels.into_iter();
        let mut count = 0;
        let result = run(
            Boot::Control,
            &pins(),
            backing(),
            || channels.next().ok_or(Missing),
            |measurement| {
                count += 1;
                provider(false).scripted(LOGIN, measurement)
            },
        );
        assert_eq!(result, Err(stop), "observer fault {fault}");
        assert_eq!(count, dispatched, "observer fault {fault}");
    }
}

#[test]
fn truncated_observer_request_reaches_frame_check_but_never_dispatches() {
    let scope = plan(Boot::Control)[0];
    let bytes = request(scope, Monotonic.now().unwrap()).unwrap();
    let (_peer, stream) = queued(&bytes[..bytes.len() - 1]);
    let mut channel = Some((stream, Proof::new(scope, End::Observer)));
    let result = run(
        Boot::Control,
        &pins(),
        backing(),
        || channel.take().ok_or(Missing),
        |_| panic!("truncated observer request reached lookup"),
    );
    assert_eq!(result, Err(Stop::Frame));
}

#[test]
fn observer_does_not_release_a_partial_or_unqualified_answer() {
    for fault in 0..7 {
        let scope = plan(Boot::Changed)[0];
        let (mut peer, stream) = queued(&request(scope, 5).unwrap());
        let mut proof = Proof::new(scope, End::Observer);
        let mut source = provider(true);
        match fault {
            0 => proof.lost = Some(Point::Absence),
            1 => proof.lost = Some(Point::Complete),
            2 => source.packing[0] = Packing::Separated,
            3 => source.raw = &[1073],
            4 => source = provider(false),
            5 => source.fail = Some(3),
            _ => proof.events = vec![Point::Reverse].into_iter(),
        }
        let mut channel = Some((stream, proof));
        let result = run(
            Boot::Changed,
            &pins(),
            backing(),
            || channel.take().ok_or(Missing),
            |measurement| source.scripted(LOGIN, measurement),
        );
        assert_eq!(
            result,
            Err(Stop::Lookup(if fault == 5 {
                Failure::Unavailable
            } else {
                Failure::Unverified
            }))
        );
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}

#[test]
fn subject_rejects_retagged_stale_malformed_and_extra_observer_replies() {
    for fault in 0..10 {
        let scope = plan(Boot::Control)[0];
        let mut stale = scope;
        match fault {
            0 => stale.role = Role::Service,
            1 => stale.call.challenge = [13; 32],
            2 => stale.call.operation = Operation::Preflight,
            3 => stale.image[0] ^= 1,
            4 => stale.policy[0] ^= 1,
            5 => stale.call.deadline_ns += 1,
            _ => {}
        }
        let mut bytes = prefix(stale);
        bytes.extend([1, u8::from(fault != 6)]);
        bytes.extend(
            codec::encode_reply(stale.call, checked(&mut provider(false)).lookups(), 5).unwrap(),
        );
        match fault {
            7 => {
                bytes.pop();
            }
            8 => bytes.push(0),
            9 => bytes.resize(prefix(stale).len() + 3 + codec::MAX_REPLY, 0),
            _ => {}
        }
        let (_peer, stream) = queued(&bytes);
        let mut remote = Remote::open(scope, stream, Proof::new(scope, End::Subject)).unwrap();
        assert!(remote.independent().is_err());
    }
}
