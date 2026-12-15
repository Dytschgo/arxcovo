#![forbid(unsafe_code)]

use super::*;

const NOW: u64 = 50_000;

fn binding() -> Binding {
    Binding {
        challenge: [1; 16],
        installation: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
    }
}

fn pair() -> (Session, Session) {
    (
        Session::new(Role::Service, binding()).unwrap(),
        Session::new(Role::Actor, binding()).unwrap(),
    )
}

fn scope() -> Scope {
    Scope {
        transaction: [5; 16],
        operation: [6; 16],
        attempt: 7,
        writer_generation: 8,
        expected_revision: 9,
    }
}

#[test]
fn frame_round_trips_every_bound_field() {
    let (mut service, _) = pair();
    let frame = service
        .next(Verb::Grant, scope(), NOW + 2_000, vec![0xab; MAX_BODY])
        .unwrap();
    let bytes = frame.encode().unwrap();
    assert_eq!(bytes.len(), MAX_FRAME);
    assert_eq!(Frame::decode(&bytes).unwrap(), frame);
    let mut wire = Vec::new();
    write_frame(&mut wire, &frame).unwrap();
    assert_eq!(read_frame(&mut wire.as_slice()).unwrap(), frame);
}

#[test]
fn decode_refuses_malformed_unknown_and_oversized_frames() {
    let (mut service, _) = pair();
    let good = service
        .next(Verb::Revoke, scope(), NOW + 1, vec![1, 2, 3])
        .unwrap()
        .encode()
        .unwrap();
    let mut cases: Vec<Vec<u8>> = Vec::new();
    for (at, value) in [(0, b'X'), (4, 2), (5, 0), (5, 200), (6, 1), (7, 1)] {
        let mut bad = good.clone();
        bad[at] = value;
        cases.push(bad);
    }
    cases.push(good[..HEADER - 1].to_vec());
    let mut trailing = good.clone();
    trailing.push(0);
    cases.push(trailing);
    let mut short_body = good.clone();
    short_body.pop();
    cases.push(short_body);
    cases.push(vec![0; MAX_FRAME + 1]);
    for case in cases {
        assert!(Frame::decode(&case).is_err());
    }
    let mut body = service
        .next(Verb::Revoke, scope(), NOW + 1, vec![])
        .unwrap();
    body.body = vec![0; MAX_BODY + 1];
    assert!(body.encode().is_err());
    // A length prefix past the bound refuses before any allocation or body read.
    let huge = (u32::MAX).to_be_bytes();
    assert!(read_frame(&mut huge.as_slice()).is_err());
    let tiny = 4_u32.to_be_bytes();
    assert!(read_frame(&mut tiny.as_slice()).is_err());
}

#[test]
fn session_refuses_stale_reordered_foreign_and_role_confused_frames() {
    let (mut service, mut actor) = pair();
    let hello = actor
        .next(Verb::Hello, Scope::default(), NOW + 5, vec![])
        .unwrap();
    // Role confusion: an actor-only verb cannot be minted by the service side.
    assert!(
        service
            .next(Verb::Hello, Scope::default(), NOW + 5, vec![])
            .is_err()
    );
    // A reply without an outstanding request refuses.
    assert!(
        actor
            .next(Verb::Status, Scope::default(), NOW + 5, vec![])
            .is_err()
    );
    let mut foreign = hello.clone();
    foreign.binding.invocation = [9; 16];
    assert!(service.accept(&foreign, NOW).is_err());
    let mut ahead = hello.clone();
    ahead.sequence = 2;
    assert!(service.accept(&ahead, NOW).is_err());
    assert!(
        service.accept(&hello, NOW + 5).is_err(),
        "deadline at equality"
    );
    service.accept(&hello, NOW).unwrap();
    assert!(service.accept(&hello, NOW).is_err(), "replay");
    // The service cannot accept its own role's frame from the wire.
    let own = Frame {
        verb: Verb::Grant,
        sequence: 2,
        ..hello.clone()
    };
    assert!(service.accept(&own, NOW).is_err());
    let challenge = service
        .next(Verb::Challenge, Scope::default(), NOW + 5, vec![])
        .unwrap();
    actor.accept(&challenge, NOW).unwrap();
    assert!(
        Session::new(
            Role::Actor,
            Binding {
                boot: [0; 16],
                ..binding()
            }
        )
        .is_err()
    );
}

#[test]
fn pending_requests_are_capped_and_retired_by_replies() {
    let (mut service, mut actor) = pair();
    for _ in 0..MAX_PENDING {
        let request = service
            .next(Verb::QualifierStep, scope(), NOW + 9, vec![])
            .unwrap();
        actor.accept(&request, NOW).unwrap();
    }
    // The sender caps its own outstanding requests too; a peer that ignores that cap is
    // refused by the receiver.
    assert!(
        service
            .next(Verb::QualifierStep, scope(), NOW + 9, vec![])
            .is_err()
    );
    let over = Frame {
        verb: Verb::QualifierStep,
        sequence: u64::try_from(MAX_PENDING).unwrap() + 1,
        binding: binding(),
        scope: scope(),
        deadline_mono_ms: NOW + 9,
        body: vec![],
    };
    assert!(actor.accept(&over, NOW).is_err(), "pending cap");
    // Refusal leaves the session state untouched; one reply frees one slot.
    let reply = actor
        .next(Verb::Observation, scope(), NOW + 9, vec![])
        .unwrap();
    service.accept(&reply, NOW).unwrap();
    actor.accept(&over, NOW).unwrap();
}

/// F-3b N2: a side only accepts a reply to its own oldest outstanding request, with that
/// request's exact scope; unsolicited, duplicated and mis-scoped replies refuse unchanged.
#[test]
fn replies_must_answer_our_own_outstanding_requests() {
    let (mut service, mut actor) = pair();
    // A well-formed reply the service never asked for: the actor holds a pending slot from
    // the service's earlier request, but that reply arrives before any service request.
    let hello = actor
        .next(Verb::Hello, Scope::default(), NOW + 5, vec![])
        .unwrap();
    service.accept(&hello, NOW).unwrap();
    let unsolicited = Frame {
        verb: Verb::Status,
        sequence: 2,
        binding: binding(),
        scope: scope(),
        deadline_mono_ms: NOW + 5,
        body: vec![],
    };
    assert!(service.accept(&unsolicited, NOW).is_err(), "unsolicited");
    assert!(service.awaiting.is_empty());
    let request = service
        .next(Verb::Challenge, Scope::default(), NOW + 5, vec![])
        .and_then(|challenge| {
            actor.accept(&challenge, NOW)?;
            service.next(Verb::GuestStop, scope(), NOW + 5, vec![])
        })
        .unwrap();
    assert_eq!(
        service.awaiting.front().map(|(seq, _, _)| *seq),
        Some(request.sequence)
    );
    actor.accept(&request, NOW).unwrap();
    // A reply carrying another request's scope refuses and leaves the request outstanding.
    let mut other = scope();
    other.attempt += 1;
    let wrong = actor.next(Verb::Status, other, NOW + 5, vec![]).unwrap();
    assert!(service.accept(&wrong, NOW).is_err(), "mis-scoped");
    assert_eq!(service.awaiting.len(), 1);
    // The exact reply retires it; a duplicate of that reply is then unsolicited.
    let exact = Frame {
        sequence: wrong.sequence,
        scope: scope(),
        ..wrong.clone()
    };
    service.accept(&exact, NOW).unwrap();
    assert!(service.awaiting.is_empty());
    let duplicate = Frame {
        sequence: exact.sequence + 1,
        ..exact
    };
    assert!(service.accept(&duplicate, NOW).is_err(), "duplicate");
}

/// Fix 1/3 #5: a reply carries a deadline no later than its request's and arrives before
/// the request's own deadline; an extended deadline refuses with no state change.
#[test]
fn a_reply_never_outlives_its_request_deadline() {
    let (mut service, mut actor) = pair();
    let hello = actor
        .next(Verb::Hello, Scope::default(), NOW + 5, vec![])
        .unwrap();
    service.accept(&hello, NOW).unwrap();
    let request = service
        .next(Verb::Challenge, Scope::default(), NOW + 5, vec![])
        .and_then(|challenge| {
            actor.accept(&challenge, NOW)?;
            service.next(Verb::GuestStop, scope(), NOW + 5, vec![])
        })
        .unwrap();
    actor.accept(&request, NOW).unwrap();
    let extended = actor.next(Verb::Status, scope(), NOW + 9, vec![]).unwrap();
    assert!(service.accept(&extended, NOW).is_err(), "extended deadline");
    assert!(
        service.accept(&extended, NOW + 6).is_err(),
        "after the request's deadline"
    );
    assert_eq!(service.awaiting.len(), 1);
    let exact = Frame {
        deadline_mono_ms: NOW + 5,
        ..extended
    };
    assert!(service.accept(&exact, NOW + 5).is_err(), "at the deadline");
    service.accept(&exact, NOW + 4).unwrap();
    assert!(service.awaiting.is_empty());
}

#[test]
fn nested_evidence_requires_unit_headers_and_retires_each_pending_slot() {
    for (verb, reply, tag) in [
        (Verb::Produce, Verb::ProduceReply, 26),
        (Verb::Media, Verb::MediaReply, 28),
    ] {
        let (mut service, mut actor) = pair();
        let valid = Scope {
            writer_generation: 1,
            expected_revision: 1,
            ..scope()
        };
        for _ in 0..=MAX_PENDING {
            let request = actor.next(verb, valid, NOW + 1, vec![1]).unwrap();
            assert_eq!(request.encode().unwrap()[5], tag);
            for bad in [
                Scope {
                    writer_generation: 2,
                    ..valid
                },
                Scope {
                    expected_revision: 2,
                    ..valid
                },
            ] {
                assert!(
                    service
                        .accept(
                            &Frame {
                                scope: bad,
                                ..request.clone()
                            },
                            NOW
                        )
                        .is_err()
                );
            }
            assert!(service.accept(&request, NOW + 1).is_err());
            service.accept(&request, NOW).unwrap();
            let response = service.next(reply, valid, NOW + 1, vec![]).unwrap();
            assert_eq!(response.encode().unwrap()[5], tag + 1);
            actor.accept(&response, NOW).unwrap();
        }
    }
}
