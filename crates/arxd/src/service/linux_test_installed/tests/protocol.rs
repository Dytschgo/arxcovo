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
    let over = service
        .next(Verb::QualifierStep, scope(), NOW + 9, vec![])
        .unwrap();
    assert!(actor.accept(&over, NOW).is_err(), "pending cap");
    // Refusal leaves the session state untouched; one reply frees one slot.
    let reply = actor
        .next(Verb::Observation, scope(), NOW + 9, vec![])
        .unwrap();
    service.accept(&reply, NOW).unwrap();
    actor.accept(&over, NOW).unwrap();
}
