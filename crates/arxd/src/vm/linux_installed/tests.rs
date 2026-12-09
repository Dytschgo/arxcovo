//! Actor dispatcher wire forms, nested-request eligibility, descriptor framing and the actor's
//! control lane (grants, revoke and guest-link polls).
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::{
    clock::KernelClock,
    protocol::{Binding, Role},
};
use lane::{control_reply, link_up};
use std::io::Read;

#[test]
fn revoke_ack_wire_is_strict_little_endian() {
    let reports = [
        ([9; 16], EffectReport::Delivered),
        ([8; 16], EffectReport::Uncertain),
    ];
    let out = encode_ack(7, &reports).unwrap();
    assert_eq!(out.len(), 10 + 2 * 17);
    assert_eq!(out[..8], 7u64.to_le_bytes());
    assert_eq!(out[8..10], 2u16.to_le_bytes());
    assert_eq!((&out[10..26], out[26]), (&[9; 16][..], 1));
    assert_eq!((&out[27..43], out[43]), (&[8; 16][..], 2));
    assert_eq!(encode_ack(7, &[]).unwrap(), [7, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn only_start_and_stop_grant_kinds_map_to_actor_fences() {
    assert!(matches!(effect_kind(2), Ok(EffectKind::Start)));
    assert!(matches!(effect_kind(3), Ok(EffectKind::Stop)));
    for code in [0, 1, 4, u8::MAX] {
        assert!(effect_kind(code).is_err(), "{code}");
    }
}

#[test]
fn nested_journal_outside_a_served_request_refuses_without_io() {
    let (actor, mut service) = UnixStream::pair().unwrap();
    let binding = Binding {
        challenge: [1; 16],
        installation: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
    };
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let channel =
        ActorChannel::new(actor, Session::new(Role::Actor, binding).unwrap(), clock).unwrap();
    assert!(channel.journal(Scope::default(), Vec::new(), &[]).is_err());
    service.set_nonblocking(true).unwrap();
    let mut byte = [0; 1];
    let err = service.read(&mut byte).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "nothing was written");
}

fn effects() -> PublicEffects {
    PublicEffects::new(5, || Ok(1_000)).unwrap()
}

fn boot() -> BootIdentity {
    BootIdentity {
        vm: crate::mcp::vm::linux_test_run::OwnedTestVm {
            owner: [1; 16],
            vm_id: [2; 16],
            generation: [3; 16],
            claim: [4; 16],
        },
        boot_id: [5; 16],
    }
}

fn control_frame(verb: Verb, body: Vec<u8>) -> Frame {
    let binding = Binding {
        challenge: [1; 16],
        installation: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
    };
    let mut session = Session::new(Role::Service, binding).unwrap();
    session.next(verb, Scope::default(), 9_999, body).unwrap()
}

#[test]
fn a_guest_link_reads_up_only_while_its_monitor_holds_the_sender() {
    let links = GuestLinks::default();
    let reconcile = control_frame(Verb::Reconcile, serde_json::to_vec(&boot()).unwrap());
    let observe = |links: &GuestLinks| control_reply(&effects(), links, &reconcile);
    assert_eq!(
        observe(&links),
        Some((Verb::Observation, vec![0])),
        "unknown boot"
    );
    let (tx, rx) = watch::channel(());
    links.lock().unwrap().insert(boot(), rx);
    assert_eq!(observe(&links), Some((Verb::Observation, vec![1])));
    assert!(link_up(&links, &boot()));
    // The guest disconnects (its monitor drops the sender) while the actor stays alive.
    drop(tx);
    assert_eq!(observe(&links), Some((Verb::Observation, vec![0])));
    assert!(
        links.lock().unwrap().is_empty(),
        "a closed link is forgotten"
    );
    let (tx, rx) = watch::channel(());
    links.lock().unwrap().insert(boot(), rx);
    assert!(!link_up(
        &links,
        &BootIdentity {
            boot_id: [6; 16],
            ..boot()
        }
    ));
    drop(tx);
    let garbage = control_frame(Verb::Reconcile, b"{".to_vec());
    assert_eq!(control_reply(&effects(), &links, &garbage), None);
}

#[test]
fn the_control_lane_carries_only_grant_revoke_and_reconcile() {
    let links = GuestLinks::default();
    let fx = effects();
    for verb in [
        Verb::GuestStart,
        Verb::GuestStop,
        Verb::QualifierStep,
        Verb::GuestDispose,
    ] {
        assert_eq!(
            control_reply(&fx, &links, &control_frame(verb, Vec::new())),
            None,
            "{verb:?}"
        );
    }
    let refused = control_reply(&fx, &links, &control_frame(Verb::Grant, vec![0; 101]));
    assert_eq!(refused, None, "a malformed grant is refused");
    let ack = control_reply(
        &fx,
        &links,
        &control_frame(Verb::Revoke, 5u64.to_le_bytes().to_vec()),
    );
    assert_eq!(ack, Some((Verb::RevokeAck, encode_ack(5, &[]).unwrap())));
    let wrong = control_reply(
        &fx,
        &links,
        &control_frame(Verb::Revoke, 4u64.to_le_bytes().to_vec()),
    );
    assert_eq!(wrong, None, "another epoch sends no ACK");
}

#[test]
fn frames_carry_at_most_their_attached_descriptors_and_never_unseen_ones() {
    let (a, mut b) = UnixStream::pair().unwrap();
    let frame = control_frame(Verb::Grant, vec![7; 32]);
    let (x, _y) = UnixStream::pair().unwrap();
    lane::send_frame(&a, &frame, &[x.as_fd()]).unwrap();
    let (got, fds) = recv_frame(&mut b).unwrap();
    assert_eq!((got, fds.len()), (frame.clone(), 1));
    lane::send_frame(&a, &frame, &[]).unwrap();
    let (_, fds) = recv_frame(&mut b).unwrap();
    assert!(fds.is_empty());
    let three = [x.as_fd(), x.as_fd(), x.as_fd()];
    assert!(
        lane::send_frame(&a, &frame, &three).is_err(),
        "over the descriptor cap"
    );
    drop(a);
    let eof = recv_frame(&mut b).unwrap_err();
    assert!(is_eof(&eof));
}
