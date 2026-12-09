//! Actor dispatcher wire forms and nested-request eligibility.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::{
    clock::KernelClock,
    protocol::{Binding, Role},
};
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
    assert!(channel.journal(Scope::default(), Vec::new()).is_err());
    service.set_nonblocking(true).unwrap();
    let mut byte = [0; 1];
    let err = service.read(&mut byte).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "nothing was written");
}
