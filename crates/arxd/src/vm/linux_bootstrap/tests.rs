#![forbid(unsafe_code)]

use super::{
    manifest::Layout,
    wire::{Binding, FRAME_SIZE, Record, Role, ready_policy},
};

pub(super) const BINDING: Binding = Binding {
    role: Role::Qualifier,
    attempt: [0x12; 16],
    challenge: [0x9a; 16],
    generation: 0x0102_0304_0506_0708,
    plan_digest: [0x3b; 32],
};

#[test]
fn wire_layout_and_stage_are_portable() {
    for role in [Role::Qualifier, Role::Guest] {
        let binding = Binding { role, ..BINDING };
        for (index, record) in [Record::Setup, Record::Ready(ready_policy(role)), Record::Go]
            .into_iter()
            .enumerate()
        {
            let packet = record.encode(binding).unwrap();
            assert_eq!(packet.len(), FRAME_SIZE);
            assert_eq!(&packet[..6], b"ARXB\x01\x00");
            assert_eq!(packet[6], role as u8);
            assert_eq!(usize::from(packet[7]), index + 1);
            assert_eq!(&packet[8..24], &[0x12; 16]);
            assert_eq!(&packet[24..32], &[8, 7, 6, 5, 4, 3, 2, 1]);
            assert_eq!(&packet[32..48], &[0x9a; 16]);
            assert_eq!(&packet[48..80], &[0x3b; 32]);
            record.verify(&packet, binding).unwrap();
            assert!(record.verify(&packet[..FRAME_SIZE - 1], binding).is_err());
            assert!(
                record
                    .verify(&[packet.as_slice(), &[0]].concat(), binding)
                    .is_err()
            );

            // Every field, including a noncanonical digest or role, is bound.
            for field in [0, 4, 5, 6, 7, 8, 24, 32, 48, 80] {
                let mut invalid = packet;
                invalid[field] ^= 0x80;
                assert!(record.verify(&invalid, binding).is_err());
            }
        }
    }
    assert!(Record::Ready([0; 32]).encode(BINDING).is_err());
    let guest = Binding {
        role: Role::Guest,
        ..BINDING
    };
    assert!(
        Record::Ready(ready_policy(Role::Qualifier))
            .encode(guest)
            .is_err()
    );
    assert!(
        Record::Setup
            .encode(Binding {
                generation: 0,
                ..BINDING
            })
            .is_err()
    );
    assert_eq!(Layout::Qualifier.role(), Role::Qualifier);
    assert_eq!(Layout::Guest.role(), Role::Guest);
    assert_eq!(Layout::GuestWithGolden.role(), Role::Guest);
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod hosted;
