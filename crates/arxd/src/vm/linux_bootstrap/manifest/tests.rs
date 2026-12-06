#![forbid(unsafe_code)]

use super::{Access, GuestPins, Kind, Layout, Manifest, ObjectId, Observation, QualifierPins};

fn facts(layout: Layout) -> Vec<Observation> {
    layout
        .slots()
        .iter()
        .enumerate()
        .map(|(index, slot)| Observation {
            id: ObjectId {
                device: 2,
                inode: u64::try_from(index).unwrap() + 1,
                mount: 5,
            },
            kind: slot.kind,
            access: slot.access,
            verity: slot.verity,
        })
        .collect()
}

#[test]
fn only_the_qualifier_qmp_role_aliases_stdio() {
    let qualifier = Layout::Qualifier.slots();
    assert_eq!(qualifier.len(), 4);
    assert_eq!(qualifier[1].targets, &[0, 1]);
    assert_eq!(qualifier[1].access, Access::ReadWrite);
    assert_eq!(qualifier[1].kind, Kind::UnixStream);
    assert_eq!(qualifier[2].targets, &[2]);
    assert_eq!(qualifier[3].targets, &[3]);
    assert!(qualifier[3].verity);
    let guest = Layout::Guest.slots();
    assert_eq!(guest.len(), 8);
    assert_eq!(Layout::GuestWithGolden.count(), 9);
    assert!(guest[0].verity);
    assert_eq!(guest[1].targets, &[0]);
    assert_eq!(guest[2].targets, &[1]);
    assert_eq!(guest[3].targets, &[2]);
    assert!(guest[4..].iter().all(|slot| slot.targets.is_empty()));
    assert_eq!(guest[6].access, Access::ReadWrite);
    assert_eq!(guest[7].access, Access::ReadWrite);
}

#[test]
fn manifest_refuses_missing_swapped_aliased_and_unpinned_objects() {
    for layout in [Layout::Qualifier, Layout::Guest, Layout::GuestWithGolden] {
        let observed = facts(layout);
        let ids: Vec<_> = observed.iter().map(|fact| fact.id).collect();
        let expected = match *ids.as_slice() {
            [qemu, qmp, stderr, bios] => Manifest::qualifier(&QualifierPins {
                qemu,
                qmp,
                stderr,
                bios,
            }),
            [
                qemu,
                stdin,
                stdout,
                stderr,
                code,
                seed,
                disk,
                vars,
                ref tail @ ..,
            ] => Manifest::guest(&GuestPins {
                qemu,
                stdin,
                stdout,
                stderr,
                code,
                seed,
                disk,
                vars,
                golden: tail.first().copied(),
            }),
            _ => panic!("unexpected fixture recipe"),
        }
        .unwrap();
        assert_eq!(expected.objects, ids);
        assert_eq!(expected.layout(), layout);
        expected.verify(&observed).unwrap();
        assert!(expected.verify(&observed[1..]).is_err());
        assert!(
            expected
                .verify(&[observed.as_slice(), &observed[..1]].concat())
                .is_err()
        );
        let mut swapped = observed.clone();
        swapped.swap(0, 1);
        assert!(expected.verify(&swapped).is_err());
        for altered in [
            Observation {
                access: Access::Write,
                ..observed[0]
            },
            Observation {
                verity: false,
                ..observed[0]
            },
            Observation {
                kind: Kind::Null,
                ..observed[0]
            },
            Observation {
                id: ObjectId { mount: 6, ..ids[0] },
                ..observed[0]
            },
        ] {
            let mut wrong = observed.clone();
            wrong[0] = altered;
            assert!(expected.verify(&wrong).is_err());
        }
        let mut aliased = ids;
        aliased[1] = ObjectId {
            mount: 6,
            ..aliased[0]
        };
        assert!(Manifest::new(layout, &aliased).is_err());
    }
}
