//! Synthetic enrollment and real anonymous setup streams only. No live
//! accounts, manager, named endpoints, guest launch or NSS.
use super::super::super::tests::{CALL, VIEW};
use super::*;

fn backing() -> Backing {
    Backing {
        epoch: VIEW.epoch,
        policy: VIEW.policy,
        image: [19; 32],
        objects: [3, 4, 1, 2].map(|ino| Object {
            dev: 1,
            ino,
            mount: 1,
        }),
    }
}

#[test]
fn control_enrolls_only_the_fresh_values_within_the_horizon() {
    let bytes = enrollment(CALL);
    let scope = enroll(bytes, Operation::Bind, backing(), 99, 100).unwrap();
    assert!(scope.call == CALL && scope.role == Role::Candidate);
    assert!(scope.image == backing().image && scope.policy == VIEW.policy);
    for (now, until) in [(100, 101), (99, 99)] {
        assert!(enroll(bytes, Operation::Bind, backing(), now, until).is_err());
    }
    let mut wrong = bytes;
    wrong[0] ^= 1;
    let zero = enrollment(Call {
        challenge: [0; 32],
        ..CALL
    });
    for bad in [wrong, zero] {
        assert!(enroll(bad, Operation::Bind, backing(), 0, 100).is_err());
    }
    assert!(enroll(bytes, Operation::Preflight, backing(), 0, 100).is_err());
}

#[test]
fn neither_boot_can_skip_repeat_or_extend_its_operations() {
    use Operation::*;
    for (boot, steps) in [
        (Boot::Control, &[Bind, Revalidate, Preflight][..]),
        (Boot::Changed, &[Bind, Preflight][..]),
    ] {
        let mut schedule = Schedule::new(boot);
        for &operation in steps {
            let record = |op, n| {
                enrollment(Call {
                    operation: op,
                    challenge: [n; 32],
                    ..CALL
                })
            };
            let mut accept = |op, n| schedule.authorize(record(op, n), backing(), 0, 100);
            for other in [Bind, Revalidate, Preflight] {
                if other != operation {
                    assert!(accept(other, 9).is_err());
                }
            }
            if operation != Bind {
                assert!(accept(operation, Bind as u8).is_err());
            }
            assert!(accept(operation, operation as u8).is_ok());
        }
        assert!(schedule.remaining.is_empty());
        assert!(
            schedule
                .authorize(enrollment(CALL), backing(), 0, 100)
                .is_err()
        );
    }
}

#[test]
fn subject_permission_binds_the_entire_call_and_local_pins() {
    let s = enroll(enrollment(CALL), Operation::Bind, backing(), 0, 100).unwrap();
    let expected = authorization(s, 0).unwrap();
    for call in [
        Call {
            operation: Operation::Revalidate,
            ..CALL
        },
        Call {
            login: "another",
            ..CALL
        },
        Call {
            local_uid: 1062,
            ..CALL
        },
        Call {
            local_gid: 1073,
            ..CALL
        },
        Call {
            challenge: [21; 32],
            ..CALL
        },
        Call {
            deadline_ns: 99,
            ..CALL
        },
        Call {
            epoch: Epoch {
                boot: [9; 16],
                ..CALL.epoch
            },
            ..CALL
        },
        Call {
            epoch: Epoch {
                release: [9; 32],
                ..CALL.epoch
            },
            ..CALL
        },
    ] {
        assert_ne!(authorization(Scope { call, ..s }, 0).unwrap(), expected);
    }
    for other in [
        Scope {
            role: Role::Service,
            ..s
        },
        Scope {
            image: [20; 32],
            ..s
        },
        Scope {
            policy: [21; 32],
            ..s
        },
    ] {
        assert_ne!(authorization(other, 0).unwrap(), expected);
    }
    assert!(authorization(s, 100).is_err());
}

#[test]
fn main_credentials_include_every_id_and_the_thread_group() {
    for (main, uid) in [
        (Main::Observer, 981),
        (Main::Subject(Role::Candidate), 980),
        (Main::Subject(Role::Service), 982),
    ] {
        let peer = Credentials {
            pid: 101,
            uid,
            gid: uid,
        };
        let task = Task {
            pidfs: FileId { dev: 1, ino: 2 },
            pid: peer.pid,
            tgid: peer.pid,
            uids: [uid; 4],
            gids: [uid; 4],
            exited: false,
        };
        assert!(main.accepts(peer, task));
        assert!(!main.accepts(peer, Task { tgid: 102, ..task }));
        assert!(!main.accepts(
            peer,
            Task {
                exited: true,
                ..task
            }
        ));
        assert!(!main.accepts(Credentials { pid: 102, ..peer }, task));
        for i in 0..4 {
            let mut drift = task;
            drift.uids[i] = 0;
            assert!(!main.accepts(peer, drift));
            let mut drift = task;
            drift.gids[i] = 0;
            assert!(!main.accepts(peer, drift));
        }
        for other in [
            Main::Observer,
            Main::Subject(Role::Candidate),
            Main::Subject(Role::Service),
        ] {
            assert_eq!(other.accepts(peer, task), main == other);
        }
    }
    // ADR 0101 option 1: never a DynamicUser allocation for the lookup subject.
    for uid in [0, 980, 981, 983, 61184, 65519] {
        let peer = Credentials {
            pid: 101,
            uid,
            gid: uid,
        };
        let task = Task {
            pidfs: FileId { dev: 1, ino: 2 },
            pid: 101,
            tgid: 101,
            uids: [uid; 4],
            gids: [uid; 4],
            exited: false,
        };
        assert!(!Main::Subject(Role::Service).accepts(peer, task), "{uid}");
    }
}

#[test]
fn exact_sequence_with_one_negative_and_candidate_only_reply() {
    use Point::*;
    for role in [Role::Candidate, Role::Service] {
        for end in [End::Subject, End::Observer] {
            for (i, event) in [
                Forward, Reverse, Primary, Membership, Sudo, Wheel, Absence, Complete,
            ]
            .into_iter()
            .enumerate()
            {
                assert!(point(end, role, i).unwrap() == event);
            }
            assert_eq!(
                point(end, role, 8).ok() == Some(Reply),
                role == Role::Candidate && end == End::Subject
            );
            assert!(point(end, role, 9).is_err());
        }
    }
}

#[test]
fn absence_needs_the_complete_unambiguous_group_source() {
    let Files { passwd, group, .. } = VIEW.files;
    clean_negative(passwd, group).unwrap();
    for bad in [
        [b"wheel:x:42:\n".as_slice(), group].concat(),
        [b"sudo:x:42:\n".as_slice(), group].concat(),
        group[..group.len() - 1].to_vec(),
        group
            .strip_suffix(b"extra:x:1074:fixture\n")
            .unwrap()
            .to_vec(),
        [group, b"unparsed\n"].concat(),
    ] {
        assert!(clean_negative(passwd, &bad).is_err());
    }
}

#[test]
fn control_requires_exact_eof_and_permission_does_not_consume_payload() {
    let until = Monotonic.now().unwrap() + 5_000_000_000;
    for bytes in [&b"short"[..], b"record", b"record!"] {
        let (a, b) = UnixStream::pair().unwrap();
        let (a, b) = (OwnedFd::from(a), OwnedFd::from(b));
        send(&a, bytes, true, until).unwrap();
        let mut out = [0; 6];
        assert_eq!(
            receive(&b, &mut out, true, until).is_ok(),
            bytes == b"record"
        );
    }
    let (a, b) = UnixStream::pair().unwrap();
    let (a, b) = (OwnedFd::from(a), OwnedFd::from(b));
    send(&a, b"permitpayload", true, until).unwrap();
    let mut permit = [0; 6];
    receive(&b, &mut permit, false, until).unwrap();
    assert_eq!(&permit, b"permit");
    let mut payload = [0; 7];
    receive(&b, &mut payload, true, until).unwrap();
    assert_eq!(&payload, b"payload");
}

#[test]
fn a_valid_setup_byte_cannot_carry_a_descriptor() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage};
    use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};

    let until = Monotonic.now().unwrap() + 5_000_000_000;
    let (a, b) = UnixStream::pair().unwrap();
    let (reader, writer) = UnixStream::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut controls = SendAncillaryBuffer::new(&mut space);
    let rights = [writer.as_fd()];
    assert!(controls.push(SendAncillaryMessage::ScmRights(&rights)));
    assert_eq!(
        net::sendmsg(
            &a,
            &[IoSlice::new(&[1])],
            &mut controls,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        1
    );
    drop(writer);
    assert!(receive(&OwnedFd::from(b), &mut [0], false, until).is_err());
    assert_eq!((&reader).read(&mut [0]).unwrap(), 0);
}
