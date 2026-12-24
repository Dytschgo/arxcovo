//! The B2 service witness's independent record reopen, the field-for-field expected scope,
//! the observed scope from the original live roles, and their agreement on one coherent
//! pair. Linux only; **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::peer::Sender;
use rustix::{
    fs::XattrFlags,
    process::{getgid, getuid},
};
use std::{
    os::{fd::AsFd, unix::fs::PermissionsExt},
    path::Path,
};

fn me() -> (u32, u32) {
    (getuid().as_raw(), getgid().as_raw())
}

/// One coherent pair: the service is `own`, the actor the registered child.
fn own() -> Own {
    Own {
        pid: 4_000,
        start: 91,
        image: (7, 70),
        ids: (0, 0),
        invocation: [0x49; 16],
        boot: [2; 16],
        namespaces: [(6, 7), (6, 8), (6, 9), (6, 10)],
    }
}

fn facts() -> PairFacts {
    let own = own();
    PairFacts {
        owner: (1_000, 1_000),
        child: Sender {
            pid: 4_001,
            uid: 1_000,
            gid: 1_000,
        },
        child_start: 77,
        child_image: (1, 2),
        launch_id: [0x5a; 16],
        invocation: own.invocation,
        boot: own.boot,
        installation: [1; 16],
        supervisor_pid: own.pid,
        supervisor_start: own.start,
        supervisor_image: own.image,
        namespaces: own.namespaces,
    }
}

/// The record the route would publish for `facts()`.
fn record(owner: (u32, u32), service_ids: (u32, u32)) -> EnrollmentRecord {
    let f = facts();
    let ns = |at: usize| ino(f.namespaces[at].1);
    EnrollmentRecord {
        owner,
        peer: [3; 16],
        session: [4; 16],
        enrollment: [5; 16],
        issuer_epoch: [6; 16],
        service: RecordInvocation {
            id: f.invocation,
            pid: f.supervisor_pid,
            start_ticks: f.supervisor_start,
            image: (f.supervisor_image.0, ino(f.supervisor_image.1)),
        },
        actor: RecordInvocation {
            id: f.launch_id,
            pid: f.child.pid,
            start_ticks: f.child_start,
            image: (f.child_image.0, ino(f.child_image.1)),
        },
        namespaces: [f.boot, ns(0), ns(1), ns(2), ns(3)],
        policy_generation: 1,
        workload_policy: [11; 32],
        writer_epoch: [10; 16],
        service_ids,
    }
}

fn live() -> Live {
    let f = facts();
    Live {
        peer: (f.child.pid, f.owner.0, f.owner.1),
        pidfd: (15, 4_001),
    }
}

fn observe(
    own: &Own,
    f: &PairFacts,
    live: Live,
    grant: &[u8; AUTH_PAYLOAD],
) -> Result<ScopeIdentity> {
    observed_scope(own, f, (1_000, 1_000), own.ids, live, grant)
}

#[test]
fn the_expected_scope_maps_every_record_field() {
    let r = record((1_000, 1_000), (0, 0));
    let scope = record_scope(&r);
    assert_eq!((scope.enrollment, scope.issuer_epoch), ([5; 16], [6; 16]));
    assert_eq!(scope.service.id, [0x49; 16]);
    assert_eq!(scope.service.process, birth_id(4_000, 91));
    assert_eq!(
        scope.service.image,
        FileIdentity {
            volume: 7,
            file: ino(70)
        }
    );
    assert_eq!(scope.actor.id, [0x5a; 16]);
    assert_eq!(scope.actor.process, birth_id(4_001, 77));
    assert_eq!(
        scope.actor.image,
        FileIdentity {
            volume: 1,
            file: ino(2)
        }
    );
    assert_eq!(scope.boot, [2; 16]);
    assert_eq!(
        [
            scope.pid_namespace,
            scope.user_namespace,
            scope.cgroup_namespace,
            scope.mount_namespace
        ],
        [ino(7), ino(8), ino(9), ino(10)]
    );
    assert_eq!(
        (
            scope.policy_generation,
            scope.workload_policy,
            scope.writer_epoch
        ),
        (1, [11; 32], [10; 16])
    );
    assert_eq!(
        scope.owner,
        Owner {
            uid: 1_000,
            primary_gid: 1_000,
            peer: [3; 16],
            session: [4; 16],
        }
    );
    assert!(scope.valid(), "a coherent record is a valid scope");
}

#[test]
fn the_grant_layout_round_trips_the_records_own_grant() {
    let r = record((1_000, 1_000), (0, 0));
    let g = Grant::decode(&r.grant()).unwrap();
    assert_eq!(
        [
            g.enrollment,
            g.issuer_epoch,
            g.writer_epoch,
            g.service,
            g.actor,
            g.peer,
            g.session
        ],
        [
            r.enrollment,
            r.issuer_epoch,
            r.writer_epoch,
            r.service.id,
            r.actor.id,
            r.peer,
            r.session
        ]
    );
    assert_eq!(
        (g.policy_generation, g.workload_policy),
        (r.policy_generation, r.workload_policy)
    );
}

#[test]
fn the_observed_scope_of_the_original_live_roles_equals_the_expected_one() {
    let r = record((1_000, 1_000), own().ids);
    let observed = observe(&own(), &facts(), live(), &r.grant()).unwrap();
    assert_eq!(observed, record_scope(&r), "attest's expected == observed");
}

#[test]
fn any_moved_live_role_or_crossed_identity_refuses_the_observation() {
    let r = record((1_000, 1_000), own().ids);
    let grant = r.grant();
    let refuses = |own: Own, f: PairFacts, live: Live, grant: [u8; AUTH_PAYLOAD]| {
        matches!(observe(&own, &f, live, &grant), Err(Refusal::Binding))
    };
    let (o, f, l) = (own(), facts(), live());
    // The connected peer must be the registered child as the owner.
    assert!(refuses(
        o,
        f,
        Live {
            peer: (4_002, 1_000, 1_000),
            ..l
        },
        grant
    ));
    assert!(refuses(
        o,
        f,
        Live {
            peer: (4_001, 1_001, 1_000),
            ..l
        },
        grant
    ));
    assert!(refuses(
        o,
        f,
        Live {
            peer: (4_001, 1_000, 0),
            ..l
        },
        grant
    ));
    // The service is this process at its registered birth, image, IDs and boot.
    assert!(refuses(Own { pid: 4_002, ..o }, f, l, grant));
    assert!(refuses(Own { start: 92, ..o }, f, l, grant));
    assert!(refuses(
        Own {
            image: (7, 71),
            ..o
        },
        f,
        l,
        grant
    ));
    assert!(refuses(
        Own {
            invocation: [0x4a; 16],
            ..o
        },
        f,
        l,
        grant
    ));
    assert!(refuses(Own { boot: [3; 16], ..o }, f, l, grant));
    // Each namespace on its own, by device and by inode, on either side.
    for (at, name) in NAMESPACES.iter().enumerate() {
        for substitute in [
            |ns: &mut (u64, u64)| ns.0 += 1,
            |ns: &mut (u64, u64)| ns.1 += 100,
        ] {
            let mut moved = o;
            substitute(&mut moved.namespaces[at]);
            assert!(refuses(moved, f, l, grant), "service {name}");
            let mut registered = f;
            substitute(&mut registered.namespaces[at]);
            assert!(refuses(o, registered, l, grant), "registered {name}");
        }
    }
    assert!(
        matches!(
            observed_scope(&o, &f, (1_000, 1_000), (1, 1), l, &grant),
            Err(Refusal::Binding)
        ),
        "the service runs as the record's service IDs"
    );
    assert!(
        matches!(
            observed_scope(&o, &f, (1_000, 1_001), o.ids, l, &grant),
            Err(Refusal::Binding)
        ),
        "the enrolled owner is the registered owner"
    );
    // An incoherent registration (the launch ID is the manager invocation).
    assert!(refuses(
        o,
        PairFacts {
            launch_id: f.invocation,
            ..f
        },
        l,
        grant
    ));
    // A grant for other invocations.
    let mut crossed = grant;
    crossed[48] ^= 1;
    assert!(refuses(o, f, l, crossed));
    let mut crossed = grant;
    crossed[64] ^= 1;
    assert!(refuses(o, f, l, crossed));
}

/// A published record under a private installed root: `(root, pin, bytes)`.
fn published(base: &Path, r: &EnrollmentRecord) -> (File, File, [u8; ENROLLMENT_LEN]) {
    let root = File::open(base).unwrap();
    let bytes = r.encode().unwrap();
    let path = base.join(ENROLLMENT_FILE);
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, bytes).unwrap();
    let file = File::open(&path).unwrap();
    fs::fsetxattr(&file, ACCESS, &record_acl(r.owner.0), XattrFlags::empty()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o440)).unwrap();
    fs::fsetxattr(&file, ACCESS, &record_acl(r.owner.0), XattrFlags::empty()).unwrap();
    (root, file, bytes)
}

fn reopened(root: &File, pin: &File, bytes: &[u8; ENROLLMENT_LEN], owner: (u32, u32)) -> bool {
    reopen_record(root.as_fd(), pin.as_fd(), bytes, owner).is_ok()
}

#[test]
fn the_record_is_reopened_only_as_published() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let r = record(me(), me());
    let (root, pin, bytes) = published(tmp.path(), &r);
    assert_eq!(
        reopen_record(root.as_fd(), pin.as_fd(), &bytes, me()).unwrap(),
        r
    );
    // Another enrolled owner, or published bytes the record no longer holds.
    assert!(!reopened(&root, &pin, &bytes, (me().0, me().1 + 1)));
    let mut other = bytes;
    other[200] ^= 1;
    assert!(!reopened(&root, &pin, &other, me()));
    // A malformed published record never decodes.
    let mut malformed = bytes;
    malformed[..8].copy_from_slice(b"ARXENRL2");
    assert!(!reopened(&root, &pin, &malformed, me()));

    let path = tmp.path().join(ENROLLMENT_FILE);
    // A second link.
    let link = tmp.path().join("second");
    std::fs::hard_link(&path, &link).unwrap();
    assert!(!reopened(&root, &pin, &bytes, me()), "nlink 2");
    std::fs::remove_file(&link).unwrap();
    assert!(reopened(&root, &pin, &bytes, me()));
    // A bare mode or another mode.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(!reopened(&root, &pin, &bytes, me()), "mode 0400");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o440)).unwrap();
    fs::fremovexattr(&pin, ACCESS).unwrap();
    assert!(!reopened(&root, &pin, &bytes, me()), "no record ACL");
}

#[test]
fn a_substituted_or_symlinked_record_name_is_refused() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let r = record(me(), me());
    let (root, pin, bytes) = published(tmp.path(), &r);
    let path = tmp.path().join(ENROLLMENT_FILE);
    // Equal bytes, mode and ACL on another inode.
    let staged = tmp.path().join("staged");
    std::fs::copy(&path, &staged).unwrap();
    let file = File::open(&staged).unwrap();
    fs::fsetxattr(&file, ACCESS, &record_acl(me().0), XattrFlags::empty()).unwrap();
    std::fs::rename(&staged, &path).unwrap();
    assert!(!reopened(&root, &pin, &bytes, me()), "pinned inode");
    let (_, fresh, _) = published(tmp.path(), &r);
    assert!(reopened(&root, &fresh, &bytes, me()));
    // A symlink at the name, even to the pinned inode.
    let target = tmp.path().join("target");
    std::fs::rename(&path, &target).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(!reopened(&root, &fresh, &bytes, me()), "no symlink");
}

#[test]
fn a_record_for_other_service_ids_is_refused() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let r = record(me(), (me().0 + 1, me().1));
    let (root, pin, bytes) = published(tmp.path(), &r);
    assert!(
        !reopened(&root, &pin, &bytes, me()),
        "the file is not owned by the recorded service IDs"
    );
}

#[test]
fn exact_acl_rejects_a_masked_extra_entry_and_wrong_qualifier() {
    if getuid().is_root() {
        return;
    }
    let tmp = crate::service::application::tests::private_temp();
    let (root, pin, bytes) = published(tmp.path(), &record(me(), me()));
    let mut extra = record_acl(me().0).to_vec();
    // A named group with write permission. The read-only mask suppresses it.
    extra.splice(28..28, [8, 0, 2, 0, 42, 0, 0, 0]);
    for acl in [extra, record_acl(me().0 + 1).to_vec()] {
        fs::fsetxattr(&pin, ACCESS, &acl, XattrFlags::empty()).unwrap();
        assert_eq!(fs::fstat(&pin).unwrap().st_mode & 0o7777, 0o440);
        assert!(!reopened(&root, &pin, &bytes, me()));
    }
    fs::fsetxattr(&pin, ACCESS, &record_acl(me().0), XattrFlags::empty()).unwrap();
    assert!(reopened(&root, &pin, &bytes, me()));
}

#[path = "tests/accepted.rs"]
mod accepted;
