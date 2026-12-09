#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_bootstrap::tests::BINDING;

const ACTOR: u32 = 4_242;
const COOKIE: u64 = 0x1122_3344_5566_7788;
const OWNER: (u32, u32) = (1_000, 1_001);

fn object(seed: u64) -> ObjectId {
    ObjectId {
        device: seed,
        inode: seed + 100,
        mount: seed + 200,
    }
}

fn qualifier() -> Enrollment {
    let pins = QualifierPins {
        qemu: object(1),
        qmp: object(2),
        stderr: object(3),
        bios: object(4),
    };
    Enrollment {
        binding: BINDING,
        manifest: Manifest::qualifier(&pins).unwrap(),
        actor: Pid::from_raw(i32::try_from(ACTOR).unwrap()).unwrap(),
        child_cookie: COOKIE,
        owner: OwnerIds {
            uid: Uid::from_raw(OWNER.0),
            gid: Gid::from_raw(OWNER.1),
        },
        argv: vec![c"qemu-system-x86_64".to_owned(), c"-S".to_owned()],
        envp: Vec::new(),
    }
}

fn guest(golden: bool) -> Enrollment {
    let pins = GuestPins {
        qemu: object(1),
        stdin: object(2),
        stdout: object(3),
        stderr: object(4),
        code: object(5),
        seed: object(6),
        disk: object(7),
        vars: object(8),
        golden: golden.then(|| object(9)),
    };
    Enrollment {
        binding: Binding {
            role: Role::Guest,
            ..BINDING
        },
        manifest: Manifest::guest(&pins).unwrap(),
        envp: vec![c"LANG=C".to_owned()],
        ..qualifier()
    }
}

const OBSERVED: Observed = Observed {
    cookie: COOKIE,
    actor: ACTOR,
    owner: OWNER,
};

fn same(a: &Enrollment, b: &Enrollment) -> bool {
    a.binding == b.binding
        && a.manifest.layout() == b.manifest.layout()
        && a.manifest.objects() == b.manifest.objects()
        && a.actor == b.actor
        && a.child_cookie == b.child_cookie
        && (a.owner.uid, a.owner.gid) == (b.owner.uid, b.owner.gid)
        && a.argv == b.argv
        && a.envp == b.envp
}

#[test]
fn every_role_round_trips_and_names_its_cookie_leaf() {
    for enrollment in [qualifier(), guest(false), guest(true)] {
        let bytes = encode(&enrollment).unwrap();
        assert!(bytes.len() <= MAX_LEN && bytes.starts_with(MAGIC));
        assert!(same(&decode(&bytes, OBSERVED).unwrap(), &enrollment));
    }
    assert_eq!(file_name(COOKIE), "bootstrap-1122334455667788.v1");
}

#[test]
fn decode_refuses_records_for_another_child_actor_or_owner() {
    let bytes = encode(&qualifier()).unwrap();
    for observed in [
        Observed {
            cookie: COOKIE + 1,
            ..OBSERVED
        },
        Observed {
            actor: ACTOR + 1,
            ..OBSERVED
        },
        Observed {
            owner: (OWNER.0, OWNER.1 + 1),
            ..OBSERVED
        },
    ] {
        assert!(decode(&bytes, observed).is_err(), "{observed:?}");
    }
}

#[test]
fn decode_refuses_malformed_truncated_trailing_and_oversized_records() {
    let good = encode(&guest(true)).unwrap();
    let mut cases = vec![
        good[..good.len() - 1].to_vec(),
        [good.as_slice(), &[0]].concat(),
        vec![0; MAX_LEN + 1],
        Vec::new(),
    ];
    // Magic, role, layout, reserved bytes, role/layout mismatch and a zero attempt.
    for (at, value) in [(0, b'X'), (8, 9), (9, 9), (10, 1), (11, 1), (8, 1), (12, 0)] {
        let mut bad = good.clone();
        bad[at] = value;
        if at == 12 {
            bad[12..28].fill(0);
        }
        cases.push(bad);
    }
    for case in &cases {
        assert!(decode(case, OBSERVED).is_err());
    }
    // A guest record whose object count disagrees with its layout.
    let mut wrong_count = encode(&guest(false)).unwrap();
    wrong_count[9] = 3;
    assert!(decode(&wrong_count, OBSERVED).is_err());
}

#[test]
fn encode_refuses_what_the_child_would_refuse() {
    let mut empty = qualifier();
    empty.argv.clear();
    assert!(encode(&empty).is_err(), "empty argv");
    let mut zero = qualifier();
    zero.child_cookie = 0;
    assert!(encode(&zero).is_err(), "zero cookie");
    let mut root = qualifier();
    root.owner.uid = Uid::from_raw(0);
    assert!(encode(&root).is_err(), "root owner");
    let mut long = qualifier();
    long.argv
        .push(CString::new(vec![b'a'; MAX_STRING + 1]).unwrap());
    assert!(encode(&long).is_err(), "argument bound");
}

/// The actor's staged record survives the bootstrap child's consumption unchanged: staged under
/// the real child cookie, consumed once by the service-side selector against a kernel socket
/// pair, then decoded against exactly what that selector observed.
#[test]
fn staged_record_is_consumed_once_then_decodes_against_child_observations() {
    use crate::service::linux_test_installed::bootstrap::native::consume_unrooted as consume;
    use rustix::{
        net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt},
        process::{getgid, getpid, getuid},
    };
    use std::os::{
        fd::AsFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    };
    if getuid().is_root() {
        // A root owner is refused by design; this path needs the unprivileged test user.
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let installed = std::fs::canonicalize(tmp.path()).unwrap().join("installed");
    let runtime = installed.join("runtime");
    for (dir, mode) in [(&installed, 0o755), (&runtime, 0o700)] {
        std::fs::DirBuilder::new().mode(mode).create(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let (_actor, child) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let cookie = sockopt::socket_cookie(&child).unwrap();
    let owner = (getuid().as_raw(), getgid().as_raw());
    let enrollment = Enrollment {
        actor: getpid(),
        child_cookie: cookie,
        owner: OwnerIds {
            uid: getuid(),
            gid: getgid(),
        },
        ..qualifier()
    };
    let bytes = encode(&enrollment).unwrap();
    let leaf = runtime.join(file_name(cookie));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&leaf)
        .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes))
        .unwrap();
    let parent = u32::try_from(getpid().as_raw_nonzero().get()).unwrap();
    let handoff = consume(child.as_fd(), &installed, parent, owner).unwrap();
    assert!(!leaf.exists(), "one use");
    let observed = Observed {
        cookie: handoff.cookie,
        actor: handoff.actor,
        owner: handoff.owner,
    };
    assert!(same(
        &decode(&handoff.bytes, observed).unwrap(),
        &enrollment
    ));
    assert!(consume(child.as_fd(), &installed, parent, owner).is_err());
}

#[test]
fn only_the_reviewed_paused_qualifier_plan_is_staged() {
    let plan = std::iter::once("qemu-system-x86_64")
        .chain(crate::vm::qemu_args::KVM_PAUSED_ARGS.iter().copied())
        .map(|a| CString::new(a).unwrap())
        .collect::<Vec<_>>();
    let reviewed_qualifier = Enrollment {
        argv: plan.clone(),
        ..qualifier()
    };
    assert!(reviewed(&reviewed_qualifier));
    assert!(!reviewed(&qualifier()), "a shortened argv is not the plan");
    let mut extra = plan.clone();
    extra.push(c"-monitor".to_owned());
    assert!(!reviewed(&Enrollment {
        argv: extra,
        ..qualifier()
    }));
    let env = vec![c"LD_PRELOAD=x".to_owned()];
    assert!(!reviewed(&Enrollment {
        argv: plan.clone(),
        envp: env,
        ..qualifier()
    }));
    for golden in [false, true] {
        assert!(
            !reviewed(&Enrollment {
                argv: plan.clone(),
                ..guest(golden)
            }),
            "guest plans unreviewed"
        );
    }
}
