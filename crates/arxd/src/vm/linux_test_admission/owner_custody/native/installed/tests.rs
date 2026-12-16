//! Installed producers: dedicated verified authority socket and procfs/pidfd child evidence.
#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command},
    thread::{self, JoinHandle},
    time::Instant,
};

use super::{
    AttemptKey, ChildAuthorityProducers, FileIdentity, Id, KVM_VM_LINK, LiveAuthoritySource, MAGIC,
    PAYLOAD_LEN, ProcChildProducers, REPLY_LEN, REQUEST_LEN, Refusal, ServiceAuthority, VERB_CHILD,
    VERB_GRANT, birth_id, parse_proc_stat,
};
use crate::{
    service::application::tests::private_temp, vm::linux_test_admission::tests::make_binding,
};

type Reply = Box<dyn FnOnce([u8; REQUEST_LEN]) -> Vec<u8> + Send>;

struct Service {
    authority: ServiceAuthority,
    _request: (UnixStream, UnixStream),
    worker: JoinHandle<()>,
}

impl Service {
    /// Close the actor side (every clone must already be dropped) and join the fake service.
    fn finish(self) {
        drop(self.authority);
        self.worker.join().unwrap();
    }
}

/// A fake service answering one scripted reply per request on the dedicated socket. A short
/// reply hangs up; otherwise the service stays connected until the actor closes its side.
fn service(replies: Vec<Reply>) -> Service {
    let request = UnixStream::pair().unwrap();
    let (actor, mut remote) = UnixStream::pair().unwrap();
    let authority = ServiceAuthority::connect(&actor, &request.0).unwrap();
    let worker = thread::spawn(move || {
        for reply in replies {
            let mut req = [0; REQUEST_LEN];
            if remote.read_exact(&mut req).is_err() {
                return;
            }
            let bytes = reply(req);
            let _ = remote.write_all(&bytes);
            if bytes.len() < REPLY_LEN {
                return;
            }
        }
        let _ = remote.read(&mut [0; 1]);
    });
    Service {
        authority,
        _request: request,
        worker,
    }
}

fn frame(req: [u8; REQUEST_LEN], payload: [u8; PAYLOAD_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(REPLY_LEN);
    out.extend_from_slice(MAGIC);
    out.push(req[0]);
    out.extend_from_slice(&req[1..17]);
    out.extend_from_slice(&payload);
    out
}

fn grant_payload() -> [u8; PAYLOAD_LEN] {
    let mut p = [0; PAYLOAD_LEN];
    for (i, chunk) in p[..112].chunks_mut(16).enumerate() {
        chunk.fill(0x10 + u8::try_from(i).unwrap());
    }
    p[112..120].copy_from_slice(&5_u64.to_le_bytes());
    p[120..].fill(0x77);
    p
}

fn child_payload(operation: Id) -> [u8; PAYLOAD_LEN] {
    let mut p = [0; PAYLOAD_LEN];
    p[..16].copy_from_slice(&operation);
    p[16..20].copy_from_slice(&12_u32.to_le_bytes());
    p[20..28].copy_from_slice(&5_u64.to_le_bytes());
    p[28..60].fill(0x77);
    p
}

fn reply(f: impl FnOnce([u8; REQUEST_LEN]) -> Vec<u8> + Send + 'static) -> Reply {
    Box::new(f)
}

#[test]
fn grant_reads_over_dedicated_verified_socket() {
    let (a, _b) = UnixStream::pair().unwrap();
    assert_eq!(
        ServiceAuthority::connect(&a, &a).err(),
        Some(Refusal::Binding),
        "the request channel cannot double as the authority socket"
    );

    let good = service(vec![reply(|req| {
        assert_eq!(req[0], VERB_GRANT);
        frame(req, grant_payload())
    })]);
    let grant = good.authority.current_grant().unwrap();
    assert_eq!(grant.epochs, ([0x10; 16], [0x11; 16], [0x12; 16]));
    assert_eq!(grant.invocations, ([0x13; 16], [0x14; 16]));
    assert_eq!(grant.owner_tags, ([0x15; 16], [0x16; 16]));
    assert_eq!(
        (grant.policy_generation, grant.workload_policy),
        (5, [0x77; 32])
    );
    good.finish();

    let forged: [(&str, Reply); 6] = [
        (
            "stale challenge",
            reply(|mut req| {
                req[1] ^= 1;
                frame(req, grant_payload())
            }),
        ),
        (
            "magic",
            reply(|req| {
                let mut f = frame(req, grant_payload());
                f[0] = b'X';
                f
            }),
        ),
        (
            "verb",
            reply(|mut req| {
                req[0] = VERB_CHILD;
                frame(req, grant_payload())
            }),
        ),
        (
            "zero epoch",
            reply(|req| {
                let mut p = grant_payload();
                p[..16].fill(0);
                frame(req, p)
            }),
        ),
        (
            "trailing bytes",
            reply(|req| {
                let mut f = frame(req, grant_payload());
                f.push(0);
                f
            }),
        ),
        (
            "truncated then hung up",
            reply(|req| frame(req, grant_payload())[..40].to_vec()),
        ),
    ];
    for (name, bad) in forged {
        let svc = service(vec![bad]);
        let result = svc.authority.current_grant();
        svc.finish();
        assert_eq!(result.err(), Some(Refusal::Binding), "{name}");
    }
}

#[test]
fn child_binding_requires_kvm_api_12() {
    let attempt = [0x3c; 16];
    for (api, accepted) in [(12_u32, true), (11, false), (0, false)] {
        let svc = service(vec![reply(move |req| {
            let mut p = child_payload([0x3d; 16]);
            p[16..20].copy_from_slice(&api.to_le_bytes());
            frame(req, p)
        })]);
        let binding = svc.authority.child_binding(attempt);
        svc.finish();
        assert_eq!(binding.is_ok(), accepted, "{api}");
        if !accepted {
            assert_eq!(binding.err(), Some(Refusal::Child), "{api}");
        }
    }
}

struct Spawned {
    child: Child,
    pid: u32,
    birth: Id,
    marker: &'static str,
}

fn spawn_with_marker(dir: &Path) -> Spawned {
    let marker_path = dir.join("kvm-vm-marker");
    fs::write(&marker_path, b"").unwrap();
    let marker: &'static str = Box::leak(marker_path.to_str().unwrap().to_owned().into_boxed_str());
    let child = Command::new("sleep")
        .arg("30")
        .stdin(File::open(&marker_path).unwrap())
        .spawn()
        .unwrap();
    let pid = child.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let birth = birth_id(pid, parse_proc_stat(&stat).unwrap().1);
    Spawned {
        child,
        pid,
        birth,
        marker,
    }
}

/// Mirror the child's cgroup2 path under a private root; returns the leaf identity and whether
/// the child sits in the root cgroup.
fn mirror_leaf(root: &Path, pid: u32) -> (FileIdentity, bool) {
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let path = cgroup.trim().strip_prefix("0::/").expect("cgroup2 path");
    let leaf = root.join(path);
    fs::create_dir_all(&leaf).unwrap();
    let st = rustix::fs::stat(&leaf).unwrap();
    let identity = FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    };
    (identity, path.is_empty())
}

#[test]
fn leaf_crosses_search_only_actor_and_refuses_links_and_parent_components() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Restore<'a>([&'a Path; 2]);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            for path in self.0 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            }
        }
    }

    let tmp = private_temp();
    let actor = tmp.path().join("actor");
    let process = actor.join("process");
    let workloads = actor.join("workloads");
    let leaf = workloads.join("leaf");
    fs::create_dir_all(&leaf).unwrap();
    fs::create_dir(&process).unwrap();
    symlink("workloads", actor.join("linked")).unwrap();
    let _restore = Restore([&actor, &process]);
    for (path, mode) in [
        (&leaf, 0o700),
        (&workloads, 0o700),
        (&process, 0o000),
        (&actor, 0o111),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    let root = File::open(tmp.path()).unwrap();
    if !rustix::process::geteuid().is_root() {
        let old = rustix::fs::openat(&root, "actor", super::DIR_RO, rustix::fs::Mode::empty());
        assert_eq!(old.unwrap_err(), rustix::io::Errno::ACCESS);
    }
    let svc = service(vec![]);
    let producers = ProcChildProducers::with_roots(
        File::open("/proc").unwrap(),
        root,
        svc.authority.clone(),
        KVM_VM_LINK,
    );
    let st = rustix::fs::stat(&leaf).unwrap();
    assert_eq!(
        producers.leaf("0::/actor/workloads/leaf\n").unwrap(),
        FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        }
    );
    for path in ["0::/actor/linked/leaf", "0::/actor/../actor/workloads/leaf"] {
        assert_eq!(producers.leaf(path).err(), Some(Refusal::Child));
    }
    drop(producers);
    svc.finish();
}

#[test]
fn child_producers_observe_procfs_kvm_fd_and_service_binding() {
    let tmp = private_temp();
    let mut spawned = spawn_with_marker(tmp.path());
    let root = tmp.path().join("cgroup");
    let leaf = mirror_leaf(&root, spawned.pid);
    let key = AttemptKey::from_subject(make_binding(Instant::now()).subject);
    let attempt = key.spawn_attempt_id();
    let operation = [0x5a; 16];
    let producers = |replies: Vec<Reply>, cgroup_root: &Path, link: &'static str| {
        let svc = service(replies);
        let procfs = File::open("/proc").unwrap();
        let cg = File::open(cgroup_root).unwrap();
        let p = ProcChildProducers::with_roots(procfs, cg, svc.authority.clone(), link);
        (p, svc)
    };
    let binding = move |req: [u8; REQUEST_LEN]| {
        assert_eq!((req[0], &req[17..]), (VERB_CHILD, &attempt[..]));
        frame(req, child_payload(operation))
    };

    let (p, svc) = producers(vec![reply(binding)], &root, spawned.marker);
    let ev = p
        .observe_independent(key, spawned.birth, spawned.pid)
        .unwrap();
    drop(p);
    svc.finish();
    assert_eq!(ev.earliest_leaf, leaf.0);
    assert_eq!(
        (ev.boot_operation, ev.kvm_api, ev.kvm_birth),
        (operation, 12, spawned.birth)
    );
    assert_eq!((ev.policy_generation, ev.workload_policy), (5, [0x77; 32]));

    // Wrong birth (pid reuse), no KVM VM fd, a missing leaf and a zero service binding refuse.
    let (p, svc) = producers(vec![], &root, spawned.marker);
    assert_eq!(
        p.observe_independent(key, [0xee; 16], spawned.pid).err(),
        Some(Refusal::Child)
    );
    drop(p);
    let (p, svc2) = producers(vec![], &root, KVM_VM_LINK);
    assert_eq!(
        p.observe_independent(key, spawned.birth, spawned.pid).err(),
        Some(Refusal::Child)
    );
    drop(p);
    let empty = private_temp();
    let (p, svc3) = producers(vec![], empty.path(), spawned.marker);
    if !leaf.1 {
        // The child sits in a non-root cgroup, so an empty root cannot resolve its leaf.
        assert_eq!(
            p.observe_independent(key, spawned.birth, spawned.pid).err(),
            Some(Refusal::Child)
        );
    }
    drop(p);
    let zero = |req: [u8; REQUEST_LEN]| frame(req, child_payload([0; 16]));
    let (p, svc4) = producers(vec![reply(zero)], &root, spawned.marker);
    assert_eq!(
        p.observe_independent(key, spawned.birth, spawned.pid).err(),
        Some(Refusal::Child)
    );
    drop(p);
    for s in [svc, svc2, svc3, svc4] {
        s.finish();
    }
    spawned.child.kill().unwrap();
    spawned.child.wait().unwrap();
}
