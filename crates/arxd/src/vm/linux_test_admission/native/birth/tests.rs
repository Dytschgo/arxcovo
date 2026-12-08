//! Guest birth staging, parent-duplicate hygiene, bounded drains and the
//! fail-closed leaf classifier. No guest is launched here.
#![forbid(unsafe_code)]

use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Write},
    os::fd::{AsFd, OwnedFd},
    path::Path,
    time::{Duration, Instant},
};

use rustix::process::{PidfdFlags, getpid, pidfd_open};

use super::super::{
    AttemptPhase, AttemptTransition as T, ReleaseRouteKind as Route,
    evidence::GuestLeaf,
    fence::{Placement, tests::Rig},
};
use super::{
    BirthPlan, GuestMedia, GuestPipes, LeafMembership, SpawnOutcome, UncertainSpawn, cgn,
    classify_leaf, clone_staged, owner_ids, prepare, wire_binding,
};
use crate::vm::{
    linux_bootstrap::manifest::Layout,
    linux_cgroup_controls::directory_key,
    linux_cgroup_spawn::{Access, RemapEntry, RemapPlan, WaitOutcome},
    linux_test_admission::{
        LinuxFence, Refusal, StopProof, owner_custody::AttemptKey, tests::make_binding,
    },
};

/// A nonzero id unique per `(base, salt)`: the salt lives in byte 0, so no
/// `u8` sum can overflow (debug builds panic) or wrap to zero or alias.
pub(in super::super) fn salted(base: u8, salt: u8) -> [u8; 16] {
    let mut id = [base; 16];
    id[0] = salt;
    id
}

#[test]
fn salted_fixture_ids_are_nonzero_and_distinct_for_every_salt() {
    let bases = [
        0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0x55, 0x65, 0x71, 0x72,
    ];
    let mut seen = std::collections::HashSet::new();
    for salt in 0..=u8::MAX {
        for base in bases {
            let id = salted(base, salt);
            assert!(id != [0; 16] && seen.insert(id));
        }
    }
}

fn media(dir: &Path, golden: bool, alias: bool) -> GuestMedia {
    let file = |name: &str| {
        let path = dir.join(name);
        fs::write(&path, name).unwrap();
        OwnedFd::from(File::open(path).unwrap())
    };
    let disk = file("disk");
    let vars = if alias {
        disk.try_clone().unwrap()
    } else {
        file("vars")
    };
    GuestMedia {
        qemu: file("qemu"),
        code: file("code"),
        seed: file("seed"),
        disk,
        vars,
        golden: golden.then(|| file("golden")),
    }
}

fn staged(dir: &Path, golden: bool, alias: bool) -> io::Result<super::Prepared> {
    let binding = make_binding(Instant::now());
    let key = AttemptKey::from_subject(binding.subject);
    let launcher = File::open(dir.join("launcher")).unwrap();
    prepare(BirthPlan {
        launcher: launcher.as_fd(),
        launcher_argv: vec![CString::new("launcher").unwrap()],
        wire: wire_binding(&binding, key),
        owner: owner_ids(binding.owner),
        argv: vec![CString::new("qemu").unwrap()],
        envp: Vec::new(),
        media: media(dir, golden, alias),
    })
}

fn temp() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("launcher"), "#!/bin/false\n").unwrap();
    dir
}

#[test]
fn prepare_stages_the_guest_manifest_with_and_without_golden() {
    for (golden, rights, layout) in [
        (false, 8, Layout::Guest),
        (true, 9, Layout::GuestWithGolden),
    ] {
        let dir = temp();
        let prepared = staged(dir.path(), golden, false).unwrap();
        let s = &prepared.staged;
        assert_eq!(s.rights.len(), rights);
        assert_eq!(s.enrollment.manifest.layout(), layout);
        assert_eq!(s.enrollment.actor, getpid());
        let binding = make_binding(Instant::now());
        let key = AttemptKey::from_subject(binding.subject);
        assert_eq!(s.enrollment.binding.attempt, key.spawn_attempt_id());
        assert_eq!(s.enrollment.binding.challenge, binding.subject.boot_nonce);
        assert_eq!(s.enrollment.owner.uid.as_raw(), binding.owner.uid);
    }
}

#[test]
fn aliased_media_refuse_before_any_process_exists() {
    let dir = temp();
    assert!(staged(dir.path(), false, true).is_err());
}

#[test]
fn clone_drops_every_parent_duplicate_of_the_child_ends() {
    let dir = temp();
    let prepared = staged(dir.path(), false, false).unwrap();
    let never = |_: &_, _| SpawnOutcome::NeverCreated {
        error: io::Error::from(io::ErrorKind::Unsupported),
        mask_restore_error: None,
    };
    let (outcome, mut s) = clone_staged(prepared, [7; 16], never);
    assert!(matches!(outcome, SpawnOutcome::NeverCreated { .. }));
    // The staged rights hold the only remaining write ends of both drains:
    // once they drop, both drains reach EOF and join.
    drop(std::mem::take(&mut s.rights));
    let until = Instant::now() + Duration::from_secs(5);
    assert_eq!(s.pipes.join(until), Ok(2));
}

#[test]
fn drains_join_only_after_both_writers_close() {
    let ((r1, mut w1), (r2, w2)) = (io::pipe().unwrap(), io::pipe().unwrap());
    let mut pipes = GuestPipes::start(OwnedFd::from(r1), OwnedFd::from(r2)).unwrap();
    w1.write_all(&[0x41; 8192]).unwrap();
    drop(w2);
    let soon = Instant::now() + Duration::from_millis(50);
    assert_eq!(pipes.join(soon), Err(Refusal::CleanupUnconfirmed));
    drop(w1);
    let until = Instant::now() + Duration::from_secs(5);
    assert_eq!(pipes.join(until), Ok(2));
}

fn leaf(stat: &str, procs: &str, events: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("cgroup.stat"), stat).unwrap();
    fs::write(dir.path().join("cgroup.procs"), procs).unwrap();
    fs::write(dir.path().join("cgroup.events"), events).unwrap();
    dir
}

fn classify(dir: &tempfile::TempDir, child: Option<u32>) -> LeafMembership {
    let held = File::open(dir.path()).unwrap();
    classify_leaf(held.as_fd(), child).unwrap()
}

#[test]
fn leaf_classifier_is_bounded_and_never_reports_an_anomaly_as_empty() {
    let (stat, idle, busy) = ("nr_descendants 0\n", "populated 0\n", "populated 1\n");
    assert_eq!(classify(&leaf(stat, "", idle), None), LeafMembership::Empty);
    assert_eq!(
        classify(&leaf(stat, "", idle), Some(5)),
        LeafMembership::Empty
    );
    let one = leaf(stat, "42\n", busy);
    assert_eq!(classify(&one, Some(42)), LeafMembership::Original);
    let foreign =
        |dir: &tempfile::TempDir, child| matches!(classify(dir, child), LeafMembership::Foreign(_));
    assert!(foreign(&one, None) && foreign(&one, Some(41)));
    let huge = "1\n".repeat(4096);
    for dir in [
        leaf(stat, "42\n43\n", busy),
        leaf(stat, "42\n42\n", busy),
        leaf(stat, "0\n", busy),
        leaf(stat, "x\n", busy),
        leaf(stat, "", busy),
        leaf(stat, &huge, busy),
        leaf("nr_descendants 1\n", "", idle),
        leaf("nr_descendants 0\nnr_descendants 0\n", "", idle),
        leaf("garbage", "", idle),
        leaf(stat, "", "populated 2\n"),
        leaf(stat, "", ""),
    ] {
        assert!(foreign(&dir, Some(42)));
    }
}

#[test]
fn an_uncertain_spawn_is_published_before_return_and_keeps_its_charge() {
    for with_pidfd in [false, true] {
        let mut rig = Rig::new(0x51 + u8::from(with_pidfd));
        rig.commit(vec![T::LeafConfigured, T::SpawnIntent]);
        let dir = temp();
        let prepared = staged(dir.path(), false, false).unwrap();
        let launcher = File::open(dir.path().join("launcher")).unwrap();
        let pidfd = with_pidfd.then(|| pidfd_open(getpid(), PidfdFlags::empty()).unwrap());
        let uncertain = UncertainSpawn {
            attempt: rig.key.spawn_attempt_id(),
            reported_pid: -1,
            pidfd,
            error: io::Error::other("clone3 result unknown"),
        };
        rig.with(|e| e.placement = Placement::Uncertain(uncertain));
        rig.scope(Route::Force, None);
        let (request, b) = (rig.fence.request().unwrap(), rig.binding());
        let born = rig.with(|e| {
            let staged = prepared.staged;
            rig.fence.finish_birth(e, staged, &b, &launcher, &request)
        });
        assert_eq!(born.err(), Some(Refusal::CleanupUnconfirmed));
        // Published in the registry (with its drains) before the return.
        let kept = |e: &mut super::GuestEntry| match &e.placement {
            Placement::Uncertain(u) => u.pidfd.is_some() == with_pidfd && e.pipes.is_some(),
            _ => false,
        };
        assert!(rig.with(kept));
        let rec = rig.record();
        assert!(rec.phase == AttemptPhase::BirthUncertain && rec.sticky_charge);
        // Nothing can attribute it, so containment refuses and the charge stays.
        let proof = rig.fence.quiesce(&b, None);
        assert!(matches!(proof, StopProof::Unconfirmed));
        assert!(rig.record().sticky_charge);
    }
}

/// `sleep 30` as a prepared exec with explicit `/dev/null` stdio.
fn sleep_exec() -> cgn::PreparedExec {
    let bin = ["/bin/sleep", "/usr/bin/sleep"];
    let bin = *bin.iter().find(|bin| Path::new(bin).exists()).unwrap();
    let null = |w: bool| File::options().read(!w).write(w).open("/dev/null").unwrap();
    let entry = |destination, access| RemapEntry {
        destination,
        access,
    };
    let entries = [
        entry(0, Access::Read),
        entry(1, Access::Write),
        entry(2, Access::Write),
    ];
    let (exe, plan) = (File::open(bin).unwrap(), RemapPlan::new(&entries).unwrap());
    let argv = vec![CString::new(bin).unwrap(), CString::new("30").unwrap()];
    let (input, output) = (null(false), null(true));
    let fds = [input.as_fd(), output.as_fd(), output.as_fd()];
    cgn::PreparedExec::new(exe.as_fd(), argv, Vec::new(), &plan, &fds).unwrap()
}

/// Real `CLONE_INTO_CGROUP` birth into a delegated cgroup2 leaf
/// (**unverified on real hardware** until run on a delegated host). Run with
/// `--ignored` and `ARX_GUEST_TEST_DELEGATION=<writable delegated cgroup2
/// directory>`. ENOSYS/EPERM are printed as explicit skips, never passes.
#[test]
#[ignore = "needs a delegated cgroup2 subtree in ARX_GUEST_TEST_DELEGATION"]
fn delegated_guest_birth_in_real_cgroup2() {
    let Some(root) = std::env::var_os("ARX_GUEST_TEST_DELEGATION") else {
        eprintln!("SKIP delegated_guest_birth_in_real_cgroup2: ARX_GUEST_TEST_DELEGATION unset");
        return;
    };
    let name = format!("arx-guest-{}", std::process::id());
    let path = Path::new(&root).join(&name);
    fs::create_dir(&path).unwrap();
    let identity = directory_key(&File::open(&path).unwrap()).unwrap().0;
    let mut leaf = GuestLeaf::open(File::open(&root).unwrap(), &name, identity).unwrap();
    let placement = leaf.placement().unwrap();
    let mut child = match cgn::spawn(&placement, &sleep_exec(), [0x5a; 16]) {
        SpawnOutcome::Created(child) => child,
        SpawnOutcome::NeverCreated { error, .. }
            if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) =>
        {
            eprintln!("SKIP delegated_guest_birth_in_real_cgroup2: {error}");
            let _ = fs::remove_dir(&path);
            return;
        }
        _ => panic!("the delegated birth was neither created nor a recorded skip"),
    };
    let pid = u32::try_from(child.pid().as_raw_nonzero().get()).unwrap();
    assert_eq!(leaf.classify(Some(pid)).unwrap(), LeafMembership::Original);
    // `cgroup.kill` only while the original child is the sole member.
    leaf.kill(pid).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    let outcome = loop {
        match child.wait(until).unwrap() {
            WaitOutcome::Pending if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(5));
            }
            outcome => break outcome,
        }
    };
    assert!(matches!(outcome, WaitOutcome::Killed(_)));
    while leaf.classify(None).unwrap() != LeafMembership::Empty {
        assert!(
            Instant::now() < until,
            "the killed child left the leaf populated"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(leaf.remove() && !path.exists());
}
