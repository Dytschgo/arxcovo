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

use rustix::process::getpid;

use super::{
    BirthPlan, GuestMedia, GuestPipes, LeafMembership, SpawnOutcome, classify_leaf, clone_staged,
    owner_ids, prepare, wire_binding,
};
use crate::vm::{
    linux_bootstrap::manifest::Layout,
    linux_test_admission::{Refusal, owner_custody::AttemptKey, tests::make_binding},
};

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
