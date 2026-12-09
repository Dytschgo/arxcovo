//! Actor kernel observation over a stand-in cgroup tree: the delegated parent is walked from
//! the held root, leaves are found only by identity, child facts come from the actor's own
//! child, and the leaf watchdog kills exactly once at its deadline.
#![forbid(unsafe_code)]

use super::*;
use crate::service::application::tests::private_temp;
use std::{
    fs,
    path::Path,
    process::{Child, Command},
    time::Duration,
};

const OWN: &str = "0::/system.slice/arx.service/actor\n";

struct Sleeper(Child);

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tree() -> tempfile::TempDir {
    let root = private_temp();
    fs::create_dir_all(root.path().join("system.slice/arx.service/actor")).unwrap();
    root
}

fn cgroup(root: &Path, own: &str, namespace: u64) -> io::Result<ActorCgroup> {
    ActorCgroup::with_root(File::open(root).unwrap(), own, namespace)
}

fn identity(path: &Path) -> (u64, Id) {
    let st = rfs::stat(path).unwrap();
    (st.st_dev, u128::from(st.st_ino).to_le_bytes())
}

#[test]
fn procfs_text_parsers_are_exact() {
    let stat = "42 (a ) b) S 7 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 98765 1 1";
    assert_eq!(stat_fields(stat), Some((7, 98_765)));
    assert_eq!(stat_fields("42 (x) S 7"), None, "truncated");
    let zero = stat.replace("98765", "0");
    assert_eq!(stat_fields(&zero), None, "zero start time");
    assert_eq!(
        status_field("Uid:\t1 2 3 4\nGid:\t5\n", "Uid:"),
        Some("1 2 3 4")
    );
    assert_eq!(
        status_field("Pid:\t1\nPid:\t2\n", "Pid:"),
        None,
        "duplicated key"
    );
    assert_eq!(status_field("Gid:\t5\n", "Uid:"), None);
    let id = birth_id(4242, 0x0102_0304_0506);
    assert_eq!(decode_birth(id), Some((4242, 0x0102_0304_0506)));
    assert_eq!(decode_birth(birth_id(0, 9)), None);
    assert_eq!(decode_birth(birth_id(9, 0)), None);
    let mut tail = id;
    tail[15] = 1;
    assert_eq!(decode_birth(tail), None, "nonzero tail");
}

#[test]
fn the_delegated_parent_is_the_installed_unit_above_the_actor() {
    let root = tree();
    let held = cgroup(root.path(), OWN, 77).unwrap();
    assert_eq!(held.unit(), "arx.service");
    assert_eq!(held.delegation(), "system.slice/arx.service");
    assert_eq!(held.namespace(), 77);
    let parent = rfs::fstat(held.parent()).unwrap();
    let unit = identity(&root.path().join("system.slice/arx.service"));
    assert_eq!(
        (parent.st_dev, u128::from(parent.st_ino).to_le_bytes()),
        unit
    );
    let candidate = held.root_candidate().unwrap();
    assert_eq!(candidate.namespace, u128::from(77_u64).to_le_bytes());
    assert_eq!(
        candidate.path,
        vec![
            ("system.slice".to_owned(), ScopeRole::Slice, Sharing::Owner),
            (
                "arx.service".to_owned(),
                ScopeRole::InstalledUnit,
                Sharing::VmOnly
            ),
        ]
    );
    for own in [
        "0::/system.slice/arx.scope/actor\n",
        "0::/system.slice/arx.service/actor\n0::/other\n",
        "1:cpu:/system.slice/arx.service/actor\n",
        "0::/system.slice/../arx.service/actor\n",
        "0::/actor\n",
    ] {
        assert!(cgroup(root.path(), own, 77).is_err(), "{own:?}");
    }
    assert!(cgroup(root.path(), OWN, 0).is_err(), "no cgroup namespace");
    let missing = private_temp();
    assert!(cgroup(missing.path(), OWN, 77).is_err(), "no such parent");
}

#[test]
fn leaves_are_found_only_by_exact_identity() {
    let root = tree();
    let unit = root.path().join("system.slice/arx.service");
    fs::create_dir(unit.join("lh02-a")).unwrap();
    fs::write(unit.join("cgroup.procs"), b"").unwrap();
    let held = cgroup(root.path(), OWN, 77).unwrap();
    let want = identity(&unit.join("lh02-a"));
    let leaf = held.find_leaf(want).unwrap();
    let st = rfs::fstat(&leaf).unwrap();
    assert_eq!((st.st_dev, u128::from(st.st_ino).to_le_bytes()), want);
    let file = identity(&unit.join("cgroup.procs"));
    let err = held.find_leaf(file).unwrap_err();
    assert_eq!(
        err.kind(),
        io::ErrorKind::NotFound,
        "a file is never a leaf"
    );
    let err = held.find_leaf((want.0, [0xee; 16])).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn the_child_pidfd_is_the_single_member_born_to_this_process() {
    let leaf_dir = private_temp();
    let leaf = File::open(leaf_dir.path()).unwrap();
    fs::write(leaf_dir.path().join("cgroup.procs"), b"").unwrap();
    assert!(child_pidfd(&leaf).is_err(), "an empty leaf has no child");
    let child = Sleeper(Command::new("sleep").arg("30").spawn().unwrap());
    let pid = child.0.id();
    fs::write(leaf_dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let (birth, _pidfd) = child_pidfd(&leaf).unwrap();
    let (decoded_pid, start) = decode_birth(birth).unwrap();
    assert_eq!(decoded_pid, pid);
    let line = read_at(&proc_dir(pid).unwrap(), "stat").unwrap();
    assert_eq!(stat_fields(&line).map(|s| s.1), Some(start));
    fs::write(leaf_dir.path().join("cgroup.procs"), format!("{pid}\n1\n")).unwrap();
    assert!(child_pidfd(&leaf).is_err(), "two members");
    fs::write(leaf_dir.path().join("cgroup.procs"), b"1\n").unwrap();
    assert!(child_pidfd(&leaf).is_err(), "not this process's child");
    // `sleep` holds no KVM device, and a wrong start time names another process.
    assert_eq!(child_probe(birth).err(), Some(Refusal::Child));
    assert_eq!(
        child_probe(birth_id(pid, start + 1)).err(),
        Some(Refusal::Child)
    );
    assert_eq!(child_probe([0; 16]).err(), Some(Refusal::Child));
}

fn pair(after: Duration) -> TimePair {
    TimePair {
        monotonic: Instant::now() + after,
        utc_ms: 1,
    }
}

/// A watchdog over a stand-in leaf whose `cgroup.kill` is a plain file.
fn watched() -> (tempfile::TempDir, LeafWatchdog, std::path::PathBuf) {
    let root = tree();
    let leaf = root.path().join("system.slice/arx.service/lh02-w");
    fs::create_dir(&leaf).unwrap();
    fs::write(leaf.join("cgroup.kill"), b"").unwrap();
    let held = Arc::new(cgroup(root.path(), OWN, 77).unwrap());
    let dog = LeafWatchdog::new(held, identity(&leaf));
    (root, dog, leaf.join("cgroup.kill"))
}

fn wait_fired(dog: &LeafWatchdog) {
    for _ in 0..200 {
        if dog.fired() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("watchdog did not fire within 2 s");
}

#[test]
fn the_leaf_watchdog_kills_exactly_its_leaf_once_at_the_deadline() {
    let (_root, dog, kill) = watched();
    assert!(
        dog.renew(pair(Duration::from_secs(1))).is_err(),
        "renew before arm"
    );
    dog.arm(pair(Duration::from_millis(50))).unwrap();
    assert!(dog.arm(pair(Duration::from_secs(1))).is_err(), "armed once");
    wait_fired(&dog);
    for _ in 0..200 {
        if fs::read(&kill).unwrap() == b"1" {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fs::read(&kill).unwrap(), b"1");
    assert!(
        dog.renew(pair(Duration::from_secs(1))).is_err(),
        "a fired watchdog never re-arms"
    );
    assert!(dog.arm(pair(Duration::from_secs(1))).is_err());
}

#[test]
fn a_renewed_or_retired_watchdog_does_not_kill_early() {
    let (_root, dog, kill) = watched();
    dog.arm(pair(Duration::from_millis(300))).unwrap();
    dog.renew(pair(Duration::from_secs(30))).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(!dog.fired(), "renewed past the first deadline");
    assert_eq!(fs::read(&kill).unwrap(), b"");
    drop(dog);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(fs::read(&kill).unwrap(), b"", "retired without a kill");
}
