//! Actor kernel observation over a stand-in ADR 0101 D2-2 cgroup tree: the actor lives in
//! `<unit>/actor/process`, the delegated parent `<unit>/actor/workloads` is walked from the
//! held root, leaves are found only by identity, the root candidate ends at the bound leaf with
//! the paused qualifier's roles, child facts come from the actor's own child, and the leaf
//! watchdog kills exactly once at its deadline.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::application::tests::private_temp,
    vm::linux_test_admission::{Hierarchy, Scope},
};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command},
    time::Duration,
};

const OWN: &str = "0::/system.slice/arxd.service/actor/process\n";
const UNIT: &str = "system.slice/arxd.service";
const WORKLOADS_PATH: &str = "system.slice/arxd.service/actor/workloads";
const LEAF: &str = "lh02-0123456789abcdef0123456789abcdef";

struct Sleeper(Child);

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The supervisor's D2-2 tree: `supervisor`, `actor/process` and `actor/workloads`.
fn tree() -> tempfile::TempDir {
    let root = private_temp();
    let unit = root.path().join(UNIT);
    for dir in ["supervisor", "actor/process", "actor/workloads"] {
        fs::create_dir_all(unit.join(dir)).unwrap();
    }
    root
}

fn workloads(root: &Path) -> PathBuf {
    root.join(WORKLOADS_PATH)
}

fn cgroup(root: &Path, own: &str, namespace: u64) -> io::Result<ActorCgroup> {
    ActorCgroup::with_root(File::open(root).unwrap(), own, namespace)
}

fn identity(path: &Path) -> (u64, Id) {
    let st = rfs::stat(path).unwrap();
    (st.st_dev, u128::from(st.st_ino).to_le_bytes())
}

fn held_identity(file: &File) -> (u64, Id) {
    let st = rfs::fstat(file).unwrap();
    (st.st_dev, u128::from(st.st_ino).to_le_bytes())
}

/// Root-style modes on the stand-in tree, restored to owner access on drop (in the order
/// given, outer first) so the temporary directory can be removed.
struct Modes(Vec<PathBuf>);

impl Modes {
    fn set(modes: &[(PathBuf, u32)]) -> Self {
        for (path, mode) in modes {
            fs::set_permissions(path, fs::Permissions::from_mode(*mode)).unwrap();
        }
        Self(modes.iter().map(|(path, _)| path.clone()).collect())
    }
}

impl Drop for Modes {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
    }
}

/// D2-2 handover modes as the non-root actor sees them: `actor` search-only, `actor/process`
/// inaccessible, `actor/workloads` and the leaf the owner's.
fn handover(root: &Path, leaf: Option<&Path>) -> Modes {
    let unit = root.join(UNIT);
    let mut modes = vec![
        (unit.join("actor"), 0o111),
        (unit.join("actor/process"), 0o000),
        (unit.join("actor/workloads"), 0o700),
    ];
    modes.extend(leaf.map(|leaf| (leaf.to_path_buf(), 0o700)));
    Modes::set(&modes)
}

/// Walks a candidate like `HeldCgroup::open` (path-only, no-follow, beneath-only, one scope
/// per component under a `HostRoot`) and builds the hierarchy `verify_root` compares with the
/// binding. Only the cgroup2 `f_type` check is skipped on the stand-in tree.
fn walked_hierarchy(candidate: &CgroupRootCandidate) -> AdmitResult<Hierarchy> {
    let mut held = candidate.root.try_clone().unwrap();
    let (root_id, mount) = directory_key(&held).unwrap();
    let mut scopes = vec![Scope {
        directory: root_id,
        parent: None,
        role: ScopeRole::HostRoot,
        sharing: Sharing::Owner,
    }];
    for (name, role, sharing) in &candidate.path {
        held = open_component(&held, name, TRAVERSE).map_err(|_| Refusal::Hierarchy)?;
        let (identity, actual) = directory_key(&held).map_err(|_| Refusal::Hierarchy)?;
        assert_eq!(actual, mount, "the walk never crosses a mount");
        let parent = scopes.last().map(|s| s.directory);
        scopes.push(Scope {
            directory: identity,
            parent,
            role: *role,
            sharing: *sharing,
        });
    }
    Hierarchy::from_held_path(
        [1; 16],
        candidate.namespace,
        u128::from(mount).to_le_bytes(),
        scopes,
    )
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
fn the_delegated_parent_is_actor_workloads_beneath_the_installed_unit() {
    let root = tree();
    let held = cgroup(root.path(), OWN, 77).unwrap();
    assert_eq!(held.unit(), "arxd.service");
    assert_eq!(held.delegation(), WORKLOADS_PATH);
    assert_eq!(held.namespace(), 77);
    assert_eq!(
        held_identity(held.parent()),
        identity(&workloads(root.path())),
        "the held parent is actor/workloads, not the unit or the actor's own leaf"
    );
    for own in [
        // Legacy pre-D2-2 `<unit>/<actor>` and other roles beneath the unit.
        "0::/system.slice/arxd.service/actor\n",
        "0::/system.slice/arxd.service/supervisor\n",
        "0::/system.slice/arxd.service/actor/other\n",
        "0::/system.slice/arxd.service/actor/workloads\n",
        "0::/system.slice/arxd.service/workloads/process\n",
        "0::/system.slice/arxd.service/actor/process/x\n",
        // No `.service` unit above `actor/process`.
        "0::/system.slice/arxd.scope/actor/process\n",
        "0::/system.slice/.service/actor/process\n",
        "0::/actor/process\n",
        // Malformed or traversing records.
        "0::/system.slice/arxd.service/actor/process\n0::/other\n",
        "1:cpu:/system.slice/arxd.service/actor/process\n",
        "0::/system.slice/../arxd.service/actor/process\n",
        "0::/system.slice//arxd.service/actor/process\n",
        "0::/\n",
        "",
    ] {
        assert!(cgroup(root.path(), own, 77).is_err(), "{own:?}");
    }
    assert!(cgroup(root.path(), OWN, 0).is_err(), "no cgroup namespace");
    let missing = private_temp();
    assert!(cgroup(missing.path(), OWN, 77).is_err(), "no such unit");
    for absent in ["actor/process", "actor/workloads"] {
        let partial = tree();
        fs::remove_dir(partial.path().join(UNIT).join(absent)).unwrap();
        assert!(cgroup(partial.path(), OWN, 77).is_err(), "{absent} missing");
    }
}

#[test]
fn every_component_of_the_walk_refuses_a_link() {
    for linked in ["system.slice", "system.slice/arxd.service/actor/workloads"] {
        let root = tree();
        let real = root.path().join(linked);
        let moved = real.with_extension("real");
        fs::rename(&real, &moved).unwrap();
        symlink(&moved, &real).unwrap();
        assert!(cgroup(root.path(), OWN, 77).is_err(), "{linked} is a link");
    }
}

#[test]
fn leaves_are_found_only_by_exact_identity() {
    let root = tree();
    let parent = workloads(root.path());
    fs::create_dir(parent.join("lh02-a")).unwrap();
    fs::write(parent.join("cgroup.procs"), b"").unwrap();
    let held = cgroup(root.path(), OWN, 77).unwrap();
    let want = identity(&parent.join("lh02-a"));
    let leaf = held.find_leaf(want).unwrap();
    assert_eq!(held_identity(&leaf), want);
    let file = identity(&parent.join("cgroup.procs"));
    let err = held.find_leaf(file).unwrap_err();
    assert_eq!(
        err.kind(),
        io::ErrorKind::NotFound,
        "a file is never a leaf"
    );
    let err = held.find_leaf((want.0, [0xee; 16])).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    // Directories beside the delegated parent, and links inside it, are never leaves.
    let unit = root.path().join(UNIT);
    fs::create_dir(unit.join("lh02-b")).unwrap();
    symlink(unit.join("actor/process"), parent.join("lh02-link")).unwrap();
    for outside in [
        unit.join("lh02-b"),
        unit.join("actor/process"),
        unit.join("supervisor"),
    ] {
        let err = held.find_leaf(identity(&outside)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{outside:?}");
    }
}

#[test]
fn the_root_candidate_ends_at_the_bound_leaf_with_the_paused_roles() {
    let root = tree();
    let leaf_path = workloads(root.path()).join(LEAF);
    fs::create_dir(&leaf_path).unwrap();
    let leaf = identity(&leaf_path);
    let held = cgroup(root.path(), OWN, 77).unwrap();
    let candidate = held.root_candidate(leaf).unwrap();
    assert_eq!(candidate.namespace, u128::from(77_u64).to_le_bytes());
    assert_eq!(
        candidate.path,
        vec![
            ("system.slice".to_owned(), ScopeRole::Slice, Sharing::Owner),
            (
                "arxd.service".to_owned(),
                ScopeRole::InstalledUnit,
                Sharing::VmOnly
            ),
            ("actor".to_owned(), ScopeRole::Delegation, Sharing::VmOnly),
            (
                "workloads".to_owned(),
                ScopeRole::Delegation,
                Sharing::VmOnly
            ),
            (LEAF.to_owned(), ScopeRole::Leaf, Sharing::VmOnly),
        ]
    );
    // The walk `verify_root` performs accepts it and lands on exactly the reserved leaf.
    let hierarchy = walked_hierarchy(&candidate).unwrap();
    let last = hierarchy.scopes().last().unwrap();
    assert_eq!((last.directory.volume, last.directory.file), leaf);
    let parent = &hierarchy.scopes()[hierarchy.scopes().len() - 2];
    assert_eq!(
        (parent.directory.volume, parent.directory.file),
        held_identity(held.parent())
    );
    // The pre-D2-2 shape (no delegation scopes, no leaf) never formed a valid hierarchy.
    let mut legacy = held.root_candidate(leaf).unwrap();
    legacy.path.truncate(2);
    assert_eq!(walked_hierarchy(&legacy).err(), Some(Refusal::Hierarchy));
}

#[test]
fn the_root_candidate_refuses_a_missing_or_replaced_leaf() {
    let root = tree();
    let parent = workloads(root.path());
    let leaf_path = parent.join(LEAF);
    fs::create_dir(&leaf_path).unwrap();
    let leaf = identity(&leaf_path);
    let held = cgroup(root.path(), OWN, 77).unwrap();
    assert!(
        held.root_candidate((leaf.0, [0xee; 16])).is_err(),
        "unknown"
    );
    let actor = identity(&root.path().join(UNIT).join("actor/process"));
    assert!(held.root_candidate(actor).is_err(), "outside workloads");
    // A link named like the leaf inside workloads never stands in for it.
    fs::rename(&leaf_path, root.path().join(UNIT).join("moved")).unwrap();
    symlink(root.path().join(UNIT).join("moved"), &leaf_path).unwrap();
    assert!(held.root_candidate(leaf).is_err(), "linked leaf");
    fs::remove_file(&leaf_path).unwrap();
    assert!(held.root_candidate(leaf).is_err(), "missing leaf");
    // A new directory under the same name is a different leaf.
    fs::create_dir(&leaf_path).unwrap();
    assert_ne!(identity(&leaf_path), leaf);
    assert!(held.root_candidate(leaf).is_err(), "replaced leaf");
    assert!(held.root_candidate(identity(&leaf_path)).is_ok());
}

#[test]
fn a_search_only_actor_and_inaccessible_process_are_walked_by_path() {
    let root = tree();
    let leaf_path = workloads(root.path()).join(LEAF);
    fs::create_dir(&leaf_path).unwrap();
    let leaf = identity(&leaf_path);
    let _modes = handover(root.path(), Some(&leaf_path));
    if !rustix::process::geteuid().is_root() {
        // The pre-fix readable hop is refused by the kernel; only search remains.
        let unit = File::open(root.path().join(UNIT)).unwrap();
        assert_eq!(
            open_component(&unit, ACTOR, DIR).unwrap_err(),
            rustix::io::Errno::ACCESS
        );
        let actor = open_component(&unit, ACTOR, TRAVERSE).unwrap();
        assert_eq!(
            open_component(&actor, PROCESS, DIR).unwrap_err(),
            rustix::io::Errno::ACCESS
        );
    }
    let held = cgroup(root.path(), OWN, 77).unwrap();
    assert_eq!(held.unit(), "arxd.service");
    assert_eq!(held.delegation(), WORKLOADS_PATH);
    assert_eq!(held_identity(&held.find_leaf(leaf).unwrap()), leaf);
    let candidate = held.root_candidate(leaf).unwrap();
    let hierarchy = walked_hierarchy(&candidate).unwrap();
    let last = hierarchy.scopes().last().unwrap();
    assert_eq!((last.directory.volume, last.directory.file), leaf);
}

#[test]
fn a_search_only_actor_still_refuses_links_and_wrong_types() {
    for (what, replace) in [
        ("linked process", "link"),
        ("file process", "file"),
        ("linked workloads", "workloads"),
    ] {
        let root = tree();
        let actor = root.path().join(UNIT).join("actor");
        let process = actor.join(PROCESS);
        match replace {
            "link" => {
                fs::remove_dir(&process).unwrap();
                symlink(actor.join(WORKLOADS), &process).unwrap();
            }
            "file" => {
                fs::remove_dir(&process).unwrap();
                fs::write(&process, b"").unwrap();
            }
            _ => {
                fs::rename(actor.join(WORKLOADS), actor.join("real")).unwrap();
                symlink(actor.join("real"), actor.join(WORKLOADS)).unwrap();
            }
        }
        let _modes = Modes::set(&[(actor, 0o111)]);
        assert!(cgroup(root.path(), OWN, 77).is_err(), "{what}");
    }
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
fn watched() -> (tempfile::TempDir, LeafWatchdog, PathBuf) {
    let root = tree();
    let leaf = workloads(root.path()).join("lh02-w");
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
