//! M1 custody over an in-memory cgroup2 model: controller availability and readback, the
//! exact delegation boundary, an empty childless domain leaf, stale and drifted names, and
//! held-pin teardown. The kernel adapter itself is **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    ACTOR_LEAF, ActorLeaf, CgroupTree, HeldActorTree, Kind, Meta, Node, Refusal, UnitCgroup,
    drained, kill, prepare, verify, verify_unborn,
};
use std::{cell::RefCell, collections::BTreeMap, io};

const OWNER: (u32, u32) = (1000, 1001);
const ORDER: [&str; 6] = ["cpuset", "cpu", "io", "memory", "hugetlb", "pids"];
const UNIT: &str = "/system.slice/arxd.service";

#[derive(Clone)]
struct File {
    bytes: Vec<u8>,
    uid: u32,
    gid: u32,
    mode: u32,
}

#[derive(Clone)]
enum Entry {
    Dir(usize),
    Symlink,
}

struct Dir {
    mount: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    cgroup2: bool,
    parent: Option<usize>,
    children: BTreeMap<String, Entry>,
    files: BTreeMap<String, File>,
    /// Stored values a parent does not supply (root controllers, cpuset overrides).
    stored: BTreeMap<String, String>,
}

#[derive(Default)]
struct State {
    dirs: Vec<Dir>,
    root: usize,
    next_ino: u64,
    /// Controllers silently dropped from a `cgroup.subtree_control` write.
    drop_on_enable: Option<&'static str>,
    fail_mkdir: bool,
    fail_chown: bool,
    /// A control file replaced by a non-regular object.
    odd: Option<(usize, &'static str)>,
}

struct Fake(RefCell<State>);

fn err(kind: io::ErrorKind) -> io::Error {
    io::Error::from(kind)
}

fn control(uid: u32, mode: u32, bytes: &[u8]) -> File {
    File {
        bytes: bytes.to_vec(),
        uid,
        gid: uid,
        mode,
    }
}

impl State {
    fn add_dir(&mut self, parent: Option<usize>, mount: u64) -> usize {
        self.next_ino += 1;
        let mut files = BTreeMap::new();
        for (name, mode, bytes) in [
            ("cgroup.procs", 0o644, &b""[..]),
            ("cgroup.threads", 0o644, b""),
            ("cgroup.subtree_control", 0o644, b""),
            ("cgroup.type", 0o644, b"domain\n"),
            ("cgroup.kill", 0o200, b""),
            ("cgroup.events", 0o444, b"populated 0\nfrozen 0\n"),
        ] {
            files.insert(name.to_owned(), control(0, mode, bytes));
        }
        self.dirs.push(Dir {
            mount,
            ino: self.next_ino,
            uid: 0,
            gid: 0,
            cgroup2: true,
            parent,
            children: BTreeMap::new(),
            files,
            stored: BTreeMap::new(),
        });
        self.dirs.len() - 1
    }

    fn mkdir(&mut self, parent: usize, name: &str) -> usize {
        let mount = self.dirs[parent].mount;
        let id = self.add_dir(Some(parent), mount);
        self.dirs[parent]
            .children
            .insert(name.to_owned(), Entry::Dir(id));
        id
    }

    fn subtree(&self, dir: usize) -> Vec<String> {
        let text = String::from_utf8(self.dirs[dir].files["cgroup.subtree_control"].bytes.clone())
            .unwrap();
        text.split_ascii_whitespace().map(str::to_owned).collect()
    }

    /// What the kernel computes for virtual files.
    fn virtual_file(&self, dir: usize, name: &str) -> Option<String> {
        if let Some(v) = self.dirs[dir].stored.get(name) {
            return Some(v.clone());
        }
        match name {
            "cgroup.controllers" => Some(match self.dirs[dir].parent {
                Some(p) => self.subtree(p).join(" "),
                None => String::new(),
            }),
            "cpuset.cpus.effective" | "cpuset.mems.effective" => {
                let p = self.dirs[dir].parent?;
                self.subtree(p)
                    .iter()
                    .any(|c| c == "cpuset")
                    .then(|| self.virtual_file(p, name))
                    .flatten()
            }
            _ => None,
        }
    }

    fn path(&self, path: &str) -> usize {
        let mut dir = self.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let Entry::Dir(next) = self.dirs[dir].children[part] else {
                panic!("{part} is not a directory");
            };
            dir = next;
        }
        dir
    }
}

impl Fake {
    /// `/system.slice/arxd.service` with `supervisor` (holding PID 123) and `.control`.
    fn new() -> Self {
        let mut s = State::default();
        s.root = s.add_dir(None, 1);
        let root = s.root;
        let stored = &mut s.dirs[root].stored;
        stored.insert(
            "cgroup.controllers".into(),
            "cpuset cpu io memory pids".into(),
        );
        stored.insert("cpuset.cpus.effective".into(), "0-7".into());
        stored.insert("cpuset.mems.effective".into(), "0".into());
        s.dirs[root]
            .files
            .get_mut("cgroup.subtree_control")
            .unwrap()
            .bytes = b"cpuset cpu io memory pids\n".to_vec();
        let slice = s.mkdir(root, "system.slice");
        s.dirs[slice]
            .files
            .get_mut("cgroup.subtree_control")
            .unwrap()
            .bytes = b"cpuset cpu memory pids\n".to_vec();
        let unit = s.mkdir(slice, "arxd.service");
        let supervisor = s.mkdir(unit, "supervisor");
        s.dirs[supervisor]
            .files
            .get_mut("cgroup.procs")
            .unwrap()
            .bytes = b"123\n".to_vec();
        s.mkdir(unit, ".control");
        Self(RefCell::new(s))
    }

    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }

    fn file(&self, path: &str, name: &str) -> String {
        self.with(|s| {
            let dir = s.path(path);
            String::from_utf8(s.dirs[dir].files[name].bytes.clone()).unwrap()
        })
    }

    fn set_file(&self, path: &str, name: &str, bytes: &[u8]) {
        self.with(|s| {
            let dir = s.path(path);
            s.dirs[dir].files.get_mut(name).unwrap().bytes = bytes.to_vec();
        });
    }

    fn chown_file(&self, path: &str, name: &str, uid: u32) {
        self.with(|s| {
            let dir = s.path(path);
            s.dirs[dir].files.get_mut(name).unwrap().uid = uid;
        });
    }
}

impl CgroupTree for Fake {
    type Dir = usize;

    fn root(&self) -> io::Result<usize> {
        Ok(self.0.borrow().root)
    }

    fn open_dir(&self, parent: &usize, name: &str) -> io::Result<Option<usize>> {
        let s = self.0.borrow();
        match s.dirs[*parent].children.get(name) {
            None if s.dirs[*parent].files.contains_key(name) => {
                Err(err(io::ErrorKind::NotADirectory))
            }
            None => Ok(None),
            Some(Entry::Symlink) => Err(err(io::ErrorKind::InvalidInput)),
            // RESOLVE_NO_XDEV.
            Some(Entry::Dir(id)) if s.dirs[*id].mount != s.dirs[*parent].mount => {
                Err(err(io::ErrorKind::CrossesDevices))
            }
            Some(Entry::Dir(id)) => Ok(Some(*id)),
        }
    }

    fn make_dir(&self, parent: &usize, name: &str) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        if s.fail_mkdir {
            return Err(err(io::ErrorKind::PermissionDenied));
        }
        if s.dirs[*parent].children.contains_key(name) {
            return Err(err(io::ErrorKind::AlreadyExists));
        }
        s.mkdir(*parent, name);
        Ok(())
    }

    fn meta(&self, dir: &usize) -> io::Result<Meta> {
        let s = self.0.borrow();
        let d = &s.dirs[*dir];
        Ok(Meta {
            node: Node {
                mount: d.mount,
                dev: 0x1d,
                ino: d.ino,
            },
            kind: Kind::Directory,
            uid: d.uid,
            gid: d.gid,
            mode: 0o755,
        })
    }

    fn meta_at(&self, dir: &usize, file: &str) -> io::Result<Meta> {
        let s = self.0.borrow();
        let d = &s.dirs[*dir];
        let f = d
            .files
            .get(file)
            .ok_or_else(|| err(io::ErrorKind::NotFound))?;
        Ok(Meta {
            node: Node {
                mount: d.mount,
                dev: 0x1d,
                ino: d.ino << 8,
            },
            kind: if s.odd.is_some_and(|(d, f)| d == *dir && f == file) {
                Kind::Other
            } else {
                Kind::Regular
            },
            uid: f.uid,
            gid: f.gid,
            mode: f.mode,
        })
    }

    fn is_cgroup2(&self, dir: &usize) -> io::Result<bool> {
        Ok(self.0.borrow().dirs[*dir].cgroup2)
    }

    fn read(&self, dir: &usize, file: &str) -> io::Result<Vec<u8>> {
        let s = self.0.borrow();
        if let Some(v) = s.virtual_file(*dir, file) {
            return Ok(format!("{v}\n").into_bytes());
        }
        s.dirs[*dir]
            .files
            .get(file)
            .map(|f| f.bytes.clone())
            .ok_or_else(|| err(io::ErrorKind::NotFound))
    }

    fn write(&self, dir: &usize, file: &str, bytes: &[u8]) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        let text = std::str::from_utf8(bytes).map_err(|_| err(io::ErrorKind::InvalidInput))?;
        match file {
            "cgroup.subtree_control" => {
                let have = s
                    .virtual_file(*dir, "cgroup.controllers")
                    .unwrap_or_default();
                let have: Vec<&str> = have.split_ascii_whitespace().collect();
                let busy = !s.dirs[*dir].files["cgroup.procs"].bytes.is_empty();
                let mut now = s.subtree(*dir);
                for token in text.split_ascii_whitespace() {
                    let name = token
                        .strip_prefix('+')
                        .ok_or_else(|| err(io::ErrorKind::InvalidInput))?;
                    if !have.contains(&name) || busy {
                        return Err(err(io::ErrorKind::InvalidInput));
                    }
                    if s.drop_on_enable != Some(name) && !now.iter().any(|c| c == name) {
                        now.push(name.to_owned());
                    }
                }
                now.sort_by_key(|c| ORDER.iter().position(|o| o == c));
                let d = &mut s.dirs[*dir];
                d.files.get_mut(file).unwrap().bytes = format!("{}\n", now.join(" ")).into_bytes();
                Ok(())
            }
            "cgroup.kill" if text == "1" => {
                let d = &mut s.dirs[*dir];
                d.files.get_mut("cgroup.events").unwrap().bytes =
                    b"populated 0\nfrozen 0\n".to_vec();
                Ok(())
            }
            _ => Err(err(io::ErrorKind::PermissionDenied)),
        }
    }

    fn chown(&self, dir: &usize, file: Option<&str>, owner: (u32, u32)) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        if s.fail_chown {
            return Err(err(io::ErrorKind::PermissionDenied));
        }
        let d = &mut s.dirs[*dir];
        match file {
            None => (d.uid, d.gid) = owner,
            Some(name) => {
                let f = d
                    .files
                    .get_mut(name)
                    .ok_or_else(|| err(io::ErrorKind::NotFound))?;
                (f.uid, f.gid) = owner;
            }
        }
        Ok(())
    }

    fn children(&self, dir: &usize) -> io::Result<Vec<String>> {
        Ok(self.0.borrow().dirs[*dir]
            .children
            .keys()
            .cloned()
            .collect())
    }
}

fn unit() -> UnitCgroup {
    UnitCgroup::parse(UNIT).unwrap()
}

fn ready() -> (Fake, HeldActorTree<usize>) {
    let fake = Fake::new();
    let held = prepare(&fake, &unit(), OWNER).unwrap();
    (fake, held)
}

const ACTOR: &str = "/system.slice/arxd.service/actor";
const PROCESS: &str = "/system.slice/arxd.service/actor/process";
const WORKLOADS: &str = "/system.slice/arxd.service/actor/workloads";

#[test]
fn actor_leaf_is_exactly_the_fixed_relative_leaf() {
    assert_eq!(ActorLeaf::parse(ACTOR_LEAF), Some(ActorLeaf::FIXED));
    assert_eq!(ActorLeaf::FIXED.as_str(), "actor/process");
    for bad in [
        "",
        "/",
        "/actor/process",
        "/sys/fs/cgroup/system.slice/arxd.service/actor/process",
        "actor/process/",
        "actor//process",
        "./actor/process",
        "actor/./process",
        "actor/../process",
        "../actor/process",
        "actor",
        "process",
        "supervisor",
        ".control",
        "actor/workloads",
        "actor/process/x",
        "actor/process/workloads",
        "supervisor/process",
        "Actor/process",
        "actor/process ",
        "actor/process\0",
        "actor\\process",
        "actor/cgroup.procs",
        "arxd.service/actor/process",
    ] {
        assert_eq!(ActorLeaf::parse(bad), None, "{bad:?}");
    }
    let ok: ActorLeaf = serde_json::from_str("\"actor/process\"").unwrap();
    assert_eq!(ok, ActorLeaf::FIXED);
    for bad in ["\"/actor/process\"", "1", "null", "[\"actor\",\"process\"]"] {
        assert!(serde_json::from_str::<ActorLeaf>(bad).is_err(), "{bad}");
    }
}

#[test]
fn unit_cgroup_is_an_absolute_arxd_unit_path_only() {
    assert!(UnitCgroup::parse(UNIT).is_some());
    assert!(UnitCgroup::parse("/arxd.service").is_some());
    let deep = format!("/{}arxd.service", "a.slice/".repeat(31));
    assert!(UnitCgroup::parse(&deep).is_some());
    let deeper = format!("/{}arxd.service", "a.slice/".repeat(32));
    let long = format!("/{}/arxd.service", "a".repeat(255));
    let over = format!("/{}/arxd.service", "a".repeat(256));
    assert!(UnitCgroup::parse(&long).is_some());
    for bad in [
        "",
        "/",
        "system.slice/arxd.service",
        "/system.slice/arxd.service/",
        "/system.slice//arxd.service",
        "/system.slice/../arxd.service",
        "/system.slice/./arxd.service",
        "/system.slice/other.service",
        "/system.slice/arxd.service/supervisor",
        "/system.slice/arxd.service/actor/process",
        "/cgroup.procs/arxd.service",
        "/system slice/arxd.service",
        &deeper,
        &over,
    ] {
        assert_eq!(UnitCgroup::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn prepare_builds_the_exact_m1_tree_with_the_narrow_delegation() {
    let (fake, held) = ready();
    let four = "cpuset cpu memory pids\n";
    assert_eq!(fake.file(UNIT, "cgroup.subtree_control"), four);
    assert_eq!(fake.file(ACTOR, "cgroup.subtree_control"), four);
    assert_eq!(fake.file(PROCESS, "cgroup.subtree_control"), "");
    assert_eq!(fake.file(PROCESS, "cgroup.procs"), "");
    fake.with(|s| {
        let (unit, actor, process, workloads) = (
            s.path(UNIT),
            s.path(ACTOR),
            s.path(PROCESS),
            s.path(WORKLOADS),
        );
        assert_eq!(*held.process(), process);
        assert!(s.dirs[process].children.is_empty());
        assert_eq!((s.dirs[workloads].uid, s.dirs[workloads].gid), OWNER);
        for dir in [unit, actor, process] {
            assert_eq!((s.dirs[dir].uid, s.dirs[dir].gid), (0, 0));
        }
        let owned: Vec<_> = [unit, actor, process, workloads]
            .iter()
            .flat_map(|&d| {
                s.dirs[d]
                    .files
                    .iter()
                    .filter(|(_, f)| f.uid != 0)
                    .map(move |(n, _)| (d, n.clone()))
            })
            .collect();
        assert_eq!(
            owned,
            [
                (actor, "cgroup.procs".to_owned()),
                (workloads, "cgroup.procs".to_owned()),
                (workloads, "cgroup.subtree_control".to_owned()),
                (workloads, "cgroup.threads".to_owned()),
            ]
        );
        // The supervisor and PID 1's `.control` are untouched siblings.
        let supervisor = s.path("/system.slice/arxd.service/supervisor");
        assert_eq!(s.dirs[supervisor].files["cgroup.procs"].bytes, b"123\n");
        assert!(
            s.dirs[s.path("/system.slice/arxd.service/.control")]
                .children
                .is_empty()
        );
        assert_eq!(
            s.dirs[unit].children.keys().collect::<Vec<_>>(),
            [".control", "actor", "supervisor"]
        );
    });
    let nodes = held.nodes();
    for (i, a) in nodes.iter().enumerate() {
        assert!(nodes[i + 1..].iter().all(|b| a.ino != b.ino));
    }
    verify(&fake, &held).unwrap();
    verify_unborn(&fake, &held).unwrap();
}

#[test]
fn prepare_refuses_root_owner_and_a_non_cgroup2_root() {
    let fake = Fake::new();
    for owner in [(0, 1001), (1000, 0)] {
        assert_eq!(prepare(&fake, &unit(), owner).err(), Some(Refusal::Root));
    }
    fake.with(|s| {
        let root = s.root;
        s.dirs[root].cgroup2 = false;
    });
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Root));
}

#[test]
fn prepare_refuses_an_unresolvable_or_foreign_unit_path() {
    let missing = UnitCgroup::parse("/system.slice/other.slice/arxd.service").unwrap();
    assert_eq!(
        prepare(&Fake::new(), &missing, OWNER).err(),
        Some(Refusal::Unit)
    );

    let fake = Fake::new();
    fake.with(|s| {
        let root = s.root;
        s.dirs[root]
            .children
            .insert("system.slice".into(), Entry::Symlink);
    });
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Unit),
        "symlink"
    );

    let fake = Fake::new();
    fake.with(|s| {
        let slice = s.path("/system.slice");
        s.dirs[slice].mount = 9;
    });
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Unit),
        "other mount"
    );

    let fake = Fake::new();
    fake.with(|s| {
        let unit = s.path(UNIT);
        s.dirs[unit].uid = OWNER.0;
    });
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Unit),
        "owner unit"
    );

    let fake = Fake::new();
    fake.set_file(UNIT, "cgroup.procs", b"77\n");
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Unit),
        "internal process"
    );

    let fake = Fake::new();
    fake.with(|s| {
        let unit = s.path(UNIT);
        s.dirs[unit].children.remove("supervisor");
    });
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Supervisor)
    );
}

#[test]
fn prepare_never_adopts_a_stale_actor_subtree() {
    let fake = Fake::new();
    fake.with(|s| {
        let unit = s.path(UNIT);
        s.mkdir(unit, "actor");
    });
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Stale));
    // The unit is not changed before the refusal.
    assert_eq!(fake.file(UNIT, "cgroup.subtree_control"), "");

    let fake = Fake::new();
    fake.with(|s| {
        let unit = s.path(UNIT);
        s.dirs[unit].children.insert("actor".into(), Entry::Symlink);
    });
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Stale));

    let fake = Fake::new();
    fake.with(|s| s.fail_mkdir = true);
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Stale));
}

#[test]
fn prepare_refuses_unavailable_or_unconfirmed_controllers() {
    let fake = Fake::new();
    fake.set_file(
        "/system.slice",
        "cgroup.subtree_control",
        b"cpu memory pids\n",
    );
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Controllers),
        "no cpuset"
    );

    for dropped in ["cpu", "cpuset", "memory", "pids"] {
        let fake = Fake::new();
        fake.with(|s| s.drop_on_enable = Some(dropped));
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Controllers),
            "{dropped} not read back"
        );
    }
}

#[test]
fn prepare_refuses_empty_malformed_or_divergent_effective_sets() {
    for (file, value) in [
        ("cpuset.cpus.effective", ""),
        ("cpuset.cpus.effective", "0-"),
        ("cpuset.cpus.effective", "0,,2"),
        ("cpuset.mems.effective", "x"),
    ] {
        let fake = Fake::new();
        fake.with(|s| {
            let unit = s.path(UNIT);
            s.dirs[unit].stored.insert(file.into(), value.into());
        });
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Cpuset),
            "{file}={value:?}"
        );
    }
    // An actor-level set narrower than the unit's refuses at readback.
    let (fake, held) = ready();
    fake.with(|s| {
        let actor = s.path(ACTOR);
        s.dirs[actor]
            .stored
            .insert("cpuset.cpus.effective".into(), "0-3".into());
    });
    assert_eq!(verify(&fake, &held).err(), Some(Refusal::Cpuset));
}

#[test]
fn prepare_refuses_a_failed_delegation() {
    let fake = Fake::new();
    fake.with(|s| s.fail_chown = true);
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Delegation)
    );
}

#[test]
fn verify_refuses_a_nested_populated_or_controller_bearing_leaf() {
    let (fake, held) = ready();
    fake.with(|s| {
        let process = s.path(PROCESS);
        s.mkdir(process, "nested");
    });
    assert_eq!(verify(&fake, &held).err(), Some(Refusal::Process), "nested");

    let (fake, held) = ready();
    fake.set_file(PROCESS, "cgroup.subtree_control", b"pids\n");
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Process),
        "controller"
    );

    let (fake, held) = ready();
    fake.set_file(PROCESS, "cgroup.type", b"threaded\n");
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Process),
        "threaded"
    );

    let (fake, held) = ready();
    fake.set_file(PROCESS, "cgroup.procs", b"4242\n");
    verify(&fake, &held).unwrap();
    assert_eq!(
        verify_unborn(&fake, &held).err(),
        Some(Refusal::Process),
        "populated"
    );

    let (fake, held) = ready();
    fake.set_file(ACTOR, "cgroup.subtree_control", b"memory pids\n");
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Controllers),
        "actor dropped"
    );

    let (fake, held) = ready();
    fake.set_file(
        UNIT,
        "cgroup.subtree_control",
        b"cpuset cpu io memory pids\n",
    );
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Controllers),
        "unit widened"
    );
}

#[test]
fn verify_refuses_replaced_symlinked_or_remounted_names() {
    // A same-named replacement directory is a different object.
    let (fake, held) = ready();
    fake.with(|s| {
        let unit = s.path(UNIT);
        s.dirs[unit].children.remove("actor");
        s.mkdir(unit, "actor");
    });
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Drift),
        "replaced actor"
    );

    for name in ["process", "workloads"] {
        let (fake, held) = ready();
        fake.with(|s| {
            let actor = s.path(ACTOR);
            s.dirs[actor].children.insert(name.into(), Entry::Symlink);
        });
        assert_eq!(
            verify(&fake, &held).err(),
            Some(Refusal::Drift),
            "{name} symlink"
        );
    }

    let (fake, held) = ready();
    fake.with(|s| {
        let unit = s.path(UNIT);
        s.dirs[unit].children.remove("supervisor");
        s.mkdir(unit, "supervisor");
    });
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Drift),
        "replaced supervisor"
    );

    // A fresh mount at the root is not the pinned root.
    let (fake, held) = ready();
    fake.with(|s| {
        let old = s.root;
        let children = s.dirs[old].children.clone();
        let stored = s.dirs[old].stored.clone();
        s.root = s.add_dir(None, 2);
        let root = s.root;
        s.dirs[root].children = children;
        s.dirs[root].stored = stored;
    });
    assert_eq!(verify(&fake, &held).err(), Some(Refusal::Drift), "remount");

    let (fake, held) = ready();
    fake.with(|s| {
        let slice = s.path("/system.slice");
        s.dirs[slice].children.remove("arxd.service");
        s.mkdir(slice, "arxd.service");
    });
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Drift),
        "replaced unit"
    );
}

#[test]
fn verify_refuses_every_ownership_outside_the_delegation_contract() {
    let cases: [(&str, Option<&str>); 9] = [
        (ACTOR, None),
        (ACTOR, Some("cgroup.subtree_control")),
        (ACTOR, Some("cgroup.kill")),
        (ACTOR, Some("cgroup.threads")),
        (PROCESS, None),
        (PROCESS, Some("cgroup.procs")),
        (PROCESS, Some("cgroup.subtree_control")),
        (WORKLOADS, Some("cgroup.kill")),
        (UNIT, Some("cgroup.procs")),
    ];
    for (path, file) in cases {
        let (fake, held) = ready();
        match file {
            None => fake.with(|s| {
                let dir = s.path(path);
                s.dirs[dir].uid = OWNER.0;
            }),
            Some(name) => fake.chown_file(path, name, OWNER.0),
        }
        assert_eq!(
            verify(&fake, &held).err(),
            Some(Refusal::Delegation),
            "{path} {file:?}"
        );
    }
    // Losing the owner's delegated files also breaks the contract.
    for (path, file) in [(ACTOR, "cgroup.procs"), (WORKLOADS, "cgroup.procs")] {
        let (fake, held) = ready();
        fake.chown_file(path, file, 0);
        assert_eq!(
            verify(&fake, &held).err(),
            Some(Refusal::Delegation),
            "{path}/{file}"
        );
    }
    let (fake, held) = ready();
    fake.with(|s| {
        let dir = s.path(WORKLOADS);
        s.dirs[dir].gid = 0;
    });
    assert_eq!(
        verify(&fake, &held).err(),
        Some(Refusal::Delegation),
        "workloads group"
    );
}

#[test]
fn teardown_kills_through_the_held_root_owned_pin_and_reports_populated() {
    let (fake, held) = ready();
    assert_eq!(drained(&fake, &held), Ok(true));
    fake.set_file(ACTOR, "cgroup.events", b"populated 1\nfrozen 0\n");
    assert_eq!(drained(&fake, &held), Ok(false));
    kill(&fake, &held).unwrap();
    assert_eq!(drained(&fake, &held), Ok(true));
    for bad in [
        &b"frozen 0\n"[..],
        b"populated 2\n",
        b"populated 0\npopulated 0\n",
    ] {
        fake.set_file(ACTOR, "cgroup.events", bad);
        assert_eq!(drained(&fake, &held), Err(Refusal::Populated));
    }
    // An owner-writable kill file is never used.
    let (fake, held) = ready();
    fake.chown_file(ACTOR, "cgroup.kill", OWNER.0);
    assert_eq!(kill(&fake, &held), Err(Refusal::Delegation));
}

#[test]
fn verify_refuses_a_control_file_that_is_not_regular() {
    let (fake, held) = ready();
    fake.with(|s| s.odd = Some((s.path(WORKLOADS), "cgroup.procs")));
    assert_eq!(verify(&fake, &held).err(), Some(Refusal::Delegation));
}

/// The real adapter against this host's unified hierarchy, read-only and unprivileged.
#[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
mod kernel {
    use super::super::{CgroupTree, Kind, kernel::KernelTree};

    fn own_cgroup() -> Vec<String> {
        let text = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let path = text
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .expect("unified cgroup v2 membership");
        path.split('/')
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn kernel_tree_walks_the_unified_hierarchy_one_component_at_a_time() {
        let t = KernelTree;
        let root = t.root().expect("cgroup2 mount root at /sys/fs/cgroup");
        assert!(t.is_cgroup2(&root).unwrap());
        let root_meta = t.meta(&root).unwrap();
        assert_eq!(root_meta.kind, Kind::Directory);
        let names = t.children(&root).unwrap();
        assert!(
            names
                .iter()
                .all(|n| n != "." && n != ".." && !n.contains('/'))
        );
        let mut dir = t.root().unwrap();
        for name in own_cgroup() {
            let next = t
                .open_dir(&dir, &name)
                .unwrap()
                .expect("own cgroup component");
            let m = t.meta(&next).unwrap();
            assert_eq!(
                (m.kind, m.node.mount),
                (Kind::Directory, root_meta.node.mount)
            );
            assert_ne!(m.node, root_meta.node);
            dir = next;
        }
        let procs = String::from_utf8(t.read(&dir, "cgroup.procs").unwrap()).unwrap();
        let me = std::process::id().to_string();
        assert!(procs.lines().any(|l| l == me), "own pid listed");
        assert_eq!(t.meta_at(&dir, "cgroup.procs").unwrap().kind, Kind::Regular);
        assert!(t.open_dir(&dir, "arxcovo-no-such-child").unwrap().is_none());
        // A control file is never opened as a directory; a path is never one component.
        assert!(t.open_dir(&dir, "cgroup.procs").is_err());
        for bad in ["", ".", "..", "a/b", "/sys", "cgroup.procs\0"] {
            assert!(t.open_dir(&dir, bad).is_err(), "{bad:?}");
            assert!(t.read(&dir, bad).is_err(), "{bad:?}");
            assert!(t.meta_at(&dir, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn kernel_tree_cannot_change_the_root_hierarchy_unprivileged() {
        if rustix::process::geteuid().is_root() {
            return; // Only meaningful for an unprivileged test process.
        }
        let t = KernelTree;
        let root = t.root().unwrap();
        let before = t.read(&root, "cgroup.subtree_control").unwrap();
        assert!(t.write(&root, "cgroup.subtree_control", b"+pids").is_err());
        assert!(t.make_dir(&root, "arxcovo-c1-probe").is_err());
        assert!(t.chown(&root, Some("cgroup.procs"), (1, 1)).is_err());
        assert_eq!(t.read(&root, "cgroup.subtree_control").unwrap(), before);
    }
}
