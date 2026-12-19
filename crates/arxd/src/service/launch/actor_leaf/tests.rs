//! M1 custody over an in-memory cgroup2 model with the packaged `UMask=0077` and a limited
//! supervisor (uid 0, gid 0, `CAP_CHOWN`, no DAC override or read-search):
//! controller availability and readback, the root-only first phase, the narrow handover
//! and its ordering, mount fences on control files, an empty childless domain leaf, stale
//! and drifted names, and held-pin teardown. The kernel adapter itself is **unverified on
//! real hardware**.
#![forbid(unsafe_code)]

use super::{
    ACTOR_LEAF, ACTOR_MODE, ActorLeaf, ActorTree, CgroupTree, DelegatedActorLeaf, Kind, Meta, Node,
    PRIVATE_MODE, PreparedActorLeaf, Refusal, Refused, UnitCgroup, WORKLOADS_MODE, drained, kill,
    prepare,
};
use std::{cell::RefCell, collections::BTreeMap, io};

const OWNER: (u32, u32) = (1000, 1001);
/// The limited supervisor's credentials.
const SUPER: (u32, u32) = (0, 0);
/// The packaged `UMask=0077`.
const UMASK: u32 = 0o077;
const DEV: u64 = 0x1d;
const R: u32 = 4;
const W: u32 = 2;
const X: u32 = 1;
const ORDER: [&str; 6] = ["cpuset", "cpu", "io", "memory", "hugetlb", "pids"];
const UNIT: &str = "/system.slice/arxd.service";
const ACTOR: &str = "/system.slice/arxd.service/actor";
const PROCESS: &str = "/system.slice/arxd.service/actor/process";
const WORKLOADS: &str = "/system.slice/arxd.service/actor/workloads";

/// A named change to a fresh fake.
type Mutation = (&'static str, fn(&Fake));
/// A named change and the refusal it must produce.
type Case = (&'static str, fn(&Fake), Refusal);

/// Classic owner/group/other permission without any capability override.
fn allowed(who: (u32, u32), uid: u32, gid: u32, mode: u32, want: u32) -> bool {
    let bits = if who.0 == uid {
        mode >> 6
    } else if who.1 == gid {
        mode >> 3
    } else {
        mode
    };
    bits & want == want
}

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
    mode: u32,
    cgroup2: bool,
    parent: Option<usize>,
    children: BTreeMap<String, Entry>,
    files: BTreeMap<String, File>,
    /// Stored values a parent does not supply (root controllers, cpuset overrides).
    stored: BTreeMap<String, String>,
}

/// Every directory creation and every mode or ownership change, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Op {
    Mkdir(usize, u32),
    Chmod(usize, u32),
    ChownDir(usize),
    ChownFile(usize, String),
}

/// How the fake's `fchmod` behaves.
#[derive(Clone, Copy, Default)]
enum Chmod {
    #[default]
    Apply,
    Fail,
    /// Succeeds but the mode does not change.
    Ignore,
}

#[derive(Clone, Copy)]
enum EnableFault {
    Fail,
    Drop(&'static str),
}

#[derive(Default)]
struct State {
    dirs: Vec<Dir>,
    root: usize,
    next_ino: u64,
    umask: u32,
    /// Fail or silently drop a controller from the named child's subtree-control write.
    enable_fault: Option<(&'static str, EnableFault)>,
    fail_mkdir: bool,
    fail_chown: bool,
    chmod: Chmod,
    /// A control file replaced by a non-regular object.
    odd: Option<(usize, &'static str)>,
    /// A control file that resolves to a foreign `(mount, dev)`: a bind mount over it.
    foreign: Option<(usize, &'static str, u64, u64)>,
    /// Like `foreign`, but only for the handle opened for a change (a swap after lookup).
    swap_on_open: Option<(usize, &'static str)>,
    log: Vec<Op>,
}

struct Fake(RefCell<State>);

fn err(kind: io::ErrorKind) -> io::Error {
    io::Error::from(kind)
}

fn denied() -> io::Error {
    err(io::ErrorKind::PermissionDenied)
}

impl State {
    fn add_dir(&mut self, parent: Option<usize>, mount: u64, mode: u32) -> usize {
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
            let file = File {
                bytes: bytes.to_vec(),
                uid: 0,
                gid: 0,
                mode,
            };
            files.insert(name.to_owned(), file);
        }
        self.dirs.push(Dir {
            mount,
            ino: self.next_ino,
            uid: 0,
            gid: 0,
            mode,
            cgroup2: true,
            parent,
            children: BTreeMap::new(),
            files,
            stored: BTreeMap::new(),
        });
        self.dirs.len() - 1
    }

    fn mkdir(&mut self, parent: usize, name: &str, mode: u32) -> usize {
        let mount = self.dirs[parent].mount;
        let id = self.add_dir(Some(parent), mount, mode);
        self.dirs[parent]
            .children
            .insert(name.to_owned(), Entry::Dir(id));
        id
    }

    /// The supervisor's access to a directory.
    fn may(&self, dir: usize, want: u32) -> io::Result<()> {
        let d = &self.dirs[dir];
        allowed(SUPER, d.uid, d.gid, d.mode, want)
            .then_some(())
            .ok_or_else(denied)
    }

    /// The supervisor's access to a control file, after search on its directory.
    fn may_file(&self, dir: usize, name: &str, want: u32) -> io::Result<()> {
        self.may(dir, X)?;
        let f = self.dirs[dir]
            .files
            .get(name)
            .ok_or_else(|| err(io::ErrorKind::NotFound))?;
        allowed(SUPER, f.uid, f.gid, f.mode, want)
            .then_some(())
            .ok_or_else(denied)
    }

    fn dir_meta(&self, dir: usize) -> Meta {
        let d = &self.dirs[dir];
        Meta {
            node: Node {
                mount: d.mount,
                dev: DEV,
                ino: d.ino,
            },
            kind: Kind::Directory,
            uid: d.uid,
            gid: d.gid,
            mode: d.mode,
        }
    }

    fn file_meta(&self, dir: usize, name: &str, opened: bool) -> io::Result<Meta> {
        let d = &self.dirs[dir];
        let f = d
            .files
            .get(name)
            .ok_or_else(|| err(io::ErrorKind::NotFound))?;
        let at = |slot: Option<(usize, &str)>| slot.is_some_and(|(sd, sf)| sd == dir && sf == name);
        let (mut mount, mut dev) = (d.mount, DEV);
        if let Some((sd, sf, m, v)) = self.foreign
            && at(Some((sd, sf)))
        {
            (mount, dev) = (m, v);
        }
        if opened && at(self.swap_on_open) {
            mount = 99;
        }
        let index = d.files.keys().position(|k| k == name).unwrap_or(0) as u64;
        Ok(Meta {
            node: Node {
                mount,
                dev,
                ino: (d.ino << 8) + index,
            },
            kind: if at(self.odd) {
                Kind::Other
            } else {
                Kind::Regular
            },
            uid: f.uid,
            gid: f.gid,
            mode: f.mode,
        })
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
            _ => {
                let (controller, value) = match name {
                    "cpu.max" => ("cpu", "max 100000"),
                    "cpuset.cpus.partition" => ("cpuset", "member"),
                    "memory.max" => ("memory", "max"),
                    "memory.current" => ("memory", "0"),
                    "pids.max" => ("pids", "max"),
                    "pids.current" => ("pids", "0"),
                    _ => return None,
                };
                let parent = self.dirs[dir].parent?;
                self.subtree(parent)
                    .iter()
                    .any(|name| name == controller)
                    .then(|| value.to_owned())
            }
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

    /// The directory the owner (no capabilities) reaches at `path`, searching every level.
    fn owner_reaches(&self, path: &str) -> Option<usize> {
        let mut dir = self.root;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let d = &self.dirs[dir];
            if !allowed(OWNER, d.uid, d.gid, d.mode, X) {
                return None;
            }
            let Some(Entry::Dir(next)) = d.children.get(part) else {
                return None;
            };
            dir = *next;
        }
        Some(dir)
    }

    fn ownership_ops(&self) -> Vec<Op> {
        self.log
            .iter()
            .filter(|op| matches!(op, Op::ChownDir(_) | Op::ChownFile(..)))
            .cloned()
            .collect()
    }
}

impl Fake {
    /// `/system.slice/arxd.service` with `supervisor` (holding PID 123) and `.control`, all
    /// created by the manager at 0755.
    fn new() -> Self {
        let mut s = State {
            umask: UMASK,
            ..State::default()
        };
        s.root = s.add_dir(None, 1, 0o755);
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
        let slice = s.mkdir(root, "system.slice", 0o755);
        s.dirs[slice]
            .files
            .get_mut("cgroup.subtree_control")
            .unwrap()
            .bytes = b"cpuset cpu memory pids\n".to_vec();
        let unit = s.mkdir(slice, "arxd.service", 0o755);
        let supervisor = s.mkdir(unit, "supervisor", 0o755);
        s.dirs[supervisor]
            .files
            .get_mut("cgroup.procs")
            .unwrap()
            .bytes = b"123\n".to_vec();
        s.mkdir(unit, ".control", 0o755);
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
        self.edit_file(path, name, |f| f.bytes = bytes.to_vec());
    }

    fn edit_file(&self, path: &str, name: &str, edit: impl FnOnce(&mut File)) {
        self.with(|s| {
            let dir = s.path(path);
            edit(s.dirs[dir].files.get_mut(name).unwrap());
        });
    }

    fn edit_dir(&self, path: &str, edit: impl FnOnce(&mut Dir)) {
        self.with(|s| {
            let dir = s.path(path);
            edit(&mut s.dirs[dir]);
        });
    }

    /// The owner can open `path/file` for writing.
    fn owner_can_write(&self, path: &str, file: &str) -> bool {
        self.with(|s| {
            s.owner_reaches(path).is_some_and(|dir| {
                let d = &s.dirs[dir];
                let f = &d.files[file];
                allowed(OWNER, d.uid, d.gid, d.mode, X) && allowed(OWNER, f.uid, f.gid, f.mode, W)
            })
        })
    }

    /// The owner can create a child cgroup in `path`.
    fn owner_can_mkdir(&self, path: &str) -> bool {
        self.with(|s| {
            s.owner_reaches(path).is_some_and(|dir| {
                let d = &s.dirs[dir];
                allowed(OWNER, d.uid, d.gid, d.mode, W | X)
            })
        })
    }

    fn log(&self) -> Vec<Op> {
        self.with(|s| s.log.clone())
    }

    /// No ownership change happened and no control file anywhere belongs to the owner.
    fn assert_closed(&self) {
        self.with(|s| {
            assert_eq!(s.ownership_ops(), [], "ownership changes");
            for d in &s.dirs {
                assert!(d.files.values().all(|f| (f.uid, f.gid) == (0, 0)));
            }
        });
    }
}

impl CgroupTree for Fake {
    type Dir = usize;
    type File = (usize, String);

    fn root(&self) -> io::Result<usize> {
        Ok(self.0.borrow().root)
    }

    fn open_dir(&self, parent: &usize, name: &str) -> io::Result<Option<usize>> {
        let s = self.0.borrow();
        s.may(*parent, X)?;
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
            // O_RDONLY | O_DIRECTORY needs read on the directory itself.
            Some(Entry::Dir(id)) => s.may(*id, R).map(|()| Some(*id)),
        }
    }

    fn make_dir(&self, parent: &usize, name: &str) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        if s.fail_mkdir {
            return Err(denied());
        }
        s.may(*parent, W | X)?;
        if s.dirs[*parent].children.contains_key(name) {
            return Err(err(io::ErrorKind::AlreadyExists));
        }
        let mode = 0o755 & !s.umask;
        let id = s.mkdir(*parent, name, mode);
        s.log.push(Op::Mkdir(id, mode));
        Ok(())
    }

    fn meta(&self, dir: &usize) -> io::Result<Meta> {
        Ok(self.0.borrow().dir_meta(*dir))
    }

    fn meta_at(&self, dir: &usize, name: &str) -> io::Result<Meta> {
        let s = self.0.borrow();
        s.may(*dir, X)?;
        match s.dirs[*dir].children.get(name) {
            Some(Entry::Symlink) => Err(err(io::ErrorKind::InvalidInput)),
            Some(Entry::Dir(id)) if s.dirs[*id].mount != s.dirs[*dir].mount => {
                Err(err(io::ErrorKind::CrossesDevices))
            }
            Some(Entry::Dir(id)) => Ok(s.dir_meta(*id)),
            None => s.file_meta(*dir, name, false),
        }
    }

    fn is_cgroup2(&self, dir: &usize) -> io::Result<bool> {
        Ok(self.0.borrow().dirs[*dir].cgroup2)
    }

    fn read(&self, dir: &usize, file: &str) -> io::Result<Vec<u8>> {
        let s = self.0.borrow();
        s.may(*dir, X)?;
        if let Some(v) = s.virtual_file(*dir, file) {
            return Ok(format!("{v}\n").into_bytes());
        }
        s.may_file(*dir, file, R)?;
        Ok(s.dirs[*dir].files[file].bytes.clone())
    }

    fn write(&self, dir: &usize, file: &str, bytes: &[u8]) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        s.may_file(*dir, file, W)?;
        let text = std::str::from_utf8(bytes).map_err(|_| err(io::ErrorKind::InvalidInput))?;
        match file {
            "cgroup.subtree_control" => {
                let fault = s.enable_fault.and_then(|(child, fault)| {
                    let parent = s.dirs[*dir].parent?;
                    matches!(s.dirs[parent].children.get(child), Some(Entry::Dir(id)) if id == dir)
                        .then_some(fault)
                });
                if matches!(fault, Some(EnableFault::Fail)) {
                    return Err(denied());
                }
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
                    let dropped = matches!(fault, Some(EnableFault::Drop(c)) if c == name);
                    if !dropped && !now.iter().any(|c| c == name) {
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
            _ => Err(denied()),
        }
    }

    fn open_file(&self, dir: &usize, file: &str) -> io::Result<(usize, String)> {
        let s = self.0.borrow();
        if s.dirs[*dir].children.contains_key(file) {
            return Err(err(io::ErrorKind::IsADirectory));
        }
        s.may_file(*dir, file, R)?;
        Ok((*dir, file.to_owned()))
    }

    fn file_meta(&self, (dir, file): &(usize, String)) -> io::Result<Meta> {
        self.0.borrow().file_meta(*dir, file, true)
    }

    fn chown_file(&self, (dir, file): &(usize, String), owner: (u32, u32)) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        if s.fail_chown {
            return Err(denied());
        }
        let f = s.dirs[*dir]
            .files
            .get_mut(file)
            .ok_or_else(|| err(io::ErrorKind::NotFound))?;
        (f.uid, f.gid) = owner;
        s.log.push(Op::ChownFile(*dir, file.clone()));
        Ok(())
    }

    fn chown_dir(&self, dir: &usize, owner: (u32, u32)) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        if s.fail_chown {
            return Err(denied());
        }
        let d = &mut s.dirs[*dir];
        (d.uid, d.gid) = owner;
        s.log.push(Op::ChownDir(*dir));
        Ok(())
    }

    fn chmod_dir(&self, dir: &usize, mode: u32) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        match s.chmod {
            Chmod::Fail => return Err(denied()),
            Chmod::Ignore => {}
            Chmod::Apply => s.dirs[*dir].mode = mode,
        }
        s.log.push(Op::Chmod(*dir, mode));
        Ok(())
    }

    fn children(&self, dir: &usize) -> io::Result<Vec<String>> {
        let s = self.0.borrow();
        s.may(*dir, R | X)?;
        Ok(s.dirs[*dir].children.keys().cloned().collect())
    }
}

fn unit() -> UnitCgroup {
    UnitCgroup::parse(UNIT).unwrap()
}

fn ready() -> (Fake, PreparedActorLeaf<usize>) {
    let fake = Fake::new();
    let held = prepare(&fake, &unit(), OWNER).unwrap();
    (fake, held)
}

fn delegated() -> (Fake, DelegatedActorLeaf<usize>) {
    let (fake, held) = ready();
    let Ok(held) = held.delegate_workloads(&fake) else {
        panic!("handover");
    };
    (fake, held)
}

/// The held admission path through a freshly prepared and delegated M1 tree, with an
/// optional owner-side subtree change before the new attempt leaf is created.
pub(crate) fn delegated_workload(
    subtree: Option<&[u8]>,
) -> (impl CgroupTree<Dir = usize>, [usize; 6]) {
    let (fake, held) = delegated();
    assert!(fake.owner_can_mkdir(WORKLOADS));
    if let Some(subtree) = subtree {
        fake.set_file(WORKLOADS, "cgroup.subtree_control", subtree);
    }
    let tree = held.tree();
    let path = fake.with(|s| {
        let leaf = s.mkdir(tree.workloads.0, "attempt", PRIVATE_MODE);
        [
            s.root,
            s.path("/system.slice"),
            tree.unit.0,
            tree.actor.0,
            tree.workloads.0,
            leaf,
        ]
    });
    (fake, path)
}

/// A handover refusal and the returned tree.
fn refused(fake: &Fake, held: PreparedActorLeaf<usize>) -> (Refusal, ActorTree<usize>) {
    match held.delegate_workloads(fake) {
        Ok(_) => panic!("handover succeeded"),
        Err(Refused { refusal, tree }) => (refusal, *tree),
    }
}

/// Runs `mutate` on a fresh prepared and a fresh delegated tree; returns both verdicts.
fn on_both(mutate: impl Fn(&Fake)) -> [Option<Refusal>; 2] {
    let (fake, held) = ready();
    mutate(&fake);
    let prepared = held.verify(&fake).err();
    let (fake, held) = delegated();
    mutate(&fake);
    [prepared, held.verify(&fake).err()]
}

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
fn prepare_builds_a_root_only_tree_under_the_packaged_umask() {
    let (fake, held) = ready();
    let four = "cpuset cpu memory pids\n";
    assert_eq!(fake.file(UNIT, "cgroup.subtree_control"), four);
    assert_eq!(fake.file(ACTOR, "cgroup.subtree_control"), four);
    assert_eq!(fake.file(WORKLOADS, "cgroup.subtree_control"), four);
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
        // UMask=0077 narrows every mkdirat to 0700; each mode is then set on the handle.
        assert_eq!(
            s.log,
            [
                Op::Mkdir(actor, 0o700),
                Op::Chmod(actor, ACTOR_MODE),
                Op::Mkdir(process, 0o700),
                Op::Chmod(process, PRIVATE_MODE),
                Op::Mkdir(workloads, 0o700),
                Op::Chmod(workloads, PRIVATE_MODE),
            ]
        );
        for (dir, mode) in [
            (unit, 0o755),
            (actor, 0o711),
            (process, 0o700),
            (workloads, 0o700),
        ] {
            let d = &s.dirs[dir];
            assert_eq!((d.uid, d.gid, d.mode), (0, 0, mode));
        }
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
    fake.assert_closed();
    // The owner reaches `actor` but holds nothing in it yet.
    assert!(fake.with(|s| s.owner_reaches(ACTOR)).is_some());
    for (path, file) in [
        (ACTOR, "cgroup.procs"),
        (WORKLOADS, "cgroup.procs"),
        (WORKLOADS, "cgroup.subtree_control"),
        (PROCESS, "cgroup.procs"),
    ] {
        assert!(!fake.owner_can_write(path, file), "{path}/{file}");
    }
    assert!(!fake.owner_can_mkdir(WORKLOADS));
    let nodes = held.tree().nodes();
    for (i, a) in nodes.iter().enumerate() {
        assert!(nodes[i + 1..].iter().all(|b| a.ino != b.ino));
    }
    held.verify(&fake).unwrap();
    held.verify_unborn(&fake).unwrap();
}

#[test]
fn handover_grants_exactly_the_narrow_delegation_and_the_directory_last() {
    let (fake, held) = ready();
    let prepared = fake.log().len();
    // C2 hands over only after birth and final authentication.
    fake.set_file(PROCESS, "cgroup.procs", b"4242\n");
    let Ok(held) = held.delegate_workloads(&fake) else {
        panic!("handover");
    };
    fake.with(|s| {
        let (unit, actor, process, workloads) = (
            s.path(UNIT),
            s.path(ACTOR),
            s.path(PROCESS),
            s.path(WORKLOADS),
        );
        assert_eq!(*held.process(), process);
        assert_eq!(
            s.log[prepared..],
            [
                Op::ChownFile(workloads, "cgroup.procs".into()),
                Op::ChownFile(workloads, "cgroup.threads".into()),
                Op::ChownFile(workloads, "cgroup.subtree_control".into()),
                Op::ChownFile(actor, "cgroup.procs".into()),
                Op::Chmod(workloads, WORKLOADS_MODE),
                Op::ChownDir(workloads),
            ]
        );
        let w = &s.dirs[workloads];
        assert_eq!((w.uid, w.gid, w.mode), (OWNER.0, OWNER.1, WORKLOADS_MODE));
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
                    .map(move |(n, f)| (d, n.clone(), (f.uid, f.gid)))
            })
            .collect();
        let grant = |d, n: &str| (d, n.to_owned(), OWNER);
        assert_eq!(
            owned,
            [
                grant(actor, "cgroup.procs"),
                grant(workloads, "cgroup.procs"),
                grant(workloads, "cgroup.subtree_control"),
                grant(workloads, "cgroup.threads"),
            ]
        );
    });
    // The owner can use exactly its grants, through root's searchable directories.
    for (path, file) in [
        (ACTOR, "cgroup.procs"),
        (WORKLOADS, "cgroup.procs"),
        (WORKLOADS, "cgroup.threads"),
        (WORKLOADS, "cgroup.subtree_control"),
    ] {
        assert!(fake.owner_can_write(path, file), "{path}/{file}");
    }
    for (path, file) in [
        (UNIT, "cgroup.procs"),
        (ACTOR, "cgroup.kill"),
        (ACTOR, "cgroup.subtree_control"),
        (WORKLOADS, "cgroup.kill"),
    ] {
        assert!(!fake.owner_can_write(path, file), "{path}/{file}");
    }
    assert!(fake.owner_can_mkdir(WORKLOADS));
    assert!(!fake.owner_can_mkdir(ACTOR));
    assert!(!fake.owner_can_mkdir(PROCESS));
    assert!(!fake.owner_can_write(PROCESS, "cgroup.procs"));
    let workloads = held.tree().workloads.0;
    assert!(
        fake.children(&workloads).is_err(),
        "supervisor cannot list workloads"
    );
    assert_eq!(
        fake.read(&workloads, "cgroup.subtree_control").unwrap(),
        b"cpuset cpu memory pids\n"
    );
    assert_eq!(fake.file(PROCESS, "cgroup.subtree_control"), "");
    held.verify(&fake).unwrap();
}

#[test]
fn an_owner_private_directory_hides_its_files_from_the_supervisor() {
    // Why the handover changes the workloads directory only after its files.
    let (fake, held) = ready();
    let w = fake.with(|s| s.path(WORKLOADS));
    fake.chown_dir(&w, OWNER).unwrap();
    assert!(fake.meta_at(&w, "cgroup.procs").is_err());
    assert!(fake.open_file(&w, "cgroup.procs").is_err());
    assert!(fake.read(&w, "cgroup.procs").is_err());
    // No longer root-only: the handover refuses before any grant.
    let before = fake.log();
    let (refusal, _) = refused(&fake, held);
    assert_eq!(refusal, Refusal::Delegation);
    assert_eq!(fake.log(), before);
}

#[test]
fn prepare_refuses_root_owner_and_a_non_cgroup2_or_unsearchable_root() {
    let fake = Fake::new();
    for owner in [(0, 1001), (1000, 0)] {
        assert_eq!(prepare(&fake, &unit(), owner).err(), Some(Refusal::Root));
    }
    fake.with(|s| {
        let root = s.root;
        s.dirs[root].cgroup2 = false;
    });
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Root));
    fake.assert_closed();

    for (what, edit) in [
        (
            "unsearchable",
            (|d: &mut Dir| d.mode = 0o750) as fn(&mut Dir),
        ),
        ("owner-owned", |d| d.uid = OWNER.0),
        ("group-writable", |d| d.mode = 0o775),
    ] {
        let fake = Fake::new();
        fake.edit_dir("/", edit);
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Root),
            "{what}"
        );
        assert_eq!(fake.log(), [], "{what}");
    }
}

#[test]
fn prepare_refuses_an_unresolvable_foreign_or_unsearchable_unit_path() {
    let missing = UnitCgroup::parse("/system.slice/other.slice/arxd.service").unwrap();
    assert_eq!(
        prepare(&Fake::new(), &missing, OWNER).err(),
        Some(Refusal::Unit)
    );

    let cases: [Mutation; 6] = [
        ("symlink", |f| {
            f.edit_dir("/", |d| {
                d.children.insert("system.slice".into(), Entry::Symlink);
            });
        }),
        ("other mount", |f| {
            f.edit_dir("/system.slice", |d| d.mount = 9);
        }),
        ("owner unit", |f| f.edit_dir(UNIT, |d| d.uid = OWNER.0)),
        ("unsearchable unit", |f| {
            f.edit_dir(UNIT, |d| d.mode = 0o750);
        }),
        ("unsearchable slice", |f| {
            f.edit_dir("/system.slice", |d| d.mode = 0o701);
        }),
        ("internal process", |f| {
            f.set_file(UNIT, "cgroup.procs", b"77\n");
        }),
    ];
    for (what, mutate) in cases {
        let fake = Fake::new();
        mutate(&fake);
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Unit),
            "{what}"
        );
        assert_eq!(fake.log(), [], "{what}");
    }

    let fake = Fake::new();
    fake.edit_dir(UNIT, |d| {
        d.children.remove("supervisor");
    });
    assert_eq!(
        prepare(&fake, &unit(), OWNER).err(),
        Some(Refusal::Supervisor)
    );
    assert_eq!(fake.log(), []);
}

#[test]
fn prepare_never_adopts_a_stale_actor_subtree() {
    let fake = Fake::new();
    fake.with(|s| {
        let unit = s.path(UNIT);
        s.mkdir(unit, "actor", 0o755);
    });
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Stale));
    // The unit is not changed before the refusal.
    assert_eq!(fake.file(UNIT, "cgroup.subtree_control"), "");
    assert_eq!(fake.log(), []);

    let fake = Fake::new();
    fake.edit_dir(UNIT, |d| {
        d.children.insert("actor".into(), Entry::Symlink);
    });
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Stale));

    let fake = Fake::new();
    fake.with(|s| s.fail_mkdir = true);
    assert_eq!(prepare(&fake, &unit(), OWNER).err(), Some(Refusal::Stale));
    fake.assert_closed();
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
        fake.with(|s| s.enable_fault = Some(("arxd.service", EnableFault::Drop(dropped))));
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Controllers),
            "{dropped} not read back"
        );
        fake.assert_closed();
    }
}

#[test]
fn prepare_refuses_failed_or_partial_workloads_controller_enablement() {
    for fault in [
        EnableFault::Fail,
        EnableFault::Drop("cpu"),
        EnableFault::Drop("cpuset"),
        EnableFault::Drop("memory"),
        EnableFault::Drop("pids"),
    ] {
        let fake = Fake::new();
        fake.with(|s| s.enable_fault = Some(("workloads", fault)));
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Controllers)
        );
        fake.assert_closed();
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
        fake.edit_dir(UNIT, |d| {
            d.stored.insert(file.into(), value.into());
        });
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Cpuset),
            "{file}={value:?}"
        );
        fake.assert_closed();
    }
    // An actor-level set narrower than the unit's refuses at readback.
    let narrow = |f: &Fake| {
        f.edit_dir(ACTOR, |d| {
            d.stored
                .insert("cpuset.cpus.effective".into(), "0-3".into());
        });
    };
    assert_eq!(on_both(narrow), [Some(Refusal::Cpuset); 2]);

    for file in ["cpuset.cpus.effective", "cpuset.mems.effective"] {
        let narrow_workloads = |f: &Fake| {
            f.edit_dir(WORKLOADS, |d| {
                d.stored.insert(file.into(), "1".into());
            });
        };
        assert_eq!(
            on_both(narrow_workloads),
            [Some(Refusal::Cpuset); 2],
            "{file}"
        );
    }
}

#[test]
fn prepare_sets_and_reads_back_every_directory_mode() {
    for (what, set) in [
        (
            "fchmod fails",
            (|s: &mut State| s.chmod = Chmod::Fail) as fn(&mut State),
        ),
        ("mode not applied", |s| s.chmod = Chmod::Ignore),
    ] {
        let fake = Fake::new();
        fake.with(set);
        assert_eq!(
            prepare(&fake, &unit(), OWNER).err(),
            Some(Refusal::Delegation),
            "{what}"
        );
        fake.assert_closed();
    }
    // A wider umask still ends at the exact modes.
    let fake = Fake::new();
    fake.with(|s| s.umask = 0o022);
    let held = prepare(&fake, &unit(), OWNER).unwrap();
    fake.with(|s| {
        assert_eq!(s.dirs[s.path(ACTOR)].mode, ACTOR_MODE);
        assert_eq!(s.dirs[s.path(WORKLOADS)].mode, PRIVATE_MODE);
    });
    held.verify_unborn(&fake).unwrap();
}

#[test]
fn every_failed_pre_birth_check_leaves_all_grants_closed() {
    let cases: [Case; 6] = [
        (
            "nested",
            |f| {
                f.with(|s| {
                    let p = s.path(PROCESS);
                    s.mkdir(p, "nested", 0o755);
                });
            },
            Refusal::Process,
        ),
        (
            "populated",
            |f| f.set_file(PROCESS, "cgroup.procs", b"4242\n"),
            Refusal::Process,
        ),
        (
            "actor lost search",
            |f| f.edit_dir(ACTOR, |d| d.mode = 0o700),
            Refusal::Delegation,
        ),
        (
            "replaced actor",
            |f| {
                f.with(|s| {
                    let unit = s.path(UNIT);
                    s.dirs[unit].children.remove("actor");
                    s.mkdir(unit, "actor", 0o711);
                });
            },
            Refusal::Drift,
        ),
        (
            "slice lost search",
            |f| f.edit_dir("/system.slice", |d| d.mode = 0o700),
            Refusal::Unit,
        ),
        (
            "owner supervisor",
            |f| f.edit_dir("/system.slice/arxd.service/supervisor", |d| d.uid = OWNER.0),
            Refusal::Supervisor,
        ),
    ];
    for (what, mutate, refusal) in cases {
        let (fake, held) = ready();
        mutate(&fake);
        let before = fake.log();
        assert_eq!(held.verify_unborn(&fake).err(), Some(refusal), "{what}");
        assert_eq!(fake.log(), before, "{what}: no mode or ownership change");
        fake.assert_closed();
    }
}

#[test]
fn handover_refuses_before_any_change_when_a_pre_check_fails() {
    let cases: [Case; 8] = [
        (
            "bind-mounted delegated file",
            |f| {
                f.with(|s| {
                    s.foreign = Some((s.path(WORKLOADS), "cgroup.threads", 99, DEV));
                });
            },
            Refusal::Delegation,
        ),
        (
            "foreign device ancestor file",
            |f| f.with(|s| s.foreign = Some((s.path(ACTOR), "cgroup.procs", 1, 0x2e))),
            Refusal::Delegation,
        ),
        (
            "swapped after lookup",
            |f| f.with(|s| s.swap_on_open = Some((s.path(ACTOR), "cgroup.procs"))),
            Refusal::Delegation,
        ),
        (
            "no owner write bit",
            |f| f.edit_file(WORKLOADS, "cgroup.subtree_control", |x| x.mode = 0o444),
            Refusal::Delegation,
        ),
        (
            "not regular",
            |f| f.with(|s| s.odd = Some((s.path(WORKLOADS), "cgroup.procs"))),
            Refusal::Delegation,
        ),
        (
            "actor lost search",
            |f| f.edit_dir(ACTOR, |d| d.mode = 0o700),
            Refusal::Delegation,
        ),
        (
            "already granted",
            |f| f.edit_file(ACTOR, "cgroup.procs", |x| x.uid = OWNER.0),
            Refusal::Delegation,
        ),
        (
            "replaced workloads",
            |f| {
                f.with(|s| {
                    let actor = s.path(ACTOR);
                    s.dirs[actor].children.remove("workloads");
                    s.mkdir(actor, "workloads", 0o700);
                });
            },
            Refusal::Drift,
        ),
    ];
    for (what, mutate, refusal) in cases {
        let (fake, held) = ready();
        mutate(&fake);
        let before = fake.log();
        let (got, tree) = refused(&fake, held);
        assert_eq!(got, refusal, "{what}");
        assert_eq!(fake.log(), before, "{what}: no mode or ownership change");
        fake.with(|s| {
            assert_eq!(s.dirs[s.path(WORKLOADS)].uid, 0, "{what}");
        });
        if what != "already granted" {
            fake.assert_closed();
        }
        // The returned tree still tears down.
        kill(&fake, &tree).unwrap();
    }
}

#[test]
fn a_control_file_across_a_mount_refuses_with_no_change() {
    let (fake, held) = ready();
    fake.with(|s| s.foreign = Some((s.path(WORKLOADS), "cgroup.procs", 7, DEV)));
    let before = fake.log();
    let (refusal, _) = refused(&fake, held);
    assert_eq!(refusal, Refusal::Delegation);
    assert_eq!(fake.log(), before, "no mode or ownership change");
    fake.assert_closed();
    fake.with(|s| {
        let w = &s.dirs[s.path(WORKLOADS)];
        assert_eq!((w.uid, w.gid, w.mode), (0, 0, PRIVATE_MODE));
    });
    // After handover, a remounted delegated file is outside the contract too.
    let (fake, held) = delegated();
    fake.with(|s| s.foreign = Some((s.path(ACTOR), "cgroup.procs", 7, DEV)));
    assert_eq!(held.verify(&fake).err(), Some(Refusal::Delegation));
}

#[test]
fn a_failed_handover_returns_the_tree_for_teardown() {
    for (what, set) in [
        (
            "fchown",
            (|s: &mut State| s.fail_chown = true) as fn(&mut State),
        ),
        ("fchmod", |s| s.chmod = Chmod::Fail),
    ] {
        let (fake, held) = ready();
        fake.with(set);
        let (refusal, tree) = refused(&fake, held);
        assert_eq!(refusal, Refusal::Delegation, "{what}");
        fake.with(|s| assert_eq!(s.dirs[s.path(WORKLOADS)].uid, 0, "{what}"));
        fake.set_file(ACTOR, "cgroup.events", b"populated 1\nfrozen 0\n");
        kill(&fake, &tree).unwrap();
        assert_eq!(drained(&fake, &tree), Ok(true), "{what}");
    }
}

#[test]
fn verify_refuses_a_nested_populated_or_controller_bearing_leaf() {
    let nested = |f: &Fake| {
        f.with(|s| {
            let process = s.path(PROCESS);
            s.mkdir(process, "nested", 0o755);
        });
    };
    assert_eq!(on_both(nested), [Some(Refusal::Process); 2], "nested");
    let controller = |f: &Fake| f.set_file(PROCESS, "cgroup.subtree_control", b"pids\n");
    assert_eq!(on_both(controller), [Some(Refusal::Process); 2]);
    let threaded = |f: &Fake| f.set_file(PROCESS, "cgroup.type", b"threaded\n");
    assert_eq!(on_both(threaded), [Some(Refusal::Process); 2]);

    let (fake, held) = ready();
    fake.set_file(PROCESS, "cgroup.procs", b"4242\n");
    held.verify(&fake).unwrap();
    assert_eq!(
        held.verify_unborn(&fake).err(),
        Some(Refusal::Process),
        "populated"
    );

    let dropped = |f: &Fake| f.set_file(ACTOR, "cgroup.subtree_control", b"memory pids\n");
    assert_eq!(on_both(dropped), [Some(Refusal::Controllers); 2]);
    let widened = |f: &Fake| {
        f.set_file(
            UNIT,
            "cgroup.subtree_control",
            b"cpuset cpu io memory pids\n",
        );
    };
    assert_eq!(on_both(widened), [Some(Refusal::Controllers); 2]);
}

#[test]
fn verify_refuses_partial_or_empty_workloads_subtree_controls_in_both_phases() {
    for subtree in [&b"cpuset cpu memory\n"[..], &b""[..]] {
        let drift = |f: &Fake| f.set_file(WORKLOADS, "cgroup.subtree_control", subtree);
        assert_eq!(on_both(drift), [Some(Refusal::Controllers); 2]);
    }
}

#[test]
fn verify_refuses_replaced_symlinked_or_remounted_names() {
    // A same-named replacement directory is a different object.
    let replaced_actor = |f: &Fake| {
        f.with(|s| {
            let unit = s.path(UNIT);
            s.dirs[unit].children.remove("actor");
            s.mkdir(unit, "actor", 0o711);
        });
    };
    assert_eq!(on_both(replaced_actor), [Some(Refusal::Drift); 2]);

    let symlinked = |name: &'static str| {
        move |f: &Fake| {
            f.edit_dir(ACTOR, |d| {
                d.children.insert(name.into(), Entry::Symlink);
            });
        }
    };
    for name in ["process", "workloads"] {
        assert_eq!(
            on_both(symlinked(name)),
            [Some(Refusal::Drift); 2],
            "{name}"
        );
    }

    let replaced_supervisor = |f: &Fake| {
        f.with(|s| {
            let unit = s.path(UNIT);
            s.dirs[unit].children.remove("supervisor");
            s.mkdir(unit, "supervisor", 0o755);
        });
    };
    assert_eq!(on_both(replaced_supervisor), [Some(Refusal::Drift); 2]);

    // A fresh mount at the root is not the pinned root.
    let remount = |f: &Fake| {
        f.with(|s| {
            let old = s.root;
            let children = s.dirs[old].children.clone();
            let stored = s.dirs[old].stored.clone();
            s.root = s.add_dir(None, 2, 0o755);
            let root = s.root;
            s.dirs[root].children = children;
            s.dirs[root].stored = stored;
        });
    };
    assert_eq!(on_both(remount), [Some(Refusal::Drift); 2]);

    let replaced_unit = |f: &Fake| {
        f.with(|s| {
            let slice = s.path("/system.slice");
            s.dirs[slice].children.remove("arxd.service");
            s.mkdir(slice, "arxd.service", 0o755);
        });
    };
    assert_eq!(on_both(replaced_unit), [Some(Refusal::Drift); 2]);
}

#[test]
fn verify_refuses_lost_search_or_write_access() {
    let actor_private = |f: &Fake| f.edit_dir(ACTOR, |d| d.mode = 0o700);
    assert_eq!(on_both(actor_private), [Some(Refusal::Delegation); 2]);
    let unit_private = |f: &Fake| f.edit_dir(UNIT, |d| d.mode = 0o750);
    assert_eq!(on_both(unit_private), [Some(Refusal::Unit); 2]);

    let (fake, held) = ready();
    fake.edit_dir(WORKLOADS, |d| d.mode = 0o711);
    assert_eq!(held.verify(&fake).err(), Some(Refusal::Delegation), "early");

    let cases: [Mutation; 10] = [
        ("owner-private workloads", |f| {
            f.edit_dir(WORKLOADS, |d| d.mode = 0o700);
        }),
        ("owner lost write on workloads", |f| {
            f.edit_dir(WORKLOADS, |d| d.mode = 0o511);
        }),
        ("third-party listing of workloads", |f| {
            f.edit_dir(WORKLOADS, |d| d.mode = 0o755);
        }),
        ("group-writable workloads", |f| {
            f.edit_dir(WORKLOADS, |d| d.mode = 0o731);
        }),
        ("workloads group", |f| f.edit_dir(WORKLOADS, |d| d.gid = 0)),
        ("procs without write", |f| {
            f.edit_file(WORKLOADS, "cgroup.procs", |x| x.mode = 0o444);
        }),
        ("ancestor procs without write", |f| {
            f.edit_file(ACTOR, "cgroup.procs", |x| x.mode = 0o444);
        }),
        ("world-writable threads", |f| {
            f.edit_file(WORKLOADS, "cgroup.threads", |x| x.mode = 0o646);
        }),
        ("group-writable subtree", |f| {
            f.edit_file(WORKLOADS, "cgroup.subtree_control", |x| x.mode = 0o664);
        }),
        ("delegated file group", |f| {
            f.edit_file(WORKLOADS, "cgroup.procs", |x| x.gid = 0);
        }),
    ];
    for (what, mutate) in cases {
        let (fake, held) = delegated();
        mutate(&fake);
        assert_eq!(
            held.verify(&fake).err(),
            Some(Refusal::Delegation),
            "{what}"
        );
    }
}

#[test]
fn a_changed_manager_ancestor_refuses_before_handover_and_at_use() {
    // Same objects, changed in place: only the preparation checks repeated over the whole
    // pinned walk catch them. The supervisor never repairs a manager node.
    let cases: [Case; 7] = [
        (
            "private mount root",
            |f| f.edit_dir("/", |d| d.mode = 0o700),
            Refusal::Root,
        ),
        (
            "owner mount root",
            |f| f.edit_dir("/", |d| d.uid = OWNER.0),
            Refusal::Root,
        ),
        (
            "private slice",
            |f| f.edit_dir("/system.slice", |d| d.mode = 0o700),
            Refusal::Unit,
        ),
        (
            "owner slice",
            |f| f.edit_dir("/system.slice", |d| d.uid = OWNER.0),
            Refusal::Unit,
        ),
        (
            "group-writable slice",
            |f| f.edit_dir("/system.slice", |d| d.mode = 0o775),
            Refusal::Unit,
        ),
        (
            "owner supervisor",
            |f| f.edit_dir("/system.slice/arxd.service/supervisor", |d| d.uid = OWNER.0),
            Refusal::Supervisor,
        ),
        (
            "group-writable supervisor",
            |f| f.edit_dir("/system.slice/arxd.service/supervisor", |d| d.mode = 0o775),
            Refusal::Supervisor,
        ),
    ];
    for (what, mutate, refusal) in cases {
        // Before handover: refused with no mode or ownership change at all.
        let (fake, held) = ready();
        mutate(&fake);
        let before = fake.log();
        let (got, tree) = refused(&fake, held);
        assert_eq!(got, refusal, "{what}");
        assert_eq!(fake.log(), before, "{what}: no mode or ownership change");
        fake.assert_closed();
        kill(&fake, &tree).unwrap();
        // At use, on both phases.
        assert_eq!(on_both(mutate), [Some(refusal); 2], "{what}");
    }
}

#[test]
fn verify_refuses_every_ownership_outside_the_delegation_contract() {
    // `None` changes the directory; otherwise the named file (owner uid, root gid).
    let cases: [(&str, Option<&str>, Refusal); 9] = [
        // Root reads `actor` only as its owner; as other it has search alone.
        (ACTOR, None, Refusal::Drift),
        (ACTOR, Some("cgroup.subtree_control"), Refusal::Delegation),
        (ACTOR, Some("cgroup.kill"), Refusal::Delegation),
        (ACTOR, Some("cgroup.threads"), Refusal::Delegation),
        (PROCESS, None, Refusal::Process),
        (PROCESS, Some("cgroup.procs"), Refusal::Delegation),
        (PROCESS, Some("cgroup.subtree_control"), Refusal::Delegation),
        (WORKLOADS, Some("cgroup.kill"), Refusal::Delegation),
        (UNIT, Some("cgroup.procs"), Refusal::Delegation),
    ];
    for (path, file, refusal) in cases {
        let mutate = |f: &Fake| match file {
            None => f.edit_dir(path, |d| d.uid = OWNER.0),
            Some(name) => f.edit_file(path, name, |x| x.uid = OWNER.0),
        };
        assert_eq!(on_both(mutate), [Some(refusal); 2], "{path} {file:?}");
    }
    // Before handover, any single grant breaks the root-only contract.
    for (path, file) in [
        (ACTOR, Some("cgroup.procs")),
        (WORKLOADS, Some("cgroup.procs")),
        (WORKLOADS, Some("cgroup.threads")),
        (WORKLOADS, Some("cgroup.subtree_control")),
        (WORKLOADS, None),
    ] {
        let (fake, held) = ready();
        match file {
            None => fake.edit_dir(path, |d| (d.uid, d.gid) = OWNER),
            Some(name) => fake.edit_file(path, name, |x| (x.uid, x.gid) = OWNER),
        }
        assert_eq!(
            held.verify(&fake).err(),
            Some(Refusal::Delegation),
            "{path} {file:?}"
        );
    }
    // After handover, losing a grant also breaks the contract.
    for (path, file) in [(ACTOR, "cgroup.procs"), (WORKLOADS, "cgroup.procs")] {
        let (fake, held) = delegated();
        fake.edit_file(path, file, |x| (x.uid, x.gid) = (0, 0));
        assert_eq!(
            held.verify(&fake).err(),
            Some(Refusal::Delegation),
            "{path}/{file}"
        );
    }
}

#[test]
fn a_copied_tree_kills_and_observes_the_same_held_subtree() {
    let (fake, held) = delegated();
    let copy = held.tree().try_clone_with(|d| Ok::<_, ()>(*d)).unwrap();
    assert_eq!(copy.nodes(), held.tree().nodes());
    fake.set_file(ACTOR, "cgroup.events", b"populated 1\nfrozen 0\n");
    assert_eq!(drained(&fake, &copy), Ok(false));
    kill(&fake, &copy).unwrap();
    assert_eq!(drained(&fake, &copy), Ok(true));
    assert_eq!(drained(&fake, held.tree()), Ok(true));
    // A failed duplicate yields no copy.
    let mut left = 2;
    let partial = held.tree().try_clone_with(|d| {
        left -= 1;
        if left < 0 { Err("dup") } else { Ok(*d) }
    });
    assert_eq!(partial.err(), Some("dup"));
}

#[test]
fn teardown_kills_through_the_held_root_owned_pin_and_reports_populated() {
    let (fake, held) = delegated();
    let tree = held.tree();
    assert_eq!(drained(&fake, tree), Ok(true));
    fake.set_file(ACTOR, "cgroup.events", b"populated 1\nfrozen 0\n");
    assert_eq!(drained(&fake, tree), Ok(false));
    kill(&fake, tree).unwrap();
    assert_eq!(drained(&fake, tree), Ok(true));
    for bad in [
        &b"frozen 0\n"[..],
        b"populated 2\n",
        b"populated 0\npopulated 0\n",
    ] {
        fake.set_file(ACTOR, "cgroup.events", bad);
        assert_eq!(drained(&fake, tree), Err(Refusal::Populated));
    }
    // An owner-writable or remounted kill file is never used.
    let (fake, held) = ready();
    fake.edit_file(ACTOR, "cgroup.kill", |x| x.uid = OWNER.0);
    assert_eq!(kill(&fake, held.tree()), Err(Refusal::Delegation));
    let (fake, held) = ready();
    fake.with(|s| s.foreign = Some((s.path(ACTOR), "cgroup.kill", 5, DEV)));
    assert_eq!(kill(&fake, held.tree()), Err(Refusal::Delegation));
}

#[test]
fn verify_refuses_a_control_file_that_is_not_regular() {
    let odd = |f: &Fake| f.with(|s| s.odd = Some((s.path(WORKLOADS), "cgroup.procs")));
    assert_eq!(on_both(odd), [Some(Refusal::Delegation); 2]);
}

/// The real adapter against this host's unified hierarchy, strictly read-only: it never
/// attempts a write, `mkdir`, ownership or mode change on the host's visible hierarchy,
/// since an unprivileged EUID does not prove refusal inside a delegated hierarchy or a
/// cgroup namespace. Mutation refusals are covered by the in-memory model above.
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
            let named = t.meta_at(&dir, &name).unwrap();
            let next = t
                .open_dir(&dir, &name)
                .unwrap()
                .expect("own cgroup component");
            let m = t.meta(&next).unwrap();
            assert_eq!(
                (m.kind, m.node.mount),
                (Kind::Directory, root_meta.node.mount)
            );
            assert_eq!(named, m, "path-only handle names the same object");
            assert_ne!(m.node, root_meta.node);
            dir = next;
        }
        let procs = String::from_utf8(t.read(&dir, "cgroup.procs").unwrap()).unwrap();
        let me = std::process::id().to_string();
        assert!(procs.lines().any(|l| l == me), "own pid listed");
        let named = t.meta_at(&dir, "cgroup.procs").unwrap();
        assert_eq!(named.kind, Kind::Regular);
        assert_eq!(
            (named.node.mount, named.node.dev),
            (root_meta.node.mount, root_meta.node.dev)
        );
        let opened = t.open_file(&dir, "cgroup.procs").unwrap();
        assert_eq!(t.file_meta(&opened).unwrap(), named);
        assert!(t.open_dir(&dir, "arxcovo-no-such-child").unwrap().is_none());
        // A control file is never opened as a directory; a path is never one component.
        assert!(t.open_dir(&dir, "cgroup.procs").is_err());
        for bad in ["", ".", "..", "a/b", "/sys", "cgroup.procs\0"] {
            assert!(t.open_dir(&dir, bad).is_err(), "{bad:?}");
            assert!(t.read(&dir, bad).is_err(), "{bad:?}");
            assert!(t.meta_at(&dir, bad).is_err(), "{bad:?}");
            assert!(t.open_file(&dir, bad).is_err(), "{bad:?}");
        }
    }
}
