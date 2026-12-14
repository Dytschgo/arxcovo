//! M1 actor cgroup custody (ADR 0101 "M1. Placement and role identities"; D2-2 PR C1).
//!
//! Beneath the manager's `ControlGroup` for `arxd.service`, resolved against a verified
//! cgroup2 mount root without following links or crossing mounts, the launch owns this tree:
//!
//! ```text
//! <unit>/                 root; +cpu +cpuset +memory +pids; no processes
//! <unit>/supervisor/      root; DelegateSubgroup, the main PID (never touched here)
//! <unit>/.control/        root; PID 1's post-stop (never touched here)
//! <unit>/actor/           root internal node; the same four controllers
//! <unit>/actor/process/   root domain leaf: empty before birth, childless, no controllers
//! <unit>/actor/workloads/ the owner's delegated workload branch
//! ```
//!
//! The unit root, `actor`, `actor/process` and every control file of theirs stay
//! root-controlled, so the owner never holds a mutable parent of the actor's leaf. The owner
//! receives exactly the directory and `cgroup.procs`, `cgroup.threads` and
//! `cgroup.subtree_control` of `actor/workloads`, plus `actor/cgroup.procs`: the common
//! ancestor file the kernel requires for an actor → workload move. That file also lets the
//! owner move the actor into a workload leaf, so live membership and exclusivity are a
//! registration and per-use check (C2/C3), never assumed from these pins. Teardown is the
//! root-owned `actor/cgroup.kill` through the held pin, then recursive `populated 0`; the
//! supervisor never removes a directory in the delegated space and never adopts a stale
//! subtree. The relative leaf from the stage is a fixed typed value, never a path prefix
//! or a peer credential.
//!
//! Shared R4/M3 hierarchy setup keeps `+memory +pids`; only this module enables the four.
//! Dormant: no caller creates the tree until the C2 launch controller. Linux behaviour is
//! **unverified on real hardware**.
#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
#[path = "actor_leaf/kernel.rs"]
pub(crate) mod kernel;
#[cfg(test)]
#[path = "actor_leaf/tests.rs"]
mod tests;

use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;

/// The only valid stage `actor_leaf`: two fixed components beneath the unit cgroup.
pub(crate) const ACTOR_LEAF: &str = "actor/process";
const ACTOR: &str = "actor";
const PROCESS: &str = "process";
const WORKLOADS: &str = "workloads";
const SUPERVISOR: &str = "supervisor";
const SERVICE_UNIT: &str = "arxd.service";
/// The M1 controllers, in the kernel's `cgroup.controllers` order.
pub(crate) const CONTROLLERS: [&str; 4] = ["cpu", "cpuset", "memory", "pids"];
const ENABLE: &[u8] = b"+cpu +cpuset +memory +pids";
/// Bounds on the manager's `ControlGroup` value.
const UNIT_PATH_MAX: usize = 4096;
const UNIT_DEPTH_MAX: usize = 32;
const NAME_MAX: usize = 255;
/// Files the owner receives in `actor/workloads` (kernel cgroup v2 delegation).
const DELEGATED: [&str; 3] = ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"];
/// Root-controlled files checked on every root-held node.
const ROOT_FILES: [&str; 4] = [
    "cgroup.procs",
    "cgroup.threads",
    "cgroup.subtree_control",
    "cgroup.kill",
];

/// One cgroup name: nonempty, at most 255 bytes, not `.`/`..`, no `/` or NUL, not a
/// `cgroup.` control-file name, printable ASCII.
fn component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name != "."
        && name != ".."
        && !name.starts_with("cgroup.")
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

/// The typed stage `actor_leaf`. Its only value is [`ACTOR_LEAF`]; it has no absolute form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ActorLeaf(());

impl ActorLeaf {
    pub(crate) const FIXED: Self = Self(());

    /// Strict relative leaf: refuses absolute paths, empty, `.` or `..` components, a
    /// trailing or doubled `/`, control-file names and every leaf except `actor/process`.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split('/').collect();
        (parts.iter().all(|p| component(p)) && parts == [ACTOR, PROCESS]).then_some(Self::FIXED)
    }

    pub(crate) const fn as_str(self) -> &'static str {
        let Self(()) = self;
        ACTOR_LEAF
    }
}

impl<'de> Deserialize<'de> for ActorLeaf {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).ok_or_else(|| serde::de::Error::custom("actor leaf"))
    }
}

/// The protected manager's `ControlGroup` of `arxd.service`, as components beneath the
/// cgroup2 root. It names only where to walk; held identities, not this text, are evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UnitCgroup(Vec<String>);

impl UnitCgroup {
    pub(crate) fn parse(control_group: &str) -> Option<Self> {
        let rest = control_group.strip_prefix('/')?;
        let parts: Vec<&str> = rest.split('/').collect();
        (control_group.len() <= UNIT_PATH_MAX
            && parts.len() <= UNIT_DEPTH_MAX
            && parts.iter().all(|p| component(p))
            && parts.last() == Some(&SERVICE_UNIT))
        .then(|| Self(parts.into_iter().map(str::to_owned).collect()))
    }
}

/// Identity of one cgroup2 object: mount id, device and inode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Node {
    pub(crate) mount: u64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    Directory,
    Regular,
    Other,
}

/// What a no-follow `statx` reports for one object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Meta {
    pub(crate) node: Node,
    pub(crate) kind: Kind,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

/// The kernel operations the custody needs. Implementations must open one component at a
/// time relative to a held directory, never follow links or cross mounts, bound every read,
/// and report `Ok(None)` only for a proven-absent child.
pub(crate) trait CgroupTree {
    type Dir;
    /// The cgroup2 mount root, checked as a cgroup2 filesystem and a mount root.
    fn root(&self) -> std::io::Result<Self::Dir>;
    fn open_dir(&self, parent: &Self::Dir, name: &str) -> std::io::Result<Option<Self::Dir>>;
    /// `mkdirat` mode 0755; an existing name is an error.
    fn make_dir(&self, parent: &Self::Dir, name: &str) -> std::io::Result<()>;
    fn meta(&self, dir: &Self::Dir) -> std::io::Result<Meta>;
    fn meta_at(&self, dir: &Self::Dir, file: &str) -> std::io::Result<Meta>;
    fn is_cgroup2(&self, dir: &Self::Dir) -> std::io::Result<bool>;
    fn read(&self, dir: &Self::Dir, file: &str) -> std::io::Result<Vec<u8>>;
    fn write(&self, dir: &Self::Dir, file: &str, bytes: &[u8]) -> std::io::Result<()>;
    /// `fchown` of the directory itself (`None`) or a no-follow `chownat` of one file.
    fn chown(&self, dir: &Self::Dir, file: Option<&str>, owner: (u32, u32)) -> std::io::Result<()>;
    /// Names of the child directories (bounded).
    fn children(&self, dir: &Self::Dir) -> std::io::Result<Vec<String>>;
}

/// Which custody step refused. Every refusal leaves launch unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    /// Not a cgroup2 mount root, or a root owner.
    Root,
    /// The unit path does not resolve as root-owned directories on the root's mount.
    Unit,
    /// The supervisor subgroup is missing or not root-owned.
    Supervisor,
    /// An `actor` subtree already exists; it is never adopted.
    Stale,
    /// A controller is unavailable, or enabling or reading it back failed.
    Controllers,
    /// Effective CPU or memory-node sets are empty, malformed or differ.
    Cpuset,
    /// The process leaf is not an empty, childless domain without subtree controllers.
    Process,
    /// Ownership differs from the exact delegation contract.
    Delegation,
    /// A walked name no longer resolves to its held object.
    Drift,
    /// `cgroup.kill` failed or the subtree is still populated.
    Populated,
}

/// The held M1 tree and the identities pinned at creation.
pub(crate) struct HeldActorTree<D> {
    unit_path: UnitCgroup,
    owner: (u32, u32),
    root: Node,
    walk: Vec<Node>,
    unit: (D, Node),
    supervisor: Node,
    actor: (D, Node),
    process: (D, Node),
    workloads: (D, Node),
}

impl<D> HeldActorTree<D> {
    /// The held process leaf directory: the only `CLONE_INTO_CGROUP` target (C2).
    pub(crate) fn process(&self) -> &D {
        &self.process.0
    }
    /// `(unit, supervisor, actor, process, workloads)` identities.
    pub(crate) fn nodes(&self) -> [Node; 5] {
        [
            self.unit.1,
            self.supervisor,
            self.actor.1,
            self.process.1,
            self.workloads.1,
        ]
    }
}

fn check(ok: bool, refusal: Refusal) -> Result<(), Refusal> {
    ok.then_some(()).ok_or(refusal)
}

/// Trimmed text of one control file; any I/O or non-UTF-8 is `refusal`.
fn text<T: CgroupTree>(
    t: &T,
    dir: &T::Dir,
    file: &str,
    refusal: Refusal,
) -> Result<String, Refusal> {
    let bytes = t.read(dir, file).map_err(|_| refusal)?;
    let s = String::from_utf8(bytes).map_err(|_| refusal)?;
    Ok(s.trim_end_matches('\n').to_owned())
}

fn words<T: CgroupTree>(
    t: &T,
    dir: &T::Dir,
    file: &str,
    refusal: Refusal,
) -> Result<BTreeSet<String>, Refusal> {
    let all = text(t, dir, file, refusal)?;
    let mut set = BTreeSet::new();
    for w in all.split_ascii_whitespace() {
        check(set.insert(w.to_owned()), refusal)?;
    }
    Ok(set)
}

fn four() -> BTreeSet<String> {
    CONTROLLERS.iter().map(|&c| c.to_owned()).collect()
}

/// A root-owned directory on `mount`, not writable by group or other.
fn root_dir<T: CgroupTree>(
    t: &T,
    dir: &T::Dir,
    mount: u64,
    refusal: Refusal,
) -> Result<Node, Refusal> {
    let m = t.meta(dir).map_err(|_| refusal)?;
    check(
        m.kind == Kind::Directory && m.node.mount == mount && m.uid == 0 && m.mode & 0o022 == 0,
        refusal,
    )?;
    Ok(m.node)
}

fn child<T: CgroupTree>(
    t: &T,
    parent: &T::Dir,
    name: &str,
    refusal: Refusal,
) -> Result<T::Dir, Refusal> {
    t.open_dir(parent, name)
        .map_err(|_| refusal)?
        .ok_or(refusal)
}

/// Creates a fresh child; an existing one refuses as stale and is never adopted.
fn create<T: CgroupTree>(t: &T, parent: &T::Dir, name: &str) -> Result<T::Dir, Refusal> {
    match t.open_dir(parent, name) {
        Ok(None) => {}
        Ok(Some(_)) => return Err(Refusal::Stale),
        Err(_) => return Err(Refusal::Drift),
    }
    t.make_dir(parent, name).map_err(|_| Refusal::Stale)?;
    child(t, parent, name, Refusal::Drift)
}

/// Enables exactly the four controllers below `dir` and reads them back.
fn enable<T: CgroupTree>(t: &T, dir: &T::Dir) -> Result<(), Refusal> {
    let have = words(t, dir, "cgroup.controllers", Refusal::Controllers)?;
    check(have.is_superset(&four()), Refusal::Controllers)?;
    t.write(dir, "cgroup.subtree_control", ENABLE)
        .map_err(|_| Refusal::Controllers)?;
    check(
        words(t, dir, "cgroup.subtree_control", Refusal::Controllers)? == four(),
        Refusal::Controllers,
    )
}

/// A kernel CPU or memory-node list: `N` or `N-M` ranges separated by commas, nonempty.
fn id_list(s: &str) -> bool {
    let num = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    !s.is_empty()
        && s.split(',').all(|range| match range.split_once('-') {
            Some((first, last)) => num(first) && num(last),
            None => num(range),
        })
}

fn effective<T: CgroupTree>(t: &T, upper: &T::Dir, lower: &T::Dir) -> Result<(), Refusal> {
    for file in ["cpuset.cpus.effective", "cpuset.mems.effective"] {
        let above = text(t, upper, file, Refusal::Cpuset)?;
        let below = text(t, lower, file, Refusal::Cpuset)?;
        check(id_list(&above) && above == below, Refusal::Cpuset)?;
    }
    Ok(())
}

/// Ownership of one control file.
fn owned<T: CgroupTree>(t: &T, dir: &T::Dir, file: &str, uid: u32) -> Result<(), Refusal> {
    let m = t.meta_at(dir, file).map_err(|_| Refusal::Delegation)?;
    check(
        m.kind == Kind::Regular && m.uid == uid && m.mode & 0o022 == 0,
        Refusal::Delegation,
    )
}

/// The exact delegation contract: only `actor/workloads` (directory and its three files)
/// and `actor/cgroup.procs` belong to the owner; every other checked object is root's.
fn delegation<T: CgroupTree>(t: &T, h: &HeldActorTree<T::Dir>) -> Result<(), Refusal> {
    let uid = h.owner.0;
    for (dir, node) in [&h.unit, &h.actor, &h.process] {
        check(
            root_dir(t, dir, h.root.mount, Refusal::Delegation)? == *node,
            Refusal::Delegation,
        )?;
    }
    for file in ROOT_FILES {
        owned(t, &h.unit.0, file, 0)?;
        owned(t, &h.process.0, file, 0)?;
        let actor_owner = if file == "cgroup.procs" { uid } else { 0 };
        owned(t, &h.actor.0, file, actor_owner)?;
    }
    let w = t.meta(&h.workloads.0).map_err(|_| Refusal::Delegation)?;
    check(
        w.kind == Kind::Directory && w.node == h.workloads.1 && (w.uid, w.gid) == h.owner,
        Refusal::Delegation,
    )?;
    for file in DELEGATED {
        owned(t, &h.workloads.0, file, uid)?;
    }
    owned(t, &h.workloads.0, "cgroup.kill", 0)
}

/// Creates the M1 tree beneath the manager's unit cgroup and pins every level.
///
/// # Errors
///
/// The first [`Refusal`]; partial directories stay for the manager's teardown, since the
/// supervisor never removes a directory it may have delegated.
pub(crate) fn prepare<T: CgroupTree>(
    t: &T,
    unit_path: &UnitCgroup,
    owner: (u32, u32),
) -> Result<HeldActorTree<T::Dir>, Refusal> {
    check(owner.0 != 0 && owner.1 != 0, Refusal::Root)?;
    let root = t.root().map_err(|_| Refusal::Root)?;
    check(t.is_cgroup2(&root).unwrap_or(false), Refusal::Root)?;
    let root_meta = t.meta(&root).map_err(|_| Refusal::Root)?;
    check(root_meta.kind == Kind::Directory, Refusal::Root)?;
    let mount = root_meta.node.mount;
    let mut walk = Vec::with_capacity(unit_path.0.len());
    let mut dir = root;
    for name in &unit_path.0 {
        dir = child(t, &dir, name, Refusal::Unit)?;
        walk.push(root_dir(t, &dir, mount, Refusal::Unit)?);
    }
    let unit_node = *walk.last().ok_or(Refusal::Unit)?;
    check(
        text(t, &dir, "cgroup.procs", Refusal::Unit)?.is_empty(),
        Refusal::Unit,
    )?;
    let supervisor = child(t, &dir, SUPERVISOR, Refusal::Supervisor)?;
    let supervisor = root_dir(t, &supervisor, mount, Refusal::Supervisor)?;
    let unit = dir;
    // A surviving subtree refuses before the unit is changed at all.
    check(matches!(t.open_dir(&unit, ACTOR), Ok(None)), Refusal::Stale)?;
    enable(t, &unit)?;
    let actor = create(t, &unit, ACTOR)?;
    let actor_node = root_dir(t, &actor, mount, Refusal::Drift)?;
    enable(t, &actor)?;
    effective(t, &unit, &actor)?;
    let process = create(t, &actor, PROCESS)?;
    let process_node = root_dir(t, &process, mount, Refusal::Drift)?;
    let workloads = create(t, &actor, WORKLOADS)?;
    let workloads_node = root_dir(t, &workloads, mount, Refusal::Drift)?;
    effective(t, &actor, &process)?;
    t.chown(&workloads, None, owner)
        .map_err(|_| Refusal::Delegation)?;
    for file in DELEGATED {
        t.chown(&workloads, Some(file), owner)
            .map_err(|_| Refusal::Delegation)?;
    }
    t.chown(&actor, Some("cgroup.procs"), owner)
        .map_err(|_| Refusal::Delegation)?;
    let held = HeldActorTree {
        unit_path: unit_path.clone(),
        owner,
        root: root_meta.node,
        walk,
        unit: (unit, unit_node),
        supervisor,
        actor: (actor, actor_node),
        process: (process, process_node),
        workloads: (workloads, workloads_node),
    };
    verify_unborn(t, &held)?;
    Ok(held)
}

/// Every name from a fresh root still resolves to its held object.
fn rewalk<T: CgroupTree>(t: &T, h: &HeldActorTree<T::Dir>) -> Result<(), Refusal> {
    let root = t.root().map_err(|_| Refusal::Drift)?;
    check(t.is_cgroup2(&root).unwrap_or(false), Refusal::Drift)?;
    check(
        t.meta(&root).map_err(|_| Refusal::Drift)?.node == h.root,
        Refusal::Drift,
    )?;
    let mut dir = root;
    for (name, node) in h.unit_path.0.iter().zip(&h.walk) {
        dir = child(t, &dir, name, Refusal::Drift)?;
        check(
            t.meta(&dir).map_err(|_| Refusal::Drift)?.node == *node,
            Refusal::Drift,
        )?;
    }
    let named = |parent: &T::Dir, name: &str| -> Result<(T::Dir, Node), Refusal> {
        let d = child(t, parent, name, Refusal::Drift)?;
        let n = t.meta(&d).map_err(|_| Refusal::Drift)?.node;
        Ok((d, n))
    };
    check(named(&dir, SUPERVISOR)?.1 == h.supervisor, Refusal::Drift)?;
    let (actor, actor_node) = named(&dir, ACTOR)?;
    check(actor_node == h.actor.1, Refusal::Drift)?;
    check(named(&actor, PROCESS)?.1 == h.process.1, Refusal::Drift)?;
    check(named(&actor, WORKLOADS)?.1 == h.workloads.1, Refusal::Drift)?;
    // The held handles themselves still name the pinned objects.
    for (d, n) in [&h.unit, &h.actor, &h.process, &h.workloads] {
        check(
            t.meta(d).map_err(|_| Refusal::Drift)?.node == *n,
            Refusal::Drift,
        )?;
    }
    let distinct: BTreeSet<_> = h.nodes().iter().map(|n| (n.dev, n.ino)).collect();
    check(distinct.len() == 5, Refusal::Drift)
}

/// Per-use custody check: identities, controllers, a childless controller-free domain
/// leaf and the exact delegation. It does not establish membership (C2/C3 do, from the
/// spawn pidfd and registration).
///
/// # Errors
///
/// The first [`Refusal`].
pub(crate) fn verify<T: CgroupTree>(t: &T, h: &HeldActorTree<T::Dir>) -> Result<(), Refusal> {
    rewalk(t, h)?;
    for dir in [&h.unit.0, &h.actor.0] {
        check(
            words(t, dir, "cgroup.subtree_control", Refusal::Controllers)? == four(),
            Refusal::Controllers,
        )?;
    }
    let p = &h.process.0;
    check(
        text(t, p, "cgroup.type", Refusal::Process)? == "domain"
            && text(t, p, "cgroup.subtree_control", Refusal::Process)?.is_empty()
            && t.children(p).map_err(|_| Refusal::Process)?.is_empty()
            && words(t, p, "cgroup.controllers", Refusal::Process)?.is_superset(&four()),
        Refusal::Process,
    )?;
    effective(t, &h.unit.0, &h.actor.0)?;
    effective(t, &h.actor.0, p)?;
    delegation(t, h)
}

/// [`verify`], and the leaf has no process yet: the state required before birth.
///
/// # Errors
///
/// The first [`Refusal`].
pub(crate) fn verify_unborn<T: CgroupTree>(
    t: &T,
    h: &HeldActorTree<T::Dir>,
) -> Result<(), Refusal> {
    verify(t, h)?;
    check(
        text(t, &h.process.0, "cgroup.procs", Refusal::Process)?.is_empty()
            && text(t, &h.process.0, "cgroup.threads", Refusal::Process)?.is_empty(),
        Refusal::Process,
    )
}

/// Kills every task in the actor subtree through the held, root-owned `actor/cgroup.kill`.
/// The caller then drains its pidfds and requires [`drained`].
///
/// # Errors
///
/// [`Refusal::Delegation`] when the kill file is not root's; [`Refusal::Populated`] when
/// the kernel refuses the write.
pub(crate) fn kill<T: CgroupTree>(t: &T, h: &HeldActorTree<T::Dir>) -> Result<(), Refusal> {
    owned(t, &h.actor.0, "cgroup.kill", 0)?;
    t.write(&h.actor.0, "cgroup.kill", b"1")
        .map_err(|_| Refusal::Populated)
}

/// The recursive `populated` flag of the held actor node is `0`. A directory alone proves
/// neither removal nor drainage; this only reports the kernel's subtree count.
///
/// # Errors
///
/// [`Refusal::Populated`] for an unreadable or malformed `cgroup.events`.
pub(crate) fn drained<T: CgroupTree>(t: &T, h: &HeldActorTree<T::Dir>) -> Result<bool, Refusal> {
    let events = text(t, &h.actor.0, "cgroup.events", Refusal::Populated)?;
    let mut populated = None;
    for line in events.lines() {
        if let Some(v) = line.strip_prefix("populated ") {
            check(populated.is_none(), Refusal::Populated)?;
            populated = Some(match v {
                "0" => false,
                "1" => true,
                _ => return Err(Refusal::Populated),
            });
        }
    }
    populated.map(|p| !p).ok_or(Refusal::Populated)
}
