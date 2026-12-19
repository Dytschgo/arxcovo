//! M1 actor cgroup custody (ADR 0101 "M1. Placement and role identities"; D2-2 PR C1).
//!
//! Beneath the manager's `ControlGroup` for `arxd.service`, resolved against a verified
//! cgroup2 mount root without following links or crossing mounts, the launch owns this tree:
//!
//! ```text
//! <unit>/                 root; +cpu +cpuset +memory +pids; no processes
//! <unit>/supervisor/      root; DelegateSubgroup, the main PID (never touched here)
//! <unit>/.control/        root; PID 1's post-stop (never touched here)
//! <unit>/actor/           root internal node 0711; the same four controllers
//! <unit>/actor/process/   root domain leaf 0700; childless; empty before birth and empty subtree control
//! <unit>/actor/workloads/ the same four subtree controllers; root 0700, then owner 0711
//! ```
//!
//! Custody has two phases. [`prepare`] builds, pins and verifies the tree with every
//! directory and control file root's and no owner grant: root control holds through B1
//! birth and final Role 4 authentication (Astra D2-2 PR C review §3). Only then does C2
//! call [`PreparedActorLeaf::delegate_workloads`], which grants the owner exactly the
//! `cgroup.procs`, `cgroup.threads` and `cgroup.subtree_control` of `actor/workloads`,
//! `actor/cgroup.procs` (the common ancestor file the kernel requires for an actor →
//! workload move) and, last, the `actor/workloads` directory itself. The unit root, `actor`,
//! `actor/process` and their other control files stay root-controlled, so the owner never
//! holds a mutable parent of the actor's leaf. `actor/cgroup.procs` also lets the owner move
//! the actor into a workload leaf, so live membership and exclusivity are a registration
//! and per-use check (C2/C3), never assumed from these pins.
//!
//! The packaged `UMask=0077` narrows every `mkdirat` to 0700, and the supervisor holds no
//! `CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH`. Every created directory therefore has its
//! mode set on the held handle and read back: `actor` gives group and other search only,
//! so the owner reaches its delegated files; `workloads` stays root's while the supervisor
//! still looks up its files by name, and after handover keeps other search so the
//! supervisor can re-verify the delegation without directory read or write access. The
//! held directory still permits opening readable controls such as `cgroup.subtree_control`.
//! Ownership changes use a handle from the same constrained resolution as every other
//! operation, checked for the pinned mount and device before the change and named again
//! after it.
//!
//! Teardown is the root-owned `actor/cgroup.kill` through the held pin, then recursive
//! `populated 0`; the supervisor never removes a directory in the delegated space and never
//! adopts a stale subtree. The relative leaf from the stage is a fixed typed value, never a
//! path prefix or a peer credential.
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
#[cfg(test)]
pub(crate) use tests::delegated_workload;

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
/// `actor`: root `rwx`, group and other search only (the owner's route to its grants).
pub(crate) const ACTOR_MODE: u32 = 0o711;
/// `actor/process` always, and `actor/workloads` until handover: root only.
pub(crate) const PRIVATE_MODE: u32 = 0o700;
/// `actor/workloads` after handover: owner `rwx`; other search keeps the supervisor's
/// name lookups for re-verification without read or write.
pub(crate) const WORKLOADS_MODE: u32 = 0o711;
/// Group and other search: the owner may reach a root directory as either.
const SEARCH: u32 = 0o011;
const GROUP_OTHER_WRITE: u32 = 0o022;
const OWNER_WRITE: u32 = 0o200;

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

/// What `statx` reports for one object resolved without links or mount crossings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Meta {
    pub(crate) node: Node,
    pub(crate) kind: Kind,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

/// The kernel operations the custody needs. Implementations resolve one component at a
/// time relative to a held directory (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`), never use a path-based stat or ownership
/// call, require a cgroup2 object, bound every read, and report `Ok(None)` only for a
/// proven-absent child. The caller has no DAC override: lookups need search permission.
pub(crate) trait CgroupTree {
    type Dir;
    /// One control file opened through the constrained resolution, for a change on it.
    type File;
    /// The cgroup2 mount root, checked as a cgroup2 filesystem and a mount root.
    fn root(&self) -> std::io::Result<Self::Dir>;
    fn open_dir(&self, parent: &Self::Dir, name: &str) -> std::io::Result<Option<Self::Dir>>;
    /// `mkdirat` mode 0755, narrowed by the process umask (packaged `UMask=0077`: 0700);
    /// the caller sets and reads back the required mode. An existing name is an error.
    fn make_dir(&self, parent: &Self::Dir, name: &str) -> std::io::Result<()>;
    /// `statx` of the held directory itself.
    fn meta(&self, dir: &Self::Dir) -> std::io::Result<Meta>;
    /// `statx` of one named child or control file through a constrained path-only handle.
    fn meta_at(&self, dir: &Self::Dir, name: &str) -> std::io::Result<Meta>;
    fn is_cgroup2(&self, dir: &Self::Dir) -> std::io::Result<bool>;
    fn read(&self, dir: &Self::Dir, file: &str) -> std::io::Result<Vec<u8>>;
    fn write(&self, dir: &Self::Dir, file: &str, bytes: &[u8]) -> std::io::Result<()>;
    /// Opens one control file read-only through the constrained resolution.
    fn open_file(&self, dir: &Self::Dir, file: &str) -> std::io::Result<Self::File>;
    /// `statx` of an opened control file.
    fn file_meta(&self, file: &Self::File) -> std::io::Result<Meta>;
    /// `fchown` of an opened control file.
    fn chown_file(&self, file: &Self::File, owner: (u32, u32)) -> std::io::Result<()>;
    /// `fchown` of the held directory itself.
    fn chown_dir(&self, dir: &Self::Dir, owner: (u32, u32)) -> std::io::Result<()>;
    /// `fchmod` of the held directory itself.
    fn chmod_dir(&self, dir: &Self::Dir, mode: u32) -> std::io::Result<()>;
    /// Names of the child directories (bounded).
    fn children(&self, dir: &Self::Dir) -> std::io::Result<Vec<String>>;
}

/// Which custody step refused. Every refusal leaves launch unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    /// Not a searchable root-owned cgroup2 mount root, or a root owner.
    Root,
    /// The unit path does not resolve as searchable root-owned directories on the root's
    /// mount and device, at preparation or at any later verification.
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
    /// Ownership, identity or access mode differs from the exact contract of this phase,
    /// or setting it failed.
    Delegation,
    /// A walked name no longer resolves to its held object.
    Drift,
    /// `cgroup.kill` failed or the subtree is still populated.
    Populated,
}

/// The held M1 directories and the identities pinned at creation. On its own it supports
/// only teardown ([`kill`], [`drained`]); the phase types add birth and verification.
pub(crate) struct ActorTree<D> {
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

impl<D> ActorTree<D> {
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

    /// The same held tree through other handles on its directories (`dup` of each), so a
    /// fence that does not own the tree can still [`kill`] the subtree and observe
    /// [`drained`]. Every identity stays the held one; nothing is reopened by path.
    ///
    /// # Errors
    ///
    /// The first failed `dup`.
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code, reason = "only the Linux idle watch fences through a copy")
    )]
    pub(crate) fn try_clone_with<E>(
        &self,
        mut dup: impl FnMut(&D) -> Result<D, E>,
    ) -> Result<Self, E> {
        Ok(Self {
            unit_path: self.unit_path.clone(),
            owner: self.owner,
            root: self.root,
            walk: self.walk.clone(),
            unit: (dup(&self.unit.0)?, self.unit.1),
            supervisor: self.supervisor,
            actor: (dup(&self.actor.0)?, self.actor.1),
            process: (dup(&self.process.0)?, self.process.1),
            workloads: (dup(&self.workloads.0)?, self.workloads.1),
        })
    }
}

/// Phase 1: the root-only tree. Every directory and control file is root's and the owner
/// holds no grant. C2 births B1 into [`Self::process`] and calls
/// [`Self::delegate_workloads`] only after final Role 4 authentication.
pub(crate) struct PreparedActorLeaf<D>(ActorTree<D>);

/// Phase 2: the tree after the narrow workload handover.
pub(crate) struct DelegatedActorLeaf<D>(ActorTree<D>);

/// A refused handover: the first [`Refusal`] and the held tree, for teardown only.
pub(crate) struct Refused<D> {
    pub(crate) refusal: Refusal,
    pub(crate) tree: Box<ActorTree<D>>,
}

/// Which ownership contract a verification requires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Grants {
    /// Root-only: phase 1.
    Closed,
    /// The four delegated files and the workloads directory belong to the owner.
    Open,
}

impl<D> PreparedActorLeaf<D> {
    /// The held process leaf directory: the only `CLONE_INTO_CGROUP` target (C2).
    pub(crate) fn process(&self) -> &D {
        &self.0.process.0
    }

    pub(crate) fn tree(&self) -> &ActorTree<D> {
        &self.0
    }

    /// Per-use custody check of the root-only tree. It does not establish membership
    /// (C2/C3 do, from the spawn pidfd and registration).
    ///
    /// # Errors
    ///
    /// The first [`Refusal`].
    pub(crate) fn verify<T: CgroupTree<Dir = D>>(&self, t: &T) -> Result<(), Refusal> {
        verify(t, &self.0, Grants::Closed)
    }

    /// [`Self::verify`], and the leaf has no process yet: the state required before birth.
    ///
    /// # Errors
    ///
    /// The first [`Refusal`].
    pub(crate) fn verify_unborn<T: CgroupTree<Dir = D>>(&self, t: &T) -> Result<(), Refusal> {
        self.verify(t)?;
        let p = &self.0.process.0;
        check(
            text(t, p, "cgroup.procs", Refusal::Process)?.is_empty()
                && text(t, p, "cgroup.threads", Refusal::Process)?.is_empty(),
            Refusal::Process,
        )
    }

    /// Phase 2, for C2 after B1 birth and final Role 4 authentication only. Re-verifies the
    /// root-only tree, opens and checks every granted file before the first change, grants
    /// the files on those handles and names each again, then sets the workloads mode and
    /// owner on its held handle last, and verifies the whole delegated contract.
    ///
    /// # Errors
    ///
    /// [`Refused`]: the first [`Refusal`] with the held tree for teardown. A refusal before
    /// the first change leaves every grant closed.
    pub(crate) fn delegate_workloads<T: CgroupTree<Dir = D>>(
        self,
        t: &T,
    ) -> Result<DelegatedActorLeaf<D>, Refused<D>> {
        match hand_over(t, &self.0) {
            Ok(()) => Ok(DelegatedActorLeaf(self.0)),
            Err(refusal) => Err(Refused {
                refusal,
                tree: Box::new(self.0),
            }),
        }
    }
}

impl<D> DelegatedActorLeaf<D> {
    /// The held process leaf directory.
    pub(crate) fn process(&self) -> &D {
        &self.0.process.0
    }

    pub(crate) fn tree(&self) -> &ActorTree<D> {
        &self.0
    }

    /// Per-use custody check of the delegated tree. It does not establish membership.
    ///
    /// # Errors
    ///
    /// The first [`Refusal`].
    pub(crate) fn verify<T: CgroupTree<Dir = D>>(&self, t: &T) -> Result<(), Refusal> {
        verify(t, &self.0, Grants::Open)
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

/// The object is on the pinned cgroup2 mount and device.
fn on_root(m: &Meta, root: Node) -> bool {
    m.node.mount == root.mount && m.node.dev == root.dev
}

/// A root-owned directory on the pinned mount, not writable by group or other.
fn is_root_dir(m: &Meta, root: Node) -> bool {
    m.kind == Kind::Directory && on_root(m, root) && m.uid == 0 && m.mode & GROUP_OTHER_WRITE == 0
}

/// [`is_root_dir`] with group and other search: the owner must traverse every level of
/// the pinned walk, from the mount root to the unit, to reach its grants.
fn searchable_root_dir(m: &Meta, root: Node) -> bool {
    is_root_dir(m, root) && m.mode & SEARCH == SEARCH
}

/// A root-owned control file on the pinned mount, not writable by group or other.
fn is_root_file(m: &Meta, root: Node) -> bool {
    m.kind == Kind::Regular && on_root(m, root) && m.uid == 0 && m.mode & GROUP_OTHER_WRITE == 0
}

/// A delegated control file on the pinned mount: the owner's user and group, writable by
/// the owner and by nobody else.
fn is_owner_file(m: &Meta, root: Node, owner: (u32, u32)) -> bool {
    m.kind == Kind::Regular
        && on_root(m, root)
        && (m.uid, m.gid) == owner
        && m.mode & OWNER_WRITE != 0
        && m.mode & GROUP_OTHER_WRITE == 0
}

fn root_dir<T: CgroupTree>(
    t: &T,
    dir: &T::Dir,
    root: Node,
    refusal: Refusal,
) -> Result<Node, Refusal> {
    let m = t.meta(dir).map_err(|_| refusal)?;
    check(is_root_dir(&m, root), refusal)?;
    Ok(m.node)
}

/// One control file meets the contract: root's, or the owner's when `owner` is given.
fn file_ok<T: CgroupTree>(
    t: &T,
    dir: &T::Dir,
    file: &str,
    root: Node,
    owner: Option<(u32, u32)>,
) -> Result<(), Refusal> {
    let m = t.meta_at(dir, file).map_err(|_| Refusal::Delegation)?;
    let ok = match owner {
        None => is_root_file(&m, root),
        Some(owner) => is_owner_file(&m, root, owner),
    };
    check(ok, Refusal::Delegation)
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

/// Sets `mode` on a held root-owned directory and reads it back exactly.
fn set_mode<T: CgroupTree>(t: &T, dir: &T::Dir, node: Node, mode: u32) -> Result<(), Refusal> {
    t.chmod_dir(dir, mode).map_err(|_| Refusal::Delegation)?;
    let m = t.meta(dir).map_err(|_| Refusal::Delegation)?;
    check(
        m.node == node && m.uid == 0 && m.mode == mode,
        Refusal::Delegation,
    )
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

/// The exact ownership and access contract of one phase. Root keeps the unit (searchable),
/// `actor` ([`ACTOR_MODE`]), `actor/process` ([`PRIVATE_MODE`]) and every control file
/// except the grants. Closed: `actor/workloads` is root's at [`PRIVATE_MODE`] and no file is
/// the owner's. Open: the owner holds `actor/workloads` at exactly [`WORKLOADS_MODE`] and
/// exactly its three delegated files and `actor/cgroup.procs`.
fn delegation<T: CgroupTree>(t: &T, h: &ActorTree<T::Dir>, grants: Grants) -> Result<(), Refusal> {
    let root = h.root;
    let u = t.meta(&h.unit.0).map_err(|_| Refusal::Delegation)?;
    check(
        is_root_dir(&u, root) && u.node == h.unit.1 && u.mode & SEARCH == SEARCH,
        Refusal::Delegation,
    )?;
    for ((dir, node), mode) in [(&h.actor, ACTOR_MODE), (&h.process, PRIVATE_MODE)] {
        let m = t.meta(dir).map_err(|_| Refusal::Delegation)?;
        check(
            is_root_dir(&m, root) && m.node == *node && m.mode == mode,
            Refusal::Delegation,
        )?;
    }
    let granted = (grants == Grants::Open).then_some(h.owner);
    for file in ROOT_FILES {
        file_ok(t, &h.unit.0, file, root, None)?;
        file_ok(t, &h.process.0, file, root, None)?;
        let actor_owner = if file == "cgroup.procs" {
            granted
        } else {
            None
        };
        file_ok(t, &h.actor.0, file, root, actor_owner)?;
    }
    let w = t.meta(&h.workloads.0).map_err(|_| Refusal::Delegation)?;
    let dir_ok = w.node == h.workloads.1
        && match grants {
            Grants::Closed => is_root_dir(&w, root) && w.mode == PRIVATE_MODE,
            Grants::Open => {
                w.kind == Kind::Directory
                    && on_root(&w, root)
                    && (w.uid, w.gid) == h.owner
                    && w.mode == WORKLOADS_MODE
            }
        };
    check(dir_ok, Refusal::Delegation)?;
    for file in DELEGATED {
        file_ok(t, &h.workloads.0, file, root, granted)?;
    }
    file_ok(t, &h.workloads.0, "cgroup.kill", root, None)
}

/// Creates the root-only M1 tree beneath the manager's unit cgroup and pins every level
/// (phase 1). No ownership changes: every directory and control file stays root's.
///
/// # Errors
///
/// The first [`Refusal`]; partial directories stay for the manager's teardown, since the
/// supervisor never removes a directory in the delegated space.
pub(crate) fn prepare<T: CgroupTree>(
    t: &T,
    unit_path: &UnitCgroup,
    owner: (u32, u32),
) -> Result<PreparedActorLeaf<T::Dir>, Refusal> {
    check(owner.0 != 0 && owner.1 != 0, Refusal::Root)?;
    let root = t.root().map_err(|_| Refusal::Root)?;
    check(t.is_cgroup2(&root).unwrap_or(false), Refusal::Root)?;
    let root_meta = t.meta(&root).map_err(|_| Refusal::Root)?;
    let pin = root_meta.node;
    check(searchable_root_dir(&root_meta, pin), Refusal::Root)?;
    let mut walk = Vec::with_capacity(unit_path.0.len());
    let mut dir = root;
    for name in &unit_path.0 {
        dir = child(t, &dir, name, Refusal::Unit)?;
        let m = t.meta(&dir).map_err(|_| Refusal::Unit)?;
        check(searchable_root_dir(&m, pin), Refusal::Unit)?;
        walk.push(m.node);
    }
    let unit_node = *walk.last().ok_or(Refusal::Unit)?;
    check(
        text(t, &dir, "cgroup.procs", Refusal::Unit)?.is_empty(),
        Refusal::Unit,
    )?;
    let supervisor = t
        .meta_at(&dir, SUPERVISOR)
        .map_err(|_| Refusal::Supervisor)?;
    check(is_root_dir(&supervisor, pin), Refusal::Supervisor)?;
    let unit = dir;
    // A surviving subtree refuses before the unit is changed at all.
    check(matches!(t.open_dir(&unit, ACTOR), Ok(None)), Refusal::Stale)?;
    enable(t, &unit)?;
    let actor = create(t, &unit, ACTOR)?;
    let actor_node = root_dir(t, &actor, pin, Refusal::Drift)?;
    set_mode(t, &actor, actor_node, ACTOR_MODE)?;
    enable(t, &actor)?;
    effective(t, &unit, &actor)?;
    let process = create(t, &actor, PROCESS)?;
    let process_node = root_dir(t, &process, pin, Refusal::Drift)?;
    set_mode(t, &process, process_node, PRIVATE_MODE)?;
    let workloads = create(t, &actor, WORKLOADS)?;
    let workloads_node = root_dir(t, &workloads, pin, Refusal::Drift)?;
    set_mode(t, &workloads, workloads_node, PRIVATE_MODE)?;
    enable(t, &workloads)?;
    effective(t, &actor, &workloads)?;
    effective(t, &actor, &process)?;
    let held = PreparedActorLeaf(ActorTree {
        unit_path: unit_path.clone(),
        owner,
        root: pin,
        walk,
        unit: (unit, unit_node),
        supervisor: supervisor.node,
        actor: (actor, actor_node),
        process: (process, process_node),
        workloads: (workloads, workloads_node),
    });
    held.verify_unborn(t)?;
    Ok(held)
}

/// The phase 2 handover. See [`PreparedActorLeaf::delegate_workloads`].
fn hand_over<T: CgroupTree>(t: &T, h: &ActorTree<T::Dir>) -> Result<(), Refusal> {
    // Root control holds through this check: no grant exists yet.
    verify(t, h, Grants::Closed)?;
    let files = DELEGATED
        .iter()
        .map(|&file| (&h.workloads.0, file))
        .chain([(&h.actor.0, "cgroup.procs")]);
    // Every granted file is opened and checked before the first change.
    let mut opened = Vec::with_capacity(DELEGATED.len() + 1);
    for (dir, file) in files {
        let handle = t.open_file(dir, file).map_err(|_| Refusal::Delegation)?;
        let m = t.file_meta(&handle).map_err(|_| Refusal::Delegation)?;
        check(
            is_root_file(&m, h.root) && m.mode & OWNER_WRITE != 0,
            Refusal::Delegation,
        )?;
        opened.push((dir, file, handle, m.node));
    }
    for (_, _, handle, _) in &opened {
        t.chown_file(handle, h.owner)
            .map_err(|_| Refusal::Delegation)?;
    }
    for (dir, file, _, node) in &opened {
        let m = t.meta_at(dir, file).map_err(|_| Refusal::Delegation)?;
        check(
            m.node == *node && is_owner_file(&m, h.root, h.owner),
            Refusal::Delegation,
        )?;
    }
    // Last, after every lookup inside it as its root owner: the directory itself.
    let (workloads, node) = &h.workloads;
    set_mode(t, workloads, *node, WORKLOADS_MODE)?;
    t.chown_dir(workloads, h.owner)
        .map_err(|_| Refusal::Delegation)?;
    verify(t, h, Grants::Open)
}

/// Every name from a fresh root still resolves to its held object, and the manager's nodes
/// still meet the preparation checks: the mount root and every walked level are searchable
/// root-owned directories and `supervisor` is root-owned. A manager node is only read here,
/// never changed or repaired.
fn rewalk<T: CgroupTree>(t: &T, h: &ActorTree<T::Dir>) -> Result<(), Refusal> {
    let root = t.root().map_err(|_| Refusal::Drift)?;
    check(t.is_cgroup2(&root).unwrap_or(false), Refusal::Drift)?;
    let m = t.meta(&root).map_err(|_| Refusal::Drift)?;
    check(m.node == h.root, Refusal::Drift)?;
    check(searchable_root_dir(&m, h.root), Refusal::Root)?;
    let mut dir = root;
    for (name, node) in h.unit_path.0.iter().zip(&h.walk) {
        dir = child(t, &dir, name, Refusal::Drift)?;
        let m = t.meta(&dir).map_err(|_| Refusal::Drift)?;
        check(m.node == *node, Refusal::Drift)?;
        check(searchable_root_dir(&m, h.root), Refusal::Unit)?;
    }
    // Leaves are named through path-only handles: the delegated workloads directory gives
    // the supervisor search but not read.
    let named = |parent: &T::Dir, name: &str| -> Result<Node, Refusal> {
        Ok(t.meta_at(parent, name).map_err(|_| Refusal::Drift)?.node)
    };
    let supervisor = t.meta_at(&dir, SUPERVISOR).map_err(|_| Refusal::Drift)?;
    check(supervisor.node == h.supervisor, Refusal::Drift)?;
    check(is_root_dir(&supervisor, h.root), Refusal::Supervisor)?;
    let actor = child(t, &dir, ACTOR, Refusal::Drift)?;
    check(
        t.meta(&actor).map_err(|_| Refusal::Drift)?.node == h.actor.1,
        Refusal::Drift,
    )?;
    check(named(&actor, PROCESS)? == h.process.1, Refusal::Drift)?;
    check(named(&actor, WORKLOADS)? == h.workloads.1, Refusal::Drift)?;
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

/// Identities, controllers, a childless domain leaf with empty subtree control and the
/// exact ownership contract of `grants`.
fn verify<T: CgroupTree>(t: &T, h: &ActorTree<T::Dir>, grants: Grants) -> Result<(), Refusal> {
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
    // Validate the supervisor's search access before reading through the workloads pin.
    delegation(t, h, grants)?;
    let workloads = &h.workloads.0;
    check(
        words(t, workloads, "cgroup.subtree_control", Refusal::Controllers)? == four(),
        Refusal::Controllers,
    )?;
    effective(t, &h.actor.0, workloads)
}

/// Kills every task in the actor subtree through the held, root-owned `actor/cgroup.kill`.
/// The caller then drains its pidfds and requires [`drained`].
///
/// # Errors
///
/// [`Refusal::Delegation`] when the kill file is not root's; [`Refusal::Populated`] when
/// the kernel refuses the write.
pub(crate) fn kill<T: CgroupTree>(t: &T, h: &ActorTree<T::Dir>) -> Result<(), Refusal> {
    file_ok(t, &h.actor.0, "cgroup.kill", h.root, None)?;
    t.write(&h.actor.0, "cgroup.kill", b"1")
        .map_err(|_| Refusal::Populated)
}

/// The recursive `populated` flag of the held actor node is `0`. A directory alone proves
/// neither removal nor drainage; this only reports the kernel's subtree count.
///
/// # Errors
///
/// [`Refusal::Populated`] for an unreadable or malformed `cgroup.events`.
pub(crate) fn drained<T: CgroupTree>(t: &T, h: &ActorTree<T::Dir>) -> Result<bool, Refusal> {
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
