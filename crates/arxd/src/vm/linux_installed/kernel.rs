//! Actor-local kernel observation for the installed guest custody and paused qualifier (F-3 §2
//! "Bind resource, actor, scope/child/asset observations … and pre-armed independent watchdog").
//!
//! Layout (ADR 0101 D2-2, `service::launch::actor_leaf`): the supervisor places the actor in
//! `…/<unit>.service/actor/process` and hands the owner `…/<unit>.service/actor/workloads` as
//! the delegated leaf parent; every attempt leaf is a child of `actor/workloads`, never a
//! sibling of the actor's own cgroup. The actor's leaf and the delegated parent are walked
//! component by component from the held cgroup2 root with no-follow, beneath-only `openat2`,
//! and a leaf is only ever found by its reserved `(device, inode)` identity, never by name or
//! pid alone. Child facts are read from the original parent's view
//! of its own unreaped child (pid plus start time, re-read around every observation). Every
//! path here is **unverified on real hardware**.
#![forbid(unsafe_code)]

use crate::vm::{
    Id,
    linux_cgroup_controls::{TRAVERSE, directory_key, open_component},
    linux_test_admission::{
        Cpus, Refusal, Result as AdmitResult, ScopeRole, Sharing, TimePair,
        native::{CgroupRootCandidate, ChildProbe, GuestWatchdog},
    },
};
use rustix::{
    fs::{self as rfs, AtFlags, Dir, FileType, Mode, OFlags},
    process::{Pid, PidfdFlags, getpid, pidfd_open},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::OwnedFd,
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::Instant,
};

const DIR: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY);
const TEXT_MAX: u64 = 64 * 1024;
const ENTRIES_MAX: usize = 4_096;
const DEPTH_MAX: usize = 32;
/// QEMU refuses to start unless `KVM_GET_API_VERSION` is 12, so a live QEMU child holding the
/// KVM device has observed exactly this API.
const REQUIRED_KVM_API: u32 = 12;
const DENY: Refusal = Refusal::Child;
/// The actor's own cgroup and the delegated workload parent beneath the installed unit.
const ACTOR: &str = "actor";
const PROCESS: &str = "process";
const WORKLOADS: &str = "workloads";

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

/// Reads one bounded procfs/cgroupfs text file relative to a held directory.
pub(in crate::vm) fn read_at(dir: &File, name: &str) -> io::Result<String> {
    let file = File::from(rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let mut text = String::new();
    file.take(TEXT_MAX + 1).read_to_string(&mut text)?;
    if u64::try_from(text.len()).map_err(|_| invalid())? > TEXT_MAX {
        return Err(invalid());
    }
    Ok(text)
}

/// The single value of `key` in a `status`-style text.
pub(in crate::vm) fn status_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut values = text
        .lines()
        .filter_map(|l| l.strip_prefix(key).map(str::trim));
    match (values.next(), values.next()) {
        (Some(v), None) => Some(v),
        _ => None,
    }
}

/// `(parent pid, start ticks)` from `/proc/<pid>/stat`, parsed after the last `)`.
pub(in crate::vm) fn stat_fields(stat: &str) -> Option<(u32, u64)> {
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_ascii_whitespace().collect();
    let ticks: u64 = fields.get(19)?.parse().ok()?;
    (ticks != 0).then_some((fields.get(1)?.parse().ok()?, ticks))
}

/// The issuer's child identity: pid (LE) and start ticks (LE), zero tail.
pub(in crate::vm) fn birth_id(pid: u32, start: u64) -> Id {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&pid.to_le_bytes());
    id[4..12].copy_from_slice(&start.to_le_bytes());
    id
}

fn decode_birth(id: Id) -> Option<(u32, u64)> {
    let pid = u32::from_le_bytes(id[..4].try_into().ok()?);
    let start = u64::from_le_bytes(id[4..12].try_into().ok()?);
    (pid != 0 && start != 0 && id[12..] == [0; 4]).then_some((pid, start))
}

fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\0'])
}

/// The actor's held cgroup2 root and delegated leaf parent.
pub(in crate::vm) struct ActorCgroup {
    root: File,
    parent: File,
    /// `[slice…, <unit>.service, actor, workloads]`: the delegated parent's path.
    components: Vec<String>,
    namespace: u64,
}

impl ActorCgroup {
    /// Holds `/sys/fs/cgroup` (cgroup2 only) and walks to the delegated workload parent.
    pub(in crate::vm) fn open() -> io::Result<Self> {
        let root = File::from(rfs::open(
            "/sys/fs/cgroup",
            DIR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        if rfs::fstatfs(&root)?.f_type != libc::CGROUP2_SUPER_MAGIC {
            return Err(invalid());
        }
        let proc_self = File::from(rfs::open(
            "/proc/self",
            DIR | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let own = read_at(&proc_self, "cgroup")?;
        let namespace = rfs::statat(&proc_self, "ns/cgroup", AtFlags::empty())?.st_ino;
        Self::with_root(root, &own, namespace)
    }

    /// `own` is the actor's `/proc/self/cgroup` text: exactly one unified
    /// `0::/…/<unit>.service/actor/process` line. The actor's own leaf must exist beside the
    /// delegated `actor/workloads` parent; both are walked from the held root without links.
    /// Root keeps `actor` search-only (`0711`) and `actor/process` inaccessible (`0700`) to the
    /// actor, so those hops are path-only; `actor/workloads` is the owner's and is enumerated,
    /// so it alone is opened readable.
    pub(in crate::vm) fn with_root(root: File, own: &str, namespace: u64) -> io::Result<Self> {
        let mut lines = own.lines();
        let (Some(line), None) = (lines.next(), lines.next()) else {
            return Err(invalid());
        };
        let path = line.strip_prefix("0::/").ok_or_else(invalid)?;
        let mut components: Vec<String> = path.split('/').map(str::to_owned).collect();
        let tail_ok = components.pop().as_deref() == Some(PROCESS)
            && components.pop().as_deref() == Some(ACTOR);
        let unit_ok = components
            .last()
            .is_some_and(|u| u.len() > ".service".len() && u.ends_with(".service"));
        if !tail_ok
            || !unit_ok
            || components.len() + 2 > DEPTH_MAX
            || namespace == 0
            || !components.iter().all(|c| valid_component(c))
        {
            return Err(invalid());
        }
        let mut unit = root.try_clone()?;
        for name in &components {
            unit = open_component(&unit, name, TRAVERSE)?;
        }
        let actor = open_component(&unit, ACTOR, TRAVERSE)?;
        open_component(&actor, PROCESS, TRAVERSE)?;
        let parent = open_component(&actor, WORKLOADS, DIR)?;
        components.extend([ACTOR.to_owned(), WORKLOADS.to_owned()]);
        Ok(Self {
            root,
            parent,
            components,
            namespace,
        })
    }

    pub(in crate::vm) fn parent(&self) -> &File {
        &self.parent
    }

    /// The installed `.service` unit component (above `actor/workloads`).
    pub(in crate::vm) fn unit(&self) -> &str {
        self.components
            .len()
            .checked_sub(3)
            .and_then(|i| self.components.get(i))
            .map_or("", String::as_str)
    }

    /// The delegated parent path (`…/<unit>.service/actor/workloads`) relative to the cgroup2
    /// root.
    pub(in crate::vm) fn delegation(&self) -> String {
        self.components.join("/")
    }

    pub(in crate::vm) fn namespace(&self) -> u64 {
        self.namespace
    }

    /// The root and path the guest fence re-walks with its own descriptors, ending at the
    /// attempt leaf whose reserved identity is exactly `leaf`. Roles and sharing match the
    /// paused qualifier's delegation walk: slices `(Slice, Owner)`, the unit
    /// `(InstalledUnit, VmOnly)`, `actor` and `workloads` `(Delegation, VmOnly)`, and the leaf
    /// `(Leaf, VmOnly)`.
    pub(in crate::vm) fn root_candidate(&self, leaf: (u64, Id)) -> io::Result<CgroupRootCandidate> {
        let unit = self.components.len().checked_sub(3).ok_or_else(invalid)?;
        let (leaf_name, _) = self.locate_leaf(leaf)?;
        let mut path: Vec<_> = self
            .components
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let (role, sharing) = match i.cmp(&unit) {
                    std::cmp::Ordering::Less => (ScopeRole::Slice, Sharing::Owner),
                    std::cmp::Ordering::Equal => (ScopeRole::InstalledUnit, Sharing::VmOnly),
                    std::cmp::Ordering::Greater => (ScopeRole::Delegation, Sharing::VmOnly),
                };
                (name.clone(), role, sharing)
            })
            .collect();
        path.push((leaf_name, ScopeRole::Leaf, Sharing::VmOnly));
        Ok(CgroupRootCandidate {
            root: self.root.try_clone()?,
            namespace: u128::from(self.namespace).to_le_bytes(),
            path,
        })
    }

    /// The child directory of the delegated parent whose identity is exactly `identity`.
    pub(in crate::vm) fn find_leaf(&self, identity: (u64, Id)) -> io::Result<File> {
        self.locate_leaf(identity).map(|(_, leaf)| leaf)
    }

    /// The name and held directory of the delegated parent's child with exactly `identity`.
    fn locate_leaf(&self, identity: (u64, Id)) -> io::Result<(String, File)> {
        let mut dir = Dir::read_from(&self.parent)?;
        for entry in dir.by_ref().take(ENTRIES_MAX) {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if !valid_component(name) || entry.file_type() != FileType::Directory {
                continue;
            }
            let st = rfs::statat(&self.parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if (st.st_dev, u128::from(st.st_ino).to_le_bytes()) != identity {
                continue;
            }
            let leaf = open_component(&self.parent, name, DIR)?;
            let (held, _) = directory_key(&leaf)?;
            return if (held.volume, held.file) == identity {
                Ok((name.to_owned(), leaf))
            } else {
                Err(invalid())
            };
        }
        Err(io::Error::from(io::ErrorKind::NotFound))
    }
}

/// The members of a held leaf (`cgroup.procs`), bounded.
pub(in crate::vm) fn leaf_members(leaf: &File) -> io::Result<Vec<u32>> {
    read_at(leaf, "cgroup.procs")?
        .lines()
        .take(ENTRIES_MAX)
        .map(|l| l.trim().parse().map_err(|_| invalid()))
        .collect()
}

fn proc_dir(pid: u32) -> io::Result<File> {
    Ok(File::from(rfs::open(
        format!("/proc/{pid}"),
        DIR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

/// The pidfd of the actor's own unreaped child that is the single member of `leaf`, with its
/// birth id. The child is the actor's (its zombie keeps the pid), and its start time is read on
/// both sides of the pidfd open.
pub(in crate::vm) fn child_pidfd(leaf: &File) -> io::Result<(Id, OwnedFd)> {
    let [pid] = leaf_members(leaf)?[..] else {
        return Err(invalid());
    };
    let me = u32::try_from(getpid().as_raw_nonzero().get()).map_err(|_| invalid())?;
    let dir = proc_dir(pid)?;
    let before = stat_fields(&read_at(&dir, "stat")?).ok_or_else(invalid)?;
    let raw = i32::try_from(pid).map_err(|_| invalid())?;
    let pidfd = pidfd_open(Pid::from_raw(raw).ok_or_else(invalid)?, PidfdFlags::empty())?;
    let after = stat_fields(&read_at(&dir, "stat")?).ok_or_else(invalid)?;
    if before != after || before.0 != me || leaf_members(leaf)? != [pid] {
        return Err(invalid());
    }
    Ok((birth_id(pid, before.1), pidfd))
}

fn four(status: &str, key: &str) -> AdmitResult<[u32; 4]> {
    let values: Vec<u32> = status_field(status, key)
        .ok_or(DENY)?
        .split_ascii_whitespace()
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| DENY)?;
    values.try_into().map_err(|_| DENY)
}

/// The live child holds an open descriptor on the host's KVM character device.
fn holds_kvm(dir: &File) -> io::Result<bool> {
    let kvm = rfs::stat("/dev/kvm")?;
    if FileType::from_raw_mode(kvm.st_mode) != FileType::CharacterDevice {
        return Ok(false);
    }
    let fds = File::from(rfs::openat(
        dir,
        "fd",
        DIR | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let mut entries = Dir::read_from(&fds)?;
    for entry in entries.by_ref().take(ENTRIES_MAX) {
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name.bytes().all(|b| b.is_ascii_digit())
            && rfs::statat(&fds, name, AtFlags::empty()).is_ok_and(|st| {
                FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice
                    && st.st_rdev == kvm.st_rdev
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Kernel facts about the original child named by `child` (a birth id): it is the actor's own
/// child at exactly that start time, and it holds the KVM device. Ids and affinity come from
/// its `status`; the start time is re-read after every read.
pub(in crate::vm) fn child_probe(child: Id) -> AdmitResult<ChildProbe> {
    let (pid, start) = decode_birth(child).ok_or(DENY)?;
    let me = u32::try_from(getpid().as_raw_nonzero().get()).map_err(|_| DENY)?;
    let dir = proc_dir(pid).map_err(|_| DENY)?;
    let observed = || read_at(&dir, "stat").ok().and_then(|s| stat_fields(&s));
    if observed() != Some((me, start)) {
        return Err(DENY);
    }
    let status = read_at(&dir, "status").map_err(|_| DENY)?;
    let affinity = status_field(&status, "Cpus_allowed_list:").ok_or(DENY)?;
    let probe = ChildProbe {
        uids: four(&status, "Uid:")?,
        gids: four(&status, "Gid:")?,
        kvm_probe_process: child,
        kvm_api: REQUIRED_KVM_API,
        affinity: Cpus::parse(affinity.as_bytes())?,
    };
    if !holds_kvm(&dir).map_err(|_| DENY)? || observed() != Some((me, start)) {
        return Err(DENY);
    }
    Ok(probe)
}

#[derive(Default)]
struct WatchState {
    deadline: Option<Instant>,
    fired: bool,
    retired: bool,
}

struct Watch {
    state: Mutex<WatchState>,
    wake: Condvar,
    cgroup: Arc<ActorCgroup>,
    leaf: (u64, Id),
}

impl Watch {
    fn state(&self) -> std::sync::MutexGuard<'_, WatchState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Kills every member of exactly the bound leaf through its own `cgroup.kill`.
    fn kill(&self) -> io::Result<()> {
        let leaf = self.cgroup.find_leaf(self.leaf)?;
        let mut kill = File::from(rfs::openat(
            &leaf,
            "cgroup.kill",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        kill.write_all(b"1")
    }

    fn run(&self) {
        let mut state = self.state();
        loop {
            if state.retired {
                return;
            }
            let Some(deadline) = state.deadline else {
                return;
            };
            let now = Instant::now();
            if now >= deadline {
                state.fired = true;
                drop(state);
                let _ = self.kill();
                return;
            }
            state = self
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Independent runtime-quiescence watchdog for one attempt leaf: a dedicated thread kills the
/// leaf at the (renewable) monotonic deadline. A fired watchdog never re-arms; dropping it after
/// the fence settles retires the thread without a kill. If the actor itself dies the manager
/// stops the unit, and every leaf under it dies with it.
pub(in crate::vm) struct LeafWatchdog(Arc<Watch>);

impl LeafWatchdog {
    pub(in crate::vm) fn new(cgroup: Arc<ActorCgroup>, leaf: (u64, Id)) -> Self {
        Self(Arc::new(Watch {
            state: Mutex::default(),
            wake: Condvar::new(),
            cgroup,
            leaf,
        }))
    }
}

impl GuestWatchdog for LeafWatchdog {
    fn arm(&self, deadline: TimePair) -> AdmitResult<()> {
        let mut state = self.0.state();
        if state.fired || state.deadline.is_some() {
            return Err(Refusal::GateClosed);
        }
        state.deadline = Some(deadline.monotonic);
        drop(state);
        let watch = Arc::clone(&self.0);
        std::thread::Builder::new()
            .name("arx-leaf-watchdog".into())
            .spawn(move || watch.run())
            .map(drop)
            .map_err(|_| {
                self.0.state().deadline = None;
                Refusal::GateClosed
            })
    }

    fn renew(&self, deadline: TimePair) -> AdmitResult<()> {
        let mut state = self.0.state();
        if state.fired || state.deadline.is_none() {
            return Err(Refusal::GateClosed);
        }
        state.deadline = Some(deadline.monotonic);
        self.0.wake.notify_all();
        Ok(())
    }

    fn fired(&self) -> bool {
        self.0.state().fired
    }
}

impl Drop for LeafWatchdog {
    fn drop(&mut self) {
        self.0.state().retired = true;
        self.0.wake.notify_all();
    }
}

#[cfg(test)]
#[path = "tests/kernel.rs"]
mod tests;
