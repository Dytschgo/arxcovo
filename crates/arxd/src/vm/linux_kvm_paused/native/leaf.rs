//! Held cgroup2 operations for the qualifier's single attempt leaf.
#![forbid(unsafe_code)]

use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, StatxFlags},
    io::Errno,
};
use sha2::{Digest as _, Sha256};
use std::{
    fs::File,
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::vm::{
    VmPolicy,
    linux_cgroup_controls::{ControlFence, HeldCgroup, TRAVERSE, directory_key, open_component},
    linux_cgroup_spawn::native::CgroupLeaf,
    linux_kvm_worker::{DirectoryKey, Error, LeafKey, LeafKind, Limits, Scope, component},
    linux_test_admission::{Hierarchy, HostSample, Peak, ResourceCheck, ScopeRole, Sharing},
};

use super::process::{held, invalid, pid_directory, read_bounded, read_text};

const MOUNTINFO_LIMIT: u64 = 4 * 1024 * 1024;
const MAX_HIERARCHY_DEPTH: usize = 64;

pub(in crate::vm) struct Resources {
    pub(in crate::vm) generation: u64,
    pub(in crate::vm) host: HostSample,
    pub(in crate::vm) peak: Peak,
    pub(in crate::vm) policy: VmPolicy,
    pub(in crate::vm) recipe_ram: u64,
}

use super::{Birth, ReservationScope};

#[derive(Clone, Copy)]
pub(super) enum Gate<'a> {
    Install,
    BeforeBirth,
    AfterBirth(&'a Birth),
}

// A new leaf has unlimited controls. Only the demand comes from the reviewed
// plan. Keep the sampled usage, materialization and ancestor headroom intact.
fn install_peak(peak: &mut Peak, limits: Limits) -> Result<(), Error> {
    let budget =
        crate::vm::linux_storage::native::installed::derived_budget().ok_or(Error::Invalid)?;
    if (limits.memory, limits.pids, limits.swap) != (budget.memory, budget.pids, budget.swap) {
        return Err(Error::Stale);
    }
    peak.leaf_overhead = Some(
        budget
            .memory
            .checked_sub(peak.guest_bytes)
            .ok_or(Error::Invalid)?,
    );
    peak.tasks = budget.pids;
    Ok(())
}

impl<'a> Gate<'a> {
    pub(super) fn child(self) -> Option<&'a Birth> {
        match self {
            Self::Install | Self::BeforeBirth => None,
            Self::AfterBirth(child) => Some(child),
        }
    }
}

pub(in crate::vm) struct Leaf {
    pub(super) name: String,
    pub(super) fd: File,
    pub(super) key: LeafKey,
    pub(super) scope: ReservationScope,
    foreign: Arc<AtomicBool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Members {
    Empty,
    Exact,
    Foreign,
}

pub(super) fn key(file: &File) -> Result<DirectoryKey, Error> {
    let (identity, mount) = directory_key(file).map_err(|_| Error::Stale)?;
    Ok(DirectoryKey {
        mount,
        device: identity.volume,
        inode: u64::try_from(u128::from_le_bytes(identity.file)).map_err(|_| Error::Stale)?,
    })
}

pub(super) fn delegation_components(
    scope: &Scope,
) -> Result<Vec<(&str, ScopeRole, Sharing)>, Error> {
    if !scope.valid() {
        return Err(Error::Stale);
    }
    let mut components = Vec::new();
    let mut seen_unit = false;
    for name in scope.delegation.split('/') {
        if !component(name) {
            return Err(Error::Stale);
        }
        let role = if seen_unit {
            ScopeRole::Delegation
        } else if name == scope.unit {
            seen_unit = true;
            ScopeRole::InstalledUnit
        } else {
            ScopeRole::Slice
        };
        components.push((
            name,
            role,
            if seen_unit {
                Sharing::VmOnly
            } else {
                Sharing::Owner
            },
        ));
    }
    // Leave room for the attempt leaf inside HeldCgroup's depth bound.
    if !seen_unit || components.is_empty() || components.len() + 1 >= MAX_HIERARCHY_DEPTH {
        return Err(Error::Stale);
    }
    Ok(components)
}

fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn is_true_cgroup2_root_mount(mountinfo: &[u8], mnt_id: u64, major: u32, minor: u32) -> bool {
    let mut matched = false;
    for line in mountinfo.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|&byte| byte == b' ');
        let Some(id) = fields.next().and_then(parse_ascii_u64) else {
            return false;
        };
        if id != mnt_id {
            continue;
        }
        let _parent_id = fields.next();
        let Some(dev) = fields.next() else {
            return false;
        };
        let Some(colon) = dev.iter().position(|&byte| byte == b':') else {
            return false;
        };
        let Some(dev_major) = parse_ascii_u32(&dev[..colon]) else {
            return false;
        };
        let Some(dev_minor) = parse_ascii_u32(&dev[colon + 1..]) else {
            return false;
        };
        let Some(root) = fields.next() else {
            return false;
        };
        let Some(_mount_point) = fields.next() else {
            return false;
        };
        let Some(_mount_options) = fields.next() else {
            return false;
        };
        let Some(fstype) = fields
            .find(|&field| field == b"-")
            .and_then(|_| fields.next())
        else {
            return false;
        };
        if matched
            || (dev_major, dev_minor) != (major, minor)
            || root != b"/"
            || fstype != b"cgroup2"
        {
            return false;
        }
        matched = true;
    }
    matched
}

#[derive(Clone, Copy)]
struct RootObservation<'a> {
    root_fs_type: libc::c_long,
    procfs_fs_type: libc::c_long,
    root_type: FileType,
    root_ino: u64,
    root_mnt_id: u64,
    root_dev_major: u32,
    root_dev_minor: u32,
    parent_mnt_id: u64,
    parent_ino: u64,
    controllers_readable: bool,
    events_absent: bool,
    mountinfo_truncated: bool,
    mountinfo: &'a [u8],
}

fn check_cgroup_root(obs: &RootObservation<'_>) -> Result<(), Error> {
    if obs.root_fs_type != libc::CGROUP2_SUPER_MAGIC
        || obs.procfs_fs_type != libc::PROC_SUPER_MAGIC
        || obs.root_type != FileType::Directory
        || obs.root_ino == 0
        || obs.root_mnt_id == 0
        || (obs.parent_mnt_id == obs.root_mnt_id && obs.parent_ino != obs.root_ino)
        || !obs.controllers_readable
        || !obs.events_absent
        || obs.mountinfo_truncated
        || !is_true_cgroup2_root_mount(
            obs.mountinfo,
            obs.root_mnt_id,
            obs.root_dev_major,
            obs.root_dev_minor,
        )
    {
        return Err(Error::Stale);
    }
    Ok(())
}

pub(super) fn verify_cgroup_root(root: &File, procfs: &File) -> Result<(), Error> {
    let root_fs_type = fs::fstatfs(root).map_err(|_| Error::Stale)?.f_type;
    let procfs_fs_type = fs::fstatfs(procfs).map_err(|_| Error::Stale)?.f_type;
    let mask = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID;
    let root_stat = fs::statx(root, c"", AtFlags::EMPTY_PATH, mask).map_err(|_| Error::Stale)?;
    let parent_stat =
        fs::statx(root, c"..", AtFlags::SYMLINK_NOFOLLOW, mask).map_err(|_| Error::Stale)?;
    if root_stat.stx_mask & mask.bits() != mask.bits()
        || parent_stat.stx_mask & mask.bits() != mask.bits()
    {
        return Err(Error::Stale);
    }
    let controllers_readable = open_component(root, "cgroup.controllers", OFlags::RDONLY).is_ok();
    let events_absent = matches!(
        open_component(root, "cgroup.events", OFlags::RDONLY),
        Err(Errno::NOENT)
    );
    let proc_dir = pid_directory(procfs, rustix::process::getpid()).map_err(|_| Error::Stale)?;
    let mountinfo = read_bounded(
        held(&proc_dir, "mountinfo", OFlags::RDONLY | OFlags::NOFOLLOW)
            .map_err(|_| Error::Stale)?,
        MOUNTINFO_LIMIT,
    )
    .map_err(|_| Error::Stale)?;
    check_cgroup_root(&RootObservation {
        root_fs_type,
        procfs_fs_type,
        root_type: FileType::from_raw_mode(root_stat.stx_mode.into()),
        root_ino: root_stat.stx_ino,
        root_mnt_id: root_stat.stx_mnt_id,
        root_dev_major: root_stat.stx_dev_major,
        root_dev_minor: root_stat.stx_dev_minor,
        parent_mnt_id: parent_stat.stx_mnt_id,
        parent_ino: parent_stat.stx_ino,
        controllers_readable,
        events_absent,
        mountinfo_truncated: mountinfo.truncated,
        mountinfo: &mountinfo.bytes,
    })
}

pub(super) fn parent(root: &File, procfs: &File, scope: &Scope) -> Result<File, Error> {
    parent_with(root, scope, || verify_cgroup_root(root, procfs))
}

pub(super) fn parent_with(
    root: &File,
    scope: &Scope,
    verify_root: impl FnOnce() -> Result<(), Error>,
) -> Result<File, Error> {
    let components = delegation_components(scope)?;
    verify_root()?;
    let root_key = key(root)?;
    let mut seen = vec![root_key];
    let mut directory = root.try_clone().map_err(|_| Error::Stale)?;
    // Path-only hops: the root-owned `actor` is search-only (`0711`) for the installed actor.
    // The returned delegated parent anchors `mkdirat`, `unlinkat`, `statx` and leaf opens only.
    for (name, _, _) in components {
        directory = open_component(&directory, name, TRAVERSE).map_err(|_| Error::Stale)?;
        let current = key(&directory)?;
        if current.mount != root_key.mount
            || current.device != root_key.device
            || seen.contains(&current)
        {
            return Err(Error::Stale);
        }
        seen.push(current);
    }
    if seen.last().copied() != Some(scope.parent) {
        return Err(Error::Stale);
    }
    Ok(directory)
}

/// Opens an owner-created attempt leaf readable: its descriptor reads controls and members.
pub(super) fn open_dir(parent: &File, name: &str) -> rustix::io::Result<File> {
    open_component(parent, name, OFlags::RDONLY | OFlags::DIRECTORY)
}

pub(super) fn attempt_name(name: &str) -> bool {
    name.strip_prefix("lh02-").is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(super) fn create(parent: &File, name: &str) -> rustix::io::Result<()> {
    if !attempt_name(name) {
        return Err(Errno::INVAL);
    }
    fs::mkdirat(parent, name, Mode::RWXU)
}

pub(super) fn remove(parent: &File, name: &str) -> rustix::io::Result<()> {
    if !attempt_name(name) {
        return Err(Errno::INVAL);
    }
    fs::unlinkat(parent, name, AtFlags::REMOVEDIR)
}

struct HeldPermit<'a, T>(&'a T);

impl<T> ControlFence for HeldPermit<'_, T> {
    type Permit<'a>
        = &'a T
    where
        Self: 'a;

    fn permit(&self) -> crate::vm::linux_test_admission::Result<Self::Permit<'_>> {
        Ok(self.0)
    }
}

pub(super) fn validate<T>(
    root: &File,
    procfs: &File,
    scope: &Scope,
    (leaf, name, limits): (&File, &str, Limits),
    check: impl FnOnce(&Hierarchy) -> Result<Resources, Error>,
    permit: &T,
    gate: Gate<'_>,
) -> Result<LeafKey, Error> {
    if !attempt_name(name) {
        return Err(Error::Stale);
    }
    verify_cgroup_root(root, procfs)?;
    let mut components = delegation_components(scope)?;
    components.push((name, ScopeRole::Leaf, Sharing::VmOnly));
    let namespace = u128::from(scope.cgroup_namespace).to_le_bytes();
    let mut controls = HeldCgroup::open(
        root.try_clone().map_err(|_| Error::Stale)?,
        scope.boot,
        namespace,
        &components,
        HeldPermit(permit),
    )
    .map_err(|_| Error::Stale)?;
    controls.verify_path().map_err(|_| Error::Stale)?;
    let hierarchy = controls.hierarchy().clone();
    let [.., actual_parent, actual_leaf] = hierarchy.scopes() else {
        return Err(Error::Stale);
    };
    let (identity, mount) = directory_key(leaf).map_err(|_| Error::Stale)?;
    if actual_leaf.directory != identity
        || actual_parent.directory.volume != scope.parent.device
        || actual_parent.directory.file != u128::from(scope.parent.inode).to_le_bytes()
        || mount != scope.parent.mount
    {
        return Err(Error::Stale);
    }
    let mut resources = check(&hierarchy)?;
    let reserve = admit(
        &mut resources,
        scope.policy_generation,
        limits,
        gate,
        &mut controls,
        &hierarchy,
    )?;
    controls.verify_path().map_err(|_| Error::Stale)?;
    let mut digest = Sha256::new();
    digest.update(resources.generation.to_le_bytes());
    digest.update(resources.peak.vcpus.to_le_bytes());
    digest.update(resources.peak.cpus.control_value().as_bytes());
    Ok(LeafKey {
        kind: LeafKind::Cgroup2Domain,
        directory: key(leaf)?,
        limits,
        ancestor_pids_reserve: limits.pids,
        ancestor_memory_reserve: reserve,
        cpu_policy: Some(digest.finalize().into()),
    })
}

impl Leaf {
    pub(super) fn with_foreign(
        name: &str,
        fd: File,
        key: LeafKey,
        scope: ReservationScope,
        foreign: Arc<AtomicBool>,
    ) -> Self {
        Self {
            name: name.into(),
            fd,
            key,
            scope,
            foreign,
        }
    }

    pub(super) fn duplicate(&self) -> io::Result<Self> {
        Ok(Self {
            fd: self.fd.try_clone()?,
            name: self.name.clone(),
            key: self.key,
            scope: self.scope.clone(),
            foreign: self.foreign.clone(),
        })
    }

    pub(super) fn foreign(&self) -> bool {
        self.foreign.load(Ordering::Acquire)
    }

    /// The shared sticky flag, for the watchdog's attribution slot (contract 6).
    pub(super) fn foreign_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.foreign)
    }

    pub(super) fn mark_foreign(&self) {
        self.foreign.store(true, Ordering::Release);
    }

    pub(super) fn rebind(&self, root: &File, procfs: &File, scope: &Scope) -> Result<File, Error> {
        let parent = parent(root, procfs, scope)?;
        let current = open_dir(&parent, &self.name).map_err(|_| Error::Stale)?;
        if key(&current)? != self.key.directory || key(&self.fd)? != self.key.directory {
            return Err(Error::Stale);
        }
        Ok(parent)
    }

    pub(super) fn target(&self) -> Result<CgroupLeaf, Error> {
        CgroupLeaf::new(self.fd.try_clone().map_err(|_| Error::Stale)?.into())
            .map_err(|_| Error::Stale)
    }

    pub(super) fn populated(&self) -> io::Result<bool> {
        populated_fd(&self.fd)
    }

    pub(super) fn members(&self, pid: Option<u32>) -> io::Result<Members> {
        members_fd(&self.fd, &self.foreign, pid)
    }

    /// Verify that a leaf with no authorized member has no tasks, no
    /// descendants, and `populated=0`. Positive population latches the shared
    /// sticky foreign flag before returning.
    pub(super) fn check_empty_no_member(&self) -> io::Result<bool> {
        check_empty_no_member_fd(&self.fd, &self.foreign)
    }

    pub(super) fn kill(&self) -> io::Result<()> {
        if self.foreign() {
            return Err(invalid());
        }
        let mut kill = open_component(&self.fd, "cgroup.kill", OFlags::WRONLY)?;
        if kill.write(b"1")? != 1 {
            return Err(invalid());
        }
        Ok(())
    }
}

fn read_fd(dir: &File, name: &str) -> io::Result<String> {
    read_text(open_component(dir, name, OFlags::RDONLY)?, 4096)
}

fn populated_fd(dir: &File) -> io::Result<bool> {
    match field(&read_fd(dir, "cgroup.events")?, "populated")? {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(invalid()),
    }
}

pub(super) fn members_fd(
    dir: &File,
    foreign: &AtomicBool,
    pid: Option<u32>,
) -> io::Result<Members> {
    let stat = read_fd(dir, "cgroup.stat")?;
    let descendants = field(&stat, "nr_descendants")?
        .parse::<u64>()
        .map_err(|_| invalid())?;
    let members = if descendants == 0 {
        let procs = read_bounded(open_component(dir, "cgroup.procs", OFlags::RDONLY)?, 4096)?;
        classify_procs(&procs.bytes, procs.truncated, pid)?
    } else {
        Members::Foreign
    };
    if members == Members::Foreign {
        foreign.store(true, Ordering::Release);
    }
    if foreign.load(Ordering::Acquire) {
        return Ok(Members::Foreign);
    }
    Ok(members)
}

fn check_empty_no_member_fd(dir: &File, foreign: &AtomicBool) -> io::Result<bool> {
    if members_fd(dir, foreign, None)? != Members::Empty {
        return Ok(false);
    }
    if populated_fd(dir)? {
        foreign.store(true, Ordering::Release);
        return Ok(false);
    }
    Ok(!foreign.load(Ordering::Acquire))
}

fn field<'a>(text: &'a str, key: &str) -> io::Result<&'a str> {
    let mut values = text.lines().filter_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then_some(value)
    });
    let value = values.next().ok_or_else(invalid)?;
    if values.next().is_some() {
        return Err(invalid());
    }
    Ok(value)
}

fn classify_procs(bytes: &[u8], truncated: bool, exact: Option<u32>) -> io::Result<Members> {
    if !truncated {
        let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
        return classify_members(text, exact);
    }
    // Preserve the bounded read while classifying conclusive foreign PIDs from
    // the prefix, and conservatively quarantine any over-limit cgroup.procs
    // listing so overflowed membership evidence is never discarded.
    if let Some(end) = bytes.iter().rposition(|&b| b == b'\n') {
        let mut seen_exact = false;
        for line in bytes[..end].split(|&b| b == b'\n') {
            if let Some(pid) = std::str::from_utf8(line)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&pid| pid > 0)
            {
                if Some(pid) != exact || seen_exact {
                    return Ok(Members::Foreign);
                }
                seen_exact = true;
            }
        }
    }
    Ok(Members::Foreign)
}

fn classify_members(pids: &str, exact: Option<u32>) -> io::Result<Members> {
    let mut ids = pids.lines();
    let Some(first) = ids.next() else {
        return Ok(Members::Empty);
    };
    let first = first.parse::<u32>().map_err(|_| invalid())?;
    if first == 0 {
        return Err(invalid());
    }
    if Some(first) == exact && ids.next().is_none() {
        Ok(Members::Exact)
    } else {
        Ok(Members::Foreign)
    }
}

fn admit(
    resources: &mut Resources,
    generation: u64,
    limits: Limits,
    gate: Gate<'_>,
    controls: &mut impl crate::vm::linux_test_admission::HeldControls,
    hierarchy: &Hierarchy,
) -> Result<u64, Error> {
    let identity = hierarchy.scopes().last().ok_or(Error::Stale)?.directory;
    if matches!(gate, Gate::Install)
        && (resources.peak.leaf_overhead.is_none() || resources.peak.tasks == u64::MAX)
    {
        install_peak(&mut resources.peak, limits)?;
    }
    if gate.child().is_some() && resources.host.child_affinity.is_none() {
        return Err(Error::Stale);
    }
    let check = ResourceCheck::new(
        &resources.host,
        &resources.peak,
        resources.policy,
        resources.recipe_ram,
    )
    .map_err(|_| Error::Capacity)?;
    if resources.generation != generation
        || check.limits.memory != limits.memory
        || check.limits.tasks != limits.pids
        || limits.swap != 0
    {
        return Err(Error::Stale);
    }
    if matches!(gate, Gate::Install) {
        check
            .limits
            .install(controls, identity)
            .map_err(|_| Error::Stale)?;
    } else {
        check
            .limits
            .verify(controls, identity)
            .map_err(|_| Error::Stale)?;
    }
    check
        .check(controls, hierarchy)
        .map_err(|_| Error::Capacity)?;
    Ok(check.reserve)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom};

    #[test]
    fn only_the_original_child_and_no_descendants_permit_group_kill() {
        assert_eq!(classify_members("12\n", Some(12)).unwrap(), Members::Exact);
        for pids in ["12\n13\n", "13\n", "12\n12\n"] {
            assert_eq!(classify_members(pids, Some(12)).unwrap(), Members::Foreign);
        }
        assert_eq!(classify_members("", Some(12)).unwrap(), Members::Empty);
        assert!(classify_members("bad\n", Some(12)).is_err());
        assert!(classify_members("0\n", Some(12)).is_err());
    }

    #[test]
    fn oversized_cgroup_procs_reads_quarantine_from_prefix_and_overflow() {
        use std::fmt::Write as _;

        let mut oversized = String::from("12\n");
        for pid in 100..1500 {
            writeln!(oversized, "{pid}").unwrap();
        }
        assert!(oversized.len() > 4096);
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(oversized.as_bytes()).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();

        let bounded = read_bounded(file, 4096).unwrap();
        assert!(bounded.truncated);
        assert_eq!(bounded.bytes.len(), 4096);
        assert_eq!(
            classify_procs(&bounded.bytes, bounded.truncated, Some(12)).unwrap(),
            Members::Foreign
        );
        assert_eq!(
            classify_procs(&bounded.bytes, bounded.truncated, None).unwrap(),
            Members::Foreign
        );

        // Even an over-limit prefix without a newline conservatively quarantines.
        assert_eq!(
            classify_procs(&vec![b'9'; 4096], true, Some(12)).unwrap(),
            Members::Foreign
        );
        // A bounded read within limit still rejects malformed data.
        assert!(classify_procs(b"bad\n", false, Some(12)).is_err());
    }

    #[test]
    fn population_only_occupancy_on_no_member_leaf_latches_sticky_foreign() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cgroup.stat"), "nr_descendants 0\n").unwrap();
        std::fs::write(dir.path().join("cgroup.procs"), "").unwrap();
        std::fs::write(dir.path().join("cgroup.events"), "populated 1\n").unwrap();

        let fd = File::open(dir.path()).unwrap();
        let foreign = AtomicBool::new(false);
        assert!(!check_empty_no_member_fd(&fd, &foreign).unwrap());
        assert!(foreign.load(Ordering::Acquire));

        // Even after population clears, the latched foreign flag remains sticky.
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\n").unwrap();
        assert!(!check_empty_no_member_fd(&fd, &foreign).unwrap());
        assert!(foreign.load(Ordering::Acquire));
    }

    #[test]
    fn delegation_components_requires_enrolled_unit_and_mountinfo_requires_true_cgroup2_root() {
        let mut scope = Scope {
            host: [1; 16],
            boot: [2; 16],
            policy_generation: 1,
            unit: "arxcovo.service".into(),
            invocation: [3; 16],
            delegation: "system.slice/arxcovo.service/work".into(),
            parent: DirectoryKey {
                mount: 10,
                device: 20,
                inode: 30,
            },
            cgroup_namespace: 40,
            pid_namespace: 50,
            owner: crate::vm::linux_kvm_worker::Owner {
                uid: 1000,
                gid: 1000,
            },
            owner_provenance: Some([4; 32]),
        };
        let components = delegation_components(&scope).unwrap();
        assert_eq!(
            components,
            vec![
                ("system.slice", ScopeRole::Slice, Sharing::Owner),
                ("arxcovo.service", ScopeRole::InstalledUnit, Sharing::VmOnly),
                ("work", ScopeRole::Delegation, Sharing::VmOnly),
            ]
        );

        scope.unit = "other.service".into();
        assert_eq!(delegation_components(&scope), Err(Error::Stale));

        let mut mountinfo = Vec::new();
        mountinfo.extend_from_slice(
            b"31 22 0:27 / /tmp/nonutf8-\xff rw - tmpfs tmpfs rw\n\
              28 22 0:25 / /sys/fs/my\\040cgroup rw,nosuid,nodev,noexec shared:4 - cgroup2 cgroup2 rw,nsdelegate\n\
              29 22 0:25 /user.slice /tmp/fake-cgroup rw - cgroup2 cgroup2 rw\n\
              30 22 0:26 / /tmp rw - tmpfs tmpfs rw\n",
        );
        assert!(is_true_cgroup2_root_mount(&mountinfo, 28, 0, 25));
        assert!(!is_true_cgroup2_root_mount(&mountinfo, 29, 0, 25));
        assert!(!is_true_cgroup2_root_mount(&mountinfo, 30, 0, 26));
        assert!(!is_true_cgroup2_root_mount(&mountinfo, 28, 0, 99));
        assert!(!is_true_cgroup2_root_mount(&mountinfo, 99, 0, 25));

        let duplicate = b"\
28 22 0:25 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
28 22 0:25 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
        assert!(!is_true_cgroup2_root_mount(duplicate, 28, 0, 25));
    }

    #[test]
    fn pre_write_parent_distinguishes_true_cgroup2_root_from_subtrees_and_unit_mismatch() {
        let mountinfo = b"\
31 22 0:27 / /tmp/nonutf8-\xff rw - tmpfs tmpfs rw\n\
28 22 0:25 / /sys/fs/my\\040cgroup rw,nosuid,nodev,noexec shared:4 - cgroup2 cgroup2 rw,nsdelegate\n\
29 22 0:25 /user.slice /tmp/fake-cgroup rw - cgroup2 cgroup2 rw\n";
        let dir = tempfile::tempdir().unwrap();
        let candidate_parent = dir.path().join("system.slice").join("arxcovo.service");
        std::fs::create_dir_all(&candidate_parent).unwrap();
        let root_fd = File::open(dir.path()).unwrap();
        let parent_fd = File::open(&candidate_parent).unwrap();
        let mut scope = Scope {
            host: [1; 16],
            boot: [2; 16],
            policy_generation: 1,
            unit: "arxcovo.service".into(),
            invocation: [3; 16],
            delegation: "system.slice/arxcovo.service".into(),
            parent: key(&parent_fd).unwrap(),
            cgroup_namespace: 40,
            pid_namespace: 50,
            owner: crate::vm::linux_kvm_worker::Owner {
                uid: 1000,
                gid: 1000,
            },
            owner_provenance: Some([4; 32]),
        };

        let genuine = RootObservation {
            root_fs_type: libc::CGROUP2_SUPER_MAGIC,
            procfs_fs_type: libc::PROC_SUPER_MAGIC,
            root_type: FileType::Directory,
            root_ino: 1,
            root_mnt_id: 28,
            root_dev_major: 0,
            root_dev_minor: 25,
            parent_mnt_id: 22,
            parent_ino: 2,
            controllers_readable: true,
            events_absent: true,
            mountinfo_truncated: false,
            mountinfo,
        };
        assert!(parent_with(&root_fd, &scope, || check_cgroup_root(&genuine)).is_ok());

        for rejected in [
            RootObservation {
                parent_mnt_id: 28,
                parent_ino: 99,
                ..genuine
            },
            RootObservation {
                events_absent: false,
                ..genuine
            },
            RootObservation {
                root_mnt_id: 29,
                ..genuine
            },
            RootObservation {
                mountinfo_truncated: true,
                ..genuine
            },
        ] {
            assert_eq!(
                parent_with(&root_fd, &scope, || check_cgroup_root(&rejected)).unwrap_err(),
                Error::Stale
            );
        }

        // Inconsistent enrolled unit fails before root verification or mkdirat.
        scope.unit = "other.service".into();
        let mut root_checked = false;
        assert_eq!(
            parent_with(&root_fd, &scope, || {
                root_checked = true;
                check_cgroup_root(&genuine)
            })
            .unwrap_err(),
            Error::Stale
        );
        assert!(!root_checked);
        assert!(
            std::fs::read_dir(&candidate_parent)
                .unwrap()
                .next()
                .is_none()
        );
    }

    /// ADR 0101 D2-2 handover modes as the non-root actor sees them: root keeps `actor`
    /// search-only (`0711`) and `actor/process` inaccessible; the walk stays path-only.
    #[test]
    fn parent_walk_crosses_a_search_only_actor_and_still_refuses_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        struct Restore(Vec<std::path::PathBuf>);
        impl Drop for Restore {
            fn drop(&mut self) {
                for path in &self.0 {
                    let mode = std::fs::Permissions::from_mode(0o700);
                    let _ = std::fs::set_permissions(path, mode);
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("system.slice/arxd.service");
        let actor = unit.join("actor");
        std::fs::create_dir_all(actor.join("process")).unwrap();
        std::fs::create_dir_all(actor.join("workloads")).unwrap();
        symlink(&actor, unit.join("linked")).unwrap();
        let root_fd = File::open(dir.path()).unwrap();
        let workloads = key(&File::open(actor.join("workloads")).unwrap()).unwrap();
        let modes = [(actor.clone(), 0o111), (actor.join("process"), 0o000)];
        let _restore = Restore(modes.iter().map(|(path, _)| path.clone()).collect());
        for (path, mode) in &modes {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode)).unwrap();
        }
        let mut scope = Scope {
            host: [1; 16],
            boot: [2; 16],
            policy_generation: 1,
            unit: "arxd.service".into(),
            invocation: [3; 16],
            delegation: "system.slice/arxd.service/actor/workloads".into(),
            parent: workloads,
            cgroup_namespace: 40,
            pid_namespace: 50,
            owner: crate::vm::linux_kvm_worker::Owner {
                uid: 1000,
                gid: 1000,
            },
            owner_provenance: Some([4; 32]),
        };
        if !rustix::process::geteuid().is_root() {
            let held_unit = File::open(&unit).unwrap();
            assert_eq!(open_dir(&held_unit, "actor").unwrap_err(), Errno::ACCESS);
        }
        let parent = parent_with(&root_fd, &scope, || Ok(())).unwrap();
        assert_eq!(key(&parent).unwrap(), workloads);
        let name = "lh02-0123456789abcdef0123456789abcdef";
        create(&parent, name).unwrap();
        let leaf = open_dir(&parent, name).unwrap();
        assert_ne!(key(&leaf).unwrap(), workloads);
        remove(&parent, name).unwrap();
        assert_eq!(open_dir(&parent, name).unwrap_err(), Errno::NOENT);

        scope.delegation = "system.slice/arxd.service/linked/workloads".into();
        assert_eq!(
            parent_with(&root_fd, &scope, || Ok(())).unwrap_err(),
            Error::Stale
        );
    }

    #[test]
    fn fresh_unlimited_controls_install_finite_demand_and_require_exact_readback() {
        use crate::vm::linux_test_admission::{Control, tests::qualifier_controls};
        let budget = crate::vm::linux_storage::native::installed::derived_budget().unwrap();
        let limits = Limits {
            pids: budget.pids,
            memory: budget.memory,
            swap: budget.swap,
        };
        for drift in [
            None,
            Some(Control::MemoryMax),
            Some(Control::PidsMax),
            Some(Control::SwapMax),
        ] {
            qualifier_controls(drift, |controls, hierarchy, host, mut peak| {
                peak.guest_bytes = budget.memory - (256 << 20);
                peak.leaf_overhead = None;
                peak.tasks = u64::MAX;
                peak.external_overhead = Some(0);
                peak.vcpus = 1;
                peak.cpus = crate::vm::linux_test_admission::Cpus::parse(b"0").unwrap();
                let mut resources = Resources {
                    generation: 1,
                    host,
                    recipe_ram: peak.guest_bytes,
                    peak,
                    policy: VmPolicy::default(),
                };
                let installed = admit(
                    &mut resources,
                    1,
                    limits,
                    Gate::Install,
                    controls,
                    hierarchy,
                );
                assert_eq!(installed.is_ok(), drift.is_none());
                assert_eq!(resources.peak.tasks, 64);
                assert_eq!(resources.peak.leaf_overhead, Some(256 << 20));
                if drift.is_none() {
                    admit(
                        &mut resources,
                        1,
                        limits,
                        Gate::BeforeBirth,
                        controls,
                        hierarchy,
                    )
                    .unwrap();
                }
            });
        }
    }
}
