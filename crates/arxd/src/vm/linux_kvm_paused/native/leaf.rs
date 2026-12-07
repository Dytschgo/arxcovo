//! Held cgroup2 operations for the qualifier's single attempt leaf.
#![forbid(unsafe_code)]

use rustix::{
    fs::{self, AtFlags, Mode, OFlags},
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
    linux_cgroup_controls::{ControlFence, HeldCgroup, directory_key, open_component},
    linux_cgroup_spawn::native::CgroupLeaf,
    linux_kvm_worker::{DirectoryKey, Error, LeafKey, LeafKind, Limits, Scope, component},
    linux_test_admission::{Hierarchy, HostSample, Peak, ResourceCheck, ScopeRole, Sharing},
};

use super::process::{invalid, read_bounded, read_text};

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

pub(super) fn parent(root: &File, scope: &Scope) -> Result<File, Error> {
    let mut directory = root.try_clone().map_err(|_| Error::Stale)?;
    if !scope.valid()
        || fs::fstatfs(root).map_err(|_| Error::Stale)?.f_type != libc::CGROUP2_SUPER_MAGIC
    {
        return Err(Error::Stale);
    }
    for name in scope.delegation.split('/') {
        if !component(name) {
            return Err(Error::Stale);
        }
        directory = open_dir(&directory, name).map_err(|_| Error::Stale)?;
    }
    if key(&directory)? != scope.parent {
        return Err(Error::Stale);
    }
    Ok(directory)
}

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
    scope: &Scope,
    (leaf, name, limits): (&File, &str, Limits),
    check: impl FnOnce(&Hierarchy) -> Result<Resources, Error>,
    permit: &T,
    gate: Gate<'_>,
) -> Result<LeafKey, Error> {
    if !attempt_name(name) {
        return Err(Error::Stale);
    }
    let mut components = Vec::new();
    let mut seen_unit = false;
    for component in scope.delegation.split('/') {
        let role = if seen_unit {
            ScopeRole::Delegation
        } else if component == scope.unit {
            seen_unit = true;
            ScopeRole::InstalledUnit
        } else {
            ScopeRole::Slice
        };
        components.push((
            component,
            role,
            if seen_unit {
                Sharing::VmOnly
            } else {
                Sharing::Owner
            },
        ));
    }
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
    let resources = check(&hierarchy)?;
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
    if resources.generation != scope.policy_generation
        || check.limits.memory != limits.memory
        || check.limits.tasks != limits.pids
        || limits.swap != 0
    {
        return Err(Error::Stale);
    }
    if matches!(gate, Gate::Install) {
        check
            .limits
            .install(&mut controls, identity)
            .map_err(|_| Error::Stale)?;
    } else {
        check
            .limits
            .verify(&controls, identity)
            .map_err(|_| Error::Stale)?;
    }
    check
        .check(&controls, &hierarchy)
        .map_err(|_| Error::Capacity)?;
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
        ancestor_memory_reserve: check.reserve,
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

    pub(super) fn mark_foreign(&self) {
        self.foreign.store(true, Ordering::Release);
    }

    pub(super) fn rebind(&self, root: &File, scope: &Scope) -> Result<File, Error> {
        let parent = parent(root, scope)?;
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

fn members_fd(dir: &File, foreign: &AtomicBool, pid: Option<u32>) -> io::Result<Members> {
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
}
