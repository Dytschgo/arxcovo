//! Trusted boot-local enrollment for a dedicated Linux TEST filesystem.
//! The proof source must independently qualify the hard bound, backing reserve
//! and filesystem type. Capacity counters alone cannot supply that evidence.

use super::super::{
    Capacity, Directory, DirectoryIdentity, FilesystemScope, HeldDirectories, NativeRefusal,
    Sample, UNKNOWN, VmPolicy,
};
use crate::vm::{ArtifactEvidence, Id, PairSlots, paths::ArtifactPin};
use sha2::{Digest, Sha256};
use std::{
    num::NonZeroU64,
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum FilesystemType {
    Ext4,
    Xfs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct HardBound {
    pub(in crate::vm::linux_storage) revision: Id,
    pub(in crate::vm::linux_storage) workspace: DirectoryIdentity,
    pub(in crate::vm::linux_storage) outer: DirectoryIdentity,
    pub(in crate::vm::linux_storage) filesystem: FilesystemType,
    pub(in crate::vm::linux_storage) workspace_uuid: Id,
    pub(in crate::vm::linux_storage) outer_metadata_floor: NonZeroU64,
    pub(in crate::vm::linux_storage) bytes: u64,
}

#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct EnrollmentPaths<'a> {
    pub(in crate::vm::linux_storage) workspace: &'a Path,
    pub(in crate::vm::linux_storage) outer: &'a Path,
    pub(in crate::vm::linux_storage) golden: &'a Path,
}

/// Obtained independently by protected provisioning before inspecting a candidate.
#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct OuterEnrollment<'a> {
    pub(in crate::vm::linux_storage) primary_gid: u32,
    pub(in crate::vm::linux_storage) image_names: [&'a [u8]; 2],
    pub(in crate::vm::linux_storage) fsid: Id,
    pub(in crate::vm::linux_storage) tree: u64,
    pub(in crate::vm::linux_storage) uuid: Id,
    pub(in crate::vm::linux_storage) incarnation: Id,
    pub(in crate::vm::linux_storage) mount_root: &'a Path,
    pub(in crate::vm::linux_storage) mountpoint: &'a Path,
    pub(in crate::vm::linux_storage) mount_flags: &'a [u8],
    pub(in crate::vm::linux_storage) super_flags: &'a [u8],
    pub(in crate::vm::linux_storage) metadata_profile: u64,
    pub(in crate::vm::linux_storage) pending_metadata: u64,
}

#[cfg(target_os = "linux")]
pub(in crate::vm::linux_storage) fn outer_access(
    directory: std::os::fd::BorrowedFd<'_>,
    stat: &rustix::fs::Stat,
    primary_gid: u32,
) -> bool {
    stat.st_uid == 0
        && primary_gid != 0
        && stat.st_gid == primary_gid
        && stat.st_mode & 0o7777 == 0o750
        && [c"system.posix_acl_access", c"system.posix_acl_default"]
            .into_iter()
            .all(|name| {
                rustix::fs::fgetxattr_query(directory, name) == Err(rustix::io::Errno::NODATA)
            })
}

pub(in crate::vm::linux_storage) struct Enrollment<'a> {
    pub(in crate::vm::linux_storage) paths: EnrollmentPaths<'a>,
    pub(in crate::vm::linux_storage) outer: OuterEnrollment<'a>,
    pub(in crate::vm::linux_storage) boot: Id,
    pub(in crate::vm::linux_storage) bound: HardBound,
    pub(in crate::vm::linux_storage) golden: DirectoryIdentity,
    pub(in crate::vm::linux_storage) golden_pins: [ArtifactPin; 2],
    pub(in crate::vm::linux_storage) authority_revision: Id,
    pub(in crate::vm::linux_storage) scope: FilesystemScope,
}

pub(in crate::vm::linux_storage) struct LiveProvisioning {
    pub(in crate::vm::linux_storage) boot: Id,
    pub(in crate::vm::linux_storage) hard_bound: Option<HardBound>,
}

#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct GoldenRoot {
    pub(in crate::vm::linux_storage) identity: DirectoryIdentity,
    pub(in crate::vm::linux_storage) read_only: bool,
}

/// The issuer keeps topology maintenance excluded until this lease is dropped.
pub(in crate::vm::linux_storage) trait MetadataPermit {
    fn check(&self) -> Result<(), NativeRefusal>;
}

pub(in crate::vm::linux_storage) trait EnrollmentEvidence:
    HeldDirectories
{
    /// Read the independently qualified bound for the live descriptors. A
    /// dedicated volume must have a verified hard maximum and protected
    /// backing reserve. Unqualified storage reports no hard bound.
    fn provisioning(&self) -> Result<LiveProvisioning, NativeRefusal>;

    /// Require an independently coherent metadata observation for allocation.
    /// Cleanup uses provisioning and identity only.
    fn hold_metadata(
        &self,
        remaining_inodes: u64,
    ) -> Result<Box<dyn MetadataPermit + '_>, NativeRefusal>;

    /// Resolve the configured path without symlinks or magic links. Compare
    /// the current name with the descriptor we would use for effects.
    fn resolve(
        &self,
        directory: Directory,
        path: &Path,
    ) -> Result<DirectoryIdentity, NativeRefusal>;

    /// Resolve the golden from the enrolled path and verify its held mount.
    fn golden(&self, path: &Path) -> Result<GoldenRoot, NativeRefusal>;

    fn verify_golden_pair(
        &self,
        slots: PairSlots,
        proof: [ArtifactEvidence; 2],
    ) -> Result<(), NativeRefusal>;
}

impl Enrollment<'_> {
    pub(in crate::vm::linux_storage) fn golden_disk_path(&self, key: Id) -> PathBuf {
        self.paths.golden.join(format!("{}.disk", hex::encode(key)))
    }

    pub(in crate::vm::linux_storage) fn check_binding(
        &self,
        held: &dyn EnrollmentEvidence,
    ) -> Result<(), NativeRefusal> {
        let paths = self.paths;
        if self.boot == [0; 16]
            || self.bound.revision == [0; 16]
            || self.bound.workspace_uuid == [0; 16]
            || self.authority_revision == [0; 16]
            || self
                .golden_pins
                .iter()
                .any(|pin| pin.size == 0 || pin.size > self.bound.bytes)
            || self.scope.workspace != self.bound.workspace
            || self.scope.outer != self.bound.outer
            || self.scope.filesystem_bytes.get() > self.bound.bytes
            || !absolute_root(paths.workspace)
            || !absolute_root(paths.outer)
            || !valid_golden_root(paths.golden)
            || self.outer.primary_gid == 0
            || self.outer.image_names[0] == self.outer.image_names[1]
            || self.outer.image_names.iter().any(|name| {
                name.is_empty() || name.contains(&b'/') || matches!(*name, b"." | b"..")
            })
            || self.outer.fsid == [0; 16]
            || self.outer.uuid == [0; 16]
            || self.outer.incarnation == [0; 16]
            || self.outer.tree < 256
            || !disjoint(paths.workspace, paths.golden)
            || !disjoint(paths.workspace, paths.outer)
            || !disjoint(paths.golden, paths.outer)
            || !valid_mount_path(self.outer.mount_root)
            || !valid_mount_path(self.outer.mountpoint)
            || !paths.outer.starts_with(self.outer.mountpoint)
            || self.golden.mount == self.bound.workspace.mount
            || self.golden.device == self.bound.workspace.device
        {
            return Err(UNKNOWN);
        }
        self.scope.verify(held)?;
        let live = held.provisioning()?;
        let golden = held.golden(paths.golden)?;
        if live.boot != self.boot
            || live.hard_bound != Some(self.bound)
            || golden.identity != self.golden
            || !golden.read_only
            || held.resolve(Directory::Workspace, paths.workspace)? != self.bound.workspace
            || held.resolve(Directory::Outer, paths.outer)? != self.bound.outer
        {
            return Err(UNKNOWN);
        }
        Ok(())
    }

    pub(in crate::vm::linux_storage) fn capacity<'held>(
        &self,
        held: &'held dyn EnrollmentEvidence,
        policy: VmPolicy,
        remaining_inodes: u64,
        now: impl Fn() -> Instant,
    ) -> Result<(Capacity, Box<dyn MetadataPermit + 'held>), NativeRefusal> {
        let captured = now();
        self.check_binding(held)?;
        let sample = Sample::read(held, self.scope, captured)?;
        self.check_binding(held)?;
        if sample
            .workspace
            .available_inodes
            .checked_sub(remaining_inodes)
            .is_none_or(|free| free < self.scope.workspace_inode_floor.get())
        {
            return Err(UNKNOWN);
        }
        let metadata = held.hold_metadata(remaining_inodes)?;
        metadata.check()?;
        if sample.outer.available_bytes < policy.free_floor || self.bound.bytes > policy.disk_cap {
            return Err(UNKNOWN);
        }
        Ok((sample.capacity(held, policy, now)?, metadata))
    }

    /// Stable installation identity. A fresh boot may change kernel identities
    /// without changing the enrolled volume, backing or read-only golden.
    pub(in crate::vm::linux_storage) fn journal_binding(&self) -> [u8; 32] {
        let mut digest = Sha256::new()
            .chain_update(b"arxcovo.linux-test-journal.v2\0")
            .chain_update(self.bound.revision)
            .chain_update(match self.bound.filesystem {
                FilesystemType::Ext4 => b"ext4",
                FilesystemType::Xfs => b"xfs\0",
            })
            .chain_update(self.bound.workspace_uuid)
            .chain_update(self.authority_revision)
            .chain_update(self.outer.fsid)
            .chain_update(self.outer.tree.to_be_bytes())
            .chain_update(self.outer.uuid)
            .chain_update(self.outer.incarnation)
            .chain_update(self.outer.metadata_profile.to_be_bytes())
            .chain_update(self.outer.pending_metadata.to_be_bytes())
            .chain_update(self.scope.filesystem_bytes.get().to_be_bytes())
            .chain_update(self.bound.outer_metadata_floor.get().to_be_bytes())
            .chain_update(self.bound.bytes.to_be_bytes())
            .chain_update(self.scope.workspace_inode_floor.get().to_be_bytes());
        for pin in self.golden_pins {
            digest.update(pin.size.to_be_bytes());
            digest.update(pin.sha256);
        }
        for field in [
            self.paths.workspace.as_os_str().as_encoded_bytes(),
            self.paths.outer.as_os_str().as_encoded_bytes(),
            self.paths.golden.as_os_str().as_encoded_bytes(),
            self.outer.mount_root.as_os_str().as_encoded_bytes(),
            self.outer.mountpoint.as_os_str().as_encoded_bytes(),
            self.outer.mount_flags,
            self.outer.super_flags,
        ] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field);
        }
        digest.finalize().into()
    }

    /// Bind each writer to exact boot-local descriptor and mount identities.
    pub(in crate::vm::linux_storage) fn binding(&self) -> [u8; 32] {
        let mut digest = Sha256::new()
            .chain_update(b"arxcovo.linux-test-writer.v2\0")
            .chain_update(self.journal_binding())
            .chain_update(self.boot);
        for identity in [self.bound.workspace, self.bound.outer, self.golden] {
            digest.update(identity.mount.to_be_bytes());
            digest.update(identity.device.0.to_be_bytes());
            digest.update(identity.device.1.to_be_bytes());
            digest.update(identity.inode.to_be_bytes());
        }
        digest.finalize().into()
    }
}

fn absolute_root(path: &Path) -> bool {
    // Use the raw spelling to reject dot components and repeated separators
    // before Path's component iterator can normalize them.
    let Some(rest) = path.as_os_str().as_encoded_bytes().strip_prefix(b"/") else {
        return false;
    };
    rest.split(|byte| *byte == b'/').all(|component| {
        !component.is_empty()
            && component != b"."
            && component != b".."
            && !component.contains(&0)
            && !component.contains(&b'\\')
    })
}

fn valid_golden_root(path: &Path) -> bool {
    // Windows tests stage real backing files on a disposable drive path.
    #[cfg(all(test, windows))]
    if matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_))
    ) {
        return path.is_absolute();
    }
    absolute_root(path)
}

fn valid_mount_path(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes() == b"/" || absolute_root(path)
}

fn disjoint(left: &Path, right: &Path) -> bool {
    !left.starts_with(right) && !right.starts_with(left)
}
