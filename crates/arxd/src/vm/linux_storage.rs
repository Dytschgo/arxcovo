//! Capacity evidence for an already enrolled, dedicated Linux TEST filesystem.
//! Enrollment must establish the filesystem's hard bound, its independently
//! held backing filesystem, and custody of all writable paths. Space counters
//! alone cannot establish any of those facts or qualify a hard-quota domain.

use super::{
    Capacity, VmPolicy,
    runtime::{self, NativeRefusal},
};
use std::{num::NonZeroU64, time::Instant};

mod clone;
#[path = "linux_storage/preparation/ledger.rs"]
mod preparation;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) use preparation::boot::BootFiles;
#[cfg(any(test, target_os = "linux"))]
pub(crate) use preparation::verify_recorded_preparation;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod native;

const UNKNOWN: NativeRefusal = NativeRefusal::DiskCeilingUnverified;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryIdentity {
    mount: u64,
    device: (u32, u32),
    inode: u64,
}

/// Boot-local enrollment for one dedicated filesystem and its backing reserve.
#[derive(Clone, Copy)]
struct FilesystemScope {
    workspace: DirectoryIdentity,
    outer: DirectoryIdentity,
    /// Expected filesystem capacity (total fragments in bytes).
    filesystem_bytes: NonZeroU64,
    workspace_inode_floor: NonZeroU64,
}

impl FilesystemScope {
    fn verify(self, held: &dyn HeldDirectories) -> Result<(), NativeRefusal> {
        if self.workspace.mount == self.outer.mount
            || self.workspace.device == self.outer.device
            || held.identity(Directory::Workspace)? != self.workspace
            || held.identity(Directory::Outer)? != self.outer
        {
            return Err(UNKNOWN);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Directory {
    Workspace,
    Outer,
}

trait HeldDirectories {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal>;
    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal>;

    /// The held outer descriptor must positively identify Btrfs.
    fn outer_is_btrfs(&self) -> Result<bool, NativeRefusal> {
        Ok(false)
    }
}

#[derive(Clone, Copy)]
struct Counters {
    fragment_bytes: u64,
    blocks: u64,
    blocks_free: u64,
    blocks_available: u64,
    inodes: u64,
    inodes_free: u64,
    inodes_available: u64,
    read_only: bool,
}

struct Space {
    total_bytes: u64,
    used_bytes: u64,
    available_bytes: u64,
    available_inodes: u64,
}

impl Counters {
    fn has_dynamic_inodes(self) -> bool {
        (self.inodes, self.inodes_free, self.inodes_available) == (0, 0, 0)
    }

    fn space(self, outer_dynamic_inodes: bool) -> Result<Space, NativeRefusal> {
        if self.read_only
            || self.fragment_bytes == 0
            || self.blocks == 0
            || self.blocks_available > self.blocks_free
            || self.blocks_free > self.blocks
            || (self.inodes == 0 && !outer_dynamic_inodes)
            || self.inodes == u64::MAX
            || self.inodes_available > self.inodes_free
            || self.inodes_free > self.inodes
        {
            return Err(UNKNOWN);
        }
        let bytes = |blocks: u64| blocks.checked_mul(self.fragment_bytes).ok_or(UNKNOWN);
        Ok(Space {
            total_bytes: bytes(self.blocks)?,
            used_bytes: bytes(self.blocks - self.blocks_free)?,
            available_bytes: bytes(self.blocks_available)?,
            available_inodes: self.inodes_available,
        })
    }
}

struct Sample {
    scope: FilesystemScope,
    captured: Instant,
    workspace: Space,
    outer: Space,
}

impl Sample {
    fn read(
        held: &dyn HeldDirectories,
        scope: FilesystemScope,
        captured: Instant,
    ) -> Result<Self, NativeRefusal> {
        scope.verify(held)?;
        let workspace = held.counters(Directory::Workspace)?.space(false)?;
        let outer = held.counters(Directory::Outer)?;
        let dynamic = outer.has_dynamic_inodes() && held.outer_is_btrfs()?;
        Ok(Self {
            scope,
            captured,
            workspace,
            outer: outer.space(dynamic)?,
        })
    }

    fn capacity(
        &self,
        held: &dyn HeldDirectories,
        policy: VmPolicy,
        now: impl FnOnce() -> Instant,
    ) -> Result<Capacity, NativeRefusal> {
        let scope = self.scope;
        scope.verify(held)?;
        // Check age after the last descriptor inspection, starting before the
        // first one. A slow read cannot acquire a fresh timestamp on return.
        runtime::fresh_observation(self.captured, now(), UNKNOWN)?;
        if self.workspace.total_bytes != scope.filesystem_bytes.get()
            || self.workspace.available_inodes < scope.workspace_inode_floor.get()
        {
            return Err(UNKNOWN);
        }
        runtime::capacity(
            self.workspace.used_bytes,
            self.workspace.available_bytes,
            self.outer.available_bytes,
            self.workspace.total_bytes,
            policy.disk_cap,
            policy.free_floor,
        )
    }
}

/// Capacity evidence borrows the directory pair it was sampled from.
pub(crate) struct FilesystemObservation<'held> {
    held: &'held dyn HeldDirectories,
    sample: Sample,
}

impl<'held> FilesystemObservation<'held> {
    fn read(
        held: &'held dyn HeldDirectories,
        scope: FilesystemScope,
        captured: Instant,
    ) -> Result<Self, NativeRefusal> {
        Ok(Self {
            held,
            sample: Sample::read(held, scope, captured)?,
        })
    }

    pub(crate) fn capacity(&self, policy: VmPolicy) -> Result<Capacity, NativeRefusal> {
        self.capacity_at(policy, Instant::now)
    }

    fn capacity_at(
        &self,
        policy: VmPolicy,
        now: impl FnOnce() -> Instant,
    ) -> Result<Capacity, NativeRefusal> {
        self.sample.capacity(self.held, policy, now)
    }
}

#[cfg(test)]
mod tests;
