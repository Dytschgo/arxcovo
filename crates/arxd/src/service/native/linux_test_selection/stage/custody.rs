//! Required v2 storage custody pins.
#![forbid(unsafe_code)]

use super::{
    Hex,
    profile::{ClaimScope, Directory, Storage, StorageProfile, canonical_absolute, component},
};
use serde::Deserialize;
use std::path::Path;

#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "custody/storage_pins.rs"]
mod storage_pins;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Custody {
    pub(super) authority_revision: Hex<16>,
    pub(super) hard_bound: HardBound,
    pub(super) filesystem_scope: FilesystemScope,
    pub(super) outer: Outer,
    pub(super) golden_dir: PinnedDirectory,
    pub(super) backing: BackingPair,
    pub(super) loop_device: LoopDevice,
    pub(super) state_dir: PinnedDirectory,
    pub(super) quota_view: PinnedDirectory,
    pub(super) designated_probe: DesignatedProbe,
    pub(super) metadata_margin_bytes: u64,
    pub(super) trim: Trim,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Filesystem {
    Ext4,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct HardBound {
    pub(super) revision: Hex<16>,
    filesystem: Filesystem,
    pub(super) bytes: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct FilesystemScope {
    pub(super) filesystem_bytes: u64,
    pub(super) workspace_inode_floor: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Outer {
    pub(super) tree: u64,
    pub(super) uuid: Hex<16>,
    pub(super) incarnation: Hex<16>,
    pub(super) mount_root: String,
    pub(super) mountpoint: String,
    pub(super) mount_flags: String,
    pub(super) super_flags: String,
    pub(super) pending_metadata: u64,
}

impl Outer {
    fn coherent(&self, path: &str) -> bool {
        self.tree >= 256
            && (self.mount_root == "/" || canonical_absolute(&self.mount_root))
            && (self.mountpoint == "/" || canonical_absolute(&self.mountpoint))
            && Path::new(path).starts_with(&self.mountpoint)
            && [&self.mount_flags, &self.super_flags]
                .into_iter()
                .all(|flags| {
                    !flags.is_empty()
                        && flags.len() <= 256
                        && flags.bytes().all(|b| b.is_ascii_graphic())
                })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct PinnedDirectory {
    pub(super) path: String,
    pub(super) directory: Directory,
}

impl PinnedDirectory {
    pub(super) fn coherent(&self) -> bool {
        canonical_absolute(&self.path) && self.directory.valid()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct BackingPair {
    pub(super) workspace: Backing,
    pub(super) golden: Backing,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Backing {
    pub(super) leaf: String,
    pub(super) inode: u64,
    pub(super) generation: Hex<4>,
    pub(super) incarnation: Hex<16>,
}

impl Backing {
    fn coherent(&self) -> bool {
        component(&self.leaf) && self.inode != 0
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct LoopDevice {
    pub(super) path: String,
    pub(super) rdev_major: u32,
    pub(super) rdev_minor: u32,
}

impl LoopDevice {
    fn coherent(&self, workspace: Directory) -> bool {
        self.path.strip_prefix("/dev/loop").is_some_and(|suffix| {
            suffix.parse::<u32>().ok().is_some_and(|minor| {
                suffix == minor.to_string()
                    && (self.rdev_major, self.rdev_minor) == (7, minor)
                    && workspace.identity().1 == (7, minor)
            })
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct DesignatedProbe {
    pub(super) scope: ClaimScope,
    pub(super) claim_bytes: u64,
    pub(super) charge_bytes: u64,
    pub(super) over_budget_bytes: u64,
}

impl DesignatedProbe {
    fn coherent(self, storage: Storage, vm: ClaimScope, owner_gid: u32) -> bool {
        let (id, probe_group, anchor, objects, bytes) = self.scope.values();
        let (vm_id, vm_group, vm_anchor, _, _) = vm.values();
        let charge = self.charge_bytes;
        let headroom = storage.quota_bytes.checked_sub(bytes);
        probe_group != 0
            && probe_group != u32::MAX
            && probe_group != owner_gid
            && probe_group != vm_group
            && id != vm_id
            && anchor != vm_anchor
            && objects > 0
            && objects < storage.quota_objects
            && charge == storage.probe_bytes
            && (4096..=1 << 20).contains(&charge)
            && charge.is_multiple_of(4096)
            && self.claim_bytes >= charge
            && headroom
                .is_some_and(|free| self.claim_bytes <= free && self.over_budget_bytes > free)
            && self.over_budget_bytes <= 96 << 30
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Trim {
    pub(super) mount_unit: String,
    pub(super) unit_sha256: Hex<32>,
}

impl Custody {
    pub(super) fn coherent(&self, profile: &StorageProfile, storage: Storage, gid: u32) -> bool {
        let (mount, device, inode) = profile.workspace.identity();
        let (view_mount, view_device, view_inode) = self.quota_view.directory.identity();
        let (golden_mount, golden_device, _) = self.golden_dir.directory.identity();
        self.hard_bound.bytes > 0
            && (1..=self.hard_bound.bytes).contains(&self.filesystem_scope.filesystem_bytes)
            && self.filesystem_scope.workspace_inode_floor > 0
            && self.outer.coherent(profile.outer_path())
            && [&self.golden_dir, &self.state_dir, &self.quota_view]
                .into_iter()
                .all(PinnedDirectory::coherent)
            && golden_mount != mount
            && golden_device != device
            && view_mount != mount
            && (view_device, view_inode) == (device, inode)
            && self.backing.workspace.coherent()
            && self.backing.golden.coherent()
            && self.backing.workspace.leaf != self.backing.golden.leaf
            && self.backing.workspace.inode != self.backing.golden.inode
            && self.backing.workspace.incarnation != self.backing.golden.incarnation
            && self.loop_device.coherent(profile.workspace)
            && self.designated_probe.coherent(storage, profile.scope, gid)
            && self.metadata_margin_bytes >= 64 << 20
            && component(&self.trim.mount_unit)
    }
}
