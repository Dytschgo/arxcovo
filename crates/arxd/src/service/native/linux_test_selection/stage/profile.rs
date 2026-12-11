//! The private stage's storage section (F-3f): provisioned quota limits and bounded probe
//! charges, the recipe workload, the policy digests and the pinned storage profile, plus the
//! sealed golden's media digests that `seal_template` publication binds.
//!
//! The storage profile pins exactly what the installed storage custody compares with its held
//! objects before any external producer is consulted: the enrollment binding and journal, the
//! supervisor issuer, the workspace and outer directory identities (unique mount id, device and
//! inode), the outer Btrfs FSID and metadata profile, the ext4 UUID and workspace incarnation,
//! the pre-provisioned claim scope, the outer bytes already obligated and the allocator metadata
//! floor, and the installer-selected role directories: the outer filesystem by protected
//! absolute path, the anchor and optional runtime directory by one component under the
//! workspace. Schemas are strict; nothing here falls back to a default.
#![forbid(unsafe_code)]

use super::{super::PrivateStage, Hex, Stage};
use serde::Deserialize;

/// Longest accepted outer role path.
const PATH_MAX: usize = 4096;
/// Largest accepted outer obligation (4 PiB): anything larger is not a real profile.
const OBLIGATED_MAX: u64 = 1 << 52;

/// Provisioned quota limits and the predeclared bounded qualification probe charges.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Storage {
    pub(in super::super) quota_bytes: u64,
    pub(in super::super) quota_objects: u64,
    pub(in super::super) probe_bytes: u64,
    pub(in super::super) probe_objects: u64,
}

impl Storage {
    pub(super) fn coherent(self) -> bool {
        [
            self.quota_bytes,
            self.quota_objects,
            self.probe_bytes,
            self.probe_objects,
        ]
        .iter()
        .all(|v| *v != 0)
            && self.probe_bytes < self.quota_bytes
            && self.probe_objects < self.quota_objects
    }
}

/// The recipe's guest resources and the checked per-clone image/metadata/staging maxima.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Workload {
    pub(in super::super) vcpus: u32,
    pub(in super::super) guest_ram_mib: u64,
    pub(in super::super) overhead_ram_mib: u64,
    pub(in super::super) image_bytes: u64,
    pub(in super::super) metadata_bytes: u64,
    pub(in super::super) staging_bytes: u64,
}

impl Workload {
    pub(super) fn coherent(&self, storage: Storage) -> bool {
        let claim = self.image_bytes.checked_add(self.metadata_bytes);
        (1..=64).contains(&self.vcpus)
            && (256..=1 << 20).contains(&self.guest_ram_mib)
            && (1..=1 << 16).contains(&self.overhead_ram_mib)
            && self.image_bytes != 0
            && claim
                .and_then(|c| c.checked_add(self.staging_bytes))
                .is_some_and(|c| c < storage.quota_bytes)
    }
}

/// Digest references to bounded protected workload, network and hierarchy policies.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct HostPolicy {
    pub(in super::super) workload: Hex<32>,
    pub(in super::super) network: Hex<32>,
    pub(in super::super) hierarchy: Hex<32>,
}

/// One pinned directory identity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Directory {
    mount: u64,
    device_major: u32,
    device_minor: u32,
    inode: u64,
}

impl Directory {
    pub(super) fn valid(self) -> bool {
        self.mount != 0 && self.inode != 0
    }

    pub(super) fn identity(self) -> (u64, (u32, u32), u64) {
        (
            self.mount,
            (self.device_major, self.device_minor),
            self.inode,
        )
    }
}

/// The pre-provisioned exclusive claim scope.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct ClaimScope {
    id: Hex<16>,
    gid: u32,
    anchor: Hex<16>,
    baseline_objects: u64,
    baseline_bytes: u64,
}

impl ClaimScope {
    pub(super) fn values(self) -> ([u8; 16], u32, [u8; 16], u64, u64) {
        (
            self.id.0,
            self.gid,
            self.anchor.0,
            self.baseline_objects,
            self.baseline_bytes,
        )
    }
}

/// Installer-selected role directories; no request ever supplies one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Roles {
    outer: String,
    anchor: String,
    runtime: Option<String>,
}

/// The pinned storage profile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct StorageProfile {
    binding: Hex<32>,
    journal: Hex<32>,
    issuer: Hex<16>,
    pub(super) workspace: Directory,
    outer: Directory,
    outer_fsid: Hex<16>,
    metadata_profile: u64,
    ext4_uuid: Hex<16>,
    workspace_incarnation: Hex<16>,
    pub(super) scope: ClaimScope,
    obligated_bytes: u64,
    metadata_floor: u64,
    roles: Roles,
}

/// One normal path component: nonempty, bounded, no separator, NUL, `.` or `..`.
pub(super) fn component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains(['/', '\\', '\0'])
        && !matches!(name, "." | "..")
}

/// A canonical absolute path of normal components below `/`.
pub(super) fn canonical_absolute(path: &str) -> bool {
    path.len() <= PATH_MAX
        && path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(component))
}

impl StorageProfile {
    pub(super) fn outer_path(&self) -> &str {
        &self.roles.outer
    }

    /// Coherence with the storage limits, the owner's primary group and the enrolled
    /// workspace path; the live identities are compared later with the held objects.
    pub(super) fn coherent(&self, storage: Storage, owner_gid: u32, workspace: &str) -> bool {
        let (ws, outer, scope, roles) = (self.workspace, self.outer, self.scope, &self.roles);
        ws.valid()
            && outer.valid()
            && ws != outer
            && self.metadata_profile != 0
            && self.metadata_floor != 0
            && self.obligated_bytes <= OBLIGATED_MAX
            && scope.gid != 0
            && scope.gid != owner_gid
            && scope.baseline_objects < storage.quota_objects
            && scope
                .baseline_bytes
                .checked_add(storage.probe_bytes)
                .is_some_and(|peak| peak <= storage.quota_bytes)
            && canonical_absolute(&roles.outer)
            && roles.outer != workspace
            && component(&roles.anchor)
            && roles
                .runtime
                .as_deref()
                .is_none_or(|r| component(r) && r != roles.anchor)
    }
}

/// The staged storage profile as plain values: identities are `(unique mount id, (major,
/// minor), inode)`, the scope `(id, gid, anchor, baseline objects, baseline bytes)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) struct ProfileValues {
    pub(in crate::service) binding: [u8; 32],
    pub(in crate::service) journal: [u8; 32],
    pub(in crate::service) issuer: [u8; 16],
    pub(in crate::service) workspace: (u64, (u32, u32), u64),
    pub(in crate::service) outer: (u64, (u32, u32), u64),
    pub(in crate::service) outer_fsid: [u8; 16],
    pub(in crate::service) metadata_profile: u64,
    pub(in crate::service) ext4_uuid: [u8; 16],
    pub(in crate::service) workspace_incarnation: [u8; 16],
    pub(in crate::service) scope: ([u8; 16], u32, [u8; 16], u64, u64),
    pub(in crate::service) obligated_bytes: u64,
    pub(in crate::service) metadata_floor: u64,
}

impl Stage {
    fn profile_values(&self) -> ProfileValues {
        let p = &self.host_pins.profile;
        let s = p.scope;
        ProfileValues {
            binding: p.binding.0,
            journal: p.journal.0,
            issuer: p.issuer.0,
            workspace: p.workspace.identity(),
            outer: p.outer.identity(),
            outer_fsid: p.outer_fsid.0,
            metadata_profile: p.metadata_profile,
            ext4_uuid: p.ext4_uuid.0,
            workspace_incarnation: p.workspace_incarnation.0,
            scope: s.values(),
            obligated_bytes: p.obligated_bytes,
            metadata_floor: p.metadata_floor,
        }
    }
}

impl PrivateStage {
    /// The pinned storage profile values.
    pub(in crate::service) fn storage_profile(&self) -> ProfileValues {
        self.0.profile_values()
    }

    /// The role selections: `(outer absolute path, anchor name, runtime name)`.
    pub(in crate::service) fn storage_roles(&self) -> (&str, &str, Option<&str>) {
        let r = &self.0.host_pins.profile.roles;
        (&r.outer, &r.anchor, r.runtime.as_deref())
    }

    /// Exact disk and VARS pins of the sealed golden media.
    pub(in crate::service) fn golden_media(&self) -> [crate::vm::paths::ArtifactPin; 2] {
        let g = self.0.host_pins.golden;
        [
            crate::vm::paths::ArtifactPin {
                size: g.disk_length,
                sha256: g.disk_sha256.0,
            },
            crate::vm::paths::ArtifactPin {
                size: g.vars_length,
                sha256: g.vars_sha256.0,
            },
        ]
    }
}

#[cfg(test)]
#[path = "profile/tests.rs"]
pub(super) mod tests;
