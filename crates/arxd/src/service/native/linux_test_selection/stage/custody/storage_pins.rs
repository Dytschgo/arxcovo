//! Conversion from authenticated stage fields to the owned storage facade inputs.
#![forbid(unsafe_code)]

use super::{super::super::PrivateStage, Backing, PinnedDirectory};
use crate::vm::linux_storage::native::installed::{
    BackingPins, DirectoryPins, OuterPins, ProbePins, StageCustodyPins, TrimPins,
};

impl PrivateStage {
    pub(in crate::service) fn custody_pins(&self) -> StageCustodyPins {
        let p = &self.0.host_pins.custody;
        let directory = |d: &PinnedDirectory| DirectoryPins {
            path: d.path.clone().into(),
            identity: d.directory.identity(),
        };
        let backing = |b: &Backing| BackingPins {
            leaf: b.leaf.clone(),
            inode: b.inode,
            generation: b.generation.0,
            incarnation: b.incarnation.0,
        };
        StageCustodyPins {
            p0_manager: self.0.host_pins.assets.p0_manager.values(),
            writer_manager: self.0.host_pins.assets.writer_manager.values(),
            workspace_path: self.candidate().paths().0.into(),
            outer_path: self.storage_roles().0.into(),
            authority_revision: p.authority_revision.0,
            hard_bound_revision: p.hard_bound.revision.0,
            hard_bound_bytes: p.hard_bound.bytes,
            filesystem_bytes: p.filesystem_scope.filesystem_bytes,
            workspace_inode_floor: p.filesystem_scope.workspace_inode_floor,
            outer: OuterPins {
                tree: p.outer.tree,
                uuid: p.outer.uuid.0,
                incarnation: p.outer.incarnation.0,
                mount_root: p.outer.mount_root.clone().into(),
                mountpoint: p.outer.mountpoint.clone().into(),
                mount_flags: p.outer.mount_flags.clone(),
                super_flags: p.outer.super_flags.clone(),
                pending_metadata: p.outer.pending_metadata,
            },
            golden_dir: directory(&p.golden_dir),
            golden_media: self.golden_media(),
            backing: [backing(&p.backing.workspace), backing(&p.backing.golden)],
            loop_path: p.loop_device.path.clone().into(),
            loop_device: (p.loop_device.rdev_major, p.loop_device.rdev_minor),
            state_dir: directory(&p.state_dir),
            quota_view: directory(&p.quota_view),
            designated_probe: ProbePins {
                scope: p.designated_probe.scope.values(),
                claim_bytes: p.designated_probe.claim_bytes,
                charge_bytes: p.designated_probe.charge_bytes,
                over_budget_bytes: p.designated_probe.over_budget_bytes,
            },
            metadata_margin_bytes: p.metadata_margin_bytes,
            trim: TrimPins {
                mount_unit: p.trim.mount_unit.clone(),
                unit_sha256: p.trim.unit_sha256.0,
            },
        }
    }
}
