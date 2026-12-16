//! Plain inputs authenticated by the private stage.
#![forbid(unsafe_code)]

use crate::vm::{Id, paths::ArtifactPin};
use std::path::PathBuf;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StageCustodyPins {
    pub(crate) p0_manager: ([u8; 32], u64),
    pub(crate) writer_manager: ([u8; 32], u64),
    pub(crate) workspace_path: PathBuf,
    pub(crate) outer_path: PathBuf,
    pub(crate) authority_revision: Id,
    pub(crate) hard_bound_revision: Id,
    pub(crate) hard_bound_bytes: u64,
    pub(crate) filesystem_bytes: u64,
    pub(crate) workspace_inode_floor: u64,
    pub(crate) outer: OuterPins,
    pub(crate) golden_dir: DirectoryPins,
    pub(crate) golden_media: [ArtifactPin; 2],
    pub(crate) backing: [BackingPins; 2],
    pub(crate) loop_path: PathBuf,
    pub(crate) loop_device: (u32, u32),
    pub(crate) state_dir: DirectoryPins,
    pub(crate) quota_view: DirectoryPins,
    pub(crate) designated_probe: ProbePins,
    pub(crate) metadata_margin_bytes: u64,
    pub(crate) trim: TrimPins,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OuterPins {
    pub(crate) tree: u64,
    pub(crate) uuid: Id,
    pub(crate) incarnation: Id,
    pub(crate) mount_root: PathBuf,
    pub(crate) mountpoint: PathBuf,
    pub(crate) mount_flags: String,
    pub(crate) super_flags: String,
    pub(crate) pending_metadata: u64,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryPins {
    pub(crate) path: PathBuf,
    pub(crate) identity: (u64, (u32, u32), u64),
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackingPins {
    pub(crate) leaf: String,
    pub(crate) inode: u64,
    pub(crate) generation: [u8; 4],
    pub(crate) incarnation: Id,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbePins {
    pub(crate) scope: (Id, u32, Id, u64, u64),
    pub(crate) claim_bytes: u64,
    pub(crate) charge_bytes: u64,
    pub(crate) over_budget_bytes: u64,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrimPins {
    pub(crate) mount_unit: String,
    pub(crate) unit_sha256: [u8; 32],
}
