//! Storage facade fixtures exercise `SQLite` and the admission fences without hardware.
#![forbid(unsafe_code)]

use super::*;
use std::path::PathBuf;

pub(crate) fn test_custody_pins(workspace_path: PathBuf, outer_path: PathBuf) -> StageCustodyPins {
    let directory = || DirectoryPins {
        path: "/unused".into(),
        identity: (1, (7, 0), 2),
    };
    let backing = || BackingPins {
        leaf: "image".into(),
        inode: 3,
        generation: [4; 4],
        incarnation: [5; 16],
    };
    StageCustodyPins {
        p0_manager: ([1; 32], 16),
        writer_manager: ([1; 32], 32),
        workspace_path,
        outer_path,
        authority_revision: [6; 16],
        hard_bound_revision: [7; 16],
        hard_bound_bytes: 4096,
        filesystem_bytes: 4096,
        workspace_inode_floor: 1,
        outer: OuterPins {
            tree: 256,
            uuid: [8; 16],
            incarnation: [9; 16],
            mount_root: "/".into(),
            mountpoint: "/".into(),
            mount_flags: "rw".into(),
            super_flags: "rw".into(),
            pending_metadata: 0,
        },
        golden_dir: directory(),
        golden_media: [10, 11].map(|tag| crate::vm::paths::ArtifactPin {
            size: 4096,
            sha256: [tag; 32],
        }),
        backing: [backing(), backing()],
        loop_path: "/dev/loop0".into(),
        loop_device: (7, 0),
        state_dir: directory(),
        quota_view: directory(),
        designated_probe: ProbePins {
            scope: ([12; 16], 2001, [13; 16], 1, 4096),
            claim_bytes: 4096,
            charge_bytes: 4096,
            over_budget_bytes: 8192,
        },
        metadata_margin_bytes: 64 << 20,
        trim: TrimPins {
            mount_unit: "test.mount".into(),
            unit_sha256: [14; 32],
        },
    }
}
