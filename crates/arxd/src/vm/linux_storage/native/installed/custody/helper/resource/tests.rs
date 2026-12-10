#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::clone::writer::ClaimAllocation;

#[test]
fn outer_role_accepts_only_the_pinned_nonreadable_directory() {
    let temp = crate::service::application::tests::private_temp();
    let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
    let open = |path, mode| fs::open(path, flags | mode, fs::Mode::empty()).unwrap();
    let read = open(temp.path(), OFlags::RDONLY);
    let pinned = directory_identity(read.as_fd()).unwrap();
    let path = open(temp.path(), OFlags::PATH);
    assert!(path_only_outer(&path, pinned).unwrap());
    assert!(!path_only_outer(&read, pinned).unwrap());
    assert_eq!(
        rustix::io::read(&path, &mut [0; 1]),
        Err(rustix::io::Errno::BADF)
    );
    let other = crate::service::application::tests::private_temp();
    assert!(!path_only_outer(&open(other.path(), OFlags::PATH), pinned).unwrap());
    let backing = File::open("/dev/null").unwrap().into();
    assert!(!path_only_outer(&backing, pinned).unwrap());
}

#[test]
fn vm_bundle_serializes_one_scope_and_refuses_a_probe_manifest() {
    let vm = [3; 16];
    let profile = ProfilePins {
        binding: [1; 32],
        journal: [2; 32],
        issuer: [4; 16],
        invocation: [5; 16],
        boot: [6; 16],
        workspace: (1, (7, 1), 20),
        outer: (2, (7, 2), 21),
        outer_fsid: [7; 16],
        metadata_profile: 1,
        ext4_uuid: [8; 16],
        workspace_incarnation: [9; 16],
        owner: (1000, 1000),
        scope: (vm, 2001, [10; 16], 1, 4096),
        limits: (8, 65_536),
        obligated_bytes: 0,
        metadata_floor: 4096,
    };
    let local = ScopedProfile {
        version: 1,
        ticket: Ticket {
            supervisor: profile.invocation,
            helper: [11; 16],
            scope: vm,
            activation: Activation {
                epoch: 2,
                lease: [12; 16],
                generation: 1,
                previous_boot: None,
            },
        },
        profile,
        allocation: None,
        facts: GrantFacts {
            unlinked_bytes: 0,
            reserved_bytes: 0,
            live_inodes: 1,
            peak: ClaimAllocation {
                live_objects: 4,
                charged_bytes: 4096,
            },
            legacy_mounts: [1, 2],
            backing: [13; 16],
        },
        volume_socket: (1, 2),
        quota_socket: (1, 3),
        quota_key_sha256: [14; 32],
    };
    let mut manifest = serde_json::to_value(local).unwrap();
    assert_eq!(
        serde_json::from_value::<ScopedProfile>(manifest.clone())
            .unwrap()
            .profile
            .scope
            .0,
        vm
    );
    assert!(manifest.get("stage").is_none() && manifest.get("designated_probe").is_none());
    manifest["designated_probe"] = serde_json::json!(([31; 16], 2002, [32; 16]));
    assert!(serde_json::from_value::<ScopedProfile>(manifest).is_err());
}
