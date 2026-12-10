#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::native::installed::live_pins;
use std::path::Path;

const WANT: Resources = Resources {
    vcpus: 2,
    guest_ram: 2 << 30,
    overhead_ram: 256 << 20,
};

#[test]
fn host_observation_keeps_the_owner_reserve() {
    let gib = 1_u64 << 30;
    let ok = observe(WANT, Some(8), Some(32 * gib), Some(100 * gib), 10 * gib);
    assert_eq!(ok.owner_idle, Some(true));
    assert_eq!(ok.logical_cpus, Some(4));
    assert_eq!(ok.available_ram, Some(16 * gib));
    let cap = ok.capacity.unwrap();
    assert_eq!((cap.free_bytes, cap.managed_bytes), (10 * gib, 10 * gib));
    // The reserve cannot fund the guest: not idle for TEST.
    let tight = observe(WANT, Some(8), Some(17 * gib), Some(gib), 10 * gib);
    assert_eq!(tight.owner_idle, Some(false));
    assert_eq!(tight.capacity.unwrap().free_bytes, gib);
    // Half the CPUs stay with the owner.
    assert_eq!(
        observe(WANT, Some(3), Some(64 * gib), None, gib).owner_idle,
        Some(false)
    );
    // Unreadable inputs are unknown, never a stand-in value.
    let unknown = observe(WANT, None, None, None, gib);
    assert!(unknown.owner_idle.is_none() && unknown.logical_cpus.is_none());
    assert!(unknown.available_ram.is_none() && unknown.capacity.is_none());
}

#[test]
fn mem_available_parse_is_strict() {
    let text = "MemTotal: 100 kB\nMemAvailable:    2048 kB\n";
    assert_eq!(parse_mem_available(text), Some(2048 * 1024));
    for bad in [
        "MemAvailable: 1 MB\n",
        "MemAvailable: x kB\n",
        "MemFree: 1 kB\n",
    ] {
        assert_eq!(parse_mem_available(bad), None, "{bad}");
    }
}

/// `work/claim` under a world-writable root (so the workspace path is unprotected for every
/// test uid) with profile pins taken from the live workspace and `/` as the outer directory.
fn staged() -> (tempfile::TempDir, std::path::PathBuf, ProfilePins) {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let work = root.path().join("work");
    std::fs::create_dir_all(work.join("claim")).unwrap();
    let held = File::open(&work).unwrap();
    let pins = live_pins(held.as_fd(), File::open("/").unwrap().as_fd()).unwrap();
    (root, work, pins)
}

#[test]
fn storage_without_stock_producers_stays_closed_after_the_role_check() {
    let (_root, work, pins) = staged();
    let facade = |profile, anchor| {
        use crate::vm::linux_storage::native::installed::test_custody_pins;
        let custody = test_custody_pins(work.clone(), Path::new("/").to_owned());
        qualify_storage(
            (profile, custody),
            (anchor, None),
            HostStorageProducers::stock(),
        )
        .map(|_| ())
    };
    assert_eq!(facade(&pins, "claim"), Err(Closed::AllocatorUnavailable));
    assert_eq!(facade(&pins, "missing"), Err(Closed::Roles));
    let mut drifted = pins;
    drifted.workspace.2 += 1;
    assert_eq!(facade(&drifted, "claim"), Err(Closed::Roles));
}

#[test]
fn the_sealed_golden_carries_the_staged_digests_and_no_staging_claim() {
    let claim = DiskClaim {
        staging: 7 << 30,
        images: 20 << 30,
        metadata: 1 << 30,
    };
    let sealed = sealed_golden([3; 16], [4; 32], ([5; 32], [6; 32]), claim);
    assert_eq!((sealed.id, sealed.recipe_digest), ([3; 16], [4; 32]));
    assert_eq!((sealed.disk_digest, sealed.vars_digest), ([5; 32], [6; 32]));
    assert!(matches!(sealed.guest, Guest::UbuntuX86_64));
    assert_eq!(
        sealed.disk,
        DiskClaim {
            staging: 0,
            ..claim
        }
    );
}
