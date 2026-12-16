#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::native::installed::live_pins;
use std::{os::fd::AsFd, path::Path};

#[test]
fn pre_boot_needs_no_guest_record_and_reserves_once() {
    use crate::vm::{Refusal, VmPolicy};
    let policy = VmPolicy::default();
    let resources = Resources {
        vcpus: 4,
        guest_ram: 4 << 30,
        overhead_ram: 256 << 20,
    };
    let host = |idle| {
        observe(
            idle,
            Some(32),
            Some(22 << 30),
            Some(Capacity {
                managed_bytes: 20 << 30,
                free_bytes: 170 << 30,
            }),
        )
    };
    let [agent_only, stale, active, unavailable] = crate::service::guest_bus::pre_boot_readings();
    let idle = host(agent_only);
    assert_eq!(idle.logical_cpus, Some(32));
    assert_eq!(idle.available_ram, Some(22 << 30));
    let capacity = policy.host(idle, resources).unwrap();
    assert_eq!(policy.disk_cap, 200 << 30);
    policy.disk(capacity, 8 << 30, 16 << 30).unwrap();
    assert!(policy.disk(capacity, 180 << 30, 1).is_err());
    assert!(matches!(
        policy.host(
            idle,
            Resources {
                guest_ram: 8 << 30,
                ..resources
            }
        ),
        Err(Refusal::Ram)
    ));
    assert!(matches!(
        policy.host(host(active), resources),
        Err(Refusal::OwnerActive)
    ));
    for unknown in [stale, unavailable] {
        assert!(matches!(
            policy.host(host(unknown), resources),
            Err(Refusal::UnknownHost)
        ));
    }
    assert!(matches!(
        policy.host(
            HostObservation {
                capacity: None,
                ..idle
            },
            resources
        ),
        Err(Refusal::UnknownHost)
    ));
    let single = HostObservation {
        logical_cpus: Some(8),
        ..idle
    };
    policy.host(single, resources).unwrap();
    assert!(matches!(
        policy.host(
            HostObservation {
                logical_cpus: Some(7),
                ..idle
            },
            resources
        ),
        Err(Refusal::Cpu)
    ));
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

/// An owner-private workspace with profile pins from held descriptors.
fn staged() -> (tempfile::TempDir, std::path::PathBuf, ProfilePins) {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    std::fs::create_dir_all(work.join("claim")).unwrap();
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)).unwrap();
    let held = File::open(&work).unwrap();
    let pins = live_pins(held.as_fd(), File::open("/").unwrap().as_fd()).unwrap();
    (root, work, pins)
}

#[test]
fn storage_without_stock_producers_refuses_without_searching_the_workspace() {
    let (_root, work, pins) = staged();
    let facade = |profile, anchor| {
        use crate::vm::linux_storage::native::installed::test_custody_pins;
        let custody = test_custody_pins(work.clone(), Path::new("/").to_owned());
        qualify_storage((profile, custody), (anchor, None)).map(|_| ())
    };
    assert_eq!(facade(&pins, "claim"), Err(Closed::AllocatorUnavailable));
    assert_eq!(facade(&pins, "missing"), Err(Closed::AllocatorUnavailable));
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
