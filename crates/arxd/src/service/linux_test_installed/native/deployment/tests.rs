#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::native::installed::live_pins;
use anyhow::bail;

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

struct Lease([u8; 16]);

impl StorageProducers for Lease {
    fn writer_lease(&self, mount: [u8; 32]) -> Result<([u8; 16], [u8; 32], [u8; 32])> {
        Ok((self.0, mount, [9; 32]))
    }
    fn ledger(&self) -> Result<ServiceLedger> {
        bail!("no ledger in this test")
    }
    fn settlement(&self) -> Result<Arc<dyn StorageSettlement>> {
        bail!("no settlement in this test")
    }
    fn qualifier(&self) -> Result<Arc<dyn QualifierCustody>> {
        bail!("no qualifier custody in this test")
    }
    fn probe(&self, _: u64, _: u64) -> Result<()> {
        bail!("no probe in this test")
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

fn roles() -> StagedRoles<'static> {
    (Path::new("/"), "claim", None)
}

#[test]
fn storage_without_enrolled_producers_stays_closed() {
    let (_root, work, pins) = staged();
    let open = |p: Option<Arc<dyn StorageProducers>>| {
        InstalledStorage::open(&work, (&pins, roles()), p).map(|s| s.lease)
    };
    // Matching roles alone never open custody: the allocator producer is the boundary.
    assert_eq!(open(None).unwrap_err(), StorageClosed::AllocatorUnavailable);
    assert_eq!(
        open(Some(Arc::new(Lease([0; 16])))).unwrap_err(),
        StorageClosed::Incoherent
    );
    let held =
        InstalledStorage::open(&work, (&pins, roles()), Some(Arc::new(Lease([1; 16])))).unwrap();
    assert_eq!(held.live_mount().unwrap(), held.lease.1);
    assert!(held.compose().is_err());
    // A swapped anchor name is drift even though the workspace itself is unchanged.
    std::fs::rename(work.join("claim"), work.join("held")).unwrap();
    std::fs::create_dir(work.join("claim")).unwrap();
    assert!(held.live_mount().is_err());
    assert!(held.probe(1, 1).is_err());
    for missing in [work.join("absent"), work.join("claim").join("x")] {
        assert_eq!(
            InstalledStorage::open(&missing, (&pins, roles()), None)
                .map(|_| ())
                .unwrap_err(),
            StorageClosed::Workspace
        );
    }
    let file = work.join("file");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(
        InstalledStorage::open(&file, (&pins, roles()), None)
            .map(|_| ())
            .unwrap_err(),
        StorageClosed::Workspace
    );
}

#[test]
fn storage_roles_that_differ_from_the_staged_profile_refuse_before_any_producer() {
    let (_root, work, pins) = staged();
    let mut drifted = pins;
    drifted.workspace.2 += 1;
    let mut outer = pins;
    outer.outer.0 += 1;
    let floorless = ProfilePins {
        metadata_floor: 0,
        ..pins
    };
    let rooted = work.join("claim");
    let unprotected = (rooted.as_path(), "claim", None);
    let cases: [(&str, &ProfilePins, StagedRoles<'_>); 7] = [
        ("workspace", &drifted, roles()),
        ("outer", &outer, roles()),
        ("floor", &floorless, roles()),
        ("anchor", &pins, (Path::new("/"), "absent", None)),
        ("runtime", &pins, (Path::new("/"), "claim", Some("claim"))),
        ("relative outer", &pins, (Path::new("outer"), "claim", None)),
        ("unprotected outer", &pins, unprotected),
    ];
    for (case, pins, staged_roles) in cases {
        let producers: Arc<dyn StorageProducers> = Arc::new(Lease([1; 16]));
        assert_eq!(
            InstalledStorage::open(&work, (pins, staged_roles), Some(producers))
                .map(|_| ())
                .unwrap_err(),
            StorageClosed::Profile,
            "{case}"
        );
    }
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
