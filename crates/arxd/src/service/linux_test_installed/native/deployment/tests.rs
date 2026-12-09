#![forbid(unsafe_code)]

use super::*;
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

#[test]
fn storage_without_enrolled_producers_stays_closed() {
    let dir = tempfile::tempdir().unwrap();
    let open = |p: Option<Arc<dyn StorageProducers>>| {
        InstalledStorage::open(dir.path(), p).map(|s| s.lease)
    };
    assert_eq!(open(None).unwrap_err(), StorageClosed::AllocatorUnavailable);
    assert_eq!(
        open(Some(Arc::new(Lease([0; 16])))).unwrap_err(),
        StorageClosed::Incoherent
    );
    let held = InstalledStorage::open(dir.path(), Some(Arc::new(Lease([1; 16])))).unwrap();
    assert_eq!(held.live_mount().unwrap(), held.lease.1);
    assert!(held.compose().is_err());
    let missing = dir.path().join("absent");
    assert_eq!(
        InstalledStorage::open(&missing, None)
            .map(|_| ())
            .unwrap_err(),
        StorageClosed::Workspace
    );
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(
        InstalledStorage::open(&file, None).map(|_| ()).unwrap_err(),
        StorageClosed::Workspace
    );
}

#[test]
fn public_observation_distinguishes_absence_and_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("linux-test-vm.json");
    assert_eq!(observe_public(&path).unwrap(), None);
    std::fs::write(&path, b"{}").unwrap();
    assert_eq!(
        observe_public(&path).unwrap(),
        Some(Sha256::digest(b"{}").into())
    );
    std::fs::write(&path, vec![b' '; 16_385]).unwrap();
    assert!(observe_public(&path).is_err());
}
