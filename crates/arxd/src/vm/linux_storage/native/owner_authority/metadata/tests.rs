#![forbid(unsafe_code)]

use super::*;
use std::{cell::Cell, os::fd::AsFd};

struct Source {
    pin: AllocatorPin,
    balance: Cell<Balance>,
    sample: Cell<Option<Instant>>,
    fresh: Cell<bool>,
}

impl AllocatorPermit for &Source {
    fn status(&self) -> Result<(AllocatorPin, Balance), NativeRefusal> {
        Ok((self.pin, self.balance.get()))
    }

    fn coherent_sample(&self) -> Result<MetadataObservation, NativeRefusal> {
        let captured = if self.fresh.get() {
            Instant::now()
        } else {
            self.sample.get().ok_or(UNKNOWN)?
        };
        Ok(MetadataObservation {
            fsid: self.pin.fsid,
            profile: self.pin.profile,
            total: 1000,
            used: 100,
            reserved: 20,
            pinned: 10,
            read_only: 5,
            zone_unusable: 2,
            may_use: 100,
            ungranted_demand: 25,
            global_target: 100,
            global_funded: 90,
            captured,
            maintenance: Maintenance::Excluded,
        })
    }
}

#[test]
fn balance_even_when_paused_and_absent_or_torn_observations_refuse() {
    let temp = tempfile::tempdir().unwrap();
    let dir = std::fs::File::open(temp.path()).unwrap();
    let pin = AllocatorPin {
        directory: directory_identity(dir.as_fd()).unwrap(),
        fsid: [1; 16],
        profile: 32,
    };
    let source = Source {
        pin,
        balance: Cell::new(Balance::Idle),
        sample: Cell::new(None),
        fresh: Cell::new(false),
    };
    let fence = InstalledMetadataFence {
        pin,
        permit: Box::new(&source),
    };
    assert!(fence.observe(dir.as_fd()).is_err());
    // A preexisting snapshot cannot be used as the new coherent observation.
    source.sample.set(Some(Instant::now()));
    assert!(fence.observe(dir.as_fd()).is_err());
    source.fresh.set(true);
    assert!(fence.observe(dir.as_fd()).is_ok());
    for balance in [Balance::Active, Balance::Paused, Balance::Unknown] {
        source.balance.set(balance);
        assert!(fence.check().is_err());
        assert!(fence.observe(dir.as_fd()).is_err());
    }
}
