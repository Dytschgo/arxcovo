//! A qualified allocator producer supplies the maintenance read permit and
//! one coherent sample. This adapter cannot qualify a stock sysfs producer.
#![forbid(unsafe_code)]

use crate::vm::{
    Id,
    linux_storage::{
        DirectoryIdentity, NativeRefusal, UNKNOWN,
        clone::enrollment::MetadataPermit,
        native::{
            directory_identity,
            provisioning::metadata::{
                Maintenance, MetadataFence, MetadataObservation, MetadataObserver,
            },
        },
    },
    runtime::fresh_observation,
};
use std::{os::fd::BorrowedFd, time::Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct AllocatorPin {
    pub(in crate::vm::linux_storage) directory: DirectoryIdentity,
    pub(in crate::vm::linux_storage) fsid: Id,
    pub(in crate::vm::linux_storage) profile: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Balance {
    Idle,
    Active,
    Paused,
    Unknown,
}

/// Protected installed producer. Read permits may coexist and must prevent
/// balance/conversion from starting for the lifetime of the last permit.
/// Each grant must freshly reject active or paused conversion.
pub(in crate::vm::linux_storage) trait AllocatorIssuer {
    fn hold(&self, pin: AllocatorPin) -> Result<Box<dyn AllocatorPermit + '_>, NativeRefusal>;
}

pub(in crate::vm::linux_storage) trait AllocatorPermit {
    fn status(&self) -> Result<(AllocatorPin, Balance), NativeRefusal>;

    /// Capture the complete profile under allocator locks or across proven
    /// quiescence of every relevant writer, including kernel background work.
    /// Torn, absent, or otherwise unqualified observations return an error.
    fn coherent_sample(&self) -> Result<MetadataObservation, NativeRefusal>;
}

pub(in crate::vm::linux_storage) struct InstalledMetadataObserver<'a> {
    pub(in crate::vm::linux_storage) pin: AllocatorPin,
    pub(in crate::vm::linux_storage) issuer: &'a dyn AllocatorIssuer,
}

struct InstalledMetadataFence<'a> {
    pin: AllocatorPin,
    permit: Box<dyn AllocatorPermit + 'a>,
}

impl MetadataObserver for InstalledMetadataObserver<'_> {
    fn exclude_balance(
        &self,
        outer: BorrowedFd<'_>,
        fsid: Id,
        profile: u64,
    ) -> Result<Box<dyn MetadataFence + '_>, NativeRefusal> {
        use crate::unix_ffi::storage;

        let observed = AllocatorPin {
            directory: directory_identity(outer)?,
            fsid,
            profile,
        };
        if observed != self.pin || storage::btrfs_identity(outer).map_err(|_| UNKNOWN)?.fsid != fsid
        {
            return Err(UNKNOWN);
        }
        let fence = InstalledMetadataFence {
            pin: self.pin,
            permit: self.issuer.hold(self.pin)?,
        };
        fence.check()?;
        Ok(Box::new(fence))
    }
}

impl MetadataPermit for InstalledMetadataFence<'_> {
    fn check(&self) -> Result<(), NativeRefusal> {
        if self.permit.status()? != (self.pin, Balance::Idle) {
            return Err(UNKNOWN);
        }
        Ok(())
    }
}

impl MetadataFence for InstalledMetadataFence<'_> {
    fn observe(&self, outer: BorrowedFd<'_>) -> Result<MetadataObservation, NativeRefusal> {
        self.check()?;
        if directory_identity(outer)? != self.pin.directory {
            return Err(UNKNOWN);
        }
        let started = Instant::now();
        let sample = self.permit.coherent_sample()?;
        self.check()?;
        let now = Instant::now();
        fresh_observation(started, now, UNKNOWN)?;
        fresh_observation(sample.captured, now, UNKNOWN)?;
        if sample.captured < started
            || sample.fsid != self.pin.fsid
            || sample.profile != self.pin.profile
            || sample.maintenance != Maintenance::Excluded
        {
            return Err(UNKNOWN);
        }
        Ok(sample)
    }
}

#[cfg(test)]
#[path = "metadata/tests.rs"]
mod tests;
