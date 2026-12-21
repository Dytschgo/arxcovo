//! Btrfs space info with conservative, bracketed sysfs counters.
#![forbid(unsafe_code)]

use crate::{
    unix_ffi::storage::{self, BtrfsSpaceInfo},
    vm::{
        linux_storage::{
            DirectoryIdentity, NativeRefusal, UNKNOWN,
            native::{
                directory_identity,
                effects::owner_authority::metadata::{
                    AllocatorIssuer, AllocatorPermit, AllocatorPin, Balance,
                },
                installed::allocator_headroom,
                provisioning::metadata::{Maintenance, MetadataObservation, topology},
            },
        },
        runtime::fresh_observation,
    },
};
use std::{
    ffi::{CStr, CString},
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    time::Instant,
};

// v5.18 introduced "balance paused" in mainline. Stable v5.17.7 backported it.
// https://github.com/torvalds/linux/blob/v5.18/fs/btrfs/sysfs.c#L857-L866
// https://github.com/gregkh/linux/blob/v5.17.7/fs/btrfs/sysfs.c
const MIN_EXCLOP_KERNEL: (u32, u32, u32) = (5, 18, 0);
const MIN_METADATA_MARGIN: u64 = 256 << 20;
const MIN_STAGED_MARGIN: u64 = 64 << 20;

const COUNTERS: [&CStr; 5] = [
    c"bytes_reserved",
    c"bytes_pinned",
    c"bytes_readonly",
    c"bytes_zone_unusable",
    c"bytes_may_use",
];

pub(in crate::vm::linux_storage::native) struct StockAllocatorIssuer {
    outer: OwnedFd,
    sysfs: OwnedFd,
    staged_margin: u64,
}

impl StockAllocatorIssuer {
    pub(in crate::vm::linux_storage::native) fn new(
        outer: BorrowedFd<'_>,
        staged_margin: u64,
    ) -> Result<Self, NativeRefusal> {
        if staged_margin < MIN_STAGED_MARGIN {
            return Err(UNKNOWN);
        }
        Ok(Self {
            outer: outer.try_clone_to_owned().map_err(|_| UNKNOWN)?,
            sysfs: storage::sysfs_root().map_err(|_| UNKNOWN)?,
            staged_margin,
        })
    }
}

fn require_pin(outer: BorrowedFd<'_>, pin: AllocatorPin) -> Result<(), NativeRefusal> {
    verify_pin(pin, directory_identity(outer)?, || {
        storage::btrfs_identity(outer).map(|identity| identity.fsid)
    })
}

fn verify_pin(
    pin: AllocatorPin,
    directory: DirectoryIdentity,
    fsid: impl FnOnce() -> io::Result<[u8; 16]>,
) -> Result<(), NativeRefusal> {
    if directory != pin.directory || fsid().map_err(|_| UNKNOWN)? != pin.fsid {
        return Err(UNKNOWN);
    }
    Ok(())
}

fn fsid_name(fsid: [u8; 16]) -> CString {
    let hex = hex::encode(fsid);
    CString::new(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
    .expect("hex UUID has no NUL")
}

impl AllocatorIssuer for StockAllocatorIssuer {
    fn hold(&self, pin: AllocatorPin) -> Result<Box<dyn AllocatorPermit + '_>, NativeRefusal> {
        require_pin(self.outer.as_fd(), pin)?;
        let fsid = storage::sysfs_directory(self.sysfs.as_fd(), c"fs/btrfs")
            .and_then(|btrfs| storage::sysfs_directory(btrfs.as_fd(), &fsid_name(pin.fsid)))
            .map_err(|_| UNKNOWN)?;
        let allocation =
            storage::sysfs_directory(fsid.as_fd(), c"allocation").map_err(|_| UNKNOWN)?;
        Ok(Box::new(StockAllocatorPermit {
            issuer: self,
            pin,
            fsid,
            allocation,
        }))
    }
}

struct StockAllocatorPermit<'a> {
    issuer: &'a StockAllocatorIssuer,
    pin: AllocatorPin,
    fsid: OwnedFd,
    allocation: OwnedFd,
}

impl StockAllocatorPermit<'_> {
    fn counters(&self) -> Result<[u64; 5], NativeRefusal> {
        let metadata =
            storage::sysfs_directory(self.allocation.as_fd(), c"metadata").map_err(|_| UNKNOWN)?;
        let mut result = [0; COUNTERS.len()];
        for (value, name) in result.iter_mut().zip(COUNTERS) {
            *value = counter(storage::sysfs_attribute::<64>(metadata.as_fd(), name))?;
        }
        Ok(result)
    }
}

impl AllocatorPermit for StockAllocatorPermit<'_> {
    fn status(&self) -> Result<(AllocatorPin, Balance), NativeRefusal> {
        require_pin(self.issuer.outer.as_fd(), self.pin)?;
        Ok((self.pin, kernel_balance(self.fsid.as_fd())))
    }

    fn coherent_sample(&self) -> Result<MetadataObservation, NativeRefusal> {
        sample(
            self.pin,
            self.issuer.staged_margin,
            Instant::now(),
            || self.status().map(|(_, balance)| balance),
            || self.counters(),
            || {
                storage::btrfs_spaces(self.issuer.outer.as_fd())
                    .map_err(|_| UNKNOWN)?
                    .ok_or(UNKNOWN)
            },
        )
    }
}

fn kernel_balance(fsid: BorrowedFd<'_>) -> Balance {
    balance(rustix::system::uname().release().to_str().ok(), || {
        storage::btrfs_exclusive_operation(fsid)
    })
}

fn release_version(release: &str) -> Option<(u32, u32, u32)> {
    // A distribution suffix starts at the first '-' (Arch `6.18.0-arch1-1`)
    // or '+' (Debian `6.18.15+deb13-amd64`).
    let (version, suffix) = match release.find(['-', '+']) {
        Some(at) => (&release[..at], Some(&release[at + 1..])),
        None => (release, None),
    };
    if let Some(suffix) = suffix
        && (suffix.is_empty()
            || suffix.starts_with("rc")
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b)))
    {
        return None;
    }
    let mut version = version.split('.');
    let mut number = || decimal(version.next()?.as_bytes());
    let parsed = (number()?, number()?, number()?);
    version.next().is_none().then_some(parsed)
}

fn balance(release: Option<&str>, read: impl FnOnce() -> io::Result<Vec<u8>>) -> Balance {
    if release
        .and_then(release_version)
        .is_none_or(|seen| seen < MIN_EXCLOP_KERNEL)
    {
        return Balance::Unknown;
    }
    match read() {
        Ok(bytes) if bytes.len() < 64 => match bytes.strip_suffix(b"\n").unwrap_or(&bytes) {
            b"none" => Balance::Idle,
            b"balance" => Balance::Active,
            b"balance paused" => Balance::Paused,
            _ => Balance::Unknown,
        },
        _ => Balance::Unknown,
    }
}

fn decimal<T: std::str::FromStr>(bytes: &[u8]) -> Option<T> {
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn counter(read: io::Result<Vec<u8>>) -> Result<u64, NativeRefusal> {
    let bytes = read.map_err(|_| UNKNOWN)?;
    decimal(bytes.strip_suffix(b"\n").unwrap_or(&bytes)).ok_or(UNKNOWN)
}

fn sample(
    pin: AllocatorPin,
    staged_margin: u64,
    started: Instant,
    mut status: impl FnMut() -> Result<Balance, NativeRefusal>,
    mut counters: impl FnMut() -> Result<[u64; 5], NativeRefusal>,
    space_info: impl FnOnce() -> Result<Vec<BtrfsSpaceInfo>, NativeRefusal>,
) -> Result<MetadataObservation, NativeRefusal> {
    if status()? != Balance::Idle {
        return Err(UNKNOWN);
    }
    let first = counters()?;
    let spaces = space_info()?;
    let second = counters()?;
    if status()? != Balance::Idle {
        return Err(UNKNOWN);
    }
    fresh_observation(started, Instant::now(), UNKNOWN)?;
    let space = topology(&spaces)
        .filter(|space| space.profile == pin.profile)
        .ok_or(UNKNOWN)?;
    let [reserved, pinned, read_only, zone_unusable, may_use] =
        std::array::from_fn(|i| first[i].max(second[i]));
    let sample = MetadataObservation {
        fsid: pin.fsid,
        profile: space.profile,
        total: space.total,
        used: space.used,
        reserved,
        pinned,
        read_only,
        zone_unusable,
        may_use,
        ungranted_demand: staged_margin
            .max(MIN_METADATA_MARGIN)
            .max(space.reserve_target.checked_mul(2).ok_or(UNKNOWN)?),
        global_target: space.reserve_target,
        global_funded: space
            .reserve_target
            .checked_sub(space.unfunded)
            .ok_or(UNKNOWN)?,
        captured: started,
        maintenance: Maintenance::Excluded,
    };
    allocator_headroom(&sample, 0).ok_or(UNKNOWN)?;
    Ok(sample)
}

#[cfg(test)]
mod tests;
