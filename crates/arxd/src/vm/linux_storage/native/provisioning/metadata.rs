//! Logical metadata admission on one qualified allocator observation.

use super::{MetadataPermit, NativeRefusal, UNKNOWN};
use crate::{
    unix_ffi::storage::BtrfsSpaceInfo,
    vm::{Id, runtime::fresh_observation},
};
use std::{os::fd::BorrowedFd, time::Instant};

const DATA: u64 = 1;
const SYSTEM: u64 = 2;
const METADATA: u64 = 4;
const GLOBAL_RESERVE: u64 = 1 << 49;
const PROFILES: u64 = 0x7f8;

#[derive(Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage::native) struct Topology {
    pub(in crate::vm::linux_storage::native) profile: u64,
    pub(in crate::vm::linux_storage::native) total: u64,
    pub(in crate::vm::linux_storage::native) used: u64,
    pub(in crate::vm::linux_storage::native) unfunded: u64,
    pub(in crate::vm::linux_storage::native) reserve_target: u64,
}

/// Supplies a qualified allocator observation. The stock producer uses
/// bracketed exclusive-operation checks and books uncertainty as margin.
pub(in crate::vm::linux_storage) trait MetadataObserver {
    /// Acquire the filesystem/profile-specific permit and refuse unless the
    /// producer verifies an idle exclusive-operation state.
    fn exclude_balance(
        &self,
        outer: BorrowedFd<'_>,
        fsid: Id,
        profile: u64,
    ) -> Result<Box<dyn MetadataFence + '_>, NativeRefusal>;
}

pub(in crate::vm::linux_storage) trait MetadataFence:
    MetadataPermit
{
    fn observe(&self, outer: BorrowedFd<'_>) -> Result<MetadataObservation, NativeRefusal>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Maintenance {
    /// The stock producer observed idle across both ends of a fresh bracket.
    /// Privileged maintenance and kernel background allocation can still race it.
    Excluded,
    Unqualified,
}

pub(in crate::vm::linux_storage) struct MetadataObservation {
    pub(in crate::vm::linux_storage) fsid: Id,
    pub(in crate::vm::linux_storage) profile: u64,
    pub(in crate::vm::linux_storage) total: u64,
    pub(in crate::vm::linux_storage) used: u64,
    pub(in crate::vm::linux_storage) reserved: u64,
    pub(in crate::vm::linux_storage) pinned: u64,
    pub(in crate::vm::linux_storage) read_only: u64,
    pub(in crate::vm::linux_storage) zone_unusable: u64,
    pub(in crate::vm::linux_storage) may_use: u64,
    pub(in crate::vm::linux_storage) ungranted_demand: u64,
    pub(in crate::vm::linux_storage) global_target: u64,
    pub(in crate::vm::linux_storage) global_funded: u64,
    pub(in crate::vm::linux_storage) captured: Instant,
    pub(in crate::vm::linux_storage) maintenance: Maintenance,
}

pub(in crate::vm::linux_storage::native) fn topology(
    spaces: &[BtrfsSpaceInfo],
) -> Option<Topology> {
    let mut metadata = None;
    let mut reserve = None;
    for space in spaces {
        space.total_bytes.checked_sub(space.used_bytes)?;
        if space.flags == GLOBAL_RESERVE {
            if reserve
                .replace((space.total_bytes, space.used_bytes))
                .is_some()
            {
                return None;
            }
            continue;
        }
        let profile = space.flags & PROFILES;
        let kind = space.flags & !PROFILES;
        if profile.count_ones() > 1 || !matches!(kind, DATA | SYSTEM | METADATA) {
            return None;
        }
        if kind == METADATA
            && (space.total_bytes == 0
                || metadata
                    .replace((profile, space.total_bytes, space.used_bytes))
                    .is_some())
        {
            return None;
        }
    }
    let (profile, total, used) = metadata?;
    let (reserve_target, unfunded) = reserve?;
    Some(Topology {
        profile,
        total,
        used,
        unfunded,
        reserve_target,
    })
}

impl MetadataObservation {
    pub(super) fn require_floor(
        &self,
        topology: &Topology,
        fsid: Id,
        profile: u64,
        pending: u64,
        floor: u64,
        now: Instant,
    ) -> Result<(), NativeRefusal> {
        fresh_observation(self.captured, now, UNKNOWN)?;
        let unfunded = self
            .global_target
            .checked_sub(self.global_funded)
            .ok_or(UNKNOWN)?;
        if self.maintenance != Maintenance::Excluded
            || self.fsid != fsid
            || self.profile != profile
            || self.profile != topology.profile
            || self.total != topology.total
            || self.global_target != topology.reserve_target
            || unfunded != topology.unfunded
            || self.global_funded > self.may_use
        {
            return Err(UNKNOWN);
        }
        let remaining = [
            self.used,
            self.reserved,
            self.pinned,
            self.read_only,
            self.zone_unusable,
            self.may_use,
            self.ungranted_demand,
            unfunded,
            pending,
        ]
        .into_iter()
        .try_fold(self.total, u64::checked_sub)
        .ok_or(UNKNOWN)?;
        (remaining >= floor).then_some(()).ok_or(UNKNOWN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn uses_all_logical_charges_except_the_reserve_already_in_may_use() {
        let now = Instant::now();
        let observation = MetadataObservation {
            fsid: [1; 16],
            profile: 32,
            total: 1000,
            used: 400,
            reserved: 120,
            pinned: 90,
            read_only: 60,
            zone_unusable: 20,
            may_use: 150,
            ungranted_demand: 0,
            global_target: 100,
            global_funded: 100,
            captured: now,
            maintenance: Maintenance::Excluded,
        };
        let mut topology = Topology {
            profile: 32,
            total: 1000,
            used: 400,
            unfunded: 0,
            reserve_target: 100,
        };
        let check = |sample: &MetadataObservation, topology: &Topology, pending, floor| {
            sample.require_floor(topology, [1; 16], 32, pending, floor, now)
        };
        assert!(check(&observation, &topology, 0, 160).is_ok());
        assert!(check(&observation, &topology, 0, 161).is_err());
        // Counters and SPACE_INFO topology can remain identical during conversion.
        let conversion = MetadataObservation {
            maintenance: Maintenance::Unqualified,
            ..observation
        };
        assert!(check(&conversion, &topology, 0, 160).is_err());
        assert!(check(&observation, &topology, 1, 160).is_err());
        for invalid in [
            MetadataObservation {
                reserved: u64::MAX,
                ..observation
            },
            MetadataObservation {
                fsid: [2; 16],
                ..observation
            },
            MetadataObservation {
                profile: 0,
                ..observation
            },
            MetadataObservation {
                ungranted_demand: 1,
                ..observation
            },
            MetadataObservation {
                global_funded: 99,
                ..observation
            },
            MetadataObservation {
                captured: now + Duration::from_nanos(1),
                ..observation
            },
        ] {
            assert!(check(&invalid, &topology, 0, 160).is_err());
        }
        topology.unfunded = 1;
        let underfunded = MetadataObservation {
            global_funded: 99,
            ..observation
        };
        assert!(check(&underfunded, &topology, 0, 159).is_ok());
        assert!(check(&underfunded, &topology, 0, 160).is_err());
    }

    #[test]
    fn rejects_incomplete_mixed_ambiguous_or_unknown_topology() {
        let metadata = BtrfsSpaceInfo {
            flags: METADATA | 32,
            total_bytes: 1000,
            used_bytes: 400,
        };
        let reserve = BtrfsSpaceInfo {
            flags: GLOBAL_RESERVE,
            total_bytes: 100,
            used_bytes: 1,
        };
        assert_eq!(
            topology(&[metadata, reserve]),
            Some(Topology {
                profile: 32,
                total: 1000,
                used: 400,
                unfunded: 1,
                reserve_target: 100,
            })
        );
        assert!(topology(&[metadata]).is_none());
        assert!(topology(&[metadata, metadata, reserve]).is_none());
        for flags in [METADATA | DATA, METADATA | (1 << 50), METADATA | 32 | 16] {
            assert!(topology(&[BtrfsSpaceInfo { flags, ..metadata }, reserve]).is_none());
        }
    }
}
