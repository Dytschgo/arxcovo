//! Installed writer leases. The supervisor grants one exact, nonreusable
//! lease per assignment over its authenticated private boundary. This
//! adapter binds each grant to the live volume it names, rechecks the
//! protected modes, and refuses any drift for the rest of the lease.
#![forbid(unsafe_code)]

use super::effects::owner_authority::{
    InstalledWriterIssuer, InstalledWriterLease,
    contract::{
        Assignment, DisposalIntent, INNER_CEILING, LeasePin, OUTER_RESERVE, PriorBoot, Released,
    },
    quota::{QuotaClient, linux::QuotaDatagram},
};
use crate::{
    unix_ffi,
    vm::{
        Id, Refusal,
        linux_storage::{
            DirectoryIdentity,
            clone::writer::{Allocation, ClaimAllocation, Denied, WriterEpoch},
        },
    },
};
use std::{
    cell::{Cell, OnceCell},
    os::{fd::BorrowedFd, unix::net::UnixDatagram},
};

const UNCONFIRMED: Denied = Denied(Refusal::CleanupUnconfirmed);

/// Minimum free bytes on the protected service state filesystem.
pub(in crate::vm::linux_storage) const STATE_RESERVE: u64 = 9 << 20;
/// Minimum available workspace inodes left after every peak charge.
pub(in crate::vm::linux_storage) const INODE_RESERVE: u64 = 4_096;

/// Facts the supervisor journals with each grant and must reproduce on
/// every revalidation. The assignment separately carries the baseline,
/// ext4 UUID, outer FSID and unique mount IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct GrantFacts {
    /// Bytes still charged to unlinked but open inodes at grant time.
    pub(in crate::vm::linux_storage) unlinked_bytes: u64,
    /// Delayed-allocation bytes reserved but not yet allocated.
    pub(in crate::vm::linux_storage) reserved_bytes: u64,
    /// Live inodes in the claim group, including the baseline.
    pub(in crate::vm::linux_storage) live_inodes: u64,
    /// The highest charge above the baseline this lease may reach.
    pub(in crate::vm::linux_storage) peak: ClaimAllocation,
    /// Legacy mount IDs of the workspace and outer descriptors.
    pub(in crate::vm::linux_storage) legacy_mounts: [u64; 2],
    /// Original backing-image incarnation on the outer filesystem.
    pub(in crate::vm::linux_storage) backing: Id,
}

impl GrantFacts {
    pub(in crate::vm::linux_storage) fn require(
        &self,
        assignment: &Assignment,
    ) -> Result<(), Denied> {
        let scope = assignment.scope;
        let ceiling = scope.baseline_objects.checked_add(self.peak.live_objects);
        if self.backing == [0; 16]
            || self.legacy_mounts.contains(&0)
            || self.legacy_mounts[0] == self.legacy_mounts[1]
            || self.peak.live_objects == 0
            || self.peak.charged_bytes == 0
            || !peak_fits(assignment, self.peak)
            || self.live_inodes < scope.baseline_objects
            || ceiling.is_none_or(|ceiling| self.live_inodes > ceiling)
            || self
                .unlinked_bytes
                .checked_add(self.reserved_bytes)
                .is_none_or(|hidden| hidden > self.peak.charged_bytes)
        {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }

    /// Objects the lease may still create before reaching its peak.
    fn remaining_objects(&self, assignment: &Assignment) -> Option<u64> {
        assignment
            .scope
            .baseline_objects
            .checked_add(self.peak.live_objects)?
            .checked_sub(self.live_inodes)
    }
}

fn peak_fits(assignment: &Assignment, peak: ClaimAllocation) -> bool {
    let (scope, limits) = (assignment.scope, assignment.limits);
    limits
        .bytes
        .checked_sub(scope.baseline_bytes)
        .is_some_and(|free| free >= peak.charged_bytes)
        && limits
            .objects
            .checked_sub(scope.baseline_objects)
            .is_some_and(|free| free >= peak.live_objects)
}

/// Kernel properties of the enrolled volume, as a closed set of bits so
/// no single unobserved property can default to success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(in crate::vm::linux_storage) struct Features(u16);

impl Features {
    pub(in crate::vm::linux_storage) const NONE: Self = Self(0);
    /// The held loop maps the backing inode at offset zero, writable,
    /// unencrypted, with a size limit equal to the backing length.
    pub(in crate::vm::linux_storage) const LOOP_BOUND: Self = Self(1);
    pub(in crate::vm::linux_storage) const BACKING_NOCOW: Self = Self(1 << 1);
    pub(in crate::vm::linux_storage) const BACKING_ALLOCATED: Self = Self(1 << 2);
    pub(in crate::vm::linux_storage) const VERITY: Self = Self(1 << 3);
    pub(in crate::vm::linux_storage) const GROUP_QUOTA: Self = Self(1 << 4);
    pub(in crate::vm::linux_storage) const NODISCARD: Self = Self(1 << 5);
    pub(in crate::vm::linux_storage) const TRIM_EXCLUDED: Self = Self(1 << 6);
    pub(in crate::vm::linux_storage) const NODEV: Self = Self(1 << 7);
    pub(in crate::vm::linux_storage) const NOEXEC: Self = Self(1 << 8);
    pub(in crate::vm::linux_storage) const NOSUID: Self = Self(1 << 9);
    pub(in crate::vm::linux_storage) const REQUIRED: Self = Self((1 << 10) - 1);

    pub(in crate::vm::linux_storage) const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(in crate::vm::linux_storage) const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub(in crate::vm::linux_storage) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub(in crate::vm::linux_storage) fn set_if(self, other: Self, observed: bool) -> Self {
        if observed { self.with(other) } else { self }
    }

    /// Every single required bit, so tests can remove each one in turn.
    pub(in crate::vm::linux_storage) fn each_required() -> impl Iterator<Item = Self> {
        (0..10).map(|bit| Self(1 << bit))
    }
}

/// One live observation of the enrolled volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct VolumeFacts {
    pub(in crate::vm::linux_storage) workspace: DirectoryIdentity,
    pub(in crate::vm::linux_storage) outer: DirectoryIdentity,
    pub(in crate::vm::linux_storage) legacy_mounts: [u64; 2],
    pub(in crate::vm::linux_storage) ext4_uuid: Id,
    pub(in crate::vm::linux_storage) outer_fsid: Id,
    pub(in crate::vm::linux_storage) backing: Id,
    pub(in crate::vm::linux_storage) backing_bytes: u64,
    pub(in crate::vm::linux_storage) features: Features,
    pub(in crate::vm::linux_storage) outer_available: u64,
    pub(in crate::vm::linux_storage) state_available: u64,
    pub(in crate::vm::linux_storage) inodes_available: u64,
}

/// Compare one live observation with the exact grant. Reserves are checked
/// after the lease's remaining peak object charges.
pub(in crate::vm::linux_storage) fn require_volume(
    observed: &VolumeFacts,
    assignment: &Assignment,
    facts: &GrantFacts,
) -> Result<(), Denied> {
    let enrollment = assignment.enrollment;
    let remaining = facts.remaining_objects(assignment).ok_or(UNCONFIRMED)?;
    if observed.workspace != enrollment.workspace
        || observed.outer != enrollment.outer
        || observed.legacy_mounts != facts.legacy_mounts
        || observed.ext4_uuid != enrollment.ext4_uuid
        || observed.outer_fsid != enrollment.outer_fsid
        || observed.backing != facts.backing
        || observed.backing_bytes != INNER_CEILING
        || !observed.features.contains(Features::REQUIRED)
        || observed.outer_available < OUTER_RESERVE
        || observed.state_available < STATE_RESERVE
        || observed
            .inodes_available
            .checked_sub(remaining)
            .is_none_or(|left| left < INODE_RESERVE)
    {
        return Err(UNCONFIRMED);
    }
    Ok(())
}

/// Live kernel facts for the enrolled volume.
pub(in crate::vm::linux_storage) trait VolumeProbe {
    fn observe(&self) -> Result<VolumeFacts, Denied>;
}

/// Protected directory and file roles inside the enrolled workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum ModeRole {
    /// Claim accounting anchor: `02770 root:claim`.
    Anchor,
    /// Preparation slot: `02700 owner:claim`.
    Slot,
    /// Writable leaf: `0600 owner:claim`.
    WritableLeaf,
    /// Completed seed: `0400 owner:claim`.
    CompletedSeed,
    /// Workspace or runtime directory: `0700 owner:primary`.
    Private,
}

impl ModeRole {
    /// Expected `(uid, gid, file type, permission bits)`.
    pub(in crate::vm::linux_storage) fn expected(self, assignment: &Assignment) -> [u32; 4] {
        let (owner, primary) = (
            assignment.enrollment.owner,
            assignment.enrollment.primary_gid,
        );
        let claim = assignment.scope.gid;
        match self {
            Self::Anchor => [0, claim, libc::S_IFDIR, 0o2770],
            Self::Slot => [owner, claim, libc::S_IFDIR, 0o2700],
            Self::WritableLeaf => [owner, claim, libc::S_IFREG, 0o600],
            Self::CompletedSeed => [owner, claim, libc::S_IFREG, 0o400],
            Self::Private => [owner, primary, libc::S_IFDIR, 0o700],
        }
    }

    /// Compare raw `fstat` fields. Leaves must have exactly one link, and a
    /// directory must still be linked.
    pub(in crate::vm::linux_storage) fn check(
        self,
        assignment: &Assignment,
        uid: u32,
        gid: u32,
        mode: u32,
        links: u64,
    ) -> Result<(), Denied> {
        let [owner, group, kind, bits] = self.expected(assignment);
        let leaf = kind == libc::S_IFREG;
        if (uid, gid) != (owner, group)
            || mode & libc::S_IFMT != kind
            || mode & 0o7777 != bits
            || links == 0
            || (leaf && links != 1)
        {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }

    pub(in crate::vm::linux_storage) fn recheck(
        self,
        assignment: &Assignment,
        fd: BorrowedFd<'_>,
    ) -> Result<(), Denied> {
        let stat = unix_ffi::fstat(fd).map_err(|_| UNCONFIRMED)?;
        let (uid, gid, mode, links) = (stat.st_uid, stat.st_gid, stat.st_mode, stat.st_nlink);
        self.check(assignment, uid, gid, mode, links)
    }
}

/// One authenticated quota channel end for an exact pin. The installer
/// delivers the peer end and the same session key only to the observer.
pub(in crate::vm::linux_storage) struct QuotaChannel {
    pub(in crate::vm::linux_storage) key: [u8; 32],
    pub(in crate::vm::linux_storage) socket: UnixDatagram,
}

pub(in crate::vm::linux_storage) struct Grant {
    pub(in crate::vm::linux_storage) pin: LeasePin,
    pub(in crate::vm::linux_storage) facts: GrantFacts,
    pub(in crate::vm::linux_storage) quota: QuotaChannel,
}

/// The authenticated service-actor storage boundary. Every reply is a typed
/// readback of the supervisor journal for the exact lease; no paths, handles
/// or general queries cross it.
pub(in crate::vm::linux_storage) trait SupervisorJournal {
    fn grant(&self, expected: &Assignment) -> Result<Grant, Denied>;
    fn current(&self, lease: Id) -> Result<(LeasePin, GrantFacts), Denied>;
    fn bind(&self, lease: Id, epoch: WriterEpoch, allocation: Allocation) -> Result<Grant, Denied>;
    fn released(&self, lease: Id) -> Result<Released, Denied>;
    fn disposal_intent(&self, lease: Id) -> Result<DisposalIntent, Denied>;
    fn prior_boot(&self, lease: Id) -> Result<PriorBoot, Denied>;
}

/// The actor-side installed issuer. It holds no database handle; it can only
/// ask the supervisor for the exact assignment and verify the answer.
pub(in crate::vm::linux_storage) struct SupervisorIssuer<'a> {
    pub(in crate::vm::linux_storage) journal: &'a dyn SupervisorJournal,
    pub(in crate::vm::linux_storage) volume: &'a dyn VolumeProbe,
    /// Held protected descriptors and their roles, rechecked on each check.
    pub(in crate::vm::linux_storage) modes: &'a [(BorrowedFd<'a>, ModeRole)],
}

impl InstalledWriterIssuer for SupervisorIssuer<'_> {
    fn hold(&self, expected: &Assignment) -> Result<Box<dyn InstalledWriterLease + '_>, Denied> {
        let grant = self.journal.grant(expected)?;
        exact_pin(&grant.pin, expected)?;
        grant.facts.require(expected)?;
        let held = HeldGrant {
            issuer: self,
            pin: Cell::new(grant.pin),
            facts: grant.facts,
            admission: OnceCell::new(),
            bound: OnceCell::new(),
            failed: Cell::new(false),
        };
        held.verify_live(&grant.pin)?;
        held.admission
            .set(channel_client(&grant.pin, grant.quota)?)
            .map_err(|_| UNCONFIRMED)?;
        Ok(Box::new(held))
    }
}

fn exact_pin(pin: &LeasePin, expected: &Assignment) -> Result<(), Denied> {
    if pin.lease == [0; 16] || pin.generation == 0 || &pin.assignment != expected {
        return Err(UNCONFIRMED);
    }
    Ok(())
}

fn channel_client(pin: &LeasePin, channel: QuotaChannel) -> Result<QuotaClient<'static>, Denied> {
    let port = QuotaDatagram::from_enrolled_socket(channel.socket)?;
    QuotaClient::new(pin, &channel.key, Box::new(port))
}

struct HeldGrant<'a> {
    issuer: &'a SupervisorIssuer<'a>,
    pin: Cell<LeasePin>,
    facts: GrantFacts,
    admission: OnceCell<QuotaClient<'static>>,
    bound: OnceCell<QuotaClient<'static>>,
    failed: Cell<bool>,
}

impl HeldGrant<'_> {
    /// Any failure permanently invalidates this lease.
    fn guarded<T>(&self, check: impl FnOnce() -> Result<T, Denied>) -> Result<T, Denied> {
        if self.failed.get() {
            return Err(UNCONFIRMED);
        }
        let result = check();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }

    fn verify_live(&self, pin: &LeasePin) -> Result<(), Denied> {
        let observed = self.issuer.volume.observe()?;
        require_volume(&observed, &pin.assignment, &self.facts)?;
        for &(fd, role) in self.issuer.modes {
            role.recheck(&pin.assignment, fd)?;
        }
        Ok(())
    }

    /// A journal readback must name exactly the held lease and pin.
    fn readback<T>(
        &self,
        read: impl FnOnce(Id) -> Result<T, Denied>,
        pin: impl FnOnce(&T) -> LeasePin,
    ) -> Result<T, Denied> {
        self.guarded(|| {
            let held = self.pin.get();
            let value = read(held.lease)?;
            (pin(&value) == held).then_some(value).ok_or(UNCONFIRMED)
        })
    }
}

impl InstalledWriterLease for HeldGrant<'_> {
    fn check(&self) -> Result<LeasePin, Denied> {
        self.guarded(|| {
            let held = self.pin.get();
            let (pin, facts) = self.issuer.journal.current(held.lease)?;
            if pin != held || facts != self.facts {
                return Err(UNCONFIRMED);
            }
            self.verify_live(&pin)?;
            Ok(pin)
        })
    }

    fn bind(&self, epoch: WriterEpoch, allocation: Allocation) -> Result<LeasePin, Denied> {
        self.guarded(|| {
            let held = self.pin.get();
            if held.assignment.allocation.is_some()
                || self.bound.get().is_some()
                || epoch.number <= 0
                || epoch.binding != held.assignment.enrollment.binding
            {
                return Err(UNCONFIRMED);
            }
            let grant = self.issuer.journal.bind(held.lease, epoch, allocation)?;
            let expected = Assignment {
                allocation: Some(allocation),
                ..held.assignment
            };
            exact_pin(&grant.pin, &expected)?;
            if (grant.pin.lease, grant.pin.generation) != (held.lease, held.generation)
                || grant.facts != self.facts
            {
                return Err(UNCONFIRMED);
            }
            self.verify_live(&grant.pin)?;
            self.bound
                .set(channel_client(&grant.pin, grant.quota)?)
                .map_err(|_| UNCONFIRMED)?;
            self.pin.set(grant.pin);
            Ok(grant.pin)
        })
    }

    fn released(&self) -> Result<Released, Denied> {
        self.readback(|lease| self.issuer.journal.released(lease), |read| read.pin)
    }

    fn disposal_intent(&self) -> Result<DisposalIntent, Denied> {
        self.readback(
            |lease| self.issuer.journal.disposal_intent(lease),
            |read| read.pin,
        )
    }

    fn prior_boot(&self) -> Result<PriorBoot, Denied> {
        self.readback(
            |lease| self.issuer.journal.prior_boot(lease),
            |read| read.pin,
        )
    }

    fn observer(&self) -> Result<&QuotaClient<'_>, Denied> {
        if self.failed.get() {
            return Err(UNCONFIRMED);
        }
        // A lease held directly on a reserved assignment never binds; its
        // admission channel was opened for that exact pin.
        self.bound
            .get()
            .or_else(|| self.admission.get())
            .ok_or(UNCONFIRMED)
    }
}

#[cfg(test)]
#[path = "lease/tests.rs"]
pub(super) mod tests;
