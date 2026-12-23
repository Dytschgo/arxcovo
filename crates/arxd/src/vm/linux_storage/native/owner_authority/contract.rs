//! Exact comparisons shared by the actor and its portable contract tests.
#![forbid(unsafe_code)]

use crate::{
    store::vm::linux_test::{BootEpoch, ReleaseOwner, ReleaseRoute},
    vm::{
        Id,
        linux_storage::{
            DirectoryIdentity,
            clone::writer::{
                Allocation, ClaimAllocation, ClaimScope, Denied, ObjectIdentity, REFUSED,
            },
        },
    },
};

pub(in crate::vm::linux_storage) const INNER_CEILING: u64 = 96 << 30;
pub(in crate::vm::linux_storage) const OUTER_RESERVE: u64 = 50 << 30;
pub(in crate::vm::linux_storage) fn admission_reserves(
    inodes: u64,
    outer_bytes: u64,
    remaining_inodes: u64,
) -> bool {
    inodes
        .checked_sub(remaining_inodes)
        .is_some_and(|free| free >= 4_096)
        && outer_bytes >= OUTER_RESERVE
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct EnrollmentPin {
    pub(in crate::vm::linux_storage) binding: [u8; 32],
    pub(in crate::vm::linux_storage) journal: [u8; 32],
    pub(in crate::vm::linux_storage) issuer: Id,
    pub(in crate::vm::linux_storage) invocation: Id,
    pub(in crate::vm::linux_storage) boot: Id,
    pub(in crate::vm::linux_storage) workspace: DirectoryIdentity,
    pub(in crate::vm::linux_storage) outer: DirectoryIdentity,
    pub(in crate::vm::linux_storage) outer_fsid: Id,
    pub(in crate::vm::linux_storage) metadata_profile: u64,
    pub(in crate::vm::linux_storage) ext4_uuid: Id,
    pub(in crate::vm::linux_storage) workspace_incarnation: Id,
    pub(in crate::vm::linux_storage) owner: u32,
    pub(in crate::vm::linux_storage) primary_gid: u32,
}

/// Independently provisioned, continuously enforced hard limits. Both include
/// the pinned infrastructure; neither is derived from the usage counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct QuotaLimits {
    pub(in crate::vm::linux_storage) objects: u64,
    pub(in crate::vm::linux_storage) bytes: u64,
}

impl QuotaLimits {
    pub(in crate::vm::linux_storage) fn check_headroom(
        self,
        scope: ClaimScope,
        bytes: u64,
        objects: u64,
    ) -> Result<(), Denied> {
        if self
            .bytes
            .checked_sub(scope.baseline_bytes)
            .is_none_or(|free| free < bytes)
            || self
                .objects
                .checked_sub(scope.baseline_objects)
                .is_none_or(|free| free < objects)
        {
            return Err(REFUSED);
        }
        Ok(())
    }

    pub(super) fn check_usage(
        self,
        scope: ClaimScope,
        usage: ClaimAllocation,
    ) -> Result<(), Denied> {
        if usage.live_objects > self.objects
            || usage.charged_bytes > self.bytes
            || usage.excluding(scope).is_none()
        {
            return Err(REFUSED);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct Assignment {
    pub(in crate::vm::linux_storage) enrollment: EnrollmentPin,
    pub(in crate::vm::linux_storage) allocation: Option<Allocation>,
    pub(in crate::vm::linux_storage) scope: ClaimScope,
    pub(in crate::vm::linux_storage) limits: QuotaLimits,
}

impl Assignment {
    pub(in crate::vm::linux_storage) fn new(
        enrollment: EnrollmentPin,
        allocation: Option<Allocation>,
        scope: ClaimScope,
        limits: QuotaLimits,
    ) -> Result<Self, Denied> {
        if enrollment.binding == [0; 32]
            || enrollment.journal == [0; 32]
            || enrollment.owner == 0
            || enrollment.primary_gid == 0
            || enrollment.workspace.mount == 0
            || enrollment.workspace.inode == 0
            || enrollment.outer.mount == 0
            || enrollment.outer.mount == enrollment.workspace.mount
            || enrollment.outer.device == enrollment.workspace.device
            || allocation.is_some_and(|claim| {
                claim.activity <= 0
                    || claim.key == claim.vars
                    || [claim.operation, claim.generation, claim.key, claim.vars].contains(&[0; 16])
            })
            || scope.gid == 0
            || scope.gid == enrollment.primary_gid
            || scope.baseline_objects == 0
            || limits.objects <= scope.baseline_objects
            || limits.bytes <= scope.baseline_bytes
            || limits.bytes > INNER_CEILING
            || [
                enrollment.issuer,
                enrollment.invocation,
                enrollment.boot,
                enrollment.ext4_uuid,
                enrollment.outer_fsid,
                enrollment.workspace_incarnation,
                scope.id,
                scope.anchor,
            ]
            .contains(&[0; 16])
        {
            return Err(REFUSED);
        }
        Ok(Self {
            enrollment,
            allocation,
            scope,
            limits,
        })
    }

    pub(super) fn require(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        if self.allocation != Some(allocation) || self.scope != scope {
            return Err(REFUSED);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct LeasePin {
    pub(in crate::vm::linux_storage) assignment: Assignment,
    /// Nonreusable durable supervisor lease and writer generation. The shared
    /// `StorageWriter` independently validates its `SQLite` `WriterEpoch` at effects
    /// and commits. Neither a lease ID nor this generation replaces that check.
    pub(in crate::vm::linux_storage) lease: Id,
    pub(in crate::vm::linux_storage) generation: u64,
}

impl LeasePin {
    pub(super) fn require(&self, expected: &Assignment) -> Result<(), Denied> {
        if self.lease == [0; 16] || self.generation == 0 || &self.assignment != expected {
            return Err(REFUSED);
        }
        Ok(())
    }
}

/// The authenticated issuer publishes either form only after draining the
/// matching helpers, transports and retained write references. It must keep
/// them excluded under the same lease until the filesystem effect commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum WorkerRelease {
    NeverLaunched,
    Reaped(BootEpoch),
    /// The registered boot's unused reservation permission was cancelled before any attempt
    /// committed (ADR 0096 addition, 2026-12-23): no worker or transport was ever authorized.
    CancelledBeforeReserve(BootEpoch),
}

#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct Released {
    pub(in crate::vm::linux_storage) pin: LeasePin,
    pub(in crate::vm::linux_storage) worker: WorkerRelease,
    pub(in crate::vm::linux_storage) owner: Option<ReleaseOwner>,
}

impl Released {
    pub(in crate::vm::linux_storage) fn require(
        &self,
        pin: &LeasePin,
        expected: Option<ReleaseOwner>,
    ) -> Result<(), Denied> {
        if &self.pin != pin || expected.is_some_and(|owner| Some(owner) != self.owner) {
            return Err(REFUSED);
        }
        let boot = match self.worker {
            WorkerRelease::NeverLaunched => None,
            WorkerRelease::Reaped(boot) | WorkerRelease::CancelledBeforeReserve(boot)
                if boot.epoch > 0
                    && boot.request.activity > 0
                    && ![
                        boot.request.operation,
                        boot.request.boot,
                        boot.request.worker,
                        boot.request.transport,
                    ]
                    .contains(&[0; 16]) =>
            {
                Some(boot)
            }
            WorkerRelease::Reaped(_) | WorkerRelease::CancelledBeforeReserve(_) => {
                return Err(REFUSED);
            }
        };
        if boot.is_some() && self.owner.is_none() {
            return Err(REFUSED);
        }
        if let Some(owner) = self.owner {
            let compatible = match owner.route {
                ReleaseRoute::Staging => boot.is_none(),
                ReleaseRoute::Expiry => true,
                ReleaseRoute::Stop | ReleaseRoute::Recovery => boot.is_some(),
            };
            if owner.activity <= 0 || owner.boot != boot || !compatible {
                return Err(REFUSED);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct DisposalIntent {
    pub(in crate::vm::linux_storage) pin: LeasePin,
    pub(in crate::vm::linux_storage) owner: ReleaseOwner,
    pub(in crate::vm::linux_storage) object: ObjectIdentity,
}

impl DisposalIntent {
    pub(in crate::vm::linux_storage) fn require(
        &self,
        pin: &LeasePin,
        object: ObjectIdentity,
    ) -> Result<ReleaseOwner, Denied> {
        if &self.pin != pin
            || self.object != object
            || object.0 == [0; 16]
            || self.owner.activity <= 0
            || self.owner.route != ReleaseRoute::Staging
            || self.owner.boot.is_some()
        {
            return Err(REFUSED);
        }
        Ok(self.owner)
    }
}

#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct PriorBoot {
    pub(in crate::vm::linux_storage) pin: LeasePin,
    pub(in crate::vm::linux_storage) boot: Id,
    pub(in crate::vm::linux_storage) journal: [u8; 32],
    pub(in crate::vm::linux_storage) ext4_uuid: Id,
}

impl PriorBoot {
    pub(in crate::vm::linux_storage) fn require(
        &self,
        pin: &LeasePin,
        predecessor: Id,
    ) -> Result<(), Denied> {
        let enrollment = pin.assignment.enrollment;
        if &self.pin != pin
            || self.boot != predecessor
            || self.boot == [0; 16]
            || self.boot == enrollment.boot
            || self.journal != enrollment.journal
            || self.ext4_uuid != enrollment.ext4_uuid
        {
            return Err(REFUSED);
        }
        Ok(())
    }
}

pub(super) fn directory_mode(
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    owner: u32,
    group: u32,
    expected: u32,
) -> Result<(), Denied> {
    if (uid, gid) != (owner, group) || mode & 0o7777 != expected || links == 0 {
        return Err(REFUSED);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests.rs"]
pub(super) mod tests;
