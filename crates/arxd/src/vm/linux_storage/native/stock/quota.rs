//! Enforcing group quota readback on the installed observer's mount view.
#![forbid(unsafe_code)]

use crate::{
    unix_ffi::storage::{self, GroupQuotaLimits},
    vm::{
        Refusal,
        linux_storage::{
            clone::writer::Denied,
            native::{
                effects::owner_authority::{
                    contract::{LeasePin, QuotaLimits},
                    quota::linux::EnforcedGroupQuota,
                },
                installed::QuotaEndpoint,
                provisioning::{
                    kernel_text,
                    mounts::{MountSource, QuotaViewPin, ext4_quota_view},
                    owner_credentials,
                },
            },
        },
    },
};
use std::os::{fd::BorrowedFd, unix::net::UnixDatagram};

const UNCONFIRMED: Denied = Denied(Refusal::CleanupUnconfirmed);

pub(in crate::vm::linux_storage::native) struct StockGroupQuota {
    pub(in crate::vm::linux_storage::native) mounts: MountSource,
    pub(in crate::vm::linux_storage::native) view: QuotaViewPin,
}

impl StockGroupQuota {
    /// Called on the manager-confined observer role with its already granted
    /// claim group and transferred read-only view, key and datagram endpoint.
    pub(in crate::vm::linux_storage::native) fn endpoint<'a>(
        &'a self,
        pin: &LeasePin,
        key: &[u8; 32],
        view: BorrowedFd<'a>,
        observer: UnixDatagram,
    ) -> Result<QuotaEndpoint<'a>, Denied> {
        QuotaEndpoint::open(pin, key, view, self, observer)
    }
}

impl EnforcedGroupQuota for StockGroupQuota {
    fn read_limits(&self, pin: &LeasePin, ext4: BorrowedFd<'_>) -> Result<QuotaLimits, Denied> {
        let assignment = pin.assignment;
        let enrollment = assignment.enrollment;
        let gid = assignment.scope.gid;
        if owner_credentials().ok() != Some(enrollment.owner)
            || crate::unix_ffi::effective_gid() != enrollment.primary_gid
            || gid == 0
            || gid == enrollment.primary_gid
        {
            return Err(UNCONFIRMED);
        }
        let status = kernel_text(
            "/proc/thread-self/status",
            libc::PROC_SUPER_MAGIC,
            16 * 1024,
        )
        .map_err(|_| UNCONFIRMED)?;
        if !observer_status(&status, gid) {
            return Err(UNCONFIRMED);
        }
        let mount = self
            .view
            .observe(ext4, enrollment.workspace)
            .map_err(|_| UNCONFIRMED)?;
        ext4_quota_view(
            &self.mounts.read().map_err(|_| UNCONFIRMED)?,
            mount,
            enrollment.workspace.device,
        )
        .map_err(|_| UNCONFIRMED)?;
        enforcing_limits(
            storage::quota_state(ext4),
            || storage::read_group_quota_limits(ext4, gid),
            assignment.limits,
        )
    }
}

fn observer_status(status: &str, gid: u32) -> bool {
    let groups = super::status_field(status, "Groups:");
    super::confined_status(status)
        && groups.and_then(|group| group.parse::<u32>().ok()) == Some(gid)
}

fn enforcing_limits(
    state: std::io::Result<bool>,
    read: impl FnOnce() -> std::io::Result<GroupQuotaLimits>,
    expected: QuotaLimits,
) -> Result<QuotaLimits, Denied> {
    if !state.map_err(|_| UNCONFIRMED)? {
        return Err(UNCONFIRMED);
    }
    let limits = read().map_err(|_| UNCONFIRMED)?;
    if expected.bytes == 0
        || expected.objects == 0
        || limits.block_hard.checked_mul(1024) != Some(expected.bytes)
        || limits.inode_hard != expected.objects
        || (limits.block_soft != 0 && limits.block_soft != limits.block_hard)
        || (limits.inode_soft != 0 && limits.inode_soft != limits.inode_hard)
    {
        return Err(UNCONFIRMED);
    }
    Ok(expected)
}

#[cfg(test)]
mod tests;
