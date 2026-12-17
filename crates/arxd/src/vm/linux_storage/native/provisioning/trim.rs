//! Protected trim exclusion for the enrolled writable workspace mount.

use super::{DirectoryIdentity, NativeRefusal, UNKNOWN, mounts::QuotaMount};
use crate::vm::Id;
use std::os::fd::BorrowedFd;

/// Inspect the effective installed policy for the held mount. The issuer must
/// cover the loaded timer/job, explicit FITRIM authority, and remount policy.
pub(in crate::vm::linux_storage) trait TrimPolicy {
    /// A fresh table from the task that opened the enrolled descriptors.
    fn mountinfo(&self) -> Result<Vec<u8>, NativeRefusal>;
    fn observe(&self, workspace: BorrowedFd<'_>) -> Result<TrimEvidence, NativeRefusal>;
    fn quota_mount(&self, workspace: BorrowedFd<'_>) -> Result<QuotaMount<'_>, NativeRefusal>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum TrimAccess {
    Excluded,
    Unqualified,
}

#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct TrimEvidence {
    pub(in crate::vm::linux_storage) workspace: DirectoryIdentity,
    pub(in crate::vm::linux_storage) revision: Id,
    pub(in crate::vm::linux_storage) configured_nodiscard: bool,
    pub(in crate::vm::linux_storage) scheduled: TrimAccess,
    pub(in crate::vm::linux_storage) explicit: TrimAccess,
}

pub(in crate::vm::linux_storage) fn require_exclusion(
    evidence: Option<TrimEvidence>,
    workspace: DirectoryIdentity,
    revision: Id,
) -> Result<(), NativeRefusal> {
    let evidence = evidence.ok_or(UNKNOWN)?;
    if evidence.workspace != workspace
        || evidence.revision != revision
        || !evidence.configured_nodiscard
        || evidence.scheduled != TrimAccess::Excluded
        || evidence.explicit != TrimAccess::Excluded
    {
        return Err(UNKNOWN);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::mounts::ext4_mount;
    use super::*;

    #[test]
    fn blueprint_mount_requalifies_with_protected_nodiscard_and_trim_policy() {
        let identity = DirectoryIdentity {
            mount: 555,
            device: (7, 21),
            inode: 2,
        };
        let row = b"91 1 7:21 / /test rw,nodev,nosuid,noexec - ext4 /dev/loop21 rw";
        assert!(ext4_mount(row, 91, identity.device, None).is_ok());
        let enrolled = TrimEvidence {
            workspace: identity,
            revision: [4; 16],
            configured_nodiscard: true,
            scheduled: TrimAccess::Excluded,
            explicit: TrimAccess::Excluded,
        };
        assert!(require_exclusion(Some(enrolled), identity, [4; 16]).is_ok());
        assert!(require_exclusion(None, identity, [4; 16]).is_err());
        for invalid in [
            TrimEvidence {
                configured_nodiscard: false,
                ..enrolled
            },
            TrimEvidence {
                scheduled: TrimAccess::Unqualified,
                ..enrolled
            },
            TrimEvidence {
                explicit: TrimAccess::Unqualified,
                ..enrolled
            },
            TrimEvidence {
                revision: [5; 16],
                ..enrolled
            },
        ] {
            assert!(require_exclusion(Some(invalid), identity, [4; 16]).is_err());
        }
        let discard = b"91 1 7:21 / /test rw,nodev,nosuid,noexec - ext4 /dev/loop21 rw,discard";
        assert!(ext4_mount(discard, 91, identity.device, None).is_err());
    }
}
