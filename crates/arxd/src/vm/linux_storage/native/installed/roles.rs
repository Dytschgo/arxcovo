//! The staged storage profile in its checked form, and the role directories held for it
//! (F-3f). Identities are compared with the profile before any producer is consulted.
#![forbid(unsafe_code)]

use super::{Closed, PinnedRoles, StorageProfile, directory_identity, one_component};
#[cfg(test)]
use crate::vm::linux_storage::native::resolve_directory;
use crate::{
    unix_ffi,
    vm::{
        Id,
        linux_storage::{
            DirectoryIdentity,
            clone::writer::ClaimScope,
            native::effects::owner_authority::contract::{EnrollmentPin, QuotaLimits},
        },
    },
};
use std::{
    ffi::CString,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

impl StorageProfile {
    /// The checked profile for the plain values the private stage pins. Nothing here
    /// observes a producer; it only refuses an incoherent profile.
    pub(crate) fn from_pins(p: &ProfilePins) -> Result<Self, Closed> {
        let directory = |(mount, device, inode)| DirectoryIdentity {
            mount,
            device,
            inode,
        };
        let (id, gid, anchor, baseline_objects, baseline_bytes) = p.scope;
        let profile = Self {
            enrollment: EnrollmentPin {
                binding: p.binding,
                journal: p.journal,
                issuer: p.issuer,
                invocation: p.invocation,
                boot: p.boot,
                workspace: directory(p.workspace),
                outer: directory(p.outer),
                outer_fsid: p.outer_fsid,
                metadata_profile: p.metadata_profile,
                ext4_uuid: p.ext4_uuid,
                workspace_incarnation: p.workspace_incarnation,
                owner: p.owner.0,
                primary_gid: p.owner.1,
            },
            scope: ClaimScope {
                id,
                gid,
                anchor,
                baseline_objects,
                baseline_bytes,
            },
            limits: QuotaLimits {
                objects: p.limits.0,
                bytes: p.limits.1,
            },
            obligated_bytes: p.obligated_bytes,
            metadata_floor: p.metadata_floor,
        };
        profile.check()?;
        if p.workspace.0 == 0 || p.workspace.2 == 0 || p.owner.0 == 0 || p.owner.1 == 0 {
            return Err(Closed::Profile);
        }
        Ok(profile)
    }
}

/// The plain storage profile values of the private stage (F-3f): directory identities are
/// `(unique mount id, (major, minor), inode)`, the scope is `(id, gid, anchor, baseline
/// objects, baseline bytes)` and the limits `(objects, bytes)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfilePins {
    pub(crate) binding: [u8; 32],
    pub(crate) journal: [u8; 32],
    pub(crate) issuer: Id,
    pub(crate) invocation: Id,
    pub(crate) boot: Id,
    pub(crate) workspace: (u64, (u32, u32), u64),
    pub(crate) outer: (u64, (u32, u32), u64),
    pub(crate) outer_fsid: Id,
    pub(crate) metadata_profile: u64,
    pub(crate) ext4_uuid: Id,
    pub(crate) workspace_incarnation: Id,
    pub(crate) owner: (u32, u32),
    pub(crate) scope: (Id, u32, Id, u64, u64),
    pub(crate) limits: (u64, u64),
    pub(crate) obligated_bytes: u64,
    pub(crate) metadata_floor: u64,
}

/// The pinned role directories of one staged profile, held from installer selections: the
/// outer filesystem by its protected absolute path, the anchor and optional runtime directory
/// by one component under the held workspace. Each identity is compared with the profile
/// before any producer is consulted, and again on every recheck.
pub(crate) struct HeldRoles {
    profile: StorageProfile,
    outer: OwnedFd,
    anchor: (CString, OwnedFd),
    runtime: Option<(CString, OwnedFd)>,
}

impl HeldRoles {
    /// Import installer-pinned roles without searching the owner's workspace.
    pub(super) fn from_manager(
        workspace: BorrowedFd<'_>,
        pins: &ProfilePins,
        outer: OwnedFd,
        (name, anchor): (&str, OwnedFd),
        runtime: Option<(&str, OwnedFd)>,
    ) -> Result<Self, Closed> {
        let named = |(name, fd): (&str, OwnedFd)| {
            let name = CString::new(name).map_err(|_| Closed::Roles)?;
            if !one_component(&name) {
                return Err(Closed::Roles);
            }
            Ok((name, fd))
        };
        let held = Self {
            profile: StorageProfile::from_pins(pins)?,
            outer,
            anchor: named((name, anchor))?,
            runtime: runtime.map(named).transpose()?,
        };
        held.check_descriptors(workspace)?;
        Ok(held)
    }

    pub(super) fn check_descriptors(&self, workspace: BorrowedFd<'_>) -> Result<(), Closed> {
        let expected = self.profile.enrollment;
        let inspect = |fd| {
            let flags = unix_ffi::status_flags(fd).map_err(|_| Closed::Roles)?;
            if flags & (libc::O_PATH | libc::O_ACCMODE) != libc::O_RDONLY {
                return Err(Closed::Roles);
            }
            directory_identity(fd).map_err(|_| Closed::Roles)
        };
        if inspect(workspace)? != expected.workspace
            || inspect(self.outer.as_fd())? != expected.outer
        {
            return Err(Closed::Roles);
        }
        let anchor = inspect(self.anchor.1.as_fd())?;
        let in_workspace = |role: DirectoryIdentity| {
            role.mount == expected.workspace.mount
                && role.device == expected.workspace.device
                && role.inode != expected.workspace.inode
        };
        if !in_workspace(anchor) {
            return Err(Closed::Roles);
        }
        if let Some((name, fd)) = &self.runtime {
            let runtime = inspect(fd.as_fd())?;
            if name == &self.anchor.0 || runtime == anchor || !in_workspace(runtime) {
                return Err(Closed::Roles);
            }
        }
        Ok(())
    }

    /// Holds and verifies the roles under `workspace`; any mismatch is [`Closed::Roles`].
    #[cfg(test)]
    pub(crate) fn hold(
        workspace: BorrowedFd<'_>,
        pins: &ProfilePins,
        outer: &std::path::Path,
        (anchor, runtime): (&str, Option<&str>),
    ) -> Result<Self, Closed> {
        let profile = StorageProfile::from_pins(pins)?;
        let outer = resolve_directory(outer, true).map_err(|_| Closed::Roles)?;
        let anchor = hold_child(workspace, anchor)?;
        let runtime = runtime
            .map(|name| hold_child(workspace, name))
            .transpose()?;
        if runtime.as_ref().is_some_and(|(name, _)| *name == anchor.0) {
            return Err(Closed::Roles);
        }
        let held = Self {
            profile,
            outer,
            anchor,
            runtime,
        };
        held.recheck(workspace)?;
        Ok(held)
    }

    /// Re-observes the workspace and outer identities, and re-resolves the anchor and runtime
    /// names: each must still be the held directory on the workspace mount. Drift refuses.
    #[cfg(test)]
    pub(crate) fn recheck(&self, workspace: BorrowedFd<'_>) -> Result<(), Closed> {
        let enrollment = self.profile.enrollment;
        let same = |fd: BorrowedFd<'_>, pinned: DirectoryIdentity| {
            directory_identity(fd).is_ok_and(|seen| seen == pinned)
        };
        if !same(workspace, enrollment.workspace) || !same(self.outer.as_fd(), enrollment.outer) {
            return Err(Closed::Roles);
        }
        for (name, held) in self.runtime.iter().chain([&self.anchor]) {
            let held = directory_identity(held.as_fd()).map_err(|_| Closed::Roles)?;
            let named = open_child(workspace, name)?;
            if held.mount != enrollment.workspace.mount || !same(named.as_fd(), held) {
                return Err(Closed::Roles);
            }
        }
        Ok(())
    }

    /// The checked profile these roles were held for.
    pub(crate) fn profile(&self) -> &StorageProfile {
        &self.profile
    }

    /// The borrowed roles [`StorageFactory::open`] takes.
    pub(in crate::vm::linux_storage) fn pinned<'a>(
        &'a self,
        workspace: BorrowedFd<'a>,
    ) -> PinnedRoles<'a> {
        PinnedRoles {
            workspace,
            anchor_name: &self.anchor.0,
            anchor: self.anchor.1.as_fd(),
            runtime: self
                .runtime
                .as_ref()
                .map(|(n, fd)| (n.as_c_str(), fd.as_fd())),
            outer: self.outer.as_fd(),
        }
    }
}

/// One installer-selected directory component under `parent`, held without following links.
#[cfg(test)]
fn hold_child(parent: BorrowedFd<'_>, name: &str) -> Result<(CString, OwnedFd), Closed> {
    let name = CString::new(name).map_err(|_| Closed::Roles)?;
    let fd = open_child(parent, &name)?;
    Ok((name, fd))
}

#[cfg(test)]
fn open_child(parent: BorrowedFd<'_>, name: &std::ffi::CStr) -> Result<OwnedFd, Closed> {
    if !one_component(name) {
        return Err(Closed::Roles);
    }
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    unix_ffi::openat(parent, name, flags).map_err(|_| Closed::Roles)
}

/// Coherent profile pins whose workspace and outer identities are the live ones of `workspace`
/// and `outer` (fixtures only).
#[cfg(test)]
pub(crate) fn live_pins(workspace: BorrowedFd<'_>, outer: BorrowedFd<'_>) -> Option<ProfilePins> {
    let seen = |fd| {
        directory_identity(fd)
            .ok()
            .map(|d| (d.mount, d.device, d.inode))
    };
    Some(ProfilePins {
        binding: [10; 32],
        journal: [11; 32],
        issuer: [12; 16],
        invocation: [13; 16],
        boot: [14; 16],
        workspace: seen(workspace)?,
        outer: seen(outer)?,
        outer_fsid: [17; 16],
        metadata_profile: 32,
        ext4_uuid: [15; 16],
        workspace_incarnation: [16; 16],
        owner: (1000, 1001),
        scope: ([31; 16], 1020, [32; 16], 1, 4096),
        limits: (5, 16_384),
        obligated_bytes: 1 << 20,
        metadata_floor: 64 << 20,
    })
}

#[cfg(test)]
mod tests;
