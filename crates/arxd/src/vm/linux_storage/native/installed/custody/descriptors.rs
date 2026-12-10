//! Held descriptor observations and the borrowed enrollment on the custody thread.
#![forbid(unsafe_code)]

use super::{
    HostStorageProducers, StageCustodyPins,
    pins::{BackingPins, DirectoryPins},
    session::Observation,
};
use crate::{
    unix_ffi::storage,
    vm::linux_storage::{
        DirectoryIdentity, FilesystemScope,
        clone::enrollment::{
            Enrollment, EnrollmentPaths, FilesystemType, HardBound, OuterEnrollment,
        },
        native::{
            HeldFilesystem, PinnedDirectory, directory_identity,
            effects::file_identity,
            installed::{Closed, HeldRoles, KernelVolume, UNCONFIRMED, require_view},
            provisioning::BackingImage,
            resolve_directory,
        },
    },
};
use anyhow::{Result, ensure};
use rustix::fs::{self, FileType, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    num::NonZeroU64,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    sync::Arc,
};

pub(super) struct ObservedRoles {
    pub(super) workspace: OwnedFd,
    pub(super) roles: HeldRoles,
    pub(super) view: OwnedFd,
    view_identity: DirectoryIdentity,
}

pub(super) struct Held {
    pub(super) descriptors: Arc<ObservedRoles>,
    pub(super) pins: StageCustodyPins,
    pub(super) producers: HostStorageProducers,
    pub(super) golden: OwnedFd,
    backing: [(CString, OwnedFd); 2],
    state: OwnedFd,
    loop_device: OwnedFd,
}

impl Held {
    pub(super) fn open(
        workspace: OwnedFd,
        roles: HeldRoles,
        pins: StageCustodyPins,
        producers: HostStorageProducers,
    ) -> Result<Self, Closed> {
        let outer = roles.pinned(workspace.as_fd()).outer;
        let backing = [
            hold_backing(
                outer,
                &pins.backing[0],
                roles.profile().enrollment.outer.mount,
            )?,
            hold_backing(
                outer,
                &pins.backing[1],
                roles.profile().enrollment.outer.mount,
            )?,
        ];
        let loop_device = hold_loop(&pins, backing[0].1.as_fd())?;
        Ok(Self {
            descriptors: Arc::new(ObservedRoles {
                workspace,
                roles,
                view: hold_directory(&pins.quota_view)?,
                view_identity: directory(&pins.quota_view),
            }),
            golden: hold_directory(&pins.golden_dir)?,
            state: hold_directory(&pins.state_dir)?,
            backing,
            loop_device,
            pins,
            producers,
        })
    }

    pub(super) fn enrollment(&self) -> Result<Enrollment<'_>> {
        let bits = &self.descriptors.roles.profile().enrollment;
        let pins = &self.pins;
        let nonzero = |n| NonZeroU64::new(n).ok_or(UNCONFIRMED);
        let enrollment = Enrollment {
            paths: EnrollmentPaths {
                workspace: &pins.workspace_path,
                outer: &pins.outer_path,
                golden: &pins.golden_dir.path,
            },
            outer: OuterEnrollment {
                fsid: bits.outer_fsid,
                tree: pins.outer.tree,
                uuid: pins.outer.uuid,
                incarnation: pins.outer.incarnation,
                mount_root: &pins.outer.mount_root,
                mountpoint: &pins.outer.mountpoint,
                mount_flags: pins.outer.mount_flags.as_bytes(),
                super_flags: pins.outer.super_flags.as_bytes(),
                metadata_profile: bits.metadata_profile,
                pending_metadata: pins.outer.pending_metadata,
            },
            boot: bits.boot,
            bound: HardBound {
                revision: pins.hard_bound_revision,
                workspace: bits.workspace,
                outer: bits.outer,
                filesystem: FilesystemType::Ext4,
                workspace_uuid: bits.ext4_uuid,
                outer_metadata_floor: nonzero(self.descriptors.roles.profile().metadata_floor)?,
                bytes: pins.hard_bound_bytes,
            },
            golden: directory(&pins.golden_dir),
            golden_pins: pins.golden_media,
            authority_revision: pins.authority_revision,
            scope: FilesystemScope {
                workspace: bits.workspace,
                outer: bits.outer,
                filesystem_bytes: nonzero(pins.filesystem_bytes)?,
                workspace_inode_floor: nonzero(pins.workspace_inode_floor)?,
            },
        };
        ensure!(
            enrollment.binding() == bits.binding && enrollment.journal_binding() == bits.journal,
            UNCONFIRMED
        );
        Ok(enrollment)
    }

    pub(super) fn filesystem(&self, scope: FilesystemScope) -> Result<HeldFilesystem<'_>> {
        let inspect = |fd| PinnedDirectory::inspect(fd).map_err(|_| UNCONFIRMED);
        Ok(HeldFilesystem::new(
            inspect(self.descriptors.workspace.as_fd())?,
            inspect(
                self.descriptors
                    .roles
                    .pinned(self.descriptors.workspace.as_fd())
                    .outer,
            )?,
            scope.filesystem_bytes,
            scope.workspace_inode_floor,
        ))
    }

    pub(super) fn image(&self, index: usize) -> BackingImage<'_> {
        let (leaf, file) = &self.backing[index];
        let pin = &self.pins.backing[index];
        BackingImage {
            leaf,
            file: file.as_fd(),
            inode: pin.inode,
            generation: pin.generation,
        }
    }

    pub(super) fn volume(&self) -> KernelVolume<'_> {
        KernelVolume {
            workspace: self.descriptors.workspace.as_fd(),
            outer: self
                .descriptors
                .roles
                .pinned(self.descriptors.workspace.as_fd())
                .outer,
            state: self.state.as_fd(),
            backing: self.backing[0].1.as_fd(),
            loop_device: self.loop_device.as_fd(),
            trim: &*self.producers.trim,
        }
    }
}

impl ObservedRoles {
    pub(super) fn observe(&self) -> Result<Observation> {
        let workspace = &self.workspace;
        self.roles
            .recheck(workspace.as_fd())
            .map_err(|_| UNCONFIRMED)?;
        let enrollment = &self.roles.profile().enrollment;
        require_view(self.view.as_fd(), enrollment)?;
        let view = directory_identity(self.view.as_fd()).map_err(|_| UNCONFIRMED)?;
        ensure!(view == self.view_identity, UNCONFIRMED);
        let st = fs::fstat(workspace)?;
        let mount = Sha256::new_with_prefix(b"arxcovo/linux-test/workspace-mount/v1\0")
            .chain_update(st.st_dev.to_le_bytes())
            .chain_update(st.st_ino.to_le_bytes())
            .chain_update(fs::fstatfs(workspace)?.f_type.to_le_bytes())
            .finalize()
            .into();
        let free = fs::fstatvfs(workspace)
            .ok()
            .and_then(|v| v.f_bavail.checked_mul(v.f_frsize));
        Ok(Observation {
            mount,
            free,
            endpoint: endpoint(view, enrollment.workspace_incarnation, enrollment.ext4_uuid),
        })
    }
}

fn directory(pin: &DirectoryPins) -> DirectoryIdentity {
    let (mount, device, inode) = pin.identity;
    DirectoryIdentity {
        mount,
        device,
        inode,
    }
}

fn hold_directory(pin: &DirectoryPins) -> Result<OwnedFd, Closed> {
    let fd = resolve_directory(&pin.path, true).map_err(|_| Closed::Roles)?;
    if directory_identity(fd.as_fd()).ok() != Some(directory(pin)) {
        return Err(Closed::Roles);
    }
    Ok(fd)
}

fn hold_backing(
    outer: BorrowedFd<'_>,
    pin: &BackingPins,
    mount: u64,
) -> Result<(CString, OwnedFd), Closed> {
    let leaf = CString::new(pin.leaf.as_str()).map_err(|_| Closed::Profile)?;
    if !super::super::one_component(&leaf) {
        return Err(Closed::Profile);
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = fs::openat(outer, &leaf, flags, Mode::empty()).map_err(|_| Closed::Roles)?;
    let st = fs::fstat(&fd).map_err(|_| Closed::Roles)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_ino != pin.inode
        || storage::inode_generation(fd.as_fd()).ok() != Some(pin.generation)
        || !file_identity(fd.as_fd(), mount).is_ok_and(|id| id.0 == pin.incarnation)
    {
        return Err(Closed::Roles);
    }
    Ok((leaf, fd))
}

fn hold_loop(pins: &StageCustodyPins, backing: BorrowedFd<'_>) -> Result<OwnedFd, Closed> {
    let dev = resolve_directory(Path::new("/dev"), true).map_err(|_| Closed::Roles)?;
    if pins.loop_path.parent() != Some(Path::new("/dev")) {
        return Err(Closed::Profile);
    }
    let leaf = pins.loop_path.file_name().ok_or(Closed::Profile)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = fs::openat(&dev, leaf, flags, Mode::empty()).map_err(|_| Closed::Roles)?;
    let st = fs::fstat(&fd).map_err(|_| Closed::Roles)?;
    let image = fs::fstat(backing).map_err(|_| Closed::Roles)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice
        || (fs::major(st.st_rdev), fs::minor(st.st_rdev)) != pins.loop_device
        || !storage::loop_backing(fd.as_fd())
            .is_ok_and(|kernel| (kernel.device, kernel.inode) == (image.st_dev, image.st_ino))
    {
        return Err(Closed::Roles);
    }
    Ok(fd)
}

fn endpoint(view: DirectoryIdentity, incarnation: [u8; 16], uuid: [u8; 16]) -> [u8; 32] {
    Sha256::new_with_prefix(b"arxcovo/linux-test/storage-endpoint/v1\0")
        .chain_update(view.mount.to_le_bytes())
        .chain_update(view.device.0.to_le_bytes())
        .chain_update(view.device.1.to_le_bytes())
        .chain_update(view.inode.to_le_bytes())
        .chain_update(incarnation)
        .chain_update(uuid)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_digest_binds_the_view_incarnation_and_ext4_uuid() {
        let view = DirectoryIdentity {
            mount: 0x0102_0304_0506_0708,
            device: (0x1112_1314, 0x2122_2324),
            inode: 0x3132_3334_3536_3738,
        };
        assert_eq!(
            hex::encode(endpoint(view, [0x41; 16], [0x51; 16])),
            "90fd2d736bfcbf34a7cd7d37eeaf4a5adfec4ace804cb2e8c7b5296699dd9d05"
        );
    }
}
