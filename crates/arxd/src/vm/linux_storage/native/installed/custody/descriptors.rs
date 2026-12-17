//! Held descriptor observations and the borrowed enrollment on the custody thread.
#![forbid(unsafe_code)]

use super::{
    HostStorageProducers, StageCustodyPins,
    anchor::anchor_matches,
    pins::{BackingPins, DirectoryPins},
    session::Observation,
};
use crate::{
    unix_ffi::storage,
    vm::linux_storage::{
        DirectoryIdentity, FilesystemScope,
        clone::enrollment::{
            Enrollment, EnrollmentPaths, FilesystemType, HardBound, LiveProvisioning,
            OuterEnrollment,
        },
        native::{
            Directory, HeldDirectories, HeldFilesystem, PinnedDirectory, directory_identity,
            effects::file_identity,
            installed::{Closed, HeldRoles, KernelVolume, ProfilePins, UNCONFIRMED, require_view},
            lease::{Features, VolumeProbe},
            provisioning::{BackingImage, PinnedEnrollment},
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, FileType, OFlags},
    io::{FdFlags, fcntl_setfd},
};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    num::NonZeroU64,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    sync::{Arc, Weak},
};

pub(super) struct ObservedRoles {
    pub(super) workspace: OwnedFd,
    pub(super) roles: HeldRoles,
    pub(super) view: OwnedFd,
    view_identity: DirectoryIdentity,
    /// P0-opened `[state, golden, guest asset anchor]`. A transferred descriptor
    /// keeps its opener's mount, whose `STATX_MNT_ID_UNIQUE` the stage pins name.
    /// The daemon's sandbox clones every mount and so can never reopen them.
    guest: [OwnedFd; 3],
}

pub(super) struct Held {
    pub(super) descriptors: Arc<ObservedRoles>,
    pub(super) pins: StageCustodyPins,
    pub(super) producers: HostStorageProducers,
    golden: OwnedFd,
    backing: [(CString, OwnedFd); 2],
    state: OwnedFd,
    loop_device: OwnedFd,
}

struct ManagerDescriptors {
    workspace: OwnedFd,
    outer: OwnedFd,
    anchor: OwnedFd,
    golden: OwnedFd,
    backing: [OwnedFd; 2],
    state: OwnedFd,
    loop_device: OwnedFd,
    view: OwnedFd,
    assets: OwnedFd,
    runtime: Option<OwnedFd>,
}

impl ManagerDescriptors {
    /// The optional runtime descriptor follows the ten required roles.
    fn import(mut descriptors: Vec<OwnedFd>, has_runtime: bool) -> Result<Self, Closed> {
        let runtime = if has_runtime {
            Some(descriptors.pop().ok_or(Closed::Roles)?)
        } else {
            None
        };
        let [
            workspace,
            outer,
            anchor,
            golden,
            workspace_image,
            golden_image,
            state,
            loop_device,
            view,
            assets,
        ] = descriptors.try_into().map_err(|_| Closed::Roles)?;
        Ok(Self {
            workspace,
            outer,
            anchor,
            golden,
            backing: [workspace_image, golden_image],
            state,
            loop_device,
            view,
            assets,
            runtime,
        })
    }
}

impl Held {
    pub(super) fn open(
        profile: &ProfilePins,
        (anchor_name, runtime_name): (&str, Option<&str>),
        descriptors: Vec<OwnedFd>,
        pins: StageCustodyPins,
        producers: HostStorageProducers,
    ) -> Result<Self, Closed> {
        let ManagerDescriptors {
            workspace,
            outer,
            anchor,
            runtime,
            golden,
            backing: [workspace_image, golden_image],
            state,
            loop_device,
            view,
            assets,
        } = ManagerDescriptors::import(descriptors, runtime_name.is_some())?;
        for fd in [
            &workspace,
            &outer,
            &anchor,
            &golden,
            &workspace_image,
            &golden_image,
            &state,
            &loop_device,
            &view,
            &assets,
        ]
        .into_iter()
        .chain(runtime.iter())
        {
            fcntl_setfd(fd, FdFlags::CLOEXEC).map_err(|_| Closed::Roles)?;
        }
        let roles = HeldRoles::from_manager(
            workspace.as_fd(),
            profile,
            outer,
            (anchor_name, anchor),
            runtime_name.zip(runtime),
        )?;
        let pinned = roles.pinned(workspace.as_fd());
        let workspace_stat = fs::fstat(&workspace).map_err(|_| Closed::Roles)?;
        if (workspace_stat.st_uid, workspace_stat.st_gid) != profile.owner
            || workspace_stat.st_mode & 0o7777 != 0o700
        {
            return Err(Closed::Roles);
        }
        let mount = roles.profile().enrollment.outer.mount;
        if !anchor_matches(pinned.anchor, profile.workspace.0, roles.profile().scope)
            .map_err(|_| Closed::Roles)?
        {
            return Err(Closed::Roles);
        }
        let backing = [
            check_backing(workspace_image, &pins.backing[0], mount)?,
            check_backing(golden_image, &pins.backing[1], mount)?,
        ];
        check_loop(loop_device.as_fd(), &pins, backing[0].1.as_fd())?;
        check_directory(golden.as_fd(), &pins.golden_dir)?;
        check_directory(state.as_fd(), &pins.state_dir)?;
        check_directory(view.as_fd(), &pins.quota_view)?;
        // The asset pin is in the guest profile. Each use rechecks all three.
        require_read_only(assets.as_fd())?;
        if FileType::from_raw_mode(fs::fstat(&assets).map_err(|_| Closed::Roles)?.st_mode)
            != FileType::Directory
        {
            return Err(Closed::Roles);
        }
        let dup = |fd: &OwnedFd| fd.try_clone().map_err(|_| Closed::Roles);
        let guest = [dup(&state)?, dup(&golden)?, assets];
        Ok(Self {
            descriptors: Arc::new(ObservedRoles {
                workspace,
                roles,
                view,
                view_identity: directory(&pins.quota_view),
                guest,
            }),
            golden,
            state,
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
                primary_gid: bits.primary_gid,
                image_names: [self.image(0).leaf.to_bytes(), self.image(1).leaf.to_bytes()],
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

    pub(super) fn qualify_volume(&self, provisioned: &LiveProvisioning) -> Result<(), Closed> {
        let enrollment = self.descriptors.roles.profile().enrollment;
        let observed = self.volume().observe().map_err(|_| Closed::Roles)?;
        let profile = self.enrollment().map_err(|_| Closed::Profile)?;
        if observed.outer != enrollment.outer
            || observed.ext4_uuid != enrollment.ext4_uuid
            || observed.outer_fsid != enrollment.outer_fsid
            || observed.backing_bytes != self.pins.hard_bound_bytes
            || provisioned.boot != profile.boot
            || provisioned.hard_bound != Some(profile.bound)
            || storage::filesystem_type(self.descriptors.workspace.as_fd()).ok()
                != Some(libc::EXT4_SUPER_MAGIC)
            || storage::filesystem_type(self.golden.as_fd()).ok() != Some(libc::EXT4_SUPER_MAGIC)
            || !fs::fstatvfs(&self.golden).is_ok_and(|vfs| {
                qualified_mounts(
                    observed.workspace,
                    enrollment.workspace,
                    observed.features,
                    vfs.f_flag,
                )
            })
        {
            return Err(Closed::Roles);
        }
        let enrolled = PinnedEnrollment {
            enrollment: &profile,
            filesystem: self.filesystem(profile.scope).map_err(|_| Closed::Roles)?,
            golden: PinnedDirectory::inspect(self.golden.as_fd()).map_err(|_| Closed::Roles)?,
            workspace_image: self.image(0),
            golden_image: self.image(1),
            authority: None,
            metadata: None,
            trim_policy: Some(self.producers.trim.as_ref()),
        };
        if !enrolled.outer_is_btrfs().map_err(|_| Closed::Roles)?
            || enrolled
                .identity(Directory::Outer)
                .map_err(|_| Closed::Roles)?
                != profile.bound.outer
        {
            return Err(Closed::Roles);
        }
        Ok(())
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
            trim_revision: self.pins.authority_revision,
        }
    }
}

fn volume_capacity(
    blocks: u64,
    free: u64,
    available: u64,
    size: u64,
) -> Option<crate::vm::Capacity> {
    if size == 0 || available > free {
        return None;
    }
    Some(crate::vm::Capacity {
        managed_bytes: blocks.checked_sub(free)?.checked_mul(size)?,
        free_bytes: available.checked_mul(size)?,
    })
}

#[test]
fn volume_counts_allocated_and_usable_blocks_separately() {
    let cap = volume_capacity(200, 180, 170, 1 << 30).unwrap();
    assert_eq!((cap.managed_bytes, cap.free_bytes), (20 << 30, 170 << 30));
    assert!(volume_capacity(200, 201, 1, 1).is_none());
    assert!(volume_capacity(200, 1, 2, 1).is_none());
    assert!(volume_capacity(u64::MAX, 1, 1, 4096).is_none());
}

impl ObservedRoles {
    pub(super) fn observe(&self) -> Result<Observation> {
        let workspace = &self.workspace;
        self.roles
            .check_descriptors(workspace.as_fd())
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
        let capacity = fs::fstatvfs(workspace).ok().and_then(|v| {
            // Reserved but unallocated blocks are neither used nor available.
            volume_capacity(v.f_blocks, v.f_bfree, v.f_bavail, v.f_frsize)
        });
        Ok(Observation {
            mount,
            capacity,
            endpoint: endpoint(view, enrollment.workspace_incarnation, enrollment.ext4_uuid),
        })
    }
}

impl super::InstalledStorageCustody {
    /// This incarnation's P0-held `[state, golden, guest asset anchor]`
    /// directories. The guest records lane revalidates each against its pin.
    pub(crate) fn guest_directories(&self) -> Result<[OwnedFd; 3]> {
        guest_directories(&self.descriptors)
    }
}

fn guest_directories(roles: &Weak<ObservedRoles>) -> Result<[OwnedFd; 3]> {
    let roles = roles.upgrade().ok_or(UNCONFIRMED)?;
    let [state, golden, assets] = &roles.guest;
    Ok([state.try_clone()?, golden.try_clone()?, assets.try_clone()?])
}

pub(super) fn directory(pin: &DirectoryPins) -> DirectoryIdentity {
    let (mount, device, inode) = pin.identity;
    DirectoryIdentity {
        mount,
        device,
        inode,
    }
}

fn require_read_only(fd: BorrowedFd<'_>) -> Result<(), Closed> {
    let access = fs::fcntl_getfl(fd).map_err(|_| Closed::Roles)?;
    if access.intersects(OFlags::PATH | OFlags::ACCMODE) {
        return Err(Closed::Roles);
    }
    Ok(())
}

pub(super) fn check_directory(fd: BorrowedFd<'_>, pin: &DirectoryPins) -> Result<(), Closed> {
    require_read_only(fd)?;
    if directory_identity(fd).ok() != Some(directory(pin)) {
        return Err(Closed::Roles);
    }
    Ok(())
}

fn qualified_mounts(
    observed: DirectoryIdentity,
    enrolled: DirectoryIdentity,
    workspace: Features,
    golden: fs::StatVfsMountFlags,
) -> bool {
    use fs::StatVfsMountFlags as Flags;
    observed == enrolled
        && workspace.contains(
            Features::NODEV
                .with(Features::NOSUID)
                .with(Features::NOEXEC),
        )
        && golden.contains(Flags::RDONLY | Flags::NODEV | Flags::NOSUID | Flags::NOEXEC)
}

pub(super) fn check_backing(
    fd: OwnedFd,
    pin: &BackingPins,
    mount: u64,
) -> Result<(CString, OwnedFd), Closed> {
    let leaf = CString::new(pin.leaf.as_str()).map_err(|_| Closed::Profile)?;
    if !super::super::one_component(&leaf) {
        return Err(Closed::Profile);
    }
    require_read_only(fd.as_fd())?;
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

pub(super) fn check_loop(
    fd: BorrowedFd<'_>,
    pins: &StageCustodyPins,
    backing: BorrowedFd<'_>,
) -> Result<(), Closed> {
    if pins.loop_path.parent() != Some(Path::new("/dev")) {
        return Err(Closed::Profile);
    }
    require_read_only(fd)?;
    let st = fs::fstat(fd).map_err(|_| Closed::Roles)?;
    let image = fs::fstat(backing).map_err(|_| Closed::Roles)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice
        || (fs::major(st.st_rdev), fs::minor(st.st_rdev)) != pins.loop_device
        || !storage::loop_backing(fd)
            .is_ok_and(|kernel| (kernel.device, kernel.inode) == (image.st_dev, image.st_ino))
    {
        return Err(Closed::Roles);
    }
    Ok(())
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
    fn manager_manifest_checks_exact_role_count_before_using_any_descriptor() {
        let root = fs::open("/", OFlags::RDONLY | OFlags::DIRECTORY, fs::Mode::empty()).unwrap();
        let descriptors = |count| {
            (0..count)
                .map(|_| root.as_fd().try_clone_to_owned().unwrap())
                .collect()
        };
        assert!(
            ManagerDescriptors::import(descriptors(10), false)
                .unwrap()
                .runtime
                .is_none()
        );
        assert!(
            ManagerDescriptors::import(descriptors(11), true)
                .unwrap()
                .runtime
                .is_some()
        );
        // The former nine-role shape (no asset anchor) is refused.
        for (count, runtime) in [(9, false), (10, true), (11, false), (12, true)] {
            assert!(matches!(
                ManagerDescriptors::import(descriptors(count), runtime),
                Err(Closed::Roles)
            ));
        }
    }

    #[test]
    fn asset_anchor_precedes_runtime_and_guest_directories_need_a_live_incarnation() {
        let open = |path: &str| -> OwnedFd {
            fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, fs::Mode::empty()).unwrap()
        };
        let inode = |fd: &OwnedFd| {
            let st = fs::fstat(fd).unwrap();
            (st.st_dev, st.st_ino)
        };
        for runtime in [false, true] {
            let mut fds: Vec<_> = (0..9).map(|_| open("/")).collect();
            fds.push(open("/proc"));
            fds.extend(runtime.then(|| open("/dev")));
            let held = ManagerDescriptors::import(fds, runtime).unwrap();
            assert_eq!(inode(&held.assets), inode(&open("/proc")));
            assert_eq!(
                held.runtime.as_ref().map(inode),
                runtime.then(|| inode(&open("/dev")))
            );
        }
        // A dropped (or never qualified) incarnation hands out no directory.
        // A restarted daemon re-acquires all three from its own P0 activation.
        assert!(guest_directories(&Weak::new()).is_err());
    }

    #[test]
    fn pinned_mounts_refuse_a_missing_required_flag() {
        use fs::StatVfsMountFlags as Flags;
        let golden = Flags::RDONLY | Flags::NODEV | Flags::NOSUID | Flags::NOEXEC;
        let pin = DirectoryIdentity {
            mount: 11,
            device: (7, 2),
            inode: 2,
        };
        let accepts = |features, view| qualified_mounts(pin, pin, features, view);
        assert!(accepts(Features::REQUIRED, golden));
        assert!(!qualified_mounts(
            DirectoryIdentity { mount: 12, ..pin },
            pin,
            Features::REQUIRED,
            golden
        ));
        for bit in [Features::NODEV, Features::NOSUID, Features::NOEXEC] {
            assert!(!accepts(Features::REQUIRED.without(bit), golden));
        }
        for bit in [Flags::RDONLY, Flags::NODEV, Flags::NOSUID, Flags::NOEXEC] {
            assert!(!accepts(Features::REQUIRED, golden - bit));
        }
    }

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
