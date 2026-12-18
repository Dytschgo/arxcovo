//! Storage-local installed factory and producers. It joins the pinned
//! enrollment roles, the supervisor issuer, the qualified Btrfs allocator
//! producer and the enrolled quota transport into one
//! `InstalledOwnerAuthority`, and supplies the descriptor-only kernel volume
//! probe the lease adapter compares with each grant. A missing or incoherent
//! producer holds LH-03 closed. There is no fallback observer.
#![forbid(unsafe_code)]

use super::{
    directory_identity,
    effects::{
        file_identity,
        owner_authority::{
            InstalledOwnerAuthority, InstalledWriterIssuer, OwnerDirectories, OwnerMetadata,
            RuntimeDirectory,
            contract::{EnrollmentPin, LeasePin, QuotaLimits},
            metadata::{AllocatorIssuer, AllocatorPin, InstalledMetadataObserver},
            quota::linux::{EnforcedGroupQuota, GroupQuotaObserver, QuotaDatagram},
        },
    },
    filesystem_counters,
    lease::{Features, VolumeFacts, VolumeProbe},
    provisioning::{
        metadata::{Maintenance, MetadataObservation, MetadataObserver},
        trim::{TrimAccess, TrimPolicy, require_exclusion},
    },
};
use crate::{
    unix_ffi::{self, storage},
    vm::{
        Id, Refusal,
        linux_storage::{
            DirectoryIdentity,
            clone::writer::{Allocation, ClaimScope, Denied},
        },
    },
};
use rustix::fs::StatVfsMountFlags as Mount;
use std::{
    ffi::CStr,
    fs::File,
    os::{
        fd::BorrowedFd,
        unix::{fs::FileExt, net::UnixDatagram},
    },
    time::Instant,
};

const UNCONFIRMED: Denied = Denied(Refusal::CleanupUnconfirmed);
const EXT4_RO_COMPAT_QUOTA: u32 = 0x100;
const EXT4_RO_COMPAT_VERITY: u32 = 0x8000;
const SUPERBLOCK_OFFSET: u64 = 1024;
const SUPERBLOCK_BYTES: usize = 0x250;

/// Why LH-03 stays closed. None of these can be converted into evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Closed {
    /// No qualified allocator producer is installed or it refused a permit.
    AllocatorUnavailable,
    /// The producer answered but its snapshot is torn, unexcluded or short.
    AllocatorIncoherent,
    /// The host manifest storage profile is malformed.
    Profile,
    /// A pinned descriptor role or name is not acceptable.
    Roles,
}

/// The storage section of the host manifest, as pinned by the installer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StorageProfile {
    pub(in crate::vm::linux_storage) enrollment: EnrollmentPin,
    pub(in crate::vm::linux_storage) scope: ClaimScope,
    pub(in crate::vm::linux_storage) limits: QuotaLimits,
    /// Outer bytes already obligated to admitted, unallocated reservations.
    pub(in crate::vm::linux_storage) obligated_bytes: u64,
    /// Allocator headroom that must remain after every obligation.
    pub(in crate::vm::linux_storage) metadata_floor: u64,
}

impl StorageProfile {
    fn check(&self) -> Result<(), Closed> {
        let enrollment = self.enrollment;
        if self.metadata_floor == 0
            || enrollment.outer_fsid == [0; 16]
            || enrollment.metadata_profile == 0
            || enrollment.outer.mount == 0
            || enrollment.outer == enrollment.workspace
            || self.scope.gid == 0
        {
            return Err(Closed::Profile);
        }
        Ok(())
    }
}

/// Installer-held descriptors. Names are installer selections relative to
/// the pinned workspace; no request supplies a path.
#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct PinnedRoles<'a> {
    pub(in crate::vm::linux_storage) workspace: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) anchor_name: &'a CStr,
    pub(in crate::vm::linux_storage) anchor: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) runtime: Option<(&'a CStr, BorrowedFd<'a>)>,
    pub(in crate::vm::linux_storage) outer: BorrowedFd<'a>,
}

fn one_component(name: &CStr) -> bool {
    let bytes = name.to_bytes();
    !bytes.is_empty()
        && bytes.len() <= 255
        && !bytes.contains(&b'/')
        && !matches!(bytes, b"." | b"..")
}

/// Factory for the installed owner authority. It owns the allocator-backed
/// metadata observer so no other `MetadataObserver` can be substituted.
pub(in crate::vm::linux_storage) struct StorageFactory<'a> {
    profile: StorageProfile,
    roles: PinnedRoles<'a>,
    runtime: Option<DirectoryIdentity>,
    issuer: &'a dyn InstalledWriterIssuer,
    observer: InstalledMetadataObserver<'a>,
}

impl<'a> StorageFactory<'a> {
    /// Refuse without a qualified allocator. The stock allocator uses a fresh
    /// bracket and conservative margin for independent kernel allocation.
    /// It observes idle maintenance at both ends without locking out balance.
    pub(in crate::vm::linux_storage) fn open(
        profile: &StorageProfile,
        roles: PinnedRoles<'a>,
        issuer: &'a dyn InstalledWriterIssuer,
        allocator: Option<&'a dyn AllocatorIssuer>,
    ) -> Result<Self, Closed> {
        let allocator = allocator.ok_or(Closed::AllocatorUnavailable)?;
        profile.check()?;
        if !one_component(roles.anchor_name)
            || roles
                .runtime
                .is_some_and(|(name, _)| !one_component(name) || name == roles.anchor_name)
        {
            return Err(Closed::Roles);
        }
        let runtime = roles
            .runtime
            .map(|(_, fd)| directory_identity(fd))
            .transpose()
            .map_err(|_| Closed::Roles)?;
        let enrollment = profile.enrollment;
        Ok(Self {
            profile: *profile,
            roles,
            runtime,
            issuer,
            observer: InstalledMetadataObserver {
                pin: AllocatorPin {
                    directory: enrollment.outer,
                    fsid: enrollment.outer_fsid,
                    profile: enrollment.metadata_profile,
                },
                issuer: allocator,
            },
        })
    }

    /// Take a qualified allocator observation, then require the metadata floor
    /// after every obligated and reserved byte. Each effect takes a separate
    /// permit through the authority and rechecks it through commit.
    pub(in crate::vm::linux_storage) fn qualify_allocator(&self) -> Result<u64, Closed> {
        let enrollment = self.profile.enrollment;
        let fence = self
            .metadata_observer()
            .exclude_balance(
                self.roles.outer,
                enrollment.outer_fsid,
                enrollment.metadata_profile,
            )
            .map_err(|_| Closed::AllocatorUnavailable)?;
        let sample = fence
            .observe(self.roles.outer)
            .map_err(|_| Closed::AllocatorIncoherent)?;
        let headroom = allocator_headroom(&sample, self.profile.obligated_bytes)
            .ok_or(Closed::AllocatorIncoherent)?;
        fence.check().map_err(|_| Closed::AllocatorIncoherent)?;
        if sample.fsid != enrollment.outer_fsid || headroom < self.profile.metadata_floor {
            return Err(Closed::AllocatorIncoherent);
        }
        Ok(headroom)
    }

    pub(in crate::vm::linux_storage) fn metadata_observer(&self) -> &InstalledMetadataObserver<'_> {
        &self.observer
    }

    /// Construct the authority for admission (`None`) or one exact reserved
    /// allocation. Every call rebuilds the borrowed roles from pinned inputs.
    pub(in crate::vm::linux_storage) fn authority(
        &self,
        allocation: Option<Allocation>,
    ) -> Result<InstalledOwnerAuthority<'_>, Denied> {
        let profile = self.profile;
        let roles = self.roles;
        let runtime = match (roles.runtime, self.runtime) {
            (Some((name, fd)), Some(identity)) => Some(RuntimeDirectory { name, fd, identity }),
            (None, None) => None,
            _ => return Err(UNCONFIRMED),
        };
        InstalledOwnerAuthority::new(
            profile.enrollment,
            allocation,
            profile.scope,
            profile.limits,
            OwnerDirectories {
                workspace: roles.workspace,
                anchor_name: roles.anchor_name,
                anchor: roles.anchor,
                runtime,
            },
            self.issuer,
            OwnerMetadata {
                observer: &self.observer,
                outer: roles.outer,
                fsid: profile.enrollment.outer_fsid,
                profile: profile.enrollment.metadata_profile,
            },
        )
    }
}

/// Bytes left after every allocator charge, the unfunded global reserve and
/// the manifest's obligations. `None` if any input is unqualified or the
/// obligations exceed the snapshot.
pub(in crate::vm::linux_storage) fn allocator_headroom(
    sample: &MetadataObservation,
    obligated: u64,
) -> Option<u64> {
    if sample.maintenance != Maintenance::Excluded || sample.global_funded > sample.may_use {
        return None;
    }
    let unfunded = sample.global_target.checked_sub(sample.global_funded)?;
    [
        sample.used,
        sample.reserved,
        sample.pinned,
        sample.read_only,
        sample.zone_unusable,
        sample.may_use,
        sample.ungranted_demand,
        unfunded,
        obligated,
    ]
    .into_iter()
    .try_fold(sample.total, u64::checked_sub)
}

/// Observer-side enrolled quota transport. Its descriptor is a separate
/// read-only mount view of the workspace inode, never the writer's mount.
/// `GroupQuotaObserver::answer` verifies the request MAC, the strictly
/// advancing sequence and the exact lease before each `quotactl`.
pub(in crate::vm::linux_storage) struct QuotaEndpoint<'a> {
    observer: GroupQuotaObserver<'a>,
    channel: QuotaDatagram,
}

impl std::os::fd::AsFd for QuotaEndpoint<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.channel.as_fd()
    }
}

impl<'a> QuotaEndpoint<'a> {
    pub(in crate::vm::linux_storage) fn open(
        pin: &LeasePin,
        key: &[u8; 32],
        view: BorrowedFd<'a>,
        limits: &'a dyn EnforcedGroupQuota,
        socket: UnixDatagram,
    ) -> Result<Self, Denied> {
        require_view(view, &pin.assignment.enrollment)?;
        let channel = QuotaDatagram::from_enrolled_socket(socket)?;
        let observer = GroupQuotaObserver::new(pin, key, view, limits)?;
        Ok(Self { observer, channel })
    }

    pub(in crate::vm::linux_storage) fn serve_one(&self, deadline: Instant) -> Result<(), Denied> {
        self.channel.serve_one(&self.observer, deadline)
    }
}

/// The view must be an `O_RDONLY` descriptor on a read-only ext4 mount that
/// names the enrolled workspace inode through a different mount than the
/// writer's. Checked before any limits producer or `quotactl` runs.
pub(in crate::vm::linux_storage) fn require_view(
    view: BorrowedFd<'_>,
    enrollment: &EnrollmentPin,
) -> Result<(), Denied> {
    require_view_of(view, enrollment.workspace)
}

pub(in crate::vm::linux_storage) fn require_view_of(
    view: BorrowedFd<'_>,
    workspace: DirectoryIdentity,
) -> Result<(), Denied> {
    let flags = unix_ffi::status_flags(view).map_err(|_| UNCONFIRMED)?;
    if flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
        || !filesystem_counters(view)
            .map_err(|_| UNCONFIRMED)?
            .read_only
    {
        return Err(UNCONFIRMED);
    }
    let identity = directory_identity(view).map_err(|_| UNCONFIRMED)?;
    if !separate_view(identity, workspace)
        || storage::filesystem_type(view).map_err(|_| UNCONFIRMED)? != libc::EXT4_SUPER_MAGIC
    {
        return Err(UNCONFIRMED);
    }
    Ok(())
}

/// The same workspace inode on the same device, reached through another mount.
pub(in crate::vm::linux_storage) fn separate_view(
    view: DirectoryIdentity,
    workspace: DirectoryIdentity,
) -> bool {
    (view.device, view.inode) == (workspace.device, workspace.inode)
        && view.mount != workspace.mount
}

/// Descriptor-only probe. Every input is an installer-held descriptor; no
/// path is resolved here. The enrollment evidence separately proves the loop
/// is the backing's only mapping.
pub(in crate::vm::linux_storage) struct KernelVolume<'a> {
    pub(in crate::vm::linux_storage) workspace: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) outer: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) state: BorrowedFd<'a>,
    /// Read-only descriptor of the protected backing image.
    pub(in crate::vm::linux_storage) backing: BorrowedFd<'a>,
    /// The held loop block device for the workspace.
    pub(in crate::vm::linux_storage) loop_device: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) trim: &'a dyn TrimPolicy,
    pub(in crate::vm::linux_storage) trim_revision: Id,
}

impl VolumeProbe for KernelVolume<'_> {
    fn observe(&self) -> Result<VolumeFacts, Denied> {
        let workspace = directory_identity(self.workspace).map_err(|_| UNCONFIRMED)?;
        let outer = directory_identity(self.outer).map_err(|_| UNCONFIRMED)?;
        let stat = unix_ffi::fstat(self.backing).map_err(|_| UNCONFIRMED)?;
        let backing_bytes = u64::try_from(stat.st_size).map_err(|_| UNCONFIRMED)?;
        let kernel = storage::loop_backing(self.loop_device).map_err(|_| UNCONFIRMED)?;
        let superblock = read_superblock(self.backing)?;
        let trim = self.trim.observe(self.workspace).map_err(|_| UNCONFIRMED)?;
        require_exclusion(Some(trim), workspace, self.trim_revision).map_err(|_| UNCONFIRMED)?;
        let mount = storage::statvfs(self.workspace).map_err(|_| UNCONFIRMED)?;
        let inner = filesystem_counters(self.workspace)
            .and_then(|counters| counters.space(false))
            .map_err(|_| UNCONFIRMED)?;
        let flag = |wanted: Mount| mount.f_flag.contains(wanted);
        if flag(Mount::RDONLY) {
            return Err(UNCONFIRMED);
        }
        let loop_bound = (kernel.device, kernel.inode) == (stat.st_dev, stat.st_ino)
            && kernel.offset == 0
            && kernel.size_limit == backing_bytes
            && !kernel.read_only
            && kernel.unencrypted;
        let nocow = storage::is_nocow(self.backing).map_err(|_| UNCONFIRMED)?;
        let allocated =
            storage::fully_allocated(self.backing, backing_bytes).map_err(|_| UNCONFIRMED)?;
        let excluded = |access| access == TrimAccess::Excluded;
        let features = [
            (Features::LOOP_BOUND, loop_bound),
            (Features::BACKING_NOCOW, nocow),
            (Features::BACKING_ALLOCATED, allocated),
            (
                Features::NODISCARD,
                trim.configured_nodiscard && trim.workspace == workspace,
            ),
            (
                Features::TRIM_EXCLUDED,
                excluded(trim.scheduled) && excluded(trim.explicit),
            ),
            (Features::NODEV, flag(Mount::NODEV)),
            (Features::NOEXEC, flag(Mount::NOEXEC)),
            (Features::NOSUID, flag(Mount::NOSUID)),
        ]
        .into_iter()
        .fold(superblock.features, |set, (bit, seen)| {
            set.set_if(bit, seen)
        });
        Ok(VolumeFacts {
            workspace,
            outer,
            legacy_mounts: [legacy_mount(self.workspace)?, legacy_mount(self.outer)?],
            ext4_uuid: superblock.uuid,
            outer_fsid: storage::btrfs_identity(self.outer)
                .map_err(|_| UNCONFIRMED)?
                .fsid,
            backing: file_identity(self.backing, outer.mount)
                .map_err(|_| UNCONFIRMED)?
                .0,
            backing_bytes,
            features,
            outer_available: available_bytes(self.outer)?,
            state_available: available_bytes(self.state)?,
            inodes_available: inner.available_inodes,
        })
    }
}

fn legacy_mount(fd: BorrowedFd<'_>) -> Result<u64, Denied> {
    let stat = storage::statx(fd, libc::STATX_MNT_ID).map_err(|_| UNCONFIRMED)?;
    if stat.stx_mask & libc::STATX_MNT_ID == 0 || stat.stx_mnt_id == 0 {
        return Err(UNCONFIRMED);
    }
    Ok(stat.stx_mnt_id)
}

fn available_bytes(fd: BorrowedFd<'_>) -> Result<u64, Denied> {
    let counters = filesystem_counters(fd).map_err(|_| UNCONFIRMED)?;
    counters
        .space(counters.has_dynamic_inodes())
        .map(|space| space.available_bytes)
        .map_err(|_| UNCONFIRMED)
}

pub(in crate::vm::linux_storage) struct Superblock {
    pub(in crate::vm::linux_storage) uuid: Id,
    pub(in crate::vm::linux_storage) features: Features,
}

fn read_superblock(backing: BorrowedFd<'_>) -> Result<Superblock, Denied> {
    let file = File::from(backing.try_clone_to_owned().map_err(|_| UNCONFIRMED)?);
    let mut bytes = [0; SUPERBLOCK_BYTES];
    file.read_exact_at(&mut bytes, SUPERBLOCK_OFFSET)
        .map_err(|_| UNCONFIRMED)?;
    parse_superblock(&bytes)
}

/// Decode the ext4 magic, UUID and the read-only compatible verity and quota
/// features, plus the group quota inode. Anything else is ignored.
pub(in crate::vm::linux_storage) fn parse_superblock(
    bytes: &[u8; SUPERBLOCK_BYTES],
) -> Result<Superblock, Denied> {
    let u16_at = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    let u32_at =
        |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    if u16_at(0x38) != 0xef53 {
        return Err(UNCONFIRMED);
    }
    let mut uuid = [0; 16];
    uuid.copy_from_slice(&bytes[0x68..0x78]);
    if uuid == [0; 16] {
        return Err(UNCONFIRMED);
    }
    let ro_compat = u32_at(0x64);
    let features = Features::NONE
        .set_if(Features::VERITY, ro_compat & EXT4_RO_COMPAT_VERITY != 0)
        .set_if(
            Features::GROUP_QUOTA,
            ro_compat & EXT4_RO_COMPAT_QUOTA != 0 && u32_at(0x244) != 0,
        );
    Ok(Superblock { uuid, features })
}

pub(in crate::vm::linux_storage) mod custody;
pub(in crate::vm) use custody::GateClosed;
pub(in crate::vm::linux_storage) use custody::no_open_attempt;
mod roles;

pub(crate) use custody::{
    BackingPins, DirectoryPins, HostStorageProducers, InstalledStorageCustody, OuterPins,
    ProbePins, QualifierBudget, QualifierPins, StageCustodyPins, TrimPins, derived_budget,
};
pub(crate) use custody::{manager_entry, observer_entry, p0_entry, writer_entry};
use roles::HeldRoles;
pub(crate) use roles::ProfilePins;
#[cfg(test)]
pub(crate) use {custody::test_custody_pins, roles::live_pins};

#[cfg(test)]
#[path = "installed/tests.rs"]
mod tests;
