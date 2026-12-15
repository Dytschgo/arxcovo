//! Linux enrollment for dedicated ext4 loop volumes with protected backing.
//! Only this fixed-volume mechanism is qualified by this adapter.

use super::{
    Counters, Directory, DirectoryIdentity, HeldDirectories, HeldFilesystem, NativeRefusal,
    PinnedDirectory, UNKNOWN, directory_identity, filesystem_counters, resolve_directory,
};
use crate::{
    unix_ffi::{self, storage},
    vm::{
        ArtifactEvidence, Id, PairSlots,
        linux_storage::clone::enrollment::{
            Enrollment, EnrollmentEvidence, FilesystemType, GoldenRoot, LiveProvisioning,
            MetadataPermit, OuterEnrollment,
        },
        paths::FileIdentity,
    },
};
use sha2::{Digest, Sha256};
use std::{
    ffi::CStr,
    fs::File,
    io::Read,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
    time::Instant,
};

mod loop_volume;
pub(in crate::vm::linux_storage) mod metadata;
pub(super) mod mounts;
pub(in crate::vm::linux_storage) mod trim;

use super::effects::owner_authority::contract::{INNER_CEILING, admission_reserves};
use mounts::{ext4_mount, legacy_mount, verify_outer};

const OPEN_FILE: i32 = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
const SMALL_PROC_READ: u64 = 16 * 1024;

/// Approved backing identities on the independently pinned outer filesystem.
pub(in crate::vm::linux_storage) struct BackingImage<'a> {
    pub(in crate::vm::linux_storage) leaf: &'a CStr,
    /// Read-only descriptor provided by trusted provisioning for the protected image.
    pub(in crate::vm::linux_storage) file: BorrowedFd<'a>,
    pub(in crate::vm::linux_storage) inode: u64,
    pub(in crate::vm::linux_storage) generation: [u8; 4],
}

pub(in crate::vm::linux_storage) struct PinnedEnrollment<'a> {
    pub(in crate::vm::linux_storage) enrollment: &'a Enrollment<'a>,
    pub(in crate::vm::linux_storage) filesystem: HeldFilesystem<'a>,
    pub(in crate::vm::linux_storage) golden: PinnedDirectory<'a>,
    pub(in crate::vm::linux_storage) workspace_image: BackingImage<'a>,
    pub(in crate::vm::linux_storage) golden_image: BackingImage<'a>,
    pub(in crate::vm::linux_storage) authority: Option<&'a dyn super::effects::NativeAuthority>,
    pub(in crate::vm::linux_storage) metadata: Option<&'a dyn metadata::MetadataObserver>,
    pub(in crate::vm::linux_storage) trim_policy: Option<&'a dyn trim::TrimPolicy>,
}

impl HeldDirectories for PinnedEnrollment<'_> {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal> {
        self.filesystem.identity(directory)
    }

    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal> {
        self.filesystem.counters(directory)
    }
    fn outer_is_btrfs(&self) -> Result<bool, NativeRefusal> {
        self.filesystem.outer_is_btrfs()
    }
}

impl EnrollmentEvidence for PinnedEnrollment<'_> {
    fn provisioning(&self) -> Result<LiveProvisioning, NativeRefusal> {
        let bound = self.enrollment.bound;
        let outer = self.filesystem.fd(Directory::Outer);
        let workspace = self.filesystem.fd(Directory::Workspace);
        let boot = boot_id()?;
        let mounts = mountinfo()?;
        let quota_mount = self
            .trim_policy
            .map(|policy| policy.quota_mount(workspace))
            .transpose()?;
        let work_mount = ext4_mount(
            &mounts,
            legacy_mount(workspace)?,
            bound.workspace.device,
            quota_mount,
        )?;
        let golden_mount = ext4_mount(
            &mounts,
            legacy_mount(self.golden.fd)?,
            self.golden.identity.device,
            None,
        )?;
        let paths = self.enrollment.paths;
        verify_outer(
            outer,
            &mounts,
            bound.outer,
            self.enrollment.outer,
            paths.outer,
        )?;
        if work_mount.path != paths.workspace.as_os_str().as_bytes()
            || golden_mount.path != paths.golden.as_os_str().as_bytes()
            || work_mount.read_only
            || !golden_mount.read_only
        {
            return Err(UNKNOWN);
        }

        let trim = self
            .trim_policy
            .map(|policy| policy.observe(workspace))
            .transpose()?;
        trim::require_exclusion(trim, bound.workspace, self.enrollment.authority_revision)?;

        let work = loop_volume::checked_loop(
            outer,
            bound.outer.mount,
            &self.workspace_image,
            bound.workspace.device,
            false,
        )?;
        let golden = loop_volume::checked_loop(
            outer,
            bound.outer.mount,
            &self.golden_image,
            self.golden.identity.device,
            true,
        )?;
        let outer_pin = super::effects::file_identity(outer, bound.outer.mount)?;
        let revision = volume_revision(outer_pin, &work, &golden);
        let inner = filesystem_counters(workspace)?.space(false)?;
        if bound.bytes > INNER_CEILING
            || inner.total_bytes != self.enrollment.scope.filesystem_bytes.get()
            || bound.filesystem != FilesystemType::Ext4
            || work.bytes != bound.bytes
            || work.uuid != bound.workspace_uuid
            || bound.revision != revision
        {
            return Err(UNKNOWN);
        }
        loop_volume::verify_single_mappings(&work, &golden)?;
        Ok(LiveProvisioning {
            boot,
            hard_bound: Some(bound),
        })
    }

    fn hold_metadata(
        &self,
        remaining_inodes: u64,
    ) -> Result<Box<dyn MetadataPermit + '_>, NativeRefusal> {
        let observer = self.metadata.ok_or(UNKNOWN)?;
        let fd = self.filesystem.fd(Directory::Outer);
        let enrolled = self.enrollment.outer;
        let fence = observer.exclude_balance(fd, enrolled.fsid, enrolled.metadata_profile)?;
        fence.check()?;
        let workspace = self.filesystem.fd(Directory::Workspace);
        let inner = filesystem_counters(workspace)?.space(false)?;
        let outer = filesystem_counters(fd)?;
        if !admission_reserves(
            inner.available_inodes,
            outer.space(outer.has_dynamic_inodes())?.available_bytes,
            remaining_inodes,
        ) {
            return Err(UNKNOWN);
        }
        let read_topology = || {
            let spaces = storage::btrfs_spaces(fd)
                .map_err(|_| UNKNOWN)?
                .ok_or(UNKNOWN)?;
            metadata::topology(&spaces).ok_or(UNKNOWN)
        };
        let before = read_topology()?;
        let observation = fence.observe(fd)?;
        let after = read_topology()?;
        if before != after
            || storage::btrfs_identity(fd).map_err(|_| UNKNOWN)?.fsid != enrolled.fsid
        {
            return Err(UNKNOWN);
        }
        observation.require_floor(
            &after,
            enrolled.fsid,
            enrolled.metadata_profile,
            enrolled.pending_metadata,
            self.enrollment.bound.outer_metadata_floor.get(),
            Instant::now(),
        )?;
        fence.check()?;
        Ok(fence)
    }

    fn resolve(
        &self,
        directory: Directory,
        path: &Path,
    ) -> Result<DirectoryIdentity, NativeRefusal> {
        let resolved = resolve_directory(path, true)?;
        let identity = directory_identity(resolved.as_fd())?;
        if identity != self.identity(directory)? {
            return Err(UNKNOWN);
        }
        let stat = unix_ffi::fstat(resolved.as_fd()).map_err(|_| UNKNOWN)?;
        match directory {
            Directory::Workspace
                if stat.st_uid == unix_ffi::effective_uid()
                    && stat.st_uid != 0
                    && stat.st_mode & 0o7777 == 0o700 =>
            {
                Ok(identity)
            }
            Directory::Outer if stat.st_uid == 0 && stat.st_mode & 0o022 == 0 => {
                mounts::verify_outer_identity(resolved.as_fd(), identity, self.enrollment.outer)?;
                Ok(identity)
            }

            _ => Err(UNKNOWN),
        }
    }

    fn golden(&self, path: &Path) -> Result<GoldenRoot, NativeRefusal> {
        let resolved = resolve_directory(path, true)?;
        let identity = directory_identity(resolved.as_fd())?;
        let stat = unix_ffi::fstat(resolved.as_fd()).map_err(|_| UNKNOWN)?;
        if identity != self.golden.identity
            || directory_identity(self.golden.fd)? != identity
            || stat.st_uid != 0
            || stat.st_mode & 0o022 != 0
        {
            return Err(UNKNOWN);
        }
        Ok(GoldenRoot {
            identity,
            read_only: filesystem_counters(self.golden.fd)?.read_only,
        })
    }

    fn verify_golden_pair(
        &self,
        slots: PairSlots,
        proof: [ArtifactEvidence; 2],
    ) -> Result<(), NativeRefusal> {
        let max_bytes = self.enrollment.bound.bytes;
        let directory = u128::from(self.golden.identity.inode).to_le_bytes();
        if slots.disk.role != "disk"
            || slots.vars.role != "vars"
            || slots.disk.key == slots.vars.key
            || slots.disk.generation != slots.vars.generation
        {
            return Err(UNKNOWN);
        }
        let started = Instant::now();
        for (slot, expected) in [slots.disk, slots.vars].into_iter().zip(proof) {
            let name = super::effects::leaf_name(slot.key, slot.role);
            let fd = unix_ffi::openat(self.golden.fd, &name, OPEN_FILE).map_err(|_| UNKNOWN)?;
            let stat = unix_ffi::fstat(fd.as_fd()).map_err(|_| UNKNOWN)?;
            let mount =
                storage::statx(fd.as_fd(), libc::STATX_MNT_ID_UNIQUE).map_err(|_| UNKNOWN)?;
            let identity = FileIdentity {
                volume: stat.st_dev,
                file: u128::from(stat.st_ino).to_le_bytes(),
            };
            if mount.stx_mask & libc::STATX_MNT_ID_UNIQUE == 0
                || mount.stx_mnt_id != self.golden.identity.mount
                || stat.st_mode & libc::S_IFMT != libc::S_IFREG
                || stat.st_nlink != 1
                || stat.st_uid != 0
                || expected.identity != identity
                || expected.directory != directory
                || expected.pin.size == 0
                || expected.pin.size > max_bytes
                || u64::try_from(stat.st_size).ok() != Some(expected.pin.size)
                || digest(File::from(fd), expected.pin.size, started)? != expected.pin.sha256
            {
                return Err(UNKNOWN);
            }
        }
        Ok(())
    }
}

pub(super) fn digest(
    mut input: File,
    bytes: u64,
    started: Instant,
) -> Result<[u8; 32], NativeRefusal> {
    let mut buffer = vec![0; 64 * 1024];
    let mut remaining = bytes;
    let mut hash = Sha256::new();
    while remaining > 0 {
        if started.elapsed() > crate::vm::runtime::FRESHNESS {
            return Err(UNKNOWN);
        }
        let chunk = usize::try_from(remaining.min(64 * 1024)).map_err(|_| UNKNOWN)?;
        input
            .read_exact(&mut buffer[..chunk])
            .map_err(|_| UNKNOWN)?;
        hash.update(&buffer[..chunk]);
        remaining -= u64::try_from(chunk).map_err(|_| UNKNOWN)?;
    }
    crate::vm::runtime::fresh_observation(started, Instant::now(), UNKNOWN)?;
    Ok(hash.finalize().into())
}

fn volume_revision(
    outer_pin: super::effects::Incarnation,
    workspace: &loop_volume::VerifiedLoop,
    golden: &loop_volume::VerifiedLoop,
) -> Id {
    let digest = Sha256::new()
        .chain_update(b"arxcovo.linux-test-backed-volume.v2\0")
        .chain_update(outer_pin.0)
        .chain_update(workspace.pin)
        .chain_update(workspace.uuid)
        .chain_update(golden.pin)
        .chain_update(golden.uuid)
        .finalize();
    let mut revision = [0; 16];
    revision.copy_from_slice(&digest[..16]);
    revision
}

fn boot_id() -> Result<Id, NativeRefusal> {
    let boot = kernel_text(
        "/proc/sys/kernel/random/boot_id",
        libc::PROC_SUPER_MAGIC,
        64,
    )?;
    let mut id = [0; 16];
    hex::decode_to_slice(boot.trim().replace('-', ""), &mut id).map_err(|_| UNKNOWN)?;
    Ok(id)
}

pub(super) fn owner_credentials() -> Result<libc::uid_t, NativeRefusal> {
    let owner = unix_ffi::effective_uid();
    let status = kernel_text(
        "/proc/thread-self/status",
        libc::PROC_SUPER_MAGIC,
        SMALL_PROC_READ,
    )?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let matches_ids = |name: &str, id: u32| {
        field(name).is_some_and(|value| {
            let mut ids = value.split_ascii_whitespace();
            (0..4).all(|_| ids.next().and_then(|id| id.parse::<u32>().ok()) == Some(id))
                && ids.next().is_none()
        })
    };
    let group = unix_ffi::effective_gid();
    if owner == 0
        || group == 0
        || owner != unix_ffi::real_uid()
        || group != unix_ffi::real_gid()
        || !matches_ids("Uid:", owner)
        || !matches_ids("Gid:", group)
        || ["CapEff:", "CapPrm:", "CapAmb:"]
            .iter()
            .any(|key| field(key).and_then(|s| u64::from_str_radix(s, 16).ok()) != Some(0))
        || field("NoNewPrivs:") != Some("1")
    {
        return Err(UNKNOWN);
    }
    Ok(owner)
}

pub(super) fn kernel_text(
    path: &str,
    filesystem: libc::c_long,
    limit: u64,
) -> Result<String, NativeRefusal> {
    kernel_file(File::open(path).map_err(|_| UNKNOWN)?, filesystem, limit)
}

fn kernel_file(file: File, filesystem: libc::c_long, limit: u64) -> Result<String, NativeRefusal> {
    String::from_utf8(kernel_bytes(file, filesystem, limit)?).map_err(|_| UNKNOWN)
}

pub(super) fn mountinfo() -> Result<Vec<u8>, NativeRefusal> {
    kernel_bytes(
        File::open("/proc/thread-self/mountinfo").map_err(|_| UNKNOWN)?,
        libc::PROC_SUPER_MAGIC,
        1024 * 1024,
    )
}

fn kernel_bytes(
    file: File,
    filesystem: libc::c_long,
    limit: u64,
) -> Result<Vec<u8>, NativeRefusal> {
    if storage::filesystem_type(file.as_fd()).map_err(|_| UNKNOWN)? != filesystem {
        return Err(UNKNOWN);
    }
    let mut contents = Vec::new();
    let read = file
        .take(limit + 1)
        .read_to_end(&mut contents)
        .map_err(|_| UNKNOWN)?;
    if u64::try_from(read).map_err(|_| UNKNOWN)? > limit {
        return Err(UNKNOWN);
    }
    Ok(contents)
}
