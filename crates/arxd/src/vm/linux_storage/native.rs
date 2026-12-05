use super::{
    Capacity, Counters, Directory, DirectoryIdentity, FilesystemScope, HeldDirectories,
    NativeRefusal, Sample, UNKNOWN, VmPolicy,
};
use std::{
    mem::MaybeUninit,
    num::NonZeroU64,
    os::fd::{AsRawFd, BorrowedFd},
    time::Instant,
};

/// Pin an already-open directory for enrollment. Its identity is kept with
/// the live descriptor, so a reused inode cannot satisfy the original pin.
pub(crate) struct PinnedDirectory<'fd> {
    fd: BorrowedFd<'fd>,
    identity: DirectoryIdentity,
}

impl<'fd> PinnedDirectory<'fd> {
    pub(crate) fn inspect(fd: BorrowedFd<'fd>) -> Result<Self, NativeRefusal> {
        let identity = directory_identity(fd)?;
        Ok(Self { fd, identity })
    }
}

/// A previously agreed storage scope and the directory descriptors the caller
/// will continue to use. The caller must resolve paths with custody before
/// constructing this object. Consumers must continue from these descriptors:
/// a held descriptor still names its original mount after a path is overmounted.
pub(crate) struct HeldFilesystem<'fd> {
    scope: FilesystemScope,
    workspace: BorrowedFd<'fd>,
    outer: BorrowedFd<'fd>,
}

impl<'fd> HeldFilesystem<'fd> {
    pub(crate) fn new(
        workspace: PinnedDirectory<'fd>,
        outer: PinnedDirectory<'fd>,
        filesystem_bytes: NonZeroU64,
        workspace_inode_floor: NonZeroU64,
    ) -> Self {
        Self {
            scope: FilesystemScope {
                workspace: workspace.identity,
                outer: outer.identity,
                filesystem_bytes,
                workspace_inode_floor,
            },
            workspace: workspace.fd,
            outer: outer.fd,
        }
    }

    pub(crate) fn observe(&self) -> Result<FilesystemObservation<'_>, NativeRefusal> {
        Ok(FilesystemObservation {
            held: self,
            sample: Sample::read(self, self.scope, Instant::now())?,
        })
    }

    fn fd(&self, directory: Directory) -> BorrowedFd<'fd> {
        match directory {
            Directory::Workspace => self.workspace,
            Directory::Outer => self.outer,
        }
    }
}

/// The sample borrows its exact descriptor pair and enrollment for its lifetime.
pub(crate) struct FilesystemObservation<'held> {
    held: &'held HeldFilesystem<'held>,
    sample: Sample,
}

impl FilesystemObservation<'_> {
    pub(crate) fn capacity(&self, policy: VmPolicy) -> Result<Capacity, NativeRefusal> {
        self.sample.capacity(self.held, policy, Instant::now)
    }
}

// Linux must supply a unique mount ID (6.8 or newer).
fn directory_identity(fd: BorrowedFd<'_>) -> Result<DirectoryIdentity, NativeRefusal> {
    let mut stat = MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: fd remains borrowed, the empty C string selects that descriptor,
    // and stat is writable storage for the result.
    if unsafe {
        libc::statx(
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            IDENTITY_FIELDS,
            stat.as_mut_ptr(),
        )
    } != 0
    {
        return Err(UNKNOWN);
    }
    // SAFETY: a successful statx initialized the output.
    let stat = unsafe { stat.assume_init() };
    identity_from_statx(&stat)
}

const IDENTITY_FIELDS: u32 =
    libc::STATX_TYPE | libc::STATX_INO | libc::STATX_NLINK | libc::STATX_MNT_ID_UNIQUE;

fn identity_from_statx(stat: &libc::statx) -> Result<DirectoryIdentity, NativeRefusal> {
    if stat.stx_mask & IDENTITY_FIELDS != IDENTITY_FIELDS
        || u32::from(stat.stx_mode) & libc::S_IFMT != libc::S_IFDIR
        || stat.stx_mnt_id == 0
        || stat.stx_ino == 0
        || stat.stx_nlink == 0
    {
        return Err(UNKNOWN);
    }
    Ok(DirectoryIdentity {
        mount: stat.stx_mnt_id,
        device: (stat.stx_dev_major, stat.stx_dev_minor),
        inode: stat.stx_ino,
    })
}

impl HeldDirectories for HeldFilesystem<'_> {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal> {
        directory_identity(self.fd(directory))
    }

    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal> {
        let fd = self.fd(directory);
        let mut stat = MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: fd remains borrowed and stat is writable for the call.
        if unsafe { libc::fstatvfs(fd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(UNKNOWN);
        }
        // SAFETY: a successful fstatvfs initialized the result.
        let stat = unsafe { stat.assume_init() };
        Ok(Counters {
            fragment_bytes: stat.f_frsize,
            blocks: stat.f_blocks,
            blocks_free: stat.f_bfree,
            blocks_available: stat.f_bavail,
            inodes: stat.f_files,
            inodes_free: stat.f_ffree,
            inodes_available: stat.f_favail,
            read_only: stat.f_flag & libc::ST_RDONLY != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_unique_mount_and_live_directory_identity_from_statx() {
        // SAFETY: statx contains integer fields, timestamps, and padding.
        let mut stat: libc::statx = unsafe { std::mem::zeroed() };
        stat.stx_mask = IDENTITY_FIELDS;
        stat.stx_mode = u16::try_from(libc::S_IFDIR).unwrap();
        stat.stx_mnt_id = 21;
        stat.stx_dev_major = 7;
        stat.stx_dev_minor = 3;
        stat.stx_ino = 42;
        stat.stx_nlink = 1;
        assert_eq!(
            identity_from_statx(&stat),
            Ok(DirectoryIdentity {
                mount: 21,
                device: (7, 3),
                inode: 42
            })
        );

        for missing in [
            libc::STATX_TYPE,
            libc::STATX_INO,
            libc::STATX_NLINK,
            libc::STATX_MNT_ID_UNIQUE,
        ] {
            stat.stx_mask = (IDENTITY_FIELDS & !missing) | libc::STATX_MNT_ID;
            assert_eq!(identity_from_statx(&stat), Err(UNKNOWN));
        }
        stat.stx_mask = IDENTITY_FIELDS;
        stat.stx_nlink = 0;
        assert_eq!(identity_from_statx(&stat), Err(UNKNOWN));
        stat.stx_nlink = 1;
        stat.stx_mode = u16::try_from(libc::S_IFLNK).unwrap();
        assert_eq!(identity_from_statx(&stat), Err(UNKNOWN));
    }
}
