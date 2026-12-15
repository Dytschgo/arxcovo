#![forbid(unsafe_code)]

use super::{
    Counters, Directory, DirectoryIdentity, FilesystemObservation, FilesystemScope,
    HeldDirectories, NativeRefusal, UNKNOWN,
};
use std::{
    ffi::CString,
    fs::File,
    num::NonZeroU64,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
    time::Instant,
};

use crate::unix_ffi::storage;

pub(super) mod effects;
pub(in crate::vm) mod guest;
pub(crate) mod installed;
pub(super) mod lease;
pub(super) mod provisioning;
pub(super) mod qualification;
mod stock;
pub(super) mod sweep;

/// Pin an already-open directory for enrollment. Its identity is kept with
/// the live descriptor, so a reused inode cannot satisfy the original pin.
#[derive(Clone, Copy)]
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
        FilesystemObservation::read(self, self.scope, Instant::now())
    }

    fn fd(&self, directory: Directory) -> BorrowedFd<'fd> {
        match directory {
            Directory::Workspace => self.workspace,
            Directory::Outer => self.outer,
        }
    }
}

// Linux must supply a unique mount ID (6.8 or newer).
pub(super) fn directory_identity(fd: BorrowedFd<'_>) -> Result<DirectoryIdentity, NativeRefusal> {
    let stat = storage::statx(fd, IDENTITY_FIELDS).map_err(|_| UNKNOWN)?;
    identity_from_statx(&stat)
}

const IDENTITY_FIELDS: u32 =
    libc::STATX_TYPE | libc::STATX_INO | libc::STATX_NLINK | libc::STATX_MNT_ID_UNIQUE;

fn identity_from_statx(stat: &rustix::fs::Statx) -> Result<DirectoryIdentity, NativeRefusal> {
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
        filesystem_counters(self.fd(directory))
    }
    fn outer_is_btrfs(&self) -> Result<bool, NativeRefusal> {
        Ok(storage::filesystem_type(self.outer).map_err(|_| UNKNOWN)? == libc::BTRFS_SUPER_MAGIC)
    }
}

fn filesystem_counters(fd: BorrowedFd<'_>) -> Result<Counters, NativeRefusal> {
    let stat = storage::statvfs(fd).map_err(|_| UNKNOWN)?;
    Ok(Counters {
        fragment_bytes: stat.f_frsize,
        blocks: stat.f_blocks,
        blocks_free: stat.f_bfree,
        blocks_available: stat.f_bavail,
        inodes: stat.f_files,
        inodes_free: stat.f_ffree,
        inodes_available: stat.f_favail,
        read_only: stat.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
    })
}

fn resolve_directory(path: &Path, protect_parents: bool) -> Result<OwnedFd, NativeRefusal> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(UNKNOWN);
    }
    let mut parent = OwnedFd::from(File::open("/").map_err(|_| UNKNOWN)?);
    for component in components {
        if protect_parents {
            let stat = crate::unix_ffi::fstat(parent.as_fd()).map_err(|_| UNKNOWN)?;
            if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
                return Err(UNKNOWN);
            }
        }
        let Component::Normal(name) = component else {
            return Err(UNKNOWN);
        };
        let name = CString::new(name.as_bytes()).map_err(|_| UNKNOWN)?;
        parent = crate::unix_ffi::openat(
            parent.as_fd(),
            &name,
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
        .map_err(|_| UNKNOWN)?;
    }
    Ok(parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_walk_refuses_symlink_components_and_leaves() {
        let root = crate::service::application::tests::private_temp();
        let directory = root.path().join("actual");
        std::fs::create_dir(&directory).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&directory, &alias).unwrap();
        std::fs::create_dir(directory.join("child")).unwrap();

        assert!(resolve_directory(&directory.join("child"), false).is_ok());
        assert!(matches!(resolve_directory(&alias, false), Err(UNKNOWN)));
        assert!(matches!(
            resolve_directory(&alias.join("child"), false),
            Err(UNKNOWN)
        ));
    }

    #[test]
    fn requires_unique_mount_and_live_directory_identity_from_statx() {
        let root = File::open("/").unwrap();
        let mut stat = storage::statx(root.as_fd(), IDENTITY_FIELDS).unwrap();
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
