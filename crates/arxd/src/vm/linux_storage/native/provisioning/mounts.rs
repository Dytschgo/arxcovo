//! Join the held FD to the caller's mount namespace using its legacy mount ID.

use super::{DirectoryIdentity, NativeRefusal, OuterEnrollment, UNKNOWN, directory_identity};
use crate::{
    unix_ffi::storage::{self, BtrfsIdentity},
    vm::linux_storage::clone::enrollment::outer_access,
};
use std::{
    os::{
        fd::{AsFd, BorrowedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

pub(super) struct Mount {
    pub(super) path: Vec<u8>,
    pub(super) read_only: bool,
}

struct MountRow<'a> {
    id: u64,
    device: &'a [u8],
    root: &'a [u8],
    path: &'a [u8],
    options: &'a [u8],
    filesystem: &'a [u8],
    super_options: &'a [u8],
}

impl<'a> MountRow<'a> {
    fn parse(row: &'a [u8]) -> Result<Self, NativeRefusal> {
        let boundary = row
            .windows(3)
            .position(|bytes| bytes == b" - ")
            .ok_or(UNKNOWN)?;
        let mut fields = row[..boundary].split(|byte| *byte == b' ');
        let id = std::str::from_utf8(fields.next().ok_or(UNKNOWN)?)
            .map_err(|_| UNKNOWN)?
            .parse()
            .map_err(|_| UNKNOWN)?;
        let device = fields.nth(1).ok_or(UNKNOWN)?;
        let root = fields.next().ok_or(UNKNOWN)?;
        let path = fields.next().ok_or(UNKNOWN)?;
        let options = fields.next().ok_or(UNKNOWN)?;
        let mut filesystem = row[boundary + 3..].split(|byte| *byte == b' ');
        Ok(Self {
            id,
            device,
            root,
            path,
            options,
            filesystem: filesystem.next().ok_or(UNKNOWN)?,
            super_options: filesystem.nth(1).ok_or(UNKNOWN)?,
        })
    }

    fn view(&self) -> Result<Mount, NativeRefusal> {
        let read_only = flag(self.options, b"ro");
        if [self.options, self.super_options]
            .iter()
            .any(|options| flag(options, b"ro") != read_only || flag(options, b"rw") == read_only)
        {
            return Err(UNKNOWN);
        }
        Ok(Mount {
            path: mount_path(self.path)?,
            read_only,
        })
    }
}

fn flag(options: &[u8], flag: &[u8]) -> bool {
    options
        .split(|byte| *byte == b',')
        .any(|entry| entry == flag)
}

fn mount_path(mut raw: &[u8]) -> Result<Vec<u8>, NativeRefusal> {
    if !raw.starts_with(b"/") {
        return Err(UNKNOWN);
    }
    let mut path = Vec::with_capacity(raw.len());
    while let Some((&first, rest)) = raw.split_first() {
        raw = rest;
        if first != b'\\' {
            path.push(first);
            continue;
        }
        path.push(match raw.get(..3).ok_or(UNKNOWN)? {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return Err(UNKNOWN),
        });
        raw = &raw[3..];
    }
    Ok(path)
}

fn rows(table: &[u8]) -> impl Iterator<Item = Result<MountRow<'_>, NativeRefusal>> {
    table
        .strip_suffix(b"\n")
        .unwrap_or(table)
        .split(|byte| *byte == b'\n')
        .map(MountRow::parse)
}

pub(super) fn ext4_mount(
    table: &[u8],
    id: u64,
    device: (u32, u32),
) -> Result<Mount, NativeRefusal> {
    let device = format!("{}:{}", device.0, device.1);
    let mut matching = None;
    for row in rows(table) {
        let row = row?;
        match (row.device == device.as_bytes(), row.id == id) {
            (false, false) => continue,
            (true, true) => {}
            _ => return Err(UNKNOWN),
        }
        if matching.is_some() || row.root != b"/" || row.filesystem != b"ext4" {
            return Err(UNKNOWN);
        }
        if flag(row.options, b"discard")
            || flag(row.super_options, b"discard")
            || [b"nodev".as_slice(), b"nosuid", b"noexec"]
                .iter()
                .any(|required| !flag(row.options, required))
        {
            return Err(UNKNOWN);
        }
        matching = Some(row.view()?);
    }
    matching.ok_or(UNKNOWN)
}

fn btrfs_mount(
    table: &[u8],
    id: u64,
    enrolled: OuterEnrollment<'_>,
    path: &Path,
) -> Result<(), NativeRefusal> {
    if !path.starts_with(enrolled.mountpoint) {
        return Err(UNKNOWN);
    }
    let mut matching = false;
    for row in rows(table) {
        let row = row?;
        if row.id != id {
            continue;
        }
        let mount = row.view()?;
        if matching
            || row.filesystem != b"btrfs"
            || mount.read_only
            || mount_path(row.root)? != enrolled.mount_root.as_os_str().as_bytes()
            || mount.path != enrolled.mountpoint.as_os_str().as_bytes()
            || row.options != enrolled.mount_flags
            || row.super_options != enrolled.super_flags
        {
            return Err(UNKNOWN);
        }
        // The row's device belongs to the superblock. Btrfs subvolume
        // directories can return a different device from statx.
        matching = true;
    }
    matching.then_some(()).ok_or(UNKNOWN)
}

pub(super) fn legacy_mount(fd: BorrowedFd<'_>) -> Result<u64, NativeRefusal> {
    let stat = storage::statx(fd, libc::STATX_MNT_ID).map_err(|_| UNKNOWN)?;
    if stat.stx_mask & libc::STATX_MNT_ID == 0 || stat.stx_mnt_id == 0 {
        return Err(UNKNOWN);
    }
    Ok(stat.stx_mnt_id)
}

pub(super) fn verify_outer(
    fd: BorrowedFd<'_>,
    table: &[u8],
    expected: DirectoryIdentity,
    enrolled: OuterEnrollment<'_>,
    path: &Path,
) -> Result<(), NativeRefusal> {
    verify_outer_identity(fd, expected, enrolled)?;
    btrfs_mount(table, legacy_mount(fd)?, enrolled, path)
}

pub(super) fn verify_outer_identity(
    fd: BorrowedFd<'_>,
    expected: DirectoryIdentity,
    enrolled: OuterEnrollment<'_>,
) -> Result<(), NativeRefusal> {
    if storage::filesystem_type(fd).map_err(|_| UNKNOWN)? != libc::BTRFS_SUPER_MAGIC {
        return Err(UNKNOWN);
    }
    verify_outer_layout(fd, enrolled)?;
    check_outer_identity(
        expected,
        directory_identity(fd)?,
        enrolled,
        storage::btrfs_identity(fd).map_err(|_| UNKNOWN)?,
    )?;
    if super::super::effects::file_identity(fd, expected.mount)?.0 != enrolled.incarnation {
        return Err(UNKNOWN);
    }
    Ok(())
}

fn verify_outer_layout(
    fd: BorrowedFd<'_>,
    enrolled: OuterEnrollment<'_>,
) -> Result<(), NativeRefusal> {
    let directory = rustix::fs::openat(
        fd,
        c".",
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| UNKNOWN)?;
    let stat = rustix::fs::fstat(&directory).map_err(|_| UNKNOWN)?;
    if !outer_access(directory.as_fd(), &stat, enrolled.primary_gid)
        || enrolled.image_names[0] == enrolled.image_names[1]
    {
        return Err(UNKNOWN);
    }
    require_image_names(directory, enrolled.image_names)
}

fn require_image_names(
    directory: std::os::fd::OwnedFd,
    image_names: [&[u8]; 2],
) -> Result<(), NativeRefusal> {
    let mut seen = [false; 2];
    for entry in rustix::fs::Dir::new(directory).map_err(|_| UNKNOWN)? {
        let entry = entry.map_err(|_| UNKNOWN)?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let index = image_names
            .iter()
            .position(|&image| image == name)
            .ok_or(UNKNOWN)?;
        if std::mem::replace(&mut seen[index], true) {
            return Err(UNKNOWN);
        }
    }
    (seen == [true; 2]).then_some(()).ok_or(UNKNOWN)
}

fn check_outer_identity(
    expected: DirectoryIdentity,
    actual: DirectoryIdentity,
    enrolled: OuterEnrollment<'_>,
    identity: BtrfsIdentity,
) -> Result<(), NativeRefusal> {
    if actual != expected
        || actual.inode != 256
        || identity.fsid != enrolled.fsid
        || identity.tree != enrolled.tree
        || identity.uuid != enrolled.uuid
    {
        return Err(UNKNOWN);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrollment() -> OuterEnrollment<'static> {
        OuterEnrollment {
            primary_gid: 1000,
            image_names: [b"workspace.img", b"golden.img"],
            fsid: [1; 16],
            uuid: [2; 16],
            tree: 300,
            incarnation: [3; 16],
            mount_root: Path::new("/@"),
            mountpoint: Path::new("/outer volume"),
            mount_flags: b"rw,nosuid",
            super_flags: b"rw,space_cache=v2",
            metadata_profile: 32,
            pending_metadata: 0,
        }
    }

    #[test]
    fn joins_legacy_id_with_a_distinct_superblock_device_and_decoded_layout() {
        let row = br"98 1 0:26 /@ /outer\040volume rw,nosuid - btrfs /dev/sda rw,space_cache=v2";
        let enrolled = enrollment();
        let actual = DirectoryIdentity {
            mount: 31_000,
            device: (0, 67),
            inode: 256,
        };
        let identity = BtrfsIdentity {
            fsid: [1; 16],
            tree: 300,
            uuid: [2; 16],
        };
        let nested = Path::new("/outer volume/var/lib/backing");
        assert!(btrfs_mount(row, 98, enrolled, nested).is_ok());
        assert!(btrfs_mount(row, 98, enrolled, enrolled.mountpoint).is_ok());
        assert!(check_outer_identity(actual, actual, enrolled, identity).is_ok());
        assert!(btrfs_mount(row, actual.mount, enrolled, nested).is_err());
        assert!(btrfs_mount(row, 98, enrolled, Path::new("/rebound")).is_err());
        let duplicate = [row.as_slice(), row.as_slice()].join(&b'\n');
        assert!(btrfs_mount(&duplicate, 98, enrolled, nested).is_err());
        for changed in [
            BtrfsIdentity {
                fsid: [4; 16],
                ..identity
            },
            BtrfsIdentity {
                tree: 301,
                ..identity
            },
            BtrfsIdentity {
                uuid: [4; 16],
                ..identity
            },
        ] {
            assert!(check_outer_identity(actual, actual, enrolled, changed).is_err());
        }
        let nested_directory = DirectoryIdentity {
            inode: 257,
            ..actual
        };
        assert!(
            check_outer_identity(nested_directory, nested_directory, enrolled, identity).is_err()
        );
        let rebound = DirectoryIdentity {
            mount: 31_001,
            ..actual
        };
        assert!(check_outer_identity(actual, rebound, enrolled, identity).is_err());
        let wrong_flags = OuterEnrollment {
            mount_flags: b"rw,nodev",
            ..enrolled
        };
        assert!(btrfs_mount(row, 98, wrong_flags, nested).is_err());
    }

    #[test]
    fn outer_has_exactly_the_two_enrolled_image_names() {
        let temp = tempfile::tempdir().unwrap();
        let names = [b"workspace.img".as_slice(), b"golden.img"];
        let checked =
            || require_image_names(std::fs::File::open(temp.path()).unwrap().into(), names);
        std::fs::File::create(temp.path().join("workspace.img")).unwrap();
        assert!(checked().is_err());
        std::fs::File::create(temp.path().join("golden.img")).unwrap();
        assert!(checked().is_ok());
        std::fs::File::create(temp.path().join("other")).unwrap();
        assert!(checked().is_err());
    }

    #[test]
    fn ext4_retains_exact_device_flags_and_alias_checks() {
        let row = b"95 1 7:4 / /test rw,nodev,nosuid,noexec - ext4 /dev/loop4 rw";
        assert!(!ext4_mount(row, 95, (7, 4)).unwrap().read_only);
        assert!(ext4_mount(row, 95, (7, 5)).is_err());
        let alias = b"99 1 7:4 / /alias rw,nodev,nosuid,noexec - ext4 /dev/loop4 rw";
        let aliased = [row.as_slice(), alias.as_slice()].join(&b'\n');
        assert!(ext4_mount(&aliased, 95, (7, 4)).is_err());
        let unsafe_mount = b"95 1 7:4 / /test rw,nodev,nosuid - ext4 /dev/loop4 rw,discard";
        assert!(ext4_mount(unsafe_mount, 95, (7, 4)).is_err());
    }
}
