//! Fixed loop mappings and their backing identities.

use super::{BackingImage, NativeRefusal, UNKNOWN, kernel_text};
use crate::{
    unix_ffi::{self, storage},
    vm::Id,
};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd},
        unix::fs::{FileExt, OpenOptionsExt},
    },
};

type FileKey = (u64, u64);

pub(super) struct VerifiedLoop {
    pub(super) bytes: u64,
    pub(super) pin: Id,
    pub(super) uuid: Id,
    mapping: Mapping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapping {
    number: u32,
    backing: FileKey,
}

pub(super) fn checked_loop(
    outer: BorrowedFd<'_>,
    outer_mount: u64,
    image: &BackingImage<'_>,
    device: (u32, u32),
    immutable: bool,
) -> Result<VerifiedLoop, NativeRefusal> {
    if device.0 != 7 {
        return Err(UNKNOWN);
    }
    let (backing, key, bytes) = checked_backing(outer, image, immutable)?;
    let node = loop_node(device.1)?;
    let kernel = storage::loop_backing(node.as_fd()).map_err(|_| UNKNOWN)?;
    let sys_root = format!("/sys/dev/block/{}:{}", device.0, device.1);
    let sectors = kernel_text(&format!("{sys_root}/size"), libc::SYSFS_MAGIC, 128)?;
    if !matches_backing(&kernel, key, bytes, immutable)
        || sectors
            .trim()
            .parse::<u64>()
            .ok()
            .and_then(|count| count.checked_mul(512))
            != Some(bytes)
    {
        return Err(UNKNOWN);
    }
    let file = File::from(backing.try_clone_to_owned().map_err(|_| UNKNOWN)?);
    let mut superblock = [0; 0x78];
    file.read_exact_at(&mut superblock, 1024)
        .map_err(|_| UNKNOWN)?;
    Ok(VerifiedLoop {
        bytes,
        pin: super::super::effects::file_identity(backing, outer_mount)?.0,
        uuid: ext4_uuid(&superblock)?,
        mapping: Mapping {
            number: device.1,
            backing: key,
        },
    })
}

fn checked_backing<'fd>(
    outer: BorrowedFd<'_>,
    image: &BackingImage<'fd>,
    immutable: bool,
) -> Result<(BorrowedFd<'fd>, FileKey, u64), NativeRefusal> {
    let name = image.leaf.to_bytes();
    if name.is_empty() || name.contains(&b'/') || matches!(name, b"." | b"..") {
        return Err(UNKNOWN);
    }
    let named = unix_ffi::openat(
        outer,
        image.leaf,
        libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
    )
    .map_err(|_| UNKNOWN)?;
    let from_name = unix_ffi::fstat(named.as_fd()).map_err(|_| UNKNOWN)?;
    let stat = unix_ffi::fstat(image.file).map_err(|_| UNKNOWN)?;
    let outer_stat = unix_ffi::fstat(outer).map_err(|_| UNKNOWN)?;
    let bytes = u64::try_from(stat.st_size).map_err(|_| UNKNOWN)?;
    let flags = unix_ffi::status_flags(image.file).map_err(|_| UNKNOWN)?;
    if flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
        || stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || (from_name.st_dev, from_name.st_ino) != (stat.st_dev, stat.st_ino)
        || stat.st_mode & 0o022 != 0
        || (immutable && stat.st_mode & 0o222 != 0)
        || stat.st_uid != 0
        || stat.st_dev != outer_stat.st_dev
        || stat.st_nlink != 1
        || stat.st_ino != image.inode
        || storage::inode_generation(image.file).map_err(|_| UNKNOWN)? != image.generation
        || bytes == 0
        || !bytes.is_multiple_of(512)
    {
        return Err(UNKNOWN);
    }
    if !immutable
        && (!storage::is_nocow(image.file).map_err(|_| UNKNOWN)?
            || !storage::fully_allocated(image.file, bytes).map_err(|_| UNKNOWN)?)
    {
        return Err(UNKNOWN);
    }
    Ok((image.file, (stat.st_dev, stat.st_ino), bytes))
}

fn matches_backing(
    kernel: &storage::LoopBacking,
    key: FileKey,
    bytes: u64,
    immutable: bool,
) -> bool {
    (kernel.device, kernel.inode) == key
        && kernel.offset == 0
        && bytes > 0
        && kernel.size_limit == bytes
        && kernel.read_only == immutable
        && kernel.unencrypted
}

fn ext4_uuid(superblock: &[u8; 0x78]) -> Result<Id, NativeRefusal> {
    let uuid = Id::try_from(&superblock[0x68..0x78]).map_err(|_| UNKNOWN)?;
    if superblock[0x38..0x3a] != [0x53, 0xef] || uuid == [0; 16] {
        return Err(UNKNOWN);
    }
    Ok(uuid)
}

fn loop_node(number: u32) -> Result<File, NativeRefusal> {
    let node = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/dev/loop{number}"))
        .map_err(|_| UNKNOWN)?;
    let stat = unix_ffi::fstat(node.as_fd()).map_err(|_| UNKNOWN)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFBLK
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
        || stat.st_rdev != libc::makedev(7, number)
    {
        return Err(UNKNOWN);
    }
    Ok(node)
}

pub(super) fn verify_single_mappings(
    work: &VerifiedLoop,
    golden: &VerifiedLoop,
) -> Result<(), NativeRefusal> {
    let sys = File::open("/sys/block").map_err(|_| UNKNOWN)?;
    if storage::filesystem_type(sys.as_fd()).map_err(|_| UNKNOWN)? != libc::SYSFS_MAGIC {
        return Err(UNKNOWN);
    }
    let entries =
        std::fs::read_dir(format!("/proc/self/fd/{}", sys.as_raw_fd())).map_err(|_| UNKNOWN)?;
    let mut found = Vec::new();
    for (position, entry) in entries.enumerate() {
        if position >= 4096 {
            return Err(UNKNOWN);
        }
        let name = entry.map_err(|_| UNKNOWN)?.file_name();
        let Some(number) = name
            .to_str()
            .and_then(|name| name.strip_prefix("loop"))
            .and_then(|suffix| suffix.parse::<u32>().ok())
        else {
            continue;
        };
        // Use only the existence and type of this kernel attribute to detect
        // active mappings. The pathname contents are never used for attribution.
        match File::open(format!("/sys/block/loop{number}/loop/backing_file")) {
            Ok(file)
                if storage::filesystem_type(file.as_fd()).map_err(|_| UNKNOWN)?
                    == libc::SYSFS_MAGIC => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Ok(_) | Err(_) => return Err(UNKNOWN),
        }
        let node = loop_node(number)?;
        let info = storage::loop_backing(node.as_fd()).map_err(|_| UNKNOWN)?;
        found.push(Mapping {
            number,
            backing: (info.device, info.inode),
        });
    }
    if !unique_mappings([work.mapping, golden.mapping], &found) {
        return Err(UNKNOWN);
    }
    Ok(())
}

fn unique_mappings(expected: [Mapping; 2], observed: &[Mapping]) -> bool {
    expected[0].backing != expected[1].backing
        && expected[0].number != expected[1].number
        && expected.iter().all(|wanted| {
            let mut matching = observed
                .iter()
                .filter(|seen| seen.backing == wanted.backing);
            matching.next() == Some(wanted) && matching.next().is_none()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_ext4_uuid_and_refuses_an_unlimited_loop() {
        let mut superblock = [0; 0x78];
        assert!(ext4_uuid(&superblock).is_err());
        superblock[0x38..0x3a].copy_from_slice(&[0x53, 0xef]);
        assert!(ext4_uuid(&superblock).is_err());
        superblock[0x68..0x78].copy_from_slice(&[42; 16]);
        assert_eq!(ext4_uuid(&superblock), Ok([42; 16]));

        let mut map = storage::LoopBacking {
            device: 3,
            inode: 4,
            offset: 0,
            size_limit: 0,
            read_only: false,
            unencrypted: true,
        };
        assert!(!matches_backing(&map, (3, 4), 4096, false));
        map.size_limit = 4096;
        assert!(matches_backing(&map, (3, 4), 4096, false));
        assert!(!matches_backing(&map, (3, 4), 4096, true));
    }

    #[test]
    fn detects_extra_mappings_of_either_inode_and_wrong_device_association() {
        let work = Mapping {
            number: 4,
            backing: (10, 20),
        };
        let golden = Mapping {
            number: 6,
            backing: (10, 21),
        };
        let expected = [work, golden];
        assert!(unique_mappings(expected, &[work, golden]));
        for original in expected {
            let alias = Mapping {
                number: 8,
                ..original
            };
            assert!(!unique_mappings(expected, &[work, golden, alias]));
        }
        let other = Mapping {
            number: 4,
            backing: (11, 20),
        };
        assert!(!unique_mappings(expected, &[other, golden]));
        assert!(!unique_mappings(expected, &[work]));
    }
}
