//! Fixed Linux x86-64 queries and publication for TEST storage.

use super::status;
use rustix::fs::{self, AtFlags, StatVfs, Statx, StatxFlags};
use std::{
    ffi::CStr,
    io,
    os::fd::{AsRawFd, BorrowedFd},
};

pub(crate) fn statx(fd: BorrowedFd<'_>, mask: u32) -> io::Result<Statx> {
    fs::statx(
        fd,
        c"",
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::from_bits_retain(mask),
    )
    .map_err(Into::into)
}

pub(crate) fn statvfs(fd: BorrowedFd<'_>) -> io::Result<StatVfs> {
    fs::fstatvfs(fd).map_err(Into::into)
}

pub(crate) fn filesystem_type(fd: BorrowedFd<'_>) -> io::Result<libc::c_long> {
    let magic = fs::fstatfs(fd)?.f_type;
    Ok(i64::from_ne_bytes(magic.to_ne_bytes()))
}

#[cfg(feature = "full")]
#[path = "unix_ffi_storage/sysfs.rs"]
mod sysfs;
#[cfg(all(test, feature = "full"))]
pub(crate) use sysfs::confined_open;
#[cfg(feature = "full")]
pub(crate) use sysfs::{sysfs_attribute, sysfs_directory, sysfs_root};

#[cfg(feature = "full")]
#[path = "unix_ffi_storage/walk.rs"]
mod walk;
#[cfg(feature = "full")]
pub(crate) use walk::{open_child_same_mount, open_no_symlinks};

#[cfg(feature = "full")]
pub(crate) fn btrfs_exclusive_operation(fsid: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    sysfs_attribute::<64>(fsid, c"exclusive_operation")
}

pub(crate) fn link_proc_descriptor(
    proc_fds: BorrowedFd<'_>,
    source: &CStr,
    parent: BorrowedFd<'_>,
    leaf: &CStr,
) -> io::Result<()> {
    fs::linkat(proc_fds, source, parent, leaf, AtFlags::SYMLINK_FOLLOW).map_err(Into::into)
}

// linux/fsverity.h: no salt, signature, pointers or reserved bits.
#[repr(C)]
struct VerityEnable {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    remaining: [u64; 14],
}
const _: () = assert!(size_of::<VerityEnable>() == 128);

pub(crate) fn enable_seed_verity(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut arg = VerityEnable {
        version: 1,
        hash_algorithm: 1,
        block_size: 4096,
        salt_size: 0,
        remaining: [0; 14],
    };
    ioctl(fd, Query::EnableVerity(&mut arg))
}

enum Query<'a> {
    EnableVerity(&'a mut VerityEnable),
    Loop(&'a mut LoopStatus),
    Extents(&'a mut Fiemap),
    Generation(&'a mut libc::c_long),
    FileFlags(&'a mut libc::c_long),
    BtrfsSpace(&'a mut BtrfsSpaceArgs),
    BtrfsFs(&'a mut BtrfsFsInfo),
    BtrfsSubvolume(&'a mut BtrfsSubvolumeInfo),
}

fn request(bits: u32) -> libc::Ioctl {
    // Linux GNU widens requests. Linux musl takes a signed int with the
    // same 32-bit UAPI bit pattern, even when the direction sets bit 31.
    #[cfg(target_env = "gnu")]
    {
        libc::Ioctl::from(bits)
    }
    #[cfg(target_env = "musl")]
    {
        bits.cast_signed()
    }
}

fn ioctl(fd: BorrowedFd<'_>, query: Query<'_>) -> io::Result<()> {
    let (request, out) = match query {
        Query::Loop(out) => (
            request(0x4C05),
            std::ptr::from_mut(out).cast::<libc::c_void>(),
        ),
        Query::EnableVerity(arg) => (
            libc::_IOW::<VerityEnable>(b'f' as u32, 133),
            std::ptr::from_mut(arg).cast(),
        ),
        Query::Extents(out) => (request(0xC020_660B), std::ptr::from_mut(out).cast()),
        Query::Generation(out) => (libc::FS_IOC_GETVERSION, std::ptr::from_mut(out).cast()),
        Query::FileFlags(out) => (libc::FS_IOC_GETFLAGS, std::ptr::from_mut(out).cast()),
        Query::BtrfsFs(out) => (request(BTRFS_FS_INFO), std::ptr::from_mut(out).cast()),
        Query::BtrfsSubvolume(out) => (request(BTRFS_SUBVOL_INFO), std::ptr::from_mut(out).cast()),
        Query::BtrfsSpace(out) => (request(0xC010_9414), std::ptr::from_mut(out).cast()),
    };
    // SAFETY: each closed request is paired with its writable ABI type.
    // The FIEMAP and Btrfs buffers supply the full advertised array capacity.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), request, out) };
    ioctl_status(request, rc)
}

fn ioctl_status(command: libc::Ioctl, rc: libc::c_int) -> io::Result<()> {
    if rc <= 0 || command != request(BTRFS_SUBVOL_INFO) {
        return status(rc);
    }
    // Linux 6.18.57 can return the root backref search's +1 after copying
    // the complete info for a non-top-level subvolume.
    if rc == 1 {
        Ok(())
    } else {
        Err(io::Error::other(
            "unexpected BTRFS_IOC_GET_SUBVOL_INFO result",
        ))
    }
}

#[repr(C)]
struct LoopStatus {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encryption: u32,
    key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    key: [u8; 32],
    init: [u64; 2],
}

pub(crate) struct LoopBacking {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) offset: u64,
    pub(crate) size_limit: u64,
    pub(crate) read_only: bool,
    pub(crate) unencrypted: bool,
}

pub(crate) fn loop_backing(fd: BorrowedFd<'_>) -> io::Result<LoopBacking> {
    let mut status = LoopStatus {
        device: 0,
        inode: 0,
        rdevice: 0,
        offset: 0,
        size_limit: 0,
        number: 0,
        encryption: 0,
        key_size: 0,
        flags: 0,
        file_name: [0; 64],
        crypt_name: [0; 64],
        key: [0; 32],
        init: [0; 2],
    };
    ioctl(fd, Query::Loop(&mut status))?;
    Ok(LoopBacking {
        device: status.device,
        inode: status.inode,
        offset: status.offset,
        size_limit: status.size_limit,
        read_only: status.flags & 1 != 0,
        unencrypted: status.encryption == 0 && status.key_size == 0,
    })
}

const EXTENTS: usize = 64;

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Extent {
    logical: u64,
    physical: u64,
    length: u64,
    reserved64: [u64; 2],
    flags: u32,
    reserved: [u32; 3],
}

#[repr(C)]
struct Fiemap {
    start: u64,
    length: u64,
    flags: u32,
    mapped: u32,
    extent_count: u32,
    reserved: u32,
    extents: [Extent; EXTENTS],
}

pub(crate) fn fully_allocated(fd: BorrowedFd<'_>, bytes: u64) -> io::Result<bool> {
    const LAST_OR_UNWRITTEN: u32 = 0x0001 | 0x0800;
    let mut offset = 0_u64;
    for _ in 0..64 {
        let mut map = Fiemap {
            start: offset,
            length: bytes - offset,
            flags: 1,
            mapped: 0,
            extent_count: u32::try_from(EXTENTS).expect("fixed extent count"),
            reserved: 0,
            extents: [Extent::default(); EXTENTS],
        };
        ioctl(fd, Query::Extents(&mut map))?;
        let Some(extents) = map.extents.get(..map.mapped as usize) else {
            return Ok(false);
        };
        if extents.is_empty() {
            return Ok(false);
        }
        for extent in extents {
            if extent.logical != offset
                || extent.physical == 0
                || extent.length == 0
                || extent.flags & !LAST_OR_UNWRITTEN != 0
            {
                return Ok(false);
            }
            let Some(end) = offset.checked_add(extent.length) else {
                return Ok(false);
            };
            if end >= bytes {
                return Ok(true);
            }
            offset = end;
        }
    }
    Ok(false)
}

pub(crate) fn inode_generation(fd: BorrowedFd<'_>) -> io::Result<[u8; 4]> {
    let mut generation = 0;
    ioctl(fd, Query::Generation(&mut generation))?;
    let [a, b, c, d, ..] = generation.to_le_bytes();
    Ok([a, b, c, d])
}

pub(crate) fn is_nocow(fd: BorrowedFd<'_>) -> io::Result<bool> {
    const FS_NOCOW_FL: libc::c_long = 0x0080_0000;
    let mut flags = 0;
    ioctl(fd, Query::FileFlags(&mut flags))?;
    Ok(flags & FS_NOCOW_FL != 0)
}

// Linux UAPI, include/uapi/linux/btrfs.h, x86-64.
const BTRFS_FS_INFO: u32 = 0x8400_941F;
const BTRFS_SUBVOL_INFO: u32 = 0x81F8_943C;

#[repr(C)]
struct BtrfsFsInfo {
    max_id: u64,
    num_devices: u64,
    fsid: [u8; 16],
    nodesize: u32,
    sectorsize: u32,
    clone_alignment: u32,
    csum_type: u16,
    csum_size: u16,
    flags: u64,
    generation: u64,
    metadata_uuid: [u8; 16],
    reserved: [u8; 944],
}

#[derive(Default)]
#[repr(C)]
struct BtrfsTimespec {
    sec: u64,
    nsec: u32,
    padding: u32,
}

#[repr(C)]
struct BtrfsSubvolumeInfo {
    treeid: u64,
    name: [u8; 256],
    parent_id: u64,
    dirid: u64,
    generation: u64,
    flags: u64,
    uuid: [u8; 16],
    parent_uuid: [u8; 16],
    received_uuid: [u8; 16],
    ctransid: u64,
    otransid: u64,
    stransid: u64,
    rtransid: u64,
    ctime: BtrfsTimespec,
    otime: BtrfsTimespec,
    stime: BtrfsTimespec,
    rtime: BtrfsTimespec,
    reserved: [u64; 8],
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<BtrfsFsInfo>() == 1024 && align_of::<BtrfsFsInfo>() == 8);
    assert!(offset_of!(BtrfsFsInfo, fsid) == 16 && offset_of!(BtrfsFsInfo, flags) == 48);
    assert!(size_of::<BtrfsSubvolumeInfo>() == 504 && align_of::<BtrfsSubvolumeInfo>() == 8);
    assert!(offset_of!(BtrfsSubvolumeInfo, treeid) == 0);
    assert!(offset_of!(BtrfsSubvolumeInfo, uuid) == 296);
    assert!(offset_of!(BtrfsSubvolumeInfo, ctime) == 376);
    assert!(BTRFS_FS_INFO == (2 << 30) | (1024 << 16) | (0x94 << 8) | 31);
    assert!(BTRFS_SUBVOL_INFO == (2 << 30) | (504 << 16) | (0x94 << 8) | 60);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BtrfsIdentity {
    pub(crate) fsid: [u8; 16],
    pub(crate) tree: u64,
    pub(crate) uuid: [u8; 16],
}

pub(crate) fn btrfs_identity(fd: BorrowedFd<'_>) -> io::Result<BtrfsIdentity> {
    let mut fs = BtrfsFsInfo {
        max_id: 0,
        num_devices: 0,
        fsid: [0; 16],
        nodesize: 0,
        sectorsize: 0,
        clone_alignment: 0,
        csum_type: 0,
        csum_size: 0,
        flags: 0,
        generation: 0,
        metadata_uuid: [0; 16],
        reserved: [0; 944],
    };
    let mut subvolume = BtrfsSubvolumeInfo {
        treeid: 0,
        name: [0; 256],
        parent_id: 0,
        dirid: 0,
        generation: 0,
        flags: 0,
        uuid: [0; 16],
        parent_uuid: [0; 16],
        received_uuid: [0; 16],
        ctransid: 0,
        otransid: 0,
        stransid: 0,
        rtransid: 0,
        ctime: BtrfsTimespec::default(),
        otime: BtrfsTimespec::default(),
        stime: BtrfsTimespec::default(),
        rtime: BtrfsTimespec::default(),
        reserved: [0; 8],
    };
    ioctl(fd, Query::BtrfsFs(&mut fs))?;
    ioctl(fd, Query::BtrfsSubvolume(&mut subvolume))?;
    Ok(BtrfsIdentity {
        fsid: fs.fsid,
        tree: checked_tree_id(subvolume.treeid)?,
        uuid: subvolume.uuid,
    })
}

fn checked_tree_id(tree: u64) -> io::Result<u64> {
    if tree == 0 {
        return Err(io::Error::other("missing Btrfs subvolume tree ID"));
    }
    Ok(tree)
}

const SPACE_SLOTS: usize = 16;

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub(crate) struct BtrfsSpaceInfo {
    pub(crate) flags: u64,
    pub(crate) total_bytes: u64,
    pub(crate) used_bytes: u64,
}

#[repr(C)]
struct BtrfsSpaceArgs {
    space_slots: u64,
    total_spaces: u64,
    spaces: [BtrfsSpaceInfo; SPACE_SLOTS],
}

// Linux reports at most the caller's capacity, so a full buffer may be truncated.
pub(crate) fn btrfs_spaces(fd: BorrowedFd<'_>) -> io::Result<Option<Vec<BtrfsSpaceInfo>>> {
    let mut args = BtrfsSpaceArgs {
        space_slots: SPACE_SLOTS as u64,
        total_spaces: 0,
        spaces: [BtrfsSpaceInfo::default(); SPACE_SLOTS],
    };
    ioctl(fd, Query::BtrfsSpace(&mut args))?;
    let Ok(count) = usize::try_from(args.total_spaces) else {
        return Ok(None);
    };
    Ok((count < SPACE_SLOTS).then(|| args.spaces[..count].to_vec()))
}

#[cfg(feature = "full")]
pub(crate) use quota::{GroupQuotaLimits, quota_state, read_group_quota, read_group_quota_limits};

#[cfg(feature = "full")]
mod quota {
    use std::{
        io,
        os::fd::{AsRawFd, BorrowedFd},
    };

    const BASIC_BLOCK: u64 = 512;

    /// Linux x86-64 `struct fs_disk_quota` (`<linux/dqblk_xfs.h>`). Space limits and usage
    /// are 512-byte basic blocks (BBs).
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    struct XfsDiskQuota {
        version: i8,
        flags: u8,
        fieldmask: u16,
        id: u32,
        blk_hardlimit: u64,
        blk_softlimit: u64,
        ino_hardlimit: u64,
        ino_softlimit: u64,
        bcount: u64,
        icount: u64,
        itimer: i32,
        btimer: i32,
        iwarns: u16,
        bwarns: u16,
        pad2: i32,
        rtb_hardlimit: u64,
        rtb_softlimit: u64,
        rtbcount: u64,
        rtbtimer: i32,
        rtbwarns: u16,
        pad3: i16,
        pad4: [u8; 8],
    }

    const _: () = {
        use std::mem::{align_of, offset_of, size_of};
        assert!(size_of::<XfsDiskQuota>() == 112 && align_of::<XfsDiskQuota>() == 8);
        assert!(offset_of!(XfsDiskQuota, id) == 4);
        assert!(offset_of!(XfsDiskQuota, blk_hardlimit) == 8);
        assert!(offset_of!(XfsDiskQuota, blk_softlimit) == 16);
        assert!(offset_of!(XfsDiskQuota, ino_hardlimit) == 24);
        assert!(offset_of!(XfsDiskQuota, ino_softlimit) == 32);
        assert!(offset_of!(XfsDiskQuota, bcount) == 40);
        assert!(offset_of!(XfsDiskQuota, icount) == 48);
        assert!(offset_of!(XfsDiskQuota, rtb_hardlimit) == 72);
        assert!(offset_of!(XfsDiskQuota, pad4) == 104);
    };

    /// The confined observer uses its held filesystem descriptor and enrolled GID.
    pub(crate) fn read_group_quota(fd: BorrowedFd<'_>, gid: u32) -> io::Result<(u64, u64)> {
        usage_from_quota(group_quota(fd, gid)?, gid)
    }

    /// Checked `(inodes, bytes)` usage of the expected group.
    fn usage_from_quota(quota: XfsDiskQuota, gid: u32) -> io::Result<(u64, u64)> {
        let quota = validate_group_quota(quota, gid)?;
        let bytes = quota
            .bcount
            .checked_mul(BASIC_BLOCK)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok((quota.icount, bytes))
    }

    #[derive(Default)]
    #[repr(C)]
    struct QuotaInfo {
        block_grace: u64,
        inode_grace: u64,
        flags: u32,
        valid: u32,
    }

    /// Linux x86-64 `fs_quota_statv` ABI v1. The payload after the flags is
    /// opaque here. Reserve the whole writable buffer at its ABI alignment.
    #[derive(Default)]
    #[repr(C)]
    struct QuotaStatV {
        version: u8,
        padding: u8,
        flags: u16,
        incore: u32,
        payload: [u64; 19],
    }

    const _: () = {
        use std::mem::{offset_of, size_of};
        assert!(size_of::<QuotaInfo>() == 24);
        assert!(size_of::<QuotaStatV>() == 160);
        assert!(offset_of!(QuotaStatV, flags) == 2);
        assert!(offset_of!(QuotaStatV, payload) == 8);
    };

    enum QuotaQuery<'a> {
        Format(&'a mut u32),
        Info(&'a mut QuotaInfo),
        Stat(&'a mut QuotaStatV),
        Group(u32, &'a mut XfsDiskQuota),
    }

    fn quota_query(fd: BorrowedFd<'_>, query: QuotaQuery<'_>) -> io::Result<()> {
        const GRPQUOTA: u32 = 1;
        let (command, id, output) = match query {
            QuotaQuery::Format(out) => {
                (0x80_0004, 0, std::ptr::from_mut(out).cast::<libc::c_void>())
            }
            QuotaQuery::Info(out) => (0x80_0005, 0, std::ptr::from_mut(out).cast()),
            // `Q_XGETQUOTA`, not `Q_GETQUOTA`: `quotactl_fd` counts the latter as a write
            // and answers `EROFS` through the observer's read-only quota view.
            QuotaQuery::Group(id, out) => (0x5803, id, std::ptr::from_mut(out).cast()),
            QuotaQuery::Stat(out) => (0x5808, 0, std::ptr::from_mut(out).cast()),
        };
        // SAFETY: each read-only command is paired with its full writable Linux
        // x86-64 UAPI buffer. The descriptor and output outlive the syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_quotactl_fd,
                fd.as_raw_fd(),
                (command << 8) | GRPQUOTA,
                id,
                output,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(crate) fn quota_state(fd: BorrowedFd<'_>) -> io::Result<bool> {
        let mut info = QuotaInfo::default();
        let mut format = 0;
        let mut stat = QuotaStatV {
            version: 1,
            ..QuotaStatV::default()
        };
        quota_query(fd, QuotaQuery::Info(&mut info))?;
        quota_query(fd, QuotaQuery::Format(&mut format))?;
        quota_query(fd, QuotaQuery::Stat(&mut stat))?;
        Ok(group_quota_enforced(&info, format, &stat))
    }

    fn group_quota_enforced(info: &QuotaInfo, format: u32, stat: &QuotaStatV) -> bool {
        const IIF_ALL: u32 = 7;
        const GROUP_ACCOUNTING_AND_ENFORCEMENT: u16 = (1 << 2) | (1 << 3);
        info.valid == IIF_ALL
            && matches!(format, 1 | 2 | 4)
            && stat.version == 1
            && stat.flags & GROUP_ACCOUNTING_AND_ENFORCEMENT == GROUP_ACCOUNTING_AND_ENFORCEMENT
    }

    fn group_quota(fd: BorrowedFd<'_>, gid: u32) -> io::Result<XfsDiskQuota> {
        let mut quota = XfsDiskQuota::default();
        quota_query(fd, QuotaQuery::Group(gid, &mut quota))?;
        Ok(quota)
    }

    /// Accepts only a version 1 group record of `expected_gid`.
    fn validate_group_quota(quota: XfsDiskQuota, expected_gid: u32) -> io::Result<XfsDiskQuota> {
        const FS_DQUOT_VERSION: i8 = 1;
        const FS_GROUP_QUOTA: u8 = 1 << 2;
        (quota.version == FS_DQUOT_VERSION
            && quota.flags == FS_GROUP_QUOTA
            && quota.id == expected_gid)
            .then_some(quota)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    /// Block limits are in 1 KiB units.
    pub(crate) struct GroupQuotaLimits {
        pub(crate) block_hard: u64,
        pub(crate) block_soft: u64,
        pub(crate) inode_hard: u64,
        pub(crate) inode_soft: u64,
    }

    pub(crate) fn read_group_quota_limits(
        fd: BorrowedFd<'_>,
        gid: u32,
    ) -> io::Result<GroupQuotaLimits> {
        limits_from_quota(group_quota(fd, gid)?, gid)
    }

    fn limits_from_quota(quota: XfsDiskQuota, gid: u32) -> io::Result<GroupQuotaLimits> {
        let quota = validate_group_quota(quota, gid)?;
        // Ext4 keeps limits in 1 KiB units, so an odd BB count is corrupt.
        let kib = |blocks: u64| {
            (blocks.checked_mul(BASIC_BLOCK).is_some() && blocks.is_multiple_of(2))
                .then_some(blocks / 2)
                .ok_or(io::ErrorKind::InvalidData)
        };
        Ok(GroupQuotaLimits {
            block_hard: kib(quota.blk_hardlimit)?,
            block_soft: kib(quota.blk_softlimit)?,
            inode_hard: quota.ino_hardlimit,
            inode_soft: quota.ino_softlimit,
        })
    }

    #[cfg(test)]
    mod tests {
        #![forbid(unsafe_code)]
        use super::*;
        #[test]
        fn group_quota_needs_both_accounting_and_enforcement_for_a_known_format() {
            const GROUP_FLAGS: u16 = 0b1100;
            let info = QuotaInfo {
                valid: 7,
                ..QuotaInfo::default()
            };
            let stat = |version, flags| QuotaStatV {
                version,
                flags,
                ..QuotaStatV::default()
            };
            assert!(group_quota_enforced(&info, 4, &stat(1, GROUP_FLAGS)));
            for flags in [0, 0b0100, 0b1000, 0b0011, 0b0011_0000] {
                assert!(!group_quota_enforced(&info, 4, &stat(1, flags)));
            }
            assert!(!group_quota_enforced(&info, 0, &stat(1, GROUP_FLAGS)));
            assert!(!group_quota_enforced(&info, 4, &stat(0, GROUP_FLAGS)));
            assert!(!group_quota_enforced(
                &QuotaInfo::default(),
                4,
                &stat(1, GROUP_FLAGS)
            ));
        }

        const GID: u32 = 2101;

        /// Distinct nonzero limits and usage of one valid group record.
        fn record() -> XfsDiskQuota {
            XfsDiskQuota {
                version: 1,
                flags: 4,
                id: GID,
                blk_hardlimit: 4096,
                blk_softlimit: 2048,
                ino_hardlimit: 100,
                ino_softlimit: 90,
                bcount: 25,
                icount: 7,
                ..XfsDiskQuota::default()
            }
        }

        fn limits(quota: XfsDiskQuota) -> io::Result<[u64; 4]> {
            limits_from_quota(quota, GID)
                .map(|l| [l.block_hard, l.block_soft, l.inode_hard, l.inode_soft])
        }

        fn invalid<T: std::fmt::Debug>(result: io::Result<T>) {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }

        #[test]
        fn a_group_record_converts_exactly_from_basic_blocks() {
            assert_eq!(usage_from_quota(record(), GID).unwrap(), (7, 25 * 512));
            assert_eq!(limits(record()).unwrap(), [2048, 1024, 100, 90]);
            // The largest representable values, and an unlimited empty group.
            let most = u64::MAX / 512;
            let quota = XfsDiskQuota {
                blk_hardlimit: most - 1,
                bcount: most,
                ..record()
            };
            assert_eq!(usage_from_quota(quota, GID).unwrap(), (7, most * 512));
            assert_eq!(limits(quota).unwrap(), [(most - 1) / 2, 1024, 100, 90]);
            let empty = XfsDiskQuota {
                version: 1,
                flags: 4,
                id: GID,
                ..XfsDiskQuota::default()
            };
            assert_eq!(usage_from_quota(empty, GID).unwrap(), (0, 0));
            assert_eq!(limits(empty).unwrap(), [0; 4]);
        }

        #[test]
        fn a_foreign_version_type_or_group_refuses_usage_and_limits() {
            let mut wrong = vec![XfsDiskQuota::default()];
            wrong.extend([0, 2, -1].map(|version| XfsDiskQuota {
                version,
                ..record()
            }));
            wrong.extend([0, 1, 2, 5].map(|flags| XfsDiskQuota { flags, ..record() }));
            wrong.extend([0, GID + 1].map(|id| XfsDiskQuota { id, ..record() }));
            for quota in wrong {
                invalid(usage_from_quota(quota, GID));
                invalid(limits(quota));
            }
        }

        #[test]
        fn overflowing_blocks_and_odd_limits_refuse() {
            let over = u64::MAX / 512 + 1;
            assert_eq!(over % 2, 0, "refused for its overflow alone");
            invalid(usage_from_quota(
                XfsDiskQuota {
                    bcount: over,
                    ..record()
                },
                GID,
            ));
            for blocks in [over, u64::MAX, 1, 4095] {
                invalid(limits(XfsDiskQuota {
                    blk_hardlimit: blocks,
                    ..record()
                }));
                invalid(limits(XfsDiskQuota {
                    blk_softlimit: blocks,
                    ..record()
                }));
            }
        }
    }
}

#[cfg(test)]
mod ioctl_tests {
    #![forbid(unsafe_code)]
    use super::*;

    #[test]
    fn subvolume_info_accepts_zero_and_one_only() {
        let command = request(BTRFS_SUBVOL_INFO);
        assert!(ioctl_status(command, 0).is_ok());
        assert!(ioctl_status(command, 1).is_ok());
        assert!(
            ioctl_status(command, -1)
                .unwrap_err()
                .raw_os_error()
                .is_some()
        );
        let unexpected = ioctl_status(command, 2).unwrap_err();
        assert_eq!(unexpected.kind(), io::ErrorKind::Other);
        assert_eq!(unexpected.raw_os_error(), None);
    }

    #[test]
    fn other_storage_queries_require_zero() {
        for command in [
            libc::_IOW::<VerityEnable>(u32::from(b'f'), 133),
            request(0x4C05),
            request(0xC020_660B),
            libc::FS_IOC_GETVERSION,
            libc::FS_IOC_GETFLAGS,
            request(BTRFS_FS_INFO),
            request(0xC010_9414),
        ] {
            assert!(ioctl_status(command, 0).is_ok());
            for rc in [-1, 1, 2] {
                assert!(
                    ioctl_status(command, rc).is_err(),
                    "{command:#x} returned {rc}"
                );
            }
        }
    }

    #[test]
    fn subvolume_identity_requires_a_populated_tree_id() {
        assert_eq!(checked_tree_id(0).unwrap_err().kind(), io::ErrorKind::Other);
        for tree in [5, 256] {
            assert_eq!(checked_tree_id(tree).unwrap(), tree);
        }
    }
}

#[cfg(test)]
#[path = "unix_ffi_storage/tests.rs"]
mod tests;
