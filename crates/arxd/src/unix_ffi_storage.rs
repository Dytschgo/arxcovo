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

pub(crate) fn link_proc_descriptor(
    proc_fds: BorrowedFd<'_>,
    source: &CStr,
    parent: BorrowedFd<'_>,
    leaf: &CStr,
) -> io::Result<()> {
    fs::linkat(proc_fds, source, parent, leaf, AtFlags::SYMLINK_FOLLOW).map_err(Into::into)
}

enum Query<'a> {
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
        Query::Extents(out) => (request(0xC020_660B), std::ptr::from_mut(out).cast()),
        Query::Generation(out) => (libc::FS_IOC_GETVERSION, std::ptr::from_mut(out).cast()),
        Query::FileFlags(out) => (libc::FS_IOC_GETFLAGS, std::ptr::from_mut(out).cast()),
        Query::BtrfsFs(out) => (request(BTRFS_FS_INFO), std::ptr::from_mut(out).cast()),
        Query::BtrfsSubvolume(out) => (request(BTRFS_SUBVOL_INFO), std::ptr::from_mut(out).cast()),
        Query::BtrfsSpace(out) => (request(0xC010_9414), std::ptr::from_mut(out).cast()),
    };
    // SAFETY: each closed request is paired with its writable ABI type.
    // The FIEMAP and Btrfs buffers supply the full advertised array capacity.
    status(unsafe { libc::ioctl(fd.as_raw_fd(), request, out) })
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
        tree: subvolume.treeid,
        uuid: subvolume.uuid,
    })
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

/// Linux x86-64 struct `if_dqblk`. Values are bytes and inode counts.
#[derive(Default)]
#[repr(C)]
struct DiskQuota {
    block_hard_limit: u64,
    block_soft_limit: u64,
    current_space: u64,
    inode_hard_limit: u64,
    inode_soft_limit: u64,
    current_inodes: u64,
    block_time: u64,
    inode_time: u64,
    valid: u32,
    padding: u32,
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<DiskQuota>() == 72 && align_of::<DiskQuota>() == 8);
    assert!(offset_of!(DiskQuota, current_space) == 16);
    assert!(offset_of!(DiskQuota, current_inodes) == 40);
    assert!(offset_of!(DiskQuota, valid) == 64);
};

/// The confined observer uses its held filesystem descriptor and enrolled GID.
#[allow(
    dead_code,
    reason = "the confined installed quota observer is pending qualification"
)]
pub(crate) fn read_group_quota(fd: BorrowedFd<'_>, gid: u32) -> io::Result<(u64, u64)> {
    const GET_GROUP_QUOTA: u32 = (0x80_0007 << 8) | 1;
    const SPACE_AND_INODES: u32 = (1 << 1) | (1 << 3);
    let mut quota = DiskQuota::default();
    // SAFETY: the syscall borrows fd and writes the fixed if_dqblk buffer.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            fd.as_raw_fd(),
            GET_GROUP_QUOTA,
            gid,
            &raw mut quota,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if quota.valid & SPACE_AND_INODES != SPACE_AND_INODES {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok((quota.current_inodes, quota.current_space))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_requests_keep_the_linux_direction_bits() {
        let bytes = request(0xC020_660B).to_le_bytes();
        assert_eq!(&bytes[..4], &0xC020_660B_u32.to_le_bytes());
        assert_eq!(std::mem::size_of::<Fiemap>(), 32 + 56 * EXTENTS);
        assert_eq!(std::mem::size_of::<BtrfsSpaceArgs>(), 16 + 24 * SPACE_SLOTS);
        assert_eq!(std::mem::size_of::<LoopStatus>(), 232);
    }
}
