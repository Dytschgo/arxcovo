//! Linux x86-64 GNU/musl only. Descriptor queries for the proof 2 file pins.
#![forbid(unsafe_code)]
use super::Stamp;
use crate::service::layout::Error;
use std::{
    fs::File,
    os::{fd::AsFd, unix::fs::FileExt},
};

pub(super) fn read_at(file: &File, buf: &mut [u8], offset: u64) -> Result<usize, Error> {
    file.read_at(buf, offset).map_err(|_| Error::Identity)
}

pub(super) fn stamp(file: &File) -> Result<Stamp, Error> {
    const MASK: u32 = libc::STATX_MNT_ID_UNIQUE
        | libc::STATX_INO
        | libc::STATX_TYPE
        | libc::STATX_MODE
        | libc::STATX_UID
        | libc::STATX_GID
        | libc::STATX_NLINK
        | libc::STATX_SIZE
        | libc::STATX_CTIME
        | libc::STATX_MTIME;
    let s = crate::unix_ffi::storage::statx(file.as_fd(), MASK).map_err(|_| Error::Identity)?;
    if s.stx_mask & MASK != MASK {
        return Err(Error::Identity);
    }
    let mode = u32::from(s.stx_mode);
    Ok(Stamp {
        device: (s.stx_dev_major, s.stx_dev_minor),
        inode: s.stx_ino,
        mount: s.stx_mnt_id,
        directory: match mode & libc::S_IFMT {
            libc::S_IFDIR => true,
            libc::S_IFREG => false,
            _ => return Err(Error::Identity),
        },
        uid: s.stx_uid,
        gid: s.stx_gid,
        mode: mode & 0o7777,
        links: s.stx_nlink,
        size: s.stx_size,
        changed: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
        modified: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
    })
}

pub(super) fn device((major, minor): (u32, u32)) -> u64 {
    rustix::fs::makedev(major, minor)
}
