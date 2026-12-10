//! Verify the held scope anchor selected by the manager.
#![forbid(unsafe_code)]

use crate::vm::linux_storage::{
    clone::writer::{ClaimScope, Denied},
    native::{effects::file_identity, installed::UNCONFIRMED},
};
use rustix::fs::{self, FileType};
use std::os::fd::BorrowedFd;

pub(super) fn anchor_matches(
    fd: BorrowedFd<'_>,
    mount: u64,
    scope: ClaimScope,
) -> Result<bool, Denied> {
    let stat = fs::fstat(fd).map_err(|_| UNCONFIRMED)?;
    Ok(claim_directory(&stat, scope.gid)
        && file_identity(fd, mount).is_ok_and(|id| id.0 == scope.anchor))
}

fn claim_directory(stat: &fs::Stat, gid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_uid == 0
        && stat.st_gid == gid
        && stat.st_mode & 0o7777 == 0o2770
        && stat.st_nlink > 0
}
