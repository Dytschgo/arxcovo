//! Select an installer-owned scope anchor by its pinned incarnation and group.
#![forbid(unsafe_code)]

use crate::vm::linux_storage::{
    clone::writer::{ClaimScope, Denied},
    native::{
        effects::file_identity,
        installed::{UNCONFIRMED, one_component},
    },
};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};
use std::{
    ffi::{CStr, CString},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

const MAX_ENTRIES: usize = 256;

pub(super) fn hold_scope_anchor(
    workspace: BorrowedFd<'_>,
    mount: u64,
    scope: ClaimScope,
) -> Result<(CString, OwnedFd), Denied> {
    find_anchor(
        workspace,
        |entry| {
            let stat =
                fs::statat(workspace, entry, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| UNCONFIRMED)?;
            Ok(claim_directory(&stat, scope.gid))
        },
        |fd| anchor_matches(fd, mount, scope),
    )
}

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

pub(super) fn find_anchor(
    workspace: BorrowedFd<'_>,
    candidate: impl Fn(&CStr) -> Result<bool, Denied>,
    matches: impl Fn(BorrowedFd<'_>) -> Result<bool, Denied>,
) -> Result<(CString, OwnedFd), Denied> {
    let entries = Dir::read_from(workspace).map_err(|_| UNCONFIRMED)?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for entry in entries.take(MAX_ENTRIES) {
        let entry = entry.map_err(|_| UNCONFIRMED)?;
        let name = entry.file_name();
        if !one_component(name) || !candidate(name)? {
            continue;
        }
        let fd = fs::openat(workspace, name, flags, Mode::empty()).map_err(|_| UNCONFIRMED)?;
        if matches(fd.as_fd())? {
            return Ok((name.to_owned(), fd));
        }
    }
    Err(UNCONFIRMED)
}
