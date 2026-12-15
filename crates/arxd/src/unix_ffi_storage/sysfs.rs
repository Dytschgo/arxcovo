#![forbid(unsafe_code)]

use super::filesystem_type;
use rustix::fs::{self, FileType, Mode, OFlags, ResolveFlags};
use std::{
    ffi::CStr,
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

pub(crate) fn confined_open<T>(
    flags: OFlags,
    open: impl FnOnce(OFlags, ResolveFlags) -> io::Result<T>,
) -> io::Result<T> {
    open(
        flags | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        ResolveFlags::NO_XDEV | ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
}

pub(crate) fn sysfs_root() -> io::Result<OwnedFd> {
    kernel_root(c"/sys", libc::SYSFS_MAGIC)
}

fn kernel_root(path: &CStr, magic: libc::c_long) -> io::Result<OwnedFd> {
    // Cross into the kernel mount once and anchor subsequent relative opens.
    let root = fs::openat2(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    require_filesystem(root.as_fd(), magic)?;
    Ok(root)
}

fn require_filesystem(fd: BorrowedFd<'_>, magic: libc::c_long) -> io::Result<()> {
    if filesystem_type(fd)? != magic {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn kernel_open(
    parent: BorrowedFd<'_>,
    name: &CStr,
    flags: OFlags,
    magic: libc::c_long,
) -> io::Result<OwnedFd> {
    require_filesystem(parent, magic)?;
    let fd = confined_open(flags, |flags, resolve| {
        fs::openat2(parent, name, flags, Mode::empty(), resolve).map_err(Into::into)
    })?;
    require_filesystem(fd.as_fd(), magic)?;
    Ok(fd)
}

pub(crate) fn sysfs_directory(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    kernel_open(parent, name, OFlags::DIRECTORY, libc::SYSFS_MAGIC)
}

pub(crate) fn sysfs_attribute<const N: usize>(
    parent: BorrowedFd<'_>,
    name: &CStr,
) -> io::Result<Vec<u8>> {
    kernel_attribute::<N>(parent, name, libc::SYSFS_MAGIC)
}

fn kernel_attribute<const N: usize>(
    parent: BorrowedFd<'_>,
    name: &CStr,
    magic: libc::c_long,
) -> io::Result<Vec<u8>> {
    let fd = kernel_open(parent, name, OFlags::empty(), magic)?;
    if FileType::from_raw_mode(fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buffer = [0; N];
    let count = rustix::io::read(&fd, &mut buffer[..])?;
    if count == N {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(buffer[..count].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_attributes_refuse_a_wrong_filesystem_and_nonregular_leaf() {
        let procfs = kernel_root(c"/proc", libc::PROC_SUPER_MAGIC).unwrap();
        assert_eq!(
            super::super::btrfs_exclusive_operation(procfs.as_fd())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        assert_eq!(
            kernel_attribute::<64>(procfs.as_fd(), c".", libc::PROC_SUPER_MAGIC)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
    }

    #[test]
    fn openat2_refuses_crossing_into_another_mount() {
        let root = fs::open(c"/", OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty()).unwrap();
        let proc = |flags, resolve| {
            fs::openat2(&root, c"proc", flags, Mode::empty(), resolve).map_err(Into::into)
        };
        assert!(proc(OFlags::DIRECTORY, ResolveFlags::BENEATH).is_ok());
        let failure = confined_open(OFlags::DIRECTORY, proc).unwrap_err();
        assert_eq!(failure.raw_os_error(), Some(libc::EXDEV));
    }
}
