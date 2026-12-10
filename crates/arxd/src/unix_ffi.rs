//! Audited POSIX helpers for calls that were duplicated across `arxd`.
//!
//! These wrappers borrow Rust-owned descriptors and C strings. They use
//! `rustix` for process identity, `umask`, and typed descriptor operations.
//! The identity and `umask` calls reach libc or a direct syscall without
//! allocation. The raw libc `kill` call also stays async-signal-safe.
#![cfg(unix)]

use rustix::{
    fs::{self, AtFlags, FlockOperation, Mode, OFlags},
    process,
};
use std::{
    ffi::CStr,
    io,
    mem::MaybeUninit,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "unix_ffi_storage.rs"]
pub(crate) mod storage;

/// Effective user id of the calling process. `geteuid` cannot fail.
#[must_use]
pub(crate) fn effective_uid() -> libc::uid_t {
    process::geteuid().as_raw()
}

/// Effective group id of the calling process. `getegid` cannot fail.
#[must_use]
pub(crate) fn effective_gid() -> libc::gid_t {
    process::getegid().as_raw()
}

/// Real user id of the calling process. `getuid` cannot fail.
#[must_use]
pub(crate) fn real_uid() -> libc::uid_t {
    process::getuid().as_raw()
}

/// Real group id of the calling process. `getgid` cannot fail.
#[must_use]
pub(crate) fn real_gid() -> libc::gid_t {
    process::getgid().as_raw()
}

/// Process id of the caller. `getpid` cannot fail.
#[cfg(test)]
#[must_use]
pub(crate) fn process_id() -> libc::pid_t {
    process::getpid().as_raw_pid()
}

/// Sets the process file mode creation mask and returns the previous mask.
pub(crate) fn umask(mask: libc::mode_t) -> libc::mode_t {
    process::umask(Mode::from_bits_retain(mask)).bits()
}

/// Sends `signal` to `pid`. Returns `0` on success or `-1` on failure with
/// libc's `errno` available to the caller. Signal `0` checks without delivering.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn kill_pid(pid: libc::pid_t, signal: libc::c_int) -> libc::c_int {
    // SAFETY: `kill` takes a process id and a signal number by value.
    unsafe { libc::kill(pid, signal) }
}

/// `fstat` of a borrowed descriptor.
///
/// # Errors
///
/// Returns the last OS error when `fstat` does not report success.
pub(crate) fn fstat(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    // Rustix uses a distinct Linux Stat type and normalizes timestamps on Apple.
    let mut stat = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fd` stays borrowed for the call, and `stat` is writable storage.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) };
    initialized(rc, stat)
}

/// `fstatat` relative to a borrowed directory descriptor.
///
/// # Errors
///
/// Returns the last OS error when `fstatat` does not report success.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn fstatat(
    dir: BorrowedFd<'_>,
    path: &CStr,
    flags: libc::c_int,
) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir` is borrowed, `path` is a NUL-terminated string, and `stat`
    // is writable storage that outlives the call.
    let rc = unsafe { libc::fstatat(dir.as_raw_fd(), path.as_ptr(), stat.as_mut_ptr(), flags) };
    initialized(rc, stat)
}

/// `fchmod` on a borrowed descriptor.
///
/// # Errors
///
/// Returns the last OS error when `fchmod` does not report success.
pub(crate) fn fchmod(fd: BorrowedFd<'_>, mode: libc::mode_t) -> io::Result<()> {
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        // Preserve musl's libc fallback for O_PATH descriptors.
        // SAFETY: `fd` is borrowed for the call and `mode` is passed by value.
        let rc = unsafe { libc::fchmod(fd.as_raw_fd(), mode) };
        status(rc)
    }
    #[cfg(not(all(target_os = "linux", target_env = "musl")))]
    {
        fs::fchmod(fd, Mode::from_bits_retain(mode)).map_err(Into::into)
    }
}

/// `fchown` on a borrowed descriptor.
///
/// # Errors
///
/// Returns the last OS error when `fchown` does not report success.
pub(crate) fn fchown(fd: BorrowedFd<'_>, uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        // Preserve musl's libc fallback for O_PATH descriptors.
        // SAFETY: `fd` is borrowed for the call. The ids are passed by value.
        let rc = unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) };
        status(rc)
    }
    #[cfg(not(all(target_os = "linux", target_env = "musl")))]
    {
        // POSIX uses (uid_t)-1 and (gid_t)-1 to leave each id unchanged.
        let owner = (uid != libc::uid_t::MAX).then(|| process::Uid::from_raw(uid));
        let group = (gid != libc::gid_t::MAX).then(|| process::Gid::from_raw(gid));
        fs::fchown(fd, owner, group).map_err(Into::into)
    }
}

/// `fsync` on a borrowed descriptor.
///
/// # Errors
///
/// Returns the last OS error when `fsync` does not report success.
pub(crate) fn fsync(fd: BorrowedFd<'_>) -> io::Result<()> {
    fs::fsync(fd).map_err(Into::into)
}

/// `flock` on a borrowed descriptor. `operation` is the lock flags.
///
/// # Errors
///
/// Returns the last OS error when `flock` does not report success.
pub(crate) fn flock(fd: BorrowedFd<'_>, operation: libc::c_int) -> io::Result<()> {
    const SHARED_NONBLOCKING: libc::c_int = libc::LOCK_SH | libc::LOCK_NB;
    const EXCLUSIVE_NONBLOCKING: libc::c_int = libc::LOCK_EX | libc::LOCK_NB;
    const UNLOCK_NONBLOCKING: libc::c_int = libc::LOCK_UN | libc::LOCK_NB;

    let operation = match operation {
        libc::LOCK_SH => FlockOperation::LockShared,
        libc::LOCK_EX => FlockOperation::LockExclusive,
        libc::LOCK_UN => FlockOperation::Unlock,
        SHARED_NONBLOCKING => FlockOperation::NonBlockingLockShared,
        EXCLUSIVE_NONBLOCKING => FlockOperation::NonBlockingLockExclusive,
        UNLOCK_NONBLOCKING => FlockOperation::NonBlockingUnlock,
        _ => {
            // Let the kernel handle operations outside the enum, such as Linux LOCK_MAND.
            // SAFETY: `fd` is borrowed for the call. The operation is passed by value.
            let rc = unsafe { libc::flock(fd.as_raw_fd(), operation) };
            return status(rc);
        }
    };
    fs::flock(fd, operation).map_err(Into::into)
}

/// `fcntl` `F_GETFL` status flags.
///
/// # Errors
///
/// Returns the last OS error when `fcntl` returns `-1`.
pub(crate) fn status_flags(fd: BorrowedFd<'_>) -> io::Result<libc::c_int> {
    fs::fcntl_getfl(fd)
        .map(|flags| flags.bits().cast_signed())
        .map_err(Into::into)
}

/// `fcntl` `F_SETFL`, replacing the status flags with `flags`.
///
/// # Errors
///
/// Returns the last OS error when `fcntl` returns `-1`.
pub(crate) fn set_status_flags(fd: BorrowedFd<'_>, flags: libc::c_int) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // Rustix's Linux raw backend adds O_LARGEFILE before the kernel sees the flags.
        // SAFETY: `fd` is borrowed. `F_SETFL` takes the new flags by value.
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags) };
        if rc == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::fcntl_setfl(fd, OFlags::from_bits_retain(flags.cast_unsigned())).map_err(Into::into)
    }
}

/// `fcntl` `F_SETFD` descriptor flags, such as `FD_CLOEXEC` or `0`.
///
/// # Errors
///
/// Returns the last OS error when `fcntl` returns `-1`.
#[cfg(test)]
pub(crate) fn set_fd_flags(fd: BorrowedFd<'_>, flags: libc::c_int) -> io::Result<()> {
    use rustix::io::{FdFlags, fcntl_setfd};

    fcntl_setfd(fd, FdFlags::from_bits_retain(flags.cast_unsigned())).map_err(Into::into)
}

/// Opens `path` relative to `dir` without a creation mode.
///
/// # Errors
///
/// Returns `EINVAL` when `flags` include `O_CREAT` or, on Linux, `O_TMPFILE`,
/// because callers of this wrapper do not supply a creation mode. Returns
/// the last OS error when `openat` fails.
pub(crate) fn openat(dir: BorrowedFd<'_>, path: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    if (flags & libc::O_CREAT) != 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    #[cfg(target_os = "linux")]
    if (flags & libc::O_TMPFILE) == libc::O_TMPFILE {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    openat_create(dir, path, flags, 0)
}

/// Opens `path` relative to `dir`. `O_CREAT` and `O_TMPFILE` use `mode`.
///
/// # Errors
///
/// Returns the last OS error when `openat` returns `-1`.
pub(crate) fn openat_create(
    dir: BorrowedFd<'_>,
    path: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    // Preserve caller flag bits, including explicit CLOEXEC. The rustix
    // Linux backend also requests large-file support.
    fs::openat(
        dir,
        path,
        OFlags::from_bits_retain(flags.cast_unsigned()),
        Mode::from_bits_retain(mode),
    )
    .map_err(Into::into)
}

/// Removes `path` relative to `dir`. `flags` is `0` or `AT_REMOVEDIR`.
///
/// # Errors
///
/// Returns the last OS error when `unlinkat` does not report success.
pub(crate) fn unlinkat(dir: BorrowedFd<'_>, path: &CStr, flags: libc::c_int) -> io::Result<()> {
    fs::unlinkat(dir, path, AtFlags::from_bits_retain(flags.cast_unsigned())).map_err(Into::into)
}

/// Creates a directory named `path` relative to `dir`.
///
/// # Errors
///
/// Returns the last OS error when `mkdirat` does not report success.
pub(crate) fn mkdirat(dir: BorrowedFd<'_>, path: &CStr, mode: libc::mode_t) -> io::Result<()> {
    fs::mkdirat(dir, path, Mode::from_bits_retain(mode)).map_err(Into::into)
}

fn status(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn initialized(rc: libc::c_int, stat: MaybeUninit<libc::stat>) -> io::Result<libc::stat> {
    if rc == 0 {
        // SAFETY: the preceding fstat or fstatat returned success and wrote the complete stat.
        Ok(unsafe { stat.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{File, Permissions},
        io::Write,
        os::{
            fd::AsFd,
            unix::fs::{PermissionsExt, symlink},
        },
    };

    use rustix::io::{FdFlags, fcntl_getfd};

    use super::{
        effective_gid, effective_uid, fchmod, fchown, flock, fstat, fstatat, fsync, kill_pid,
        mkdirat, openat, openat_create, process_id, real_gid, real_uid, set_fd_flags,
        set_status_flags, status_flags, umask, unlinkat,
    };

    fn scratch() -> (tempfile::TempDir, File) {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let parent = File::open(dir.path()).unwrap();
        (dir, parent)
    }

    #[test]
    fn identity_matches_a_file_created_by_this_process() {
        let (_dir, parent) = scratch();
        let file = openat_create(
            parent.as_fd(),
            c"owned",
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0o600,
        )
        .unwrap();
        fchown(file.as_fd(), effective_uid(), libc::gid_t::MAX).unwrap();
        fchown(file.as_fd(), libc::uid_t::MAX, effective_gid()).unwrap();
        fchown(file.as_fd(), libc::uid_t::MAX, libc::gid_t::MAX).unwrap();
        let info = fstat(file.as_fd()).unwrap();
        assert_eq!(info.st_uid, effective_uid());
        assert_eq!(info.st_gid, effective_gid());
        let real_user = real_uid();
        let real_group = real_gid();
        assert_eq!(real_user, real_uid());
        assert_eq!(real_group, real_gid());
        assert_eq!(i64::from(process_id()), i64::from(std::process::id()));
    }

    #[cfg(all(target_os = "linux", target_env = "musl"))]
    #[test]
    fn musl_fchmod_and_fchown_accept_path_only_descriptors() {
        let (dir, parent) = scratch();
        let file = File::create(dir.path().join("path-only")).unwrap();
        let path_only =
            openat(parent.as_fd(), c"path-only", libc::O_PATH | libc::O_CLOEXEC).unwrap();

        fchmod(path_only.as_fd(), 0o640).unwrap();
        fchown(path_only.as_fd(), effective_uid(), effective_gid()).unwrap();
        let info = fstat(file.as_fd()).unwrap();
        assert_eq!(info.st_mode & 0o777, 0o640);
        assert_eq!(info.st_uid, effective_uid());
        assert_eq!(info.st_gid, effective_gid());
    }

    #[test]
    fn umask_round_trip_restores_the_previous_mask() {
        if std::env::var_os("ARX_UNIX_FFI_UMASK_CHILD").is_some() {
            let inherited = umask(0o077);
            let _ = umask(inherited);
            let alternate = inherited ^ 0o007;
            let seen = umask(alternate | libc::S_IFREG);
            assert_eq!(seen, inherited);
            assert_ne!(alternate, inherited);
            let restored = umask(inherited);
            assert_eq!(restored, alternate);
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "unix_ffi::tests::umask_round_trip_restores_the_previous_mask",
            ])
            .env("ARX_UNIX_FFI_UMASK_CHILD", "1")
            .output()
            .unwrap();
        let reported = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success()
                && reported.contains("umask_round_trip_restores_the_previous_mask"),
            "umask child failed: {reported}"
        );
    }

    #[test]
    fn kill_with_signal_zero_checks_this_process_and_rejects_a_missing_pid() {
        assert_eq!(kill_pid(process_id(), 0), 0);
        assert_eq!(kill_pid(2_000_000_000, 0), -1);
    }

    #[test]
    fn directory_relative_create_stat_mode_sync_lock_and_remove() {
        let (_dir, parent) = scratch();
        mkdirat(parent.as_fd(), c"nested", 0o700).unwrap();
        let nested_info = fstatat(parent.as_fd(), c"nested", libc::AT_SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(nested_info.st_mode & libc::S_IFMT, libc::S_IFDIR);
        let nested = openat(
            parent.as_fd(),
            c"nested",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
        .unwrap();
        fchmod(nested.as_fd(), 0o700).unwrap();
        assert_eq!(fstat(nested.as_fd()).unwrap().st_mode & 0o777, 0o700);

        let mut file = File::from(
            openat_create(
                parent.as_fd(),
                c"leaf",
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o600,
            )
            .unwrap(),
        );
        file.write_all(b"unix-ffi").unwrap();
        fsync(file.as_fd()).unwrap();
        fchmod(file.as_fd(), 0o640).unwrap();
        let info = fstat(file.as_fd()).unwrap();
        assert_eq!(info.st_size, 8);
        assert_eq!(info.st_mode & 0o777, 0o640);
        flock(file.as_fd(), libc::LOCK_EX | libc::LOCK_NB).unwrap();
        flock(file.as_fd(), libc::LOCK_UN).unwrap();

        let status = status_flags(file.as_fd()).unwrap();
        set_status_flags(file.as_fd(), status | libc::O_NONBLOCK).unwrap();
        assert_eq!(
            status_flags(file.as_fd()).unwrap(),
            status | libc::O_NONBLOCK
        );
        set_status_flags(file.as_fd(), status).unwrap();
        assert_eq!(status_flags(file.as_fd()).unwrap(), status);
        set_fd_flags(file.as_fd(), 0).unwrap();
        assert!(!fcntl_getfd(&file).unwrap().contains(FdFlags::CLOEXEC));
        set_fd_flags(file.as_fd(), libc::FD_CLOEXEC).unwrap();
        assert!(fcntl_getfd(&file).unwrap().contains(FdFlags::CLOEXEC));

        drop(file);
        unlinkat(parent.as_fd(), c"leaf", 0).unwrap();
        let missing = fstatat(parent.as_fd(), c"leaf", libc::AT_SYMLINK_NOFOLLOW).unwrap_err();
        assert_eq!(missing.raw_os_error(), Some(libc::ENOENT));
        drop(nested);
        unlinkat(parent.as_fd(), c"nested", libc::AT_REMOVEDIR).unwrap();
    }

    #[test]
    fn flock_preserves_contention_and_nonblocking_unlock() {
        let (dir, _parent) = scratch();
        let path = dir.path().join("lock");
        let held = File::create(&path).unwrap();
        let other = File::open(&path).unwrap();

        flock(held.as_fd(), libc::LOCK_EX).unwrap();
        let error = flock(other.as_fd(), libc::LOCK_SH | libc::LOCK_NB).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EWOULDBLOCK));
        flock(held.as_fd(), libc::LOCK_UN | libc::LOCK_NB).unwrap();
        flock(other.as_fd(), libc::LOCK_SH | libc::LOCK_NB).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn flock_preserves_the_kernel_error_for_an_invalid_operation() {
        let (dir, _parent) = scratch();
        let file = File::create(dir.path().join("lock")).unwrap();
        #[cfg(target_os = "linux")]
        let expected = libc::EINVAL;
        #[cfg(target_os = "macos")]
        let expected = libc::EBADF;
        assert_eq!(
            flock(file.as_fd(), libc::LOCK_NB)
                .unwrap_err()
                .raw_os_error(),
            Some(expected)
        );
    }

    #[test]
    fn openat_rejects_creation_flags_without_creating_a_file() {
        let (dir, parent) = scratch();
        let error = openat(
            parent.as_fd(),
            c"not-created",
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
        assert!(!dir.path().join("not-created").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn openat_rejects_tmpfile_without_a_creation_mode() {
        let (_dir, parent) = scratch();
        let error = openat(
            parent.as_fd(),
            c".",
            libc::O_RDWR | libc::O_TMPFILE | libc::O_CLOEXEC,
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn openat_without_create_reports_a_missing_name() {
        let (_dir, parent) = scratch();
        let error = openat(
            parent.as_fd(),
            c"missing",
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
    }

    #[test]
    fn relative_file_operations_preserve_cloexec_and_reject_unsafe_paths() {
        let (dir, parent) = scratch();
        mkdirat(parent.as_fd(), c"nested", 0o700).unwrap();
        assert_eq!(
            mkdirat(parent.as_fd(), c"nested", 0o700)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EEXIST)
        );
        let nested = openat(
            parent.as_fd(),
            c"nested",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .unwrap();
        let create_flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        let file = openat_create(nested.as_fd(), c"leaf", create_flags, 0o600).unwrap();
        for fd in [&nested, &file] {
            assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
        }
        assert_eq!(
            openat_create(nested.as_fd(), c"leaf", create_flags, 0o600)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EEXIST)
        );
        fsync(file.as_fd()).unwrap();

        symlink("nested/leaf", dir.path().join("link")).unwrap();
        assert_eq!(
            openat(parent.as_fd(), c"link", libc::O_RDONLY | libc::O_NOFOLLOW)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ELOOP)
        );
        unlinkat(parent.as_fd(), c"link", 0).unwrap();
        assert!(dir.path().join("nested/leaf").is_file());
        assert_eq!(
            unlinkat(parent.as_fd(), c"link", 0)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOENT)
        );
    }

    #[test]
    fn fsync_rejects_a_pipe() {
        let (_reader, writer) = std::io::pipe().unwrap();
        assert!(fsync(writer.as_fd()).is_err());
    }
}
