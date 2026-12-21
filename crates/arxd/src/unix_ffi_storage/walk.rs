//! Path opens without `openat2`. systemd's `RestrictSUIDSGID=yes` filter cannot inspect
//! `openat2`'s `open_how` mode, so it answers every `openat2` with `ENOSYS` (systemd 262.1,
//! observed with `strace`). Units running under it walk one held directory at a time.
#![forbid(unsafe_code)]

use rustix::{
    fs::{self, AtFlags, Mode, OFlags, StatxFlags},
    io::{Errno, Result},
};
use std::{
    ffi::OsStr,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

/// Every directory on the way: search permission only, never a symlink.
const WALK: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn plain(name: &[u8]) -> Result<&OsStr> {
    if matches!(name, b"" | b"." | b"..") || name.contains(&b'/') {
        return Err(Errno::INVAL);
    }
    Ok(OsStr::from_bytes(name))
}

/// `openat2(AT_FDCWD, path, flags, 0, RESOLVE_NO_SYMLINKS)` without `openat2`. `path` must be
/// absolute, and each component one plain name: no empty component (so no `//` or trailing
/// `/`), `.` or `..`. Each directory is opened `O_PATH | O_DIRECTORY | O_NOFOLLOW` beneath the
/// last, and the leaf with `flags | O_NOFOLLOW | O_CLOEXEC`, so a symlink anywhere refuses.
/// Mounts are crossed, as `RESOLVE_NO_SYMLINKS` alone crosses them.
pub(crate) fn open_no_symlinks(path: impl AsRef<Path>, flags: OFlags) -> Result<OwnedFd> {
    let path = path.as_ref().as_os_str().as_bytes();
    let rest = path.strip_prefix(b"/").ok_or(Errno::INVAL)?;
    let names = rest
        .split(|&byte| byte == b'/')
        .map(plain)
        .collect::<Result<Vec<_>>>()?;
    let (leaf, parents) = names.split_last().ok_or(Errno::INVAL)?;
    let mut dir = fs::open("/", WALK, Mode::empty())?;
    for name in parents {
        dir = fs::openat(&dir, *name, WALK, Mode::empty())?;
    }
    fs::openat(
        &dir,
        *leaf,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The unique mount ID (`STATX_MNT_ID_UNIQUE`, Linux 6.8+) of the object `fd` holds.
fn mount_id(fd: BorrowedFd<'_>) -> Result<u64> {
    let stat = fs::statx(
        fd,
        c"",
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::from_bits_retain(libc::STATX_MNT_ID_UNIQUE),
    )?;
    if stat.stx_mask & libc::STATX_MNT_ID_UNIQUE == 0 || stat.stx_mnt_id == 0 {
        return Err(Errno::OPNOTSUPP);
    }
    Ok(stat.stx_mnt_id)
}

/// `openat2(dir, name, flags, 0, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)`
/// for one plain `name`, without `openat2`: the leaf is opened `flags | O_NOFOLLOW |
/// O_CLOEXEC` and must sit on the same mount as `dir` (`EXDEV` otherwise). `dir` may be an
/// `O_PATH` descriptor.
pub(crate) fn open_child_same_mount(dir: impl AsFd, name: &str, flags: OFlags) -> Result<OwnedFd> {
    let name = plain(name.as_bytes())?;
    let child = fs::openat(
        &dir,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if mount_id(dir.as_fd())? != mount_id(child.as_fd())? {
        return Err(Errno::XDEV);
    }
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn canonical_temp() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        // The walk refuses symlinks, so start below any symlinked temporary root.
        let root = temp.path().canonicalize().unwrap();
        (temp, root)
    }

    #[test]
    fn the_walk_opens_plain_absolute_paths_and_refuses_any_symlink() {
        let (_temp, root) = canonical_temp();
        let dir = root.join("dir");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("file"), b"x").unwrap();
        let file = dir.join("file");
        let opened = open_no_symlinks(&file, OFlags::RDONLY).unwrap();
        assert_eq!(
            fs::fstat(&opened).unwrap().st_ino,
            fs::stat(&file).unwrap().st_ino
        );
        assert!(open_no_symlinks(&dir, OFlags::RDONLY | OFlags::DIRECTORY).is_ok());
        assert!(open_no_symlinks(&dir, OFlags::PATH | OFlags::DIRECTORY).is_ok());

        // A symlinked leaf, a symlinked directory and a symlinked directory leaf.
        symlink(&file, root.join("leaf")).unwrap();
        symlink(&dir, root.join("alias")).unwrap();
        for (path, flags) in [
            (root.join("leaf"), OFlags::RDONLY),
            (root.join("alias/file"), OFlags::RDONLY),
            (root.join("alias"), OFlags::RDONLY | OFlags::DIRECTORY),
            (root.join("alias"), OFlags::PATH | OFlags::DIRECTORY),
        ] {
            assert!(open_no_symlinks(&path, flags).is_err(), "{path:?}");
        }
        // A missing component stays ENOENT, which callers distinguish.
        assert_eq!(
            open_no_symlinks(root.join("missing/file"), OFlags::RDONLY).err(),
            Some(Errno::NOENT)
        );
        // Relative paths and empty, `.` or `..` components refuse before any open.
        let text = file.to_str().unwrap();
        for bad in [
            "relative/file".to_owned(),
            String::new(),
            "/".to_owned(),
            format!("{text}/"),
            text.replacen("/dir/", "/dir//", 1),
            text.replacen("/dir/", "/dir/./", 1),
            text.replacen("/dir/", "/dir/../dir/", 1),
        ] {
            assert_eq!(
                open_no_symlinks(&bad, OFlags::RDONLY).err(),
                Some(Errno::INVAL),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_child_must_be_one_plain_name_on_the_same_mount() {
        let (_temp, root) = canonical_temp();
        std::fs::write(root.join("events"), b"populated 0\n").unwrap();
        symlink(root.join("events"), root.join("link")).unwrap();
        let dir = open_no_symlinks(&root, OFlags::PATH | OFlags::DIRECTORY).unwrap();
        assert!(open_child_same_mount(&dir, "events", OFlags::RDONLY).is_ok());
        assert!(open_child_same_mount(&dir, "link", OFlags::RDONLY).is_err());
        for bad in ["", ".", "..", "a/b"] {
            assert_eq!(
                open_child_same_mount(&dir, bad, OFlags::RDONLY).err(),
                Some(Errno::INVAL)
            );
        }
        // `/proc` is its own mount beneath `/`: the child crosses it and refuses.
        let top = fs::open("/", OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap();
        assert_eq!(
            open_child_same_mount(&top, "proc", OFlags::PATH | OFlags::DIRECTORY).err(),
            Some(Errno::XDEV)
        );
    }

    /// Every open the guest publisher reaches runs under `RestrictSUIDSGID=yes`. None of
    /// these modules may call `openat2` outside its tests.
    #[test]
    fn the_guest_publisher_reaches_no_openat2() {
        macro_rules! source {
            ($path:literal) => {
                (
                    $path,
                    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/", $path)),
                )
            };
        }
        for (path, text) in [
            source!("vm/linux_installed/journal/records/installed/publisher.rs"),
            source!("vm/linux_installed/journal/records/installed/publisher/observe.rs"),
            source!("vm/linux_installed/journal/records/installed/publisher/probe.rs"),
            source!("vm/linux_installed/journal/records/installed/publisher/publication.rs"),
            source!("vm/linux_installed/journal/records/installed/publisher/renewal.rs"),
            source!("vm/linux_installed/journal/records/installed/publisher/stage.rs"),
            source!("service/owner_agreement/guest_peer.rs"),
            source!("service/owner_agreement/guest_bus.rs"),
        ] {
            let production = text.split("#[cfg(test)]").next().unwrap();
            let production = production.split("#[test]").next().unwrap();
            assert!(!production.contains("openat2("), "{path}");
        }
    }
}
