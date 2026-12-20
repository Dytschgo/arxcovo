//! Exclusive writer and durable atomic replacement under one held directory.
#![forbid(unsafe_code)]
use super::*;
use std::io::Write;

const NAME: &str = "linux-test-guest.v1";
const TEMP: &str = ".linux-test-guest.v1.tmp";
pub(super) struct Directory(File);

fn check(file: &File, mode: u32, ids: (u32, u32)) -> anyhow::Result<()> {
    let st = fs::fstat(file)?;
    ensure!((st.st_uid, st.st_gid) == ids && st.st_mode & 0o7777 == mode);
    ensure!(mode == 0o700 || st.st_nlink == 1);
    for name in ["system.posix_acl_access", "system.posix_acl_default"] {
        ensure!(fs::fgetxattr_query(file, name) == Err(rustix::io::Errno::NODATA));
    }
    Ok(())
}

impl Directory {
    pub(super) fn lock(path: &std::path::Path, ids: (u32, u32)) -> anyhow::Result<Self> {
        // RestrictSUIDSGID denies openat2: walk the path one directory at a time.
        let held = File::from(crate::unix_ffi::storage::open_no_symlinks(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        )?);
        check(&held, 0o700, ids)?;
        fs::flock(&held, fs::FlockOperation::NonBlockingLockExclusive)?;
        let dir = Self(held);
        dir.remove()?;
        dir.unlink(TEMP)?;
        Ok(dir)
    }
    fn unlink(&self, name: &str) -> anyhow::Result<()> {
        match fs::unlinkat(&self.0, name, fs::AtFlags::empty()) {
            Ok(()) => self.0.sync_all()?,
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
    pub(super) fn remove(&self) -> anyhow::Result<()> {
        self.unlink(NAME)
    }
    pub(super) fn replace(
        &self,
        bytes: &[u8],
        ids: (u32, u32),
        current: impl FnOnce() -> bool,
    ) -> anyhow::Result<()> {
        ensure!((1..=4096).contains(&bytes.len()));
        check(&self.0, 0o700, ids)?;
        self.unlink(TEMP)?;
        let mut file = File::from(fs::openat(
            &self.0,
            TEMP,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        file.write_all(bytes)?;
        fs::fchmod(&file, Mode::RUSR)?;
        check(&file, 0o400, ids)?;
        file.sync_all()?;
        ensure!(current());
        fs::renameat(&self.0, TEMP, &self.0, NAME)?;
        self.0.sync_all()?;
        Ok(())
    }
}

#[test]
fn directory_is_exclusive_and_a_failed_refresh_never_partially_overwrites() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("guest");
    std::fs::create_dir(&path).unwrap();
    let ids = (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(Directory::lock(&path, ids).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let alias = root.path().join("alias");
    symlink(&path, &alias).unwrap();
    assert!(Directory::lock(&alias, ids).is_err());
    assert!(Directory::lock(&path, (ids.0 ^ 1, ids.1)).is_err());
    let leaf = path.join(NAME);
    std::fs::write(&leaf, [1]).unwrap();
    let dir = Directory::lock(&path, ids).unwrap();
    assert!(!leaf.exists());
    dir.replace(&[2], ids, || true).unwrap();
    assert!(Directory::lock(&path, ids).is_err());
    assert!(dir.replace(&[3], ids, || false).is_err());
    assert_eq!(std::fs::read(&leaf).unwrap(), [2]);
    dir.replace(&[4], ids, || true).unwrap();
    assert_eq!(std::fs::read(&leaf).unwrap(), [4]);
    dir.remove().unwrap();
    assert!(!leaf.exists());
}
