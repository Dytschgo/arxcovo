//! Held descriptors and `*at` calls.
use super::{Fault, Kind};
use anyhow::{Result, ensure};
use rustix::{
    fs::{AtFlags, CWD, FileType, Mode, OFlags, RenameFlags},
    io::Errno,
};
use std::{fs::File, os::fd::OwnedFd, path::Path};

pub(in super::super) struct Dir(OwnedFd);

impl From<Errno> for Fault {
    fn from(error: Errno) -> Self {
        match error {
            Errno::NOENT => Self::Missing,
            Errno::EXIST => Self::Exists,
            Errno::LOOP | Errno::NOTDIR => Self::NotPlain,
            error => Self::Other(error.into()),
        }
    }
}

const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

impl Dir {
    /// An existing directory that only this login can use.
    pub fn open(path: &Path) -> Result<Self> {
        let dir = Self(rustix::fs::openat(CWD, path, DIRECTORY, Mode::empty())?);
        dir.require_private()?;
        Ok(dir)
    }

    pub fn require_private(&self) -> Result<()> {
        let stat = rustix::fs::fstat(&self.0)?;
        ensure!(
            stat.st_uid == crate::unix_ffi::effective_uid() && stat.st_mode & 0o077 == 0,
            "not a private directory of this login"
        );
        Ok(())
    }

    pub fn same_volume(&self, other: &Self) -> Result<bool> {
        Ok(rustix::fs::fstat(&self.0)?.st_dev == rustix::fs::fstat(&other.0)?.st_dev)
    }

    pub fn free_bytes(&self) -> Result<u64> {
        let disk = rustix::fs::fstatvfs(&self.0)?;
        Ok(disk.f_bavail.saturating_mul(disk.f_frsize))
    }

    pub fn try_clone(&self) -> std::io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    pub fn dir(&self, name: &str) -> Result<Self, Fault> {
        Ok(Self(rustix::fs::openat(
            &self.0,
            name,
            DIRECTORY,
            Mode::empty(),
        )?))
    }

    pub fn make_dir(&self, name: &str) -> Result<(), Fault> {
        Ok(rustix::fs::mkdirat(&self.0, name, Mode::RWXU)?)
    }

    fn file(&self, name: &str, flags: OFlags, mode: Mode) -> Result<File, Fault> {
        let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(File::from(rustix::fs::openat(&self.0, name, flags, mode)?))
    }

    /// Open for reading, without blocking, so that a FIFO cannot hold the
    /// thread. The caller checks what kind of object it got.
    pub fn read(&self, name: &str) -> Result<File, Fault> {
        self.file(name, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())
    }

    /// A new private file.
    pub fn create(&self, name: &str) -> Result<File, Fault> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
        self.file(name, flags, PRIVATE_FILE)
    }

    pub fn open_or_create(&self, name: &str) -> Result<File, Fault> {
        self.file(name, OFlags::WRONLY | OFlags::CREATE, PRIVATE_FILE)
    }

    pub fn kind(&self, name: &str) -> Result<Kind, Fault> {
        let stat = rustix::fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW)?;
        Ok(match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => Kind::File,
            FileType::Socket => Kind::Socket,
            _ => Kind::Other,
        })
    }

    /// Every entry; `None` stands for a name that is not UTF-8.
    pub fn names(&self) -> Result<Vec<Option<String>>> {
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.0)? {
            let entry = entry?;
            match entry.file_name().to_str() {
                Ok("." | "..") => {}
                name => names.push(name.ok().map(str::to_owned)),
            }
        }
        Ok(names)
    }

    pub fn remove_file(&self, name: &str) -> Result<(), Fault> {
        Ok(rustix::fs::unlinkat(&self.0, name, AtFlags::empty())?)
    }

    /// Only an empty directory.
    pub fn remove_dir(&self, name: &str) -> Result<(), Fault> {
        Ok(rustix::fs::unlinkat(&self.0, name, AtFlags::REMOVEDIR)?)
    }

    /// Without `replace`, an existing `to` is an error. With it, the name
    /// itself is replaced, so even a link there is not followed.
    pub fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), Fault> {
        let flags = if replace {
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        Ok(rustix::fs::renameat_with(
            &self.0, from, &self.0, to, flags,
        )?)
    }

    /// QEMU holds locks on its disk for as long as it lives.
    pub fn in_use(&self, name: &str) -> Result<bool, Fault> {
        let file = self.file(name, OFlags::RDWR, Mode::empty())?;
        match rustix::fs::fcntl_lock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(false),
            Err(Errno::ACCESS | Errno::AGAIN) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(test)]
    pub fn path(&self) -> std::path::PathBuf {
        use std::os::fd::AsRawFd;
        std::fs::read_link(format!("/proc/self/fd/{}", self.0.as_raw_fd())).unwrap()
    }
}
