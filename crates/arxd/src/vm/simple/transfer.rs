//! The one host directory that files may pass through, `transfer_dir`.
//!
//! Every name a caller gives is walked one component at a time from the held
//! descriptor, and no link is followed, so nothing outside is reached. The
//! errors never contain a host path.
use super::{host::Refused, scratch};
use anyhow::{Context, Result};
use arx_guest::simple::MAX_TRANSFER_BYTES;
use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, RenameFlags},
    io::Errno,
};
use std::{
    fs::File,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
};

pub(super) const MAX_HOST_PATH: usize = 1024;

pub(super) struct TransferDir(OwnedFd);

/// The components of a caller's relative path.
pub(super) fn parts(host_path: &str) -> Result<Vec<&str>, Refused> {
    let parts: Vec<_> = host_path.split('/').collect();
    if host_path.len() > MAX_HOST_PATH
        || host_path.contains(|c: char| c == '\\' || c.is_control())
        || parts.iter().any(|part| matches!(*part, "" | "." | ".."))
    {
        return Err("host_path must be a plain relative path inside the transfer directory".into());
    }
    Ok(parts)
}

fn refused(error: Errno) -> Refused {
    match error {
        Errno::NOENT => "host_path does not exist in the transfer directory".into(),
        Errno::LOOP | Errno::NOTDIR => {
            "host_path passes through a symbolic link or something else that is not a directory"
                .into()
        }
        error => Refused(format!("host_path refused: {error}")),
    }
}

fn open_dir(at: impl AsFd, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        at,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

impl TransferDir {
    pub fn open(path: &Path) -> Result<Self> {
        let dir = scratch::open_dir(rustix::fs::CWD, path)?;
        scratch::require_private_dir(&dir).context("transfer_dir refused")?;
        Ok(Self(dir))
    }

    /// An existing regular file and its size.
    pub fn source(&self, host_path: &str) -> Result<(File, u64), Refused> {
        let parts = parts(host_path)?;
        let (name, parents) = parts.split_last().ok_or("host_path is empty")?;
        let mut dir = self.0.try_clone()?;
        for parent in parents {
            dir = open_dir(&dir, parent).map_err(refused)?;
        }
        // Without blocking, so that a FIFO cannot hold this thread.
        let file = rustix::fs::openat(
            &dir,
            *name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| match error {
            Errno::LOOP => "host_path is a symbolic link".into(),
            error => refused(error),
        })?;
        let file = File::from(file);
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err("host_path is not a regular file".into());
        }
        if metadata.len() > MAX_TRANSFER_BYTES {
            return Err("host_path is larger than 64 MiB".into());
        }
        Ok((file, metadata.len()))
    }

    /// A temporary file next to where `host_path` will be. Missing parent
    /// directories are created.
    pub fn destination(&self, host_path: &str, overwrite: bool) -> Result<Destination, Refused> {
        let parts = parts(host_path)?;
        let (name, parents) = parts.split_last().ok_or("host_path is empty")?;
        let mut made = Made(Vec::new());
        let mut dir = self.0.try_clone()?;
        for parent in parents {
            match rustix::fs::mkdirat(&dir, *parent, Mode::RWXU) {
                Ok(()) => made.0.push((dir.try_clone()?, (*parent).to_owned())),
                Err(Errno::EXIST) => {}
                Err(error) => return Err(refused(error)),
            }
            dir = open_dir(&dir, parent).map_err(refused)?;
        }
        may_place(&dir, name, overwrite)?;
        let mut id = [0; 8];
        getrandom::fill(&mut id).map_err(|_| Refused("no randomness for a name".into()))?;
        let part = format!(".arxcovo-{}.part", hex::encode(id));
        let file = rustix::fs::openat(
            &dir,
            part.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(refused)?;
        Ok(Destination {
            file: File::from(file),
            part: Part { dir, name: part },
            name: (*name).to_owned(),
            overwrite,
            made,
        })
    }
}

impl AsFd for TransferDir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Whatever `overwrite` says, only a regular file is ever replaced.
fn may_place(dir: &OwnedFd, name: &str, overwrite: bool) -> Result<(), Refused> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(refused(error)),
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
            Err("host_path exists and is not a regular file".into())
        }
        Ok(_) if overwrite => Ok(()),
        Ok(_) => Err("host_path already exists; set overwrite to replace it".into()),
    }
}

/// Directories made for a file that has not arrived. Removal takes only empty
/// ones, the innermost first.
struct Made(Vec<(OwnedFd, String)>);

impl Drop for Made {
    fn drop(&mut self) {
        for (dir, name) in self.0.iter().rev() {
            let _ = rustix::fs::unlinkat(dir, name.as_str(), AtFlags::REMOVEDIR);
        }
    }
}

/// The temporary file's name. After a successful rename it no longer exists.
struct Part {
    dir: OwnedFd,
    name: String,
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(&self.dir, self.name.as_str(), AtFlags::empty());
    }
}

/// Removes everything it made unless [`Self::place`] succeeds.
pub(super) struct Destination {
    pub file: File,
    // Dropped in this order: the file's name goes before its directories.
    part: Part,
    made: Made,
    name: String,
    overwrite: bool,
}

impl Destination {
    /// Give the complete file its final name.
    pub fn place(mut self) -> Result<(), Refused> {
        self.file.sync_all()?;
        may_place(&self.part.dir, &self.name, self.overwrite)?;
        let flags = if self.overwrite {
            // Replaces the name itself, so even a link that has just appeared
            // there is not followed.
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        rustix::fs::renameat_with(
            &self.part.dir,
            self.part.name.as_str(),
            &self.part.dir,
            self.name.as_str(),
            flags,
        )
        .map_err(refused)?;
        self.made.0.clear();
        Ok(())
    }
}
