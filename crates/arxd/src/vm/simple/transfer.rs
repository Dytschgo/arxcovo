//! The one host directory that files may pass through, `transfer_dir`.
//!
//! Every name a caller gives is walked one component at a time from the held
//! directory, and no link is followed, so nothing outside is reached. The
//! errors never contain a host path.
use super::{
    dir::{Dir, Fault, Kind},
    host::Refused,
};
use anyhow::{Context, Result};
use arx_guest::simple::MAX_TRANSFER_BYTES;
use std::{fs::File, path::Path};

pub(super) const MAX_HOST_PATH: usize = 1024;

pub(super) struct TransferDir(Dir);

/// Names that Windows would read as something else than a plain file name:
/// a drive, an alternate stream, a wildcard, a device, or a shorter name.
#[cfg(any(windows, test))]
pub(super) fn windows_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let stem = stem.to_uppercase();
    let numbered = ["COM", "LPT"].iter().any(|port| {
        stem.strip_prefix(port).is_some_and(|rest| {
            let mut rest = rest.chars();
            matches!(rest.next(), Some('0'..='9' | '¹' | '²' | '³')) && rest.next().is_none()
        })
    });
    !name.ends_with(['.', ' '])
        && !name.contains(['<', '>', ':', '"', '|', '?', '*'])
        && !numbered
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
}

/// The components of a caller's relative path.
pub(super) fn parts(host_path: &str) -> Result<Vec<&str>, Refused> {
    let parts: Vec<_> = host_path.split('/').collect();
    if host_path.len() > MAX_HOST_PATH
        || host_path.contains(|c: char| c == '\\' || c.is_control())
        || parts.iter().any(|part| matches!(*part, "" | "." | ".."))
    {
        return Err("host_path must be a plain relative path inside the transfer directory".into());
    }
    #[cfg(windows)]
    if !parts.iter().all(|part| windows_name(part)) {
        return Err("host_path must be a plain relative path of valid Windows file names".into());
    }
    Ok(parts)
}

fn refused(fault: Fault) -> Refused {
    match fault {
        Fault::Missing => "host_path does not exist in the transfer directory".into(),
        Fault::NotPlain => {
            "host_path passes through a symbolic link or something else that is not a directory"
                .into()
        }
        Fault::Exists => "host_path already exists; set overwrite to replace it".into(),
        Fault::Other(error) => Refused(format!("host_path refused: {error}")),
    }
}

impl TransferDir {
    pub fn open(path: &Path) -> Result<Self> {
        Dir::open(path).map(Self).context("transfer_dir refused")
    }

    pub fn root(&self) -> &Dir {
        &self.0
    }

    /// An existing regular file and its size.
    pub fn source(&self, host_path: &str) -> Result<(File, u64), Refused> {
        let parts = parts(host_path)?;
        let (name, parents) = parts.split_last().ok_or("host_path is empty")?;
        let mut dir = self.0.try_clone()?;
        for parent in parents {
            dir = dir.dir(parent).map_err(refused)?;
        }
        let file = dir.read(name).map_err(|fault| match fault {
            Fault::NotPlain => "host_path is a symbolic link".into(),
            fault => refused(fault),
        })?;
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
            match dir.make_dir(parent) {
                Ok(()) => made.0.push((dir.try_clone()?, (*parent).to_owned())),
                Err(Fault::Exists) => {}
                Err(error) => return Err(refused(error)),
            }
            dir = dir.dir(parent).map_err(refused)?;
        }
        may_place(&dir, name, overwrite)?;
        let mut id = [0; 8];
        getrandom::fill(&mut id).map_err(|_| Refused("no randomness for a name".into()))?;
        let part = format!(".arxcovo-{}.part", hex::encode(id));
        let file = dir.create(&part).map_err(refused)?;
        Ok(Destination {
            file,
            part: Part { dir, name: part },
            name: (*name).to_owned(),
            overwrite,
            made,
        })
    }
}

/// Whatever `overwrite` says, only a regular file is ever replaced.
fn may_place(dir: &Dir, name: &str, overwrite: bool) -> Result<(), Refused> {
    match dir.kind(name) {
        Err(Fault::Missing) => Ok(()),
        Err(fault) => Err(refused(fault)),
        Ok(kind) if kind != Kind::File => Err("host_path exists and is not a regular file".into()),
        Ok(_) if overwrite => Ok(()),
        Ok(_) => Err(refused(Fault::Exists)),
    }
}

/// Directories made for a file that has not arrived. Removal takes only empty
/// ones, the innermost first.
struct Made(Vec<(Dir, String)>);

impl Drop for Made {
    fn drop(&mut self) {
        // One at a time: Windows removes no directory that is still held.
        while let Some((dir, name)) = self.0.pop() {
            let _ = dir.remove_dir(&name);
        }
    }
}

/// The temporary file's name. After a successful rename it no longer exists.
struct Part {
    dir: Dir,
    name: String,
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = self.dir.remove_file(&self.name);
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
        self.part
            .dir
            .rename(&self.part.name, &self.name, self.overwrite)
            .map_err(refused)?;
        self.made.0.clear();
        Ok(())
    }
}
