//! The static VM's directory, `STATE/static/<name>`. It outlives the VM's
//! machine and `arxd`, and nothing in this program can delete it: this module
//! removes only leftover sockets and its own unfinished copies, and no other
//! module gets its handle.
use super::{
    IMAGE_SHA256,
    dir::{Dir, Fault, Kind},
    scratch::{CREATOR, DISK, RECORD, SEED, VARS, empty_overlay, materialized, parse_id},
};
use crate::vm::Id;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

const ROOT: &str = "static";
const KIND: &str = "static";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    created_by: String,
    kind: String,
    name: String,
    /// Stays the same for good. The guest derives its identity from it, so a
    /// later boot does not repeat the first one's setup.
    id: String,
    /// The disk holds only the differences from this image.
    image_sha256: String,
}

pub(super) struct Home {
    dir: Dir,
    path: PathBuf,
    id: Id,
    image: String,
}

fn enter(parent: &Dir, name: &str) -> Result<Dir> {
    match parent.make_dir(name) {
        Ok(()) | Err(Fault::Exists) => {}
        Err(error) => return Err(error.into()),
    }
    let dir = parent.dir(name)?;
    dir.require_private()?;
    ensure!(
        dir.same_volume(parent)?,
        "the static VM's directory is on another filesystem"
    );
    Ok(dir)
}

fn missing(dir: &Dir, name: &str) -> Result<bool> {
    match dir.kind(name) {
        Ok(Kind::File) => Ok(false),
        Ok(_) => anyhow::bail!("{name} is not a regular file"),
        Err(Fault::Missing) => Ok(true),
        Err(error) => Err(error.into()),
    }
}

/// `name` appears whole or not at all, whenever this is interrupted.
fn place(dir: &Dir, name: &str, bytes: &[u8], replace: bool) -> Result<()> {
    let unfinished = format!("{name}.new");
    if !missing(dir, &unfinished)? {
        dir.remove_file(&unfinished)?;
    }
    let mut file = dir.create(&unfinished)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    Ok(dir.rename(&unfinished, name, replace)?)
}

impl Home {
    /// The directory of `name`, a checked plain name, made on first use.
    pub fn open(state: &Dir, state_dir: &Path, name: &str) -> Result<Self> {
        let dir = enter(&enter(state, ROOT)?, name)?;
        if missing(&dir, RECORD)? {
            ensure!(
                missing(&dir, DISK)?,
                "the static VM's disk has no record; it is left as it is"
            );
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| anyhow::anyhow!("no randomness for an ID"))?;
            let record = serde_json::to_vec(&Record {
                created_by: CREATOR.into(),
                kind: KIND.into(),
                name: name.into(),
                id: hex::encode(id),
                image_sha256: IMAGE_SHA256.into(),
            })?;
            place(&dir, RECORD, &record, false)?;
        }
        let mut text = String::new();
        dir.read(RECORD)?.take(4096).read_to_string(&mut text)?;
        let record: Record =
            serde_json::from_str(&text).context("the static VM's record is invalid")?;
        let id = parse_id(&record.id)
            .filter(|_| record.created_by == CREATOR && record.kind == KIND && record.name == name);
        Ok(Self {
            id: id.context("the static VM's record does not match its directory")?,
            image: record.image_sha256,
            path: state_dir.join(ROOT).join(name),
            dir,
        })
    }

    pub fn id(&self) -> Id {
        self.id
    }

    /// Only to look at the filesystem that the disk is on.
    pub fn dir(&self) -> &Dir {
        &self.dir
    }

    /// The size that the guest sees, or `None` before the first start.
    pub fn disk_bytes(&self) -> Result<Option<u64>> {
        if missing(&self.dir, DISK)? {
            return Ok(None);
        }
        let mut head = [0; 32];
        self.dir
            .read(DISK)?
            .read_exact(&mut head)
            .context("the static VM's disk is unreadable")?;
        let (magic, size) = (&head[..4], &head[24..]);
        ensure!(
            magic == b"QFI\xfb",
            "the static VM's disk is not a qcow2 image"
        );
        Ok(Some(u64::from_be_bytes(size.try_into()?)))
    }

    /// Bytes that the disk already takes on the host.
    pub fn materialized(&self) -> u64 {
        materialized(&self.dir)
    }

    /// Whether a machine still has the disk open.
    pub fn in_use(&self) -> Result<bool> {
        match self.dir.in_use(DISK) {
            Err(Fault::Missing) => Ok(false),
            used => Ok(used?),
        }
    }

    /// Get ready for the next start and return the directory. The disk and the
    /// firmware's variables are made only if there are none; the seed is not
    /// the VM's data and always new. Call it only while no machine runs.
    pub fn prepare(&self, seed: &[u8], vars: &[u8], disk_bytes: u64) -> Result<PathBuf> {
        ensure!(
            self.image == IMAGE_SHA256,
            "the static VM's disk belongs to another release of the Ubuntu image"
        );
        self.clear_sockets()?;
        place(&self.dir, SEED, seed, true)?;
        if missing(&self.dir, VARS)? {
            place(&self.dir, VARS, vars, false)?;
        }
        if missing(&self.dir, DISK)? {
            place(&self.dir, DISK, &empty_overlay(disk_bytes), false)?;
        }
        Ok(self.path.clone())
    }

    /// Sockets left by a machine that has ended.
    #[cfg(unix)]
    fn clear_sockets(&self) -> Result<()> {
        use super::scratch::{EGRESS, INGRESS, SOCKETS};
        for name in SOCKETS.into_iter().chain([EGRESS, INGRESS]) {
            match self.dir.kind(name) {
                Ok(Kind::Socket) => self.dir.remove_file(name)?,
                Ok(_) => anyhow::bail!("{name} is not a socket"),
                Err(Fault::Missing) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// Windows named pipes are not files.
    #[cfg(windows)]
    fn clear_sockets(&self) -> Result<()> {
        self.dir.require_private()
    }
}
