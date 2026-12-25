//! The only code in simple mode that creates or deletes files.
//!
//! Every VM has one directory, `STATE/vms/<id>`, reached only relative to the
//! held `vms` descriptor and never by joining caller input into a path.
//! Removal unlinks a fixed list of names and then the empty directory. There
//! is no recursive delete, no link is followed, and a directory that lacks
//! this mode's own record or holds an unknown entry is left untouched.
use crate::vm::Id;
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

const RECORD: &str = "record.json";
const CREATOR: &str = "arxcovo-simple-vm";
pub(super) const DISK: &str = "disk.qcow2";
pub(super) const VARS: &str = "vars.fd";
pub(super) const SEED: &str = "seed.iso";
pub(super) const SOCKETS: [&str; 3] = ["agent.sock", "stdout.sock", "stderr.sock"];
const FILES: [&str; 6] = [DISK, VARS, SEED, SOCKETS[0], SOCKETS[1], SOCKETS[2]];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    created_by: String,
    id: String,
}

pub(super) struct Scratch {
    root: OwnedFd,
    path: PathBuf,
}

/// Strict: exactly 32 lowercase hex digits.
pub(super) fn parse_id(value: &str) -> Option<Id> {
    let mut id = [0; 16];
    (value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| hex::decode_to_slice(value, &mut id).ok())??;
    Some(id)
}

fn open_dir(at: impl std::os::fd::AsFd, name: impl rustix::path::Arg) -> Result<OwnedFd> {
    Ok(rustix::fs::openat(
        at,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn require_private_dir(dir: &OwnedFd) -> Result<rustix::fs::Stat> {
    let stat = rustix::fs::fstat(dir)?;
    ensure!(
        stat.st_uid == crate::unix_ffi::effective_uid() && stat.st_mode & 0o077 == 0,
        "not a private directory of this login"
    );
    Ok(stat)
}

impl Scratch {
    pub fn open(state_dir: &Path) -> Result<Self> {
        let state = open_dir(CWD, state_dir)?;
        require_private_dir(&state)?;
        match rustix::fs::mkdirat(&state, "vms", Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let root = open_dir(&state, "vms").context("STATE/vms is not a plain directory")?;
        require_private_dir(&root)?;
        Ok(Self {
            root,
            path: state_dir.join("vms"),
        })
    }

    /// A fresh directory whose first file is the record that permits removal.
    pub fn create(&self, id: Id) -> Result<PathBuf> {
        let name = hex::encode(id);
        rustix::fs::mkdirat(&self.root, name.as_str(), Mode::RWXU)?;
        let dir = open_dir(&self.root, name.as_str())?;
        let record = serde_json::to_vec(&Record {
            created_by: CREATOR.into(),
            id: name.clone(),
        })?;
        let written = rustix::fs::openat(
            &dir,
            RECORD,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(std::io::Error::from)
        .and_then(|file| File::from(file).write_all(&record));
        if let Err(error) = written {
            // Only our own just-made names; anything else keeps the directory.
            let _ = rustix::fs::unlinkat(&dir, RECORD, AtFlags::empty());
            let _ = rustix::fs::unlinkat(&self.root, name.as_str(), AtFlags::REMOVEDIR);
            return Err(error.into());
        }
        Ok(self.path.join(name))
    }

    /// Checks everything before the first unlink. Repeatable after a failure.
    pub fn remove(&self, id: Id) -> Result<()> {
        let name = hex::encode(id);
        let dir = match rustix::fs::openat(
            &self.root,
            name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir) => dir,
            Err(Errno::NOENT) => return Ok(()),
            Err(error) => bail!("VM directory refused: {error}"),
        };
        let stat = require_private_dir(&dir)?;
        ensure!(
            stat.st_dev == rustix::fs::fstat(&self.root)?.st_dev,
            "VM directory is on another filesystem"
        );
        let mut entries = Vec::new();
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            match entry.file_name().to_str() {
                Ok("." | "..") => {}
                Ok(name) if name == RECORD || FILES.contains(&name) => {
                    let kind = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                    ensure!(
                        matches!(
                            FileType::from_raw_mode(kind.st_mode),
                            FileType::RegularFile | FileType::Socket
                        ),
                        "VM directory holds a link or another unexpected object"
                    );
                    entries.push(name.to_owned());
                }
                _ => bail!("VM directory holds an entry this mode did not create"),
            }
        }
        // An empty directory is what an interrupted removal leaves behind.
        if !entries.is_empty() {
            let mut text = String::new();
            File::from(
                rustix::fs::openat(
                    &dir,
                    RECORD,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .context("VM record missing")?,
            )
            .take(4096)
            .read_to_string(&mut text)?;
            let record: Record = serde_json::from_str(&text).context("VM record invalid")?;
            ensure!(
                record.created_by == CREATOR && record.id == name,
                "VM record does not match its directory"
            );
        }
        // The record goes last, so an interrupted removal can be repeated.
        entries.sort_by_key(|entry| entry == RECORD);
        for entry in entries {
            rustix::fs::unlinkat(&dir, entry.as_str(), AtFlags::empty())?;
        }
        rustix::fs::unlinkat(&self.root, name.as_str(), AtFlags::REMOVEDIR)?;
        Ok(())
    }

    /// Directories left by a daemon that did not shut down cleanly.
    pub fn leftovers(&self) -> Result<Vec<Id>> {
        let mut ids = Vec::new();
        for entry in Dir::read_from(&self.root)? {
            let entry = entry?;
            match entry.file_name().to_str() {
                Ok("." | "..") => {}
                name => ids.push(
                    name.ok()
                        .and_then(parse_id)
                        .context("STATE/vms holds an entry this mode did not create")?,
                ),
            }
        }
        Ok(ids)
    }

    /// QEMU holds locks on its disk for as long as it lives.
    pub fn in_use(&self, id: Id) -> Result<bool> {
        let disk = match rustix::fs::openat(
            &self.root,
            format!("{}/{DISK}", hex::encode(id)),
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(disk) => disk,
            Err(Errno::NOENT) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        match rustix::fs::fcntl_lock(&disk, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(false),
            Err(Errno::ACCESS | Errno::AGAIN) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }

    pub fn free_bytes(&self) -> Result<u64> {
        let stat = rustix::fs::fstatvfs(&self.root)?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }
}

const CLUSTER: u64 = 65_536;

/// An empty qcow2 v3 overlay of `size` bytes: header, refcount table, one
/// refcount block and a zero L1 table. It names no backing file; the launcher
/// attaches the pinned image by node name, read-only.
pub(super) fn empty_overlay(size: u64) -> Vec<u8> {
    let l1_entries = size.div_ceil(CLUSTER * (CLUSTER / 8));
    assert!(
        l1_entries * 8 <= CLUSTER,
        "overlay larger than one L1 cluster"
    );
    let mut image = vec![0; 4 * usize::try_from(CLUSTER).expect("small constant")];
    let mut at = 0;
    let mut put = |bytes: &[u8]| {
        image[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    put(b"QFI\xfb");
    put(&3_u32.to_be_bytes()); // version
    put(&[0; 12]); // no backing file
    put(&16_u32.to_be_bytes()); // cluster bits
    put(&size.to_be_bytes());
    put(&0_u32.to_be_bytes()); // no encryption
    put(&u32::try_from(l1_entries)
        .expect("bounded above")
        .to_be_bytes());
    put(&(3 * CLUSTER).to_be_bytes()); // L1 table
    put(&CLUSTER.to_be_bytes()); // refcount table
    put(&1_u32.to_be_bytes());
    put(&[0; 12 + 24]); // no snapshots, no feature bits
    put(&4_u32.to_be_bytes()); // 16-bit refcounts
    put(&104_u32.to_be_bytes()); // header length; a zero extension follows
    let cluster = usize::try_from(CLUSTER).expect("small constant");
    image[cluster..cluster + 8].copy_from_slice(&(2 * CLUSTER).to_be_bytes());
    for used in 0..4 {
        image[2 * cluster + 2 * used + 1] = 1;
    }
    image
}
