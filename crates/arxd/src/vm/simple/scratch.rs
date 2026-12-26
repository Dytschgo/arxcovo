//! The only code in simple mode that deletes a VM's files.
//!
//! Every throwaway VM has one directory, `STATE/vms/<id>`, reached only relative to the
//! held `vms` directory and never by joining caller input into a path.
//! Removal unlinks a fixed list of names and then the empty directory. There
//! is no recursive delete, no link is followed, and a directory that lacks
//! this mode's own record or holds an unknown entry is left untouched.
use super::dir::{Dir, Fault, Kind};
use crate::vm::Id;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub(super) const RECORD: &str = "record.json";
pub(super) const CREATOR: &str = "arxcovo-simple-vm";
pub(super) const DISK: &str = "disk.qcow2";
pub(super) const VARS: &str = "vars.fd";
pub(super) const SEED: &str = "seed.iso";
#[cfg(unix)]
pub(super) const SOCKETS: [&str; 3] = ["agent.sock", "stdout.sock", "stderr.sock"];
/// Only for a VM with internet access.
#[cfg(unix)]
pub(super) const EGRESS: &str = "egress.sock";
/// Only for the static VM, so it is never in a directory of this module.
#[cfg(unix)]
pub(super) const INGRESS: &str = "ingress.sock";
#[cfg(unix)]
const FILES: [&str; 7] = [DISK, VARS, SEED, SOCKETS[0], SOCKETS[1], SOCKETS[2], EGRESS];
/// Windows named pipes are not files.
#[cfg(windows)]
const FILES: [&str; 3] = [DISK, VARS, SEED];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    created_by: String,
    id: String,
}

pub(super) struct Scratch {
    root: Dir,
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

impl Scratch {
    pub fn open(state: &Dir, state_dir: &Path) -> Result<Self> {
        match state.make_dir("vms") {
            Ok(()) | Err(Fault::Exists) => {}
            Err(error) => return Err(error.into()),
        }
        let root = state
            .dir("vms")
            .context("STATE/vms is not a plain directory")?;
        root.require_private()?;
        Ok(Self {
            root,
            path: state_dir.join("vms"),
        })
    }

    /// Where every VM's files are.
    pub fn root(&self) -> &Dir {
        &self.root
    }

    /// A fresh directory whose first file is the record that permits removal.
    pub fn create(&self, id: Id) -> Result<PathBuf> {
        let name = hex::encode(id);
        self.root.make_dir(&name)?;
        let dir = self.root.dir(&name)?;
        let record = serde_json::to_vec(&Record {
            created_by: CREATOR.into(),
            id: name.clone(),
        })?;
        let written = dir
            .create(RECORD)
            .map_err(anyhow::Error::from)
            .and_then(|mut file| Ok(file.write_all(&record)?));
        if let Err(error) = written {
            // Only our own just-made names; anything else keeps the directory.
            let _ = dir.remove_file(RECORD);
            drop(dir);
            let _ = self.root.remove_dir(&name);
            return Err(error);
        }
        Ok(self.path.join(name))
    }

    /// Checks everything before the first unlink. Repeatable after a failure.
    pub fn remove(&self, id: Id) -> Result<()> {
        let name = hex::encode(id);
        let dir = match self.root.dir(&name) {
            Ok(dir) => dir,
            Err(Fault::Missing) => return Ok(()),
            Err(error) => bail!("VM directory refused: {error}"),
        };
        dir.require_private()?;
        ensure!(
            dir.same_volume(&self.root)?,
            "VM directory is on another filesystem"
        );
        let mut entries = Vec::new();
        for entry in dir.names()? {
            let entry = entry
                .filter(|name| name == RECORD || FILES.contains(&name.as_str()))
                .context("VM directory holds an entry this mode did not create")?;
            ensure!(
                dir.kind(&entry)? != Kind::Other,
                "VM directory holds a link or another unexpected object"
            );
            entries.push(entry);
        }
        // An empty directory is what an interrupted removal leaves behind.
        if !entries.is_empty() {
            let mut text = String::new();
            dir.read(RECORD)
                .context("VM record missing")?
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
            dir.remove_file(&entry)?;
        }
        // Windows removes no directory that is still held.
        drop(dir);
        self.root.remove_dir(&name)?;
        Ok(())
    }

    /// Directories left by a daemon that did not shut down cleanly.
    pub fn leftovers(&self) -> Result<Vec<Id>> {
        self.root
            .names()?
            .into_iter()
            .map(|name| {
                name.as_deref()
                    .and_then(parse_id)
                    .context("STATE/vms holds an entry this mode did not create")
            })
            .collect()
    }

    /// Bytes that the VM's disk already takes on the host.
    pub fn materialized(&self, id: Id) -> u64 {
        self.root
            .dir(&hex::encode(id))
            .map_or(0, |dir| materialized(&dir))
    }

    /// Whether a machine still has the VM's disk open.
    pub fn in_use(&self, id: Id) -> Result<bool> {
        let used = self
            .root
            .dir(&hex::encode(id))
            .and_then(|dir| dir.in_use(DISK));
        match used {
            Err(Fault::Missing) => Ok(false),
            used => Ok(used?),
        }
    }
}

/// 0 if that is unknown, which only makes a VM's future growth look larger.
pub(super) fn materialized(dir: &Dir) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        dir.read(DISK)
            .ok()
            .and_then(|disk| disk.metadata().ok())
            .map_or(0, |disk| disk.blocks().saturating_mul(512))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        dir.read(DISK)
            .ok()
            .and_then(|disk| crate::win32::file_standard(disk.as_handle()).ok())
            .and_then(|disk| u64::try_from(disk.AllocationSize).ok())
            .unwrap_or(0)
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
