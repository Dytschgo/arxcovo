//! The v3 exact inactive public preimage of a tracked activation (spec §3 "Durable
//! sequence"): proven absence under the pinned parent, or the disabled file's exact bytes,
//! SHA-256, mode, owner and parent/leaf identity. The inverse compares the live file with this
//! journaled preimage before it may report `restored`; the daemon never writes `/etc`.
#![forbid(unsafe_code)]

use super::Preimage;
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};

/// The fixed public selection basename every journaled preimage names.
pub(crate) const PUBLIC_NAME: &str = "linux-test-vm.json";
const PUBLIC_MAX: usize = 16_384;

/// The disabled public selection file exactly as observed through the held-parent reader.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DisabledFile {
    pub(crate) bytes: Vec<u8>,
    pub(crate) sha256: [u8; 32],
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// `(device, inode)` of the single-link leaf.
    pub(crate) leaf: [u64; 2],
}

/// The exact inactive public preimage under its pinned parent `(device, inode)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PublicPreimage {
    pub(crate) parent: [u64; 2],
    pub(crate) file: Option<DisabledFile>,
}

impl PublicPreimage {
    /// The v2 intent's preimage kind: absence, or the disabled file's SHA-256.
    pub(crate) fn kind(&self) -> Preimage {
        self.file
            .as_ref()
            .map_or(Preimage::Absent, |f| Preimage::Disabled(f.sha256))
    }
}

fn identity(pair: [u64; 2]) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&pair[0].to_le_bytes());
    out[8..].copy_from_slice(&pair[1].to_le_bytes());
    out
}

fn pair(bytes: [u8; 16]) -> [u64; 2] {
    let (dev, ino) = bytes.split_at(8);
    let word = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap_or_default());
    [word(dev), word(ino)]
}

/// Journals the exact preimage of a tracked activation with its intent.
pub(crate) fn journal_public_preimage(
    tx: &Connection,
    digest: [u8; 32],
    p: &PublicPreimage,
) -> Result<()> {
    let f = p.file.as_ref();
    ensure!(
        p.parent != [0; 2]
            && f.is_none_or(|f| {
                f.leaf != [0; 2] && !f.bytes.is_empty() && f.bytes.len() <= PUBLIC_MAX
            }),
        "public preimage identity"
    );
    tx.execute(
        "INSERT INTO release_public_preimage_v3 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            digest,
            PUBLIC_NAME,
            identity(p.parent),
            if f.is_some() { "disabled" } else { "absent" },
            f.map(|f| identity(f.leaf)),
            f.map(|f| i64::from(f.mode)),
            f.map(|f| i64::from(f.uid)),
            f.map(|f| i64::from(f.gid)),
            f.map(|f| f.sha256),
            f.map(|f| f.bytes.clone()),
        ],
    )?;
    Ok(())
}

/// The journaled preimage of `digest`, or `None` for an untracked transaction.
pub(crate) fn load_public_preimage(
    db: &Connection,
    digest: [u8; 32],
) -> Result<Option<PublicPreimage>> {
    type Row = (
        [u8; 16],
        Option<[u8; 16]>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<[u8; 32]>,
        Option<Vec<u8>>,
    );
    let row: Option<Row> = db
        .query_row(
            "SELECT parent,leaf,mode,uid,gid,sha256,bytes FROM release_public_preimage_v3
             WHERE activation_digest=?1",
            [digest],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((parent, leaf, mode, uid, gid, sha256, bytes)) = row else {
        return Ok(None);
    };
    let file = match (leaf, mode, uid, gid, sha256, bytes) {
        (None, None, None, None, None, None) => None,
        (Some(leaf), Some(mode), Some(uid), Some(gid), Some(sha256), Some(bytes)) => {
            Some(DisabledFile {
                bytes,
                sha256,
                mode: u32::try_from(mode)?,
                uid: u32::try_from(uid)?,
                gid: u32::try_from(gid)?,
                leaf: pair(leaf),
            })
        }
        _ => bail!("journaled public preimage is torn"),
    };
    Ok(Some(PublicPreimage {
        parent: pair(parent),
        file,
    }))
}
