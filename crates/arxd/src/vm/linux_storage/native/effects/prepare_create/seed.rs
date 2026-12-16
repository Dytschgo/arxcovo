//! Unsalted SHA-256 fs-verity, 4 KiB data and tree blocks (linux/fsverity.h).
#![forbid(unsafe_code)]

use super::{ArtifactPin, File, FileExt, Instant, Mode, OFlags, Result, UNCONFIRMED, ensure, fs};
use sha2::{Digest, Sha256};
use std::os::fd::AsFd;

const LIMIT: u64 = 64 << 20;

// Derive the expected descriptor from the sealed source, independently of
// the destination. At most 16,384 leaf hashes (512 KiB) are held at once.
pub(super) fn expected(source: &File, size: u64, by: Instant) -> Result<[u8; 32]> {
    ensure!((1..=LIMIT).contains(&size), UNCONFIRMED);
    let mut hashes = Vec::new();
    for offset in (0..size).step_by(4096) {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let mut block = [0; 4096];
        let n = usize::try_from((size - offset).min(4096))?;
        source.read_exact_at(&mut block[..n], offset)?;
        hashes.extend_from_slice(&Sha256::digest(block));
    }
    while hashes.len() > 32 {
        hashes.resize(hashes.len().next_multiple_of(4096), 0);
        let mut parents = Vec::new();
        for block in hashes.chunks_exact(4096) {
            parents.extend_from_slice(&Sha256::digest(block));
        }
        hashes = parents;
    }
    let mut descriptor = [0u8; 256];
    descriptor[..3].copy_from_slice(&[1, 1, 12]);
    descriptor[8..16].copy_from_slice(&size.to_le_bytes());
    descriptor[16..48].copy_from_slice(&hashes);
    Ok(Sha256::digest(descriptor).into())
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) enum SeedIo {
    EnableFailure,
    Measurement(Option<[u8; 32]>),
}

pub(super) fn seal(
    file: &File,
    slot: &File,
    pin: ArtifactPin,
    expected: [u8; 32],
    by: Instant,
    #[cfg(test)] io: Option<SeedIo>,
) -> Result<()> {
    ensure!(
        Instant::now() < by
            && !fs::fcntl_getfl(file)?.intersects(OFlags::PATH | OFlags::ACCMODE)
            && fs::fstat(file)?.st_mode & 0o7777 == 0o600,
        UNCONFIRMED
    );
    let enable = || crate::unix_ffi::storage::enable_seed_verity(file.as_fd());
    #[cfg(test)]
    match io {
        Some(SeedIo::EnableFailure) => return Err(UNCONFIRMED.into()),
        Some(SeedIo::Measurement(_)) => (),
        None => enable()?,
    }
    #[cfg(not(test))]
    enable()?;
    fs::fchmod(file, Mode::RUSR)?;
    file.sync_all()?;
    slot.sync_all()?;
    let stat = fs::fstat(file)?;
    ensure!(
        stat.st_nlink == 1
            && stat.st_mode & 0o7777 == 0o400
            && u64::try_from(stat.st_size)? == pin.size
            && pin.verify(file, LIMIT)?,
        UNCONFIRMED
    );
    let measure = || crate::vm::measure_verity(file);
    #[cfg(test)]
    let measured = match io {
        Some(SeedIo::Measurement(value)) => value,
        _ => measure(),
    };
    #[cfg(not(test))]
    let measured = measure();
    ensure!(
        measured == Some(expected) && Instant::now() < by,
        UNCONFIRMED
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_final_block_on_a_second_tree_level() {
        let source = tempfile::tempfile().unwrap();
        let size = 128 * 4096 + 1;
        source.set_len(size).unwrap();
        let digest = expected(
            &source,
            size,
            Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            hex::encode(digest),
            "e4143a5705610b7ad2eb85482cfc033c7062a89b9faf9118603f592d53fd10e0"
        );
    }
}
