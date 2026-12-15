//! The sealed fixed memfd cell of the launch slot (ADR 0101 S1, D2-2 C2).
//!
//! One page, created `CLOEXEC | ALLOW_SEALING`, holds an 8-byte kind header and one aligned
//! 64-bit word. The creating process keeps the only writable mapping, marked
//! `MADV_DONTFORK` and verified as such in `/proc/self/smaps` before any clone, so no child
//! ever inherits it. The descriptor is then sealed `SHRINK | GROW | FUTURE_WRITE | SEAL`
//! and the seals read back before any reader exists: nobody, the writer included, can map
//! it writable again, `write` it or resize it. Each reader gets an independent `O_RDONLY`
//! open file description, never a duplicate of the writer's.
//!
//! The same cell serves the eligibility snapshot (S1) and the per-registration generation
//! object of record 8 (the C4 lock inode). **Unverified on real hardware.**

use anyhow::{Result, ensure};
use rustix::{
    fs::{self, MemfdFlags, Mode, OFlags, SealFlags},
    mm::{self, Advice, MapFlags, ProtFlags},
};
use std::{
    io::Read,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    sync::atomic::{AtomicU64, Ordering},
};

/// The cell size: one page.
pub(crate) const CELL_SIZE: u64 = 4096;
/// The seals every shared cell carries.
pub(crate) const SEALS: SealFlags = SealFlags::SHRINK
    .union(SealFlags::GROW)
    .union(SealFlags::FUTURE_WRITE)
    .union(SealFlags::SEAL);
const SMAPS_MAX: u64 = 16 * 1024 * 1024;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;

/// What a cell holds, as its 8-byte header says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CellKind {
    /// The eligibility snapshot word.
    Eligibility,
    /// A registration generation.
    Generation,
}

impl CellKind {
    const fn header(self) -> [u8; 8] {
        match self {
            Self::Eligibility => *b"ARXELIG1",
            Self::Generation => *b"ARXGENR1",
        }
    }
}

/// The sole writer of one sealed cell.
pub(crate) struct SealedCell {
    memfd: OwnedFd,
    /// The mapping's address, for `smaps` and the single unmap in `Drop`.
    map: usize,
    /// The word inside the mapping. Never handed out beyond a borrow of `self`, so it never
    /// outlives the mapping despite its spelled lifetime.
    word: &'static AtomicU64,
}

impl SealedCell {
    /// Creates, maps, `DONTFORK`s, verifies and seals a cell holding `initial`.
    ///
    /// # Errors
    ///
    /// Any kernel refusal, a mapping `smaps` does not show as `dc`, or seals that do not read
    /// back exactly.
    pub(crate) fn create(kind: CellKind, initial: u64) -> Result<Self> {
        let memfd = fs::memfd_create(
            "arxd-launch-cell",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?;
        fs::ftruncate(&memfd, CELL_SIZE)?;
        let len = usize::try_from(CELL_SIZE)?;
        // SAFETY: a fresh shared mapping of the whole `CELL_SIZE` memfd at a kernel-chosen
        // address aliases no Rust object. `madvise` applies only to that new range. Both
        // results are checked; on any failure the range is unmapped before returning, and on
        // success the pointer is owned by the returned cell, which unmaps it exactly once in
        // `Drop`; the word reference is only ever lent out for a borrow of the cell. The
        // header and word are written through the fresh mapping before any reader or shared
        // reference exists, and the word is page offset 8, so 8-aligned for `AtomicU64`.
        let (map, word) = unsafe {
            let raw = mm::mmap(
                std::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &memfd,
                0,
            )?;
            if let Err(error) = mm::madvise(raw, len, Advice::LinuxDontFork) {
                let _ = mm::munmap(raw, len);
                return Err(error.into());
            }
            let base = raw.cast::<u8>();
            base.copy_from_nonoverlapping(kind.header().as_ptr(), 8);
            let word = base.add(8).cast::<u64>();
            word.write(initial);
            (raw as usize, AtomicU64::from_ptr(word))
        };
        let cell = Self { memfd, map, word };
        cell.verify_dontfork()?;
        fs::fcntl_add_seals(&cell.memfd, SEALS)?;
        ensure!(
            fs::fcntl_get_seals(&cell.memfd)? == SEALS,
            "launch cell seals"
        );
        Ok(cell)
    }

    fn word(&self) -> &AtomicU64 {
        self.word
    }

    /// Commits one whole word.
    pub(crate) fn store(&self, word: u64) {
        self.word().store(word, Ordering::Release);
    }

    /// Commits one whole word and orders it before every later lock or syscall of this
    /// thread (C4: a revocation's `Closing` precedes its exclusive drain).
    pub(crate) fn publish(&self, word: u64) {
        self.word().store(word, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
    }

    /// The current word, as this writer sees it.
    pub(crate) fn load(&self) -> u64 {
        self.word().load(Ordering::Acquire)
    }

    /// A fresh, independent `O_RDONLY | O_CLOEXEC` open file description of the cell: for a
    /// reader, or for the supervisor's separate lock description. Never the writer's.
    ///
    /// # Errors
    ///
    /// The reopen fails or names another inode.
    pub(crate) fn open_read_only(&self) -> Result<OwnedFd> {
        let reader = fs::open(
            format!("/proc/self/fd/{}", self.memfd.as_raw_fd()),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        ensure!(
            identity(&reader)? == identity(&self.memfd)?,
            "launch cell reopen"
        );
        Ok(reader)
    }

    /// `(device, inode, size)` of the cell.
    ///
    /// # Errors
    ///
    /// `fstat` fails.
    pub(crate) fn identity(&self) -> Result<(u64, u64, u64)> {
        identity(&self.memfd)
    }

    fn verify_dontfork(&self) -> Result<()> {
        let start = self.map;
        let smaps = fs::open(
            "/proc/self/smaps",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        let magic = fs::fstatfs(&smaps)?.f_type as u64;
        ensure!(magic == PROC_SUPER_MAGIC, "smaps procfs");
        let mut text = String::new();
        std::fs::File::from(smaps)
            .take(SMAPS_MAX + 1)
            .read_to_string(&mut text)?;
        ensure!((text.len() as u64) <= SMAPS_MAX, "smaps bound");
        ensure!(
            dontfork_in_smaps(&text, start),
            "launch cell is not MADV_DONTFORK"
        );
        Ok(())
    }
}

impl Drop for SealedCell {
    fn drop(&mut self) {
        let len = usize::try_from(CELL_SIZE).unwrap_or(0);
        // SAFETY: `map` is the live mapping `create` made, of `CELL_SIZE` bytes; the only
        // reference into it, `word`, is lent out solely for borrows of `self`, and this is the
        // only unmap.
        unsafe {
            let _ = mm::munmap(self.map as *mut std::ffi::c_void, len);
        }
    }
}

/// `(device, inode, size)` of a descriptor.
///
/// # Errors
///
/// `fstat` fails.
pub(crate) fn identity(fd: impl AsFd) -> Result<(u64, u64, u64)> {
    let st = fs::fstat(fd)?;
    Ok((st.st_dev, st.st_ino, u64::try_from(st.st_size)?))
}

/// A received cell, checked: a sealed `CELL_SIZE` regular memfd opened read-only, with the
/// expected identity and kind; returns its word.
///
/// # Errors
///
/// Any mismatch.
pub(crate) fn check_received(
    fd: BorrowedFd<'_>,
    kind: CellKind,
    expected: (u64, u64, u64),
) -> Result<u64> {
    let st = fs::fstat(fd)?;
    ensure!(
        fs::FileType::from_raw_mode(st.st_mode) == fs::FileType::RegularFile,
        "cell type"
    );
    ensure!(
        identity(fd)? == expected && expected.2 == CELL_SIZE,
        "cell identity"
    );
    ensure!(fs::fcntl_get_seals(fd)? == SEALS, "cell seals");
    let flags = fs::fcntl_getfl(fd)?;
    ensure!(
        flags & OFlags::ACCMODE == OFlags::RDONLY,
        "cell access mode"
    );
    read_word(fd, kind)
}

/// The header and word of a cell by one exact 16-byte `pread`: a short read or another
/// kind refuses. A concurrent store can tear the copied word, so its encoding must detect
/// tears; this proves no publication order by itself (C4 orders through the cell's lock).
///
/// # Errors
///
/// A failed or short read, or another kind's header.
pub(crate) fn read_word(fd: BorrowedFd<'_>, kind: CellKind) -> Result<u64> {
    let mut page = [0_u8; 16];
    ensure!(
        rustix::io::pread(fd, &mut page, 0)? == page.len(),
        "cell read"
    );
    ensure!(page[..8] == kind.header(), "cell kind");
    Ok(u64::from_ne_bytes(page[8..].try_into()?))
}

/// The `smaps` entry starting at `start` lists `dc` (`MADV_DONTFORK`) in its `VmFlags`.
fn dontfork_in_smaps(text: &str, start: usize) -> bool {
    let header = format!("{start:x}-");
    let mut lines = text.lines().skip_while(|line| !line.starts_with(&header));
    if lines.next().is_none() {
        return false;
    }
    lines
        .take_while(|line| !line.starts_with(|c: char| c.is_ascii_hexdigit()) || line.contains(':'))
        .find_map(|line| line.strip_prefix("VmFlags:"))
        .is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "dc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smaps_dontfork_is_found_only_for_the_named_mapping() {
        let text = "7f00-7f01 rw-s 00000000 00:01 5 /memfd:arxd-launch-cell (deleted)\nSize: 4 kB\nVmFlags: rd wr sh mr mw me ms dc sd\n7f02-7f03 rw-p 0 0:0 0\nVmFlags: rd wr\n";
        assert!(dontfork_in_smaps(text, 0x7f00));
        assert!(!dontfork_in_smaps(text, 0x7f02));
        assert!(!dontfork_in_smaps(text, 0x7f04));
        let no_dc = text.replace(" dc", "");
        assert!(!dontfork_in_smaps(&no_dc, 0x7f00));
    }

    #[test]
    fn a_cell_is_sealed_dontfork_and_read_only_to_every_reader() {
        let cell = SealedCell::create(CellKind::Generation, 41).unwrap();
        assert_eq!(cell.load(), 41);
        cell.store(42);
        let reader = cell.open_read_only().unwrap();
        let id = cell.identity().unwrap();
        assert_eq!(id.2, CELL_SIZE);
        assert_eq!(
            check_received(reader.as_fd(), CellKind::Generation, id).unwrap(),
            42
        );
        assert!(check_received(reader.as_fd(), CellKind::Eligibility, id).is_err());
        assert!(
            check_received(reader.as_fd(), CellKind::Generation, (id.0, id.1 + 1, id.2)).is_err()
        );
        // Sealed: no resize, no write, no new writable shared mapping, even for the writer.
        assert!(fs::ftruncate(&cell.memfd, CELL_SIZE * 2).is_err());
        assert!(rustix::io::pwrite(&cell.memfd, &[0; 8], 8).is_err());
        assert!(fs::fcntl_add_seals(&cell.memfd, SealFlags::WRITE).is_err());
        // A read-write reopen cannot write either.
        let rw = fs::open(
            format!("/proc/self/fd/{}", cell.memfd.as_raw_fd()),
            OFlags::RDWR | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert!(rustix::io::pwrite(&rw, &[0; 8], 8).is_err());
        assert!(
            check_received(rw.as_fd(), CellKind::Generation, id).is_err(),
            "rw access"
        );
        // The writer's mapping still commits, and readers see it.
        cell.store(43);
        assert_eq!(
            check_received(reader.as_fd(), CellKind::Generation, id).unwrap(),
            43
        );
    }
}
