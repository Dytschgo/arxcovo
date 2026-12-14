//! Held, no-follow verification of the installed release set on Linux.
//!
//! Every directory from the trust anchor (`/` in production) to the release
//! directory, the manifest and all three binaries are opened once with
//! `O_NOFOLLOW` and kept open. Policy and digests are checked through those
//! descriptors only. After hashing, each descriptor and its name are measured
//! again, so a concurrent rename, relink or in-place write refuses.
#![forbid(unsafe_code)]

use super::{Binary, Digest, MANIFEST_MAX, MANIFEST_NAME, Manifest, Object, Pins, ReleaseError};
use rustix::fs::{self, AtFlags, CWD, FileType, Mode, OFlags, StatxFlags};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::{CStr, OsStr},
    fs::File,
    os::unix::fs::FileExt,
    path::{Component, Path},
};

const ACL_ACCESS: &CStr = c"system.posix_acl_access";
const ACL_DEFAULT: &CStr = c"system.posix_acl_default";
/// The largest accepted release binary; bounds the hash work.
const BINARY_MAX: u64 = 512 * 1024 * 1024;
const RUNNING_IMAGE: &str = "/proc/self/exe";
/// [`super::LIBEXEC`] below `/`; a unit test keeps the two equal.
const LIBEXEC_RELATIVE: &str = "usr/local/libexec/arxcovo";
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
// NONBLOCK keeps a planted FIFO from blocking the open; it has no effect on
// regular files, and anything else is refused after the open.
const LEAF: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NOCTTY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const MASK: StatxFlags = StatxFlags::TYPE
    .union(StatxFlags::MODE)
    .union(StatxFlags::NLINK)
    .union(StatxFlags::UID)
    .union(StatxFlags::GID)
    .union(StatxFlags::INO)
    .union(StatxFlags::SIZE)
    .union(StatxFlags::MTIME)
    .union(StatxFlags::CTIME)
    .union(StatxFlags::MNT_ID);

/// The owner every held object must have: root in production.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpectedOwner {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

impl ExpectedOwner {
    pub(crate) const ROOT: Self = Self { uid: 0, gid: 0 };
}

/// Where the release set lives. Outside tests only [`ReleaseLayout::INSTALLED`]
/// exists, so production cannot verify a caller-chosen tree.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReleaseLayout<'a> {
    /// The trust anchor, opened as is and itself checked.
    root: &'a str,
    /// Normal components below `root`, walked with `O_NOFOLLOW`.
    libexec: &'a str,
    owner: ExpectedOwner,
}

impl ReleaseLayout<'static> {
    pub(crate) const INSTALLED: Self = Self {
        root: "/",
        libexec: LIBEXEC_RELATIVE,
        owner: ExpectedOwner::ROOT,
    };
}

#[cfg(test)]
impl<'a> ReleaseLayout<'a> {
    pub(crate) fn for_test(root: &'a str, libexec: &'a str, owner: ExpectedOwner) -> Self {
        Self {
            root,
            libexec,
            owner,
        }
    }
}

/// Which binary the running process must be.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Running<'a> {
    pub(crate) binary: Binary,
    /// `/proc/self/exe` outside tests. Opened following links, since the
    /// procfs entry is a magic link; its inode must equal the held binary's.
    pub(crate) image: &'a str,
}

impl Running<'static> {
    const fn current(binary: Binary) -> Self {
        Self {
            binary,
            image: RUNNING_IMAGE,
        }
    }
}

/// A verified release set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub manifest: Manifest,
    /// SHA-256 of the exact manifest bytes: the release identity.
    pub release: Digest,
}

/// Verify the installed release set against the compiled digests.
///
/// # Errors
///
/// Any [`ReleaseError`]; [`ReleaseError::UnpinnedReleaseBuild`] in every
/// development build.
pub fn verify_release() -> Result<Verified, ReleaseError> {
    verify(Pins::COMPILED, &ReleaseLayout::INSTALLED, None)
}

/// [`verify_release`], and the running process must be the installed `arxd`.
///
/// # Errors
///
/// As [`verify_release`], or [`ReleaseError::RunningImage`].
pub fn verify_running_arxd() -> Result<Verified, ReleaseError> {
    verify(
        Pins::COMPILED,
        &ReleaseLayout::INSTALLED,
        Some(Running::current(Binary::Arxd)),
    )
}

/// For `arx-lookup`: [`verify_release`], and the running process must be the
/// installed `arx-lookup`. This also checks `arxd` against the manifest.
///
/// # Errors
///
/// As [`verify_release`], or [`ReleaseError::RunningImage`].
pub fn verify_for_lookup() -> Result<Verified, ReleaseError> {
    verify(
        Pins::COMPILED,
        &ReleaseLayout::INSTALLED,
        Some(Running::current(Binary::Lookup)),
    )
}

/// The verifier. `pins` are refused before any filesystem access when
/// either is `None`.
pub(crate) fn verify(
    pins: Pins,
    layout: &ReleaseLayout<'_>,
    running: Option<Running<'_>>,
) -> Result<Verified, ReleaseError> {
    let (b1_pin, lookup_pin) = pins.require()?;
    let chain = Chain::open(layout)?;
    let directory = chain.release();
    let manifest = Held::open(directory, MANIFEST_NAME, Object::Manifest, layout.owner)?;
    let mut binaries = Vec::with_capacity(Binary::ALL.len());
    for binary in Binary::ALL {
        binaries.push(Held::open(
            directory,
            binary.name(),
            Object::Binary(binary),
            layout.owner,
        )?);
    }

    let bytes = manifest.read(MANIFEST_MAX)?;
    let release: Digest = Sha256::digest(&bytes).into();
    let parsed = Manifest::parse(&bytes)?;
    for (binary, held) in Binary::ALL.into_iter().zip(&binaries) {
        let actual = held.hash()?;
        let compiled = match binary {
            Binary::B1 => Some(b1_pin),
            Binary::Lookup => Some(lookup_pin),
            Binary::Arxd => None,
        };
        if compiled.is_some_and(|pin| pin != actual) {
            return Err(ReleaseError::CompiledMismatch(binary));
        }
        if parsed.digest(binary) != actual {
            return Err(ReleaseError::ManifestMismatch(binary));
        }
    }
    if let Some(running) = running {
        let index = Binary::ALL
            .iter()
            .position(|binary| *binary == running.binary)
            .ok_or(ReleaseError::RunningImage(running.binary))?;
        check_running(running, &binaries[index], parsed.digest(running.binary))?;
    }

    chain.recheck()?;
    manifest.recheck(directory)?;
    for held in &binaries {
        held.recheck(directory)?;
    }
    Ok(Verified {
        manifest: parsed,
        release,
    })
}

fn check_running(running: Running<'_>, held: &Held, expected: Digest) -> Result<(), ReleaseError> {
    let refuse = ReleaseError::RunningImage(running.binary);
    let image = File::open(running.image).map_err(|_| refuse)?;
    // The same inode, so every measured fact must also be equal.
    let stamp = Stamp::of(&image).ok_or(refuse)?;
    if stamp != held.stamp {
        return Err(refuse);
    }
    if hash_file(&image, stamp.size, Object::Running)? != expected {
        return Err(refuse);
    }
    Ok(())
}

/// The identity and policy facts compared before and after hashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    mount: u64,
    device: (u32, u32),
    inode: u64,
    kind: FileType,
    mode: u32,
    links: u32,
    uid: u32,
    gid: u32,
    size: u64,
    modified: (i64, u32),
    changed: (i64, u32),
}

impl Stamp {
    fn of(file: &File) -> Option<Self> {
        Self::measured(&fs::statx(file, "", AtFlags::EMPTY_PATH, MASK).ok()?)
    }

    fn named<D: std::os::fd::AsFd>(parent: D, name: &OsStr) -> Option<Self> {
        Self::measured(&fs::statx(parent, name, AtFlags::SYMLINK_NOFOLLOW, MASK).ok()?)
    }

    fn measured(stat: &fs::Statx) -> Option<Self> {
        if !StatxFlags::from_bits_retain(stat.stx_mask).contains(MASK)
            || stat.stx_ino == 0
            || stat.stx_mnt_id == 0
        {
            return None;
        }
        let mode = u32::from(stat.stx_mode);
        Some(Self {
            mount: stat.stx_mnt_id,
            device: (stat.stx_dev_major, stat.stx_dev_minor),
            inode: stat.stx_ino,
            kind: FileType::from_raw_mode(mode),
            mode: mode & 0o7777,
            links: stat.stx_nlink,
            uid: stat.stx_uid,
            gid: stat.stx_gid,
            size: stat.stx_size,
            modified: (stat.stx_mtime.tv_sec, stat.stx_mtime.tv_nsec),
            changed: (stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec),
        })
    }
}

fn without_acl(file: &File, directory: bool) -> bool {
    let absent = |name| fs::fgetxattr_query(file, name) == Err(rustix::io::Errno::NODATA);
    absent(ACL_ACCESS) && (!directory || absent(ACL_DEFAULT))
}

/// The policy each object kind must meet.
fn trusted(object: Object, stamp: Stamp, owner: ExpectedOwner) -> bool {
    (stamp.uid, stamp.gid) == (owner.uid, owner.gid)
        && match object {
            Object::Ancestor => stamp.kind == FileType::Directory && stamp.mode & 0o022 == 0,
            Object::Manifest => {
                stamp.kind == FileType::RegularFile
                    && stamp.links == 1
                    && stamp.mode == 0o644
                    && stamp.size <= MANIFEST_MAX as u64
            }
            Object::Binary(_) => {
                stamp.kind == FileType::RegularFile
                    && stamp.links == 1
                    && stamp.mode & 0o7022 == 0
                    && stamp.mode & 0o100 != 0
                    && stamp.size <= BINARY_MAX
            }
            Object::Running => false,
        }
}

/// The held directories from the anchor to the release directory.
struct Chain {
    /// `(directory, name in its parent, stamp)`; the anchor's name is its path.
    links: Vec<(File, Box<OsStr>, Stamp)>,
}

impl Chain {
    fn open(layout: &ReleaseLayout<'_>) -> Result<Self, ReleaseError> {
        let untrusted = ReleaseError::Untrusted(Object::Ancestor);
        let root = Path::new(layout.root);
        if !root.is_absolute() {
            return Err(untrusted);
        }
        let mut parts = Vec::new();
        for part in Path::new(layout.libexec).components() {
            let Component::Normal(part) = part else {
                return Err(untrusted);
            };
            parts.push(part);
        }
        if parts.is_empty() {
            return Err(untrusted);
        }
        let anchor = open_directory(CWD, root.as_os_str())?;
        let mut links = vec![Self::checked(anchor, root.as_os_str(), layout.owner)?];
        for part in parts {
            let parent = &links.last().ok_or(untrusted)?.0;
            let next = open_directory(parent, part)?;
            links.push(Self::checked(next, part, layout.owner)?);
        }
        Ok(Self { links })
    }

    fn checked(
        file: File,
        name: &OsStr,
        owner: ExpectedOwner,
    ) -> Result<(File, Box<OsStr>, Stamp), ReleaseError> {
        let stamp = Stamp::of(&file).ok_or(ReleaseError::Unreadable(Object::Ancestor))?;
        if !trusted(Object::Ancestor, stamp, owner) || !without_acl(&file, true) {
            return Err(ReleaseError::Untrusted(Object::Ancestor));
        }
        Ok((file, name.into(), stamp))
    }

    fn release(&self) -> &File {
        // `open` refuses an empty walk, so the release directory exists.
        &self.links[self.links.len() - 1].0
    }

    fn recheck(&self) -> Result<(), ReleaseError> {
        let replaced = ReleaseError::Replaced(Object::Ancestor);
        for (index, (file, name, stamp)) in self.links.iter().enumerate() {
            let named = match index.checked_sub(1) {
                None => Stamp::named(CWD, name),
                Some(parent) => Stamp::named(&self.links[parent].0, name),
            };
            if Stamp::of(file) != Some(*stamp) || named != Some(*stamp) {
                return Err(replaced);
            }
        }
        Ok(())
    }
}

fn open_directory<D: std::os::fd::AsFd>(parent: D, name: &OsStr) -> Result<File, ReleaseError> {
    fs::openat(parent, name, DIRECTORY, Mode::empty())
        .map(File::from)
        .map_err(|errno| refusal(errno, Object::Ancestor))
}

fn refusal(errno: rustix::io::Errno, object: Object) -> ReleaseError {
    use rustix::io::Errno;
    if matches!(errno, Errno::LOOP | Errno::NOTDIR | Errno::ISDIR) {
        ReleaseError::Untrusted(object)
    } else {
        ReleaseError::Unreadable(object)
    }
}

/// One held release file.
struct Held {
    file: File,
    name: &'static str,
    object: Object,
    stamp: Stamp,
}

impl Held {
    fn open(
        directory: &File,
        name: &'static str,
        object: Object,
        owner: ExpectedOwner,
    ) -> Result<Self, ReleaseError> {
        let file: File = fs::openat(directory, name, LEAF, Mode::empty())
            .map_err(|errno| refusal(errno, object))?
            .into();
        let stamp = Stamp::of(&file).ok_or(ReleaseError::Unreadable(object))?;
        if !trusted(object, stamp, owner) || !without_acl(&file, false) {
            return Err(ReleaseError::Untrusted(object));
        }
        Ok(Self {
            file,
            name,
            object,
            stamp,
        })
    }

    fn read(&self, limit: usize) -> Result<Vec<u8>, ReleaseError> {
        let mut out = vec![0_u8; limit + 1];
        let mut filled = 0;
        while filled < out.len() {
            let offset =
                u64::try_from(filled).map_err(|_| ReleaseError::Unreadable(self.object))?;
            match self.file.read_at(&mut out[filled..], offset) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(ReleaseError::Unreadable(self.object)),
            }
        }
        out.truncate(filled);
        if u64::try_from(filled).ok() != Some(self.stamp.size) {
            return Err(ReleaseError::Replaced(self.object));
        }
        Ok(out)
    }

    fn hash(&self) -> Result<Digest, ReleaseError> {
        hash_file(&self.file, self.stamp.size, self.object)
    }

    fn recheck(&self, directory: &File) -> Result<(), ReleaseError> {
        let named = Stamp::named(directory, OsStr::new(self.name));
        if Stamp::of(&self.file) != Some(self.stamp) || named != Some(self.stamp) {
            return Err(ReleaseError::Replaced(self.object));
        }
        Ok(())
    }
}

/// Hash exactly `size` bytes through the descriptor; refuse any other length.
fn hash_file(file: &File, size: u64, object: Object) -> Result<Digest, ReleaseError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut offset = 0_u64;
    loop {
        match file.read_at(&mut buffer, offset) {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&buffer[..read]);
                offset = offset
                    .checked_add(u64::try_from(read).map_err(|_| ReleaseError::Unreadable(object))?)
                    .filter(|offset| *offset <= size)
                    .ok_or(ReleaseError::Replaced(object))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(ReleaseError::Unreadable(object)),
        }
    }
    if offset != size {
        return Err(ReleaseError::Replaced(object));
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;
