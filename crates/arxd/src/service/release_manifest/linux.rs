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
const CAPABILITY: &CStr = c"security.capability";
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
struct Running<'a> {
    binary: Binary,
    /// `/proc/self/exe` outside tests. Opened following links, since the
    /// procfs entry is a magic link; its inode must equal the held binary's.
    image: &'a str,
}

/// What a verification trusts beyond the root-owned tree and manifest.
#[derive(Clone, Copy, Debug)]
enum Policy<'a> {
    /// Stage-2 `arxd`: both compiled digests, already required present.
    /// With `image`, the running process must also be the installed `arxd`.
    Compiled {
        b1: Digest,
        lookup: Digest,
        image: Option<&'a str>,
    },
    /// Stage-1 `arx-lookup`: no compiled digests. The running process must be
    /// the installed `arx-lookup`, measured against its manifest line.
    Lookup { image: &'a str },
}

impl Policy<'_> {
    const fn compiled(&self, binary: Binary) -> Option<Digest> {
        match (self, binary) {
            (Self::Compiled { b1, .. }, Binary::B1) => Some(*b1),
            (Self::Compiled { lookup, .. }, Binary::Lookup) => Some(*lookup),
            _ => None,
        }
    }

    const fn running(&self) -> Option<Running<'_>> {
        match *self {
            Self::Compiled { image: None, .. } => None,
            Self::Compiled {
                image: Some(image), ..
            } => Some(Running {
                binary: Binary::Arxd,
                image,
            }),
            Self::Lookup { image } => Some(Running {
                binary: Binary::Lookup,
                image,
            }),
        }
    }
}

/// A verified release set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The manifest digests, each equal to its held binary's SHA-256. For
    /// `arx-lookup`, [`Manifest::arxd`] is its manifest-verified `arxd` pin.
    pub manifest: Manifest,
    /// SHA-256 of the exact manifest bytes: the release identity.
    pub release: Digest,
}

/// Stage-2 `arxd`: verify the installed release set against the compiled
/// `arxcovo-b1` and `arx-lookup` digests and the manifest.
///
/// Both compiled digests are mandatory and are refused before any
/// filesystem access when either is `None`. Beyond the checks shared with
/// [`verify_for_lookup`], each pinned binary must equal its compiled digest,
/// so a replaced manifest cannot vouch for a replaced `arxcovo-b1` or
/// `arx-lookup`. This is point-in-time evidence about files on disk; it does
/// not authenticate any separate live process or its memory.
///
/// # Errors
///
/// Any [`ReleaseError`]; [`ReleaseError::UnpinnedReleaseBuild`] in every
/// development or stage-1 build.
pub fn verify_release() -> Result<Verified, ReleaseError> {
    verify_release_in(Pins::COMPILED, &ReleaseLayout::INSTALLED)
}

/// [`verify_release`], and the running process must be the installed `arxd`.
///
/// # Errors
///
/// As [`verify_release`], or [`ReleaseError::RunningImage`].
pub fn verify_running_arxd() -> Result<Verified, ReleaseError> {
    verify_arxd_in(Pins::COMPILED, &ReleaseLayout::INSTALLED, RUNNING_IMAGE)
}

/// Stage-1 `arx-lookup`: verify the installed release set against the
/// root-owned manifest, and that this process is the installed `arx-lookup`.
///
/// `arx-lookup` is built in stage 1 without release digests and cannot embed
/// the hash of its own final image, so this uses no compiled digest. It still
/// walks the held `O_NOFOLLOW` chain from `/`, requires root ownership,
/// strict modes, single links, no POSIX ACL and no file capability, parses
/// the exact three-line manifest, hashes all three held binaries against it,
/// requires `/proc/self/exe` to be the held `arx-lookup` inode with that
/// manifest digest, and re-measures every held object afterwards.
///
/// The trust root is therefore root-only custody of the release directory;
/// only `arxd` ([`verify_release`]) adds the compiled pins. The returned
/// [`Verified::manifest`] carries the manifest-verified `arxd` digest. It is
/// point-in-time evidence about files on disk and its own image; it does not
/// authenticate a separate live `arxd` or its memory.
///
/// # Errors
///
/// Any [`ReleaseError`] except [`ReleaseError::UnpinnedReleaseBuild`] and
/// [`ReleaseError::CompiledMismatch`].
pub fn verify_for_lookup() -> Result<Verified, ReleaseError> {
    verify_lookup_in(&ReleaseLayout::INSTALLED, RUNNING_IMAGE)
}

/// The [`verify_release`] policy over `layout`. `pins` are refused before any
/// filesystem access when either is `None`.
pub(crate) fn verify_release_in(
    pins: Pins,
    layout: &ReleaseLayout<'_>,
) -> Result<Verified, ReleaseError> {
    let (b1, lookup) = pins.require()?;
    verify(
        Policy::Compiled {
            b1,
            lookup,
            image: None,
        },
        layout,
    )
}

/// The [`verify_running_arxd`] policy over `layout`, with `image` as the
/// running process image.
pub(crate) fn verify_arxd_in(
    pins: Pins,
    layout: &ReleaseLayout<'_>,
    image: &str,
) -> Result<Verified, ReleaseError> {
    let (b1, lookup) = pins.require()?;
    verify(
        Policy::Compiled {
            b1,
            lookup,
            image: Some(image),
        },
        layout,
    )
}

/// The [`verify_for_lookup`] policy over `layout`, with `image` as the
/// running process image.
pub(crate) fn verify_lookup_in(
    layout: &ReleaseLayout<'_>,
    image: &str,
) -> Result<Verified, ReleaseError> {
    verify(Policy::Lookup { image }, layout)
}

/// The verifier shared by every policy.
fn verify(policy: Policy<'_>, layout: &ReleaseLayout<'_>) -> Result<Verified, ReleaseError> {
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
        if policy.compiled(binary).is_some_and(|pin| pin != actual) {
            return Err(ReleaseError::CompiledMismatch(binary));
        }
        if parsed.digest(binary) != actual {
            return Err(ReleaseError::ManifestMismatch(binary));
        }
    }
    if let Some(running) = policy.running() {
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

/// An extended attribute counts as absent only on `ENODATA`; a present value,
/// `EOPNOTSUPP` or any other error refuses.
fn absent(query: rustix::io::Result<usize>) -> bool {
    query == Err(rustix::io::Errno::NODATA)
}

/// No POSIX ACL on any object; directories also carry no default ACL, and
/// release binaries carry no file capability.
fn without_extras(file: &File, object: Object) -> bool {
    let query = |name| absent(fs::fgetxattr_query(file, name));
    query(ACL_ACCESS)
        && match object {
            Object::Ancestor => query(ACL_DEFAULT),
            Object::Binary(_) => query(CAPABILITY),
            Object::Manifest | Object::Running => true,
        }
}

/// The policy each object kind must meet.
fn trusted(object: Object, stamp: Stamp, owner: ExpectedOwner) -> bool {
    (stamp.uid, stamp.gid) == (owner.uid, owner.gid)
        && match object {
            // No set-ID, sticky, group or other write bits, as installed custody.
            Object::Ancestor => stamp.kind == FileType::Directory && stamp.mode & 0o7022 == 0,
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
        if !trusted(Object::Ancestor, stamp, owner) || !without_extras(&file, Object::Ancestor) {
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
        if !trusted(object, stamp, owner) || !without_extras(&file, object) {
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
#[cfg(test)]
pub(crate) use tests::{verify_crossed_lookup_arxd, verify_unpinned_arxd};
