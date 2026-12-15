//! ADR 0101 Decision 4 release pins: the compiled `arxcovo-b1` and
//! `arx-lookup` digests and the root-owned `release.sha256` manifest.
//!
//! Live at `d2-2` / `0x1c1`: [`verify_running_arxd`] gates the Linux install
//! and start plans (`owner_plan::Operation::VerifyRelease`) and the
//! `arxd.service` owner resolver before READY, and [`verify_for_lookup`]
//! gates `arx-lookup` before it enrolls. A build without both compiled
//! digests refuses every one of them.
//!
//! Trust root: in the stage-2 `arxd`, the compiled constants pin
//! `arxcovo-b1` and `arx-lookup` independently of the manifest. The `arxd`
//! line is only a consistency check, because whoever can replace `arxd` can
//! also replace the manifest. `arxd` authenticity rests on the operator
//! checking the published digests before installing it, and on root-only
//! custody afterwards.
//!
//! The stage-1 `arx-lookup` is built without release digests (both
//! constants are `None`) and cannot embed its own final hash, so
//! [`verify_for_lookup`] trusts root-only custody of the manifest and checks
//! its own `/proc/self/exe` against it. [`verify_release`] and
//! [`verify_running_arxd`] always require both compiled digests. None of the
//! three authenticates a separate live process or its in-memory state.
#![forbid(unsafe_code)]

mod compiled {
    include!(concat!(env!("OUT_DIR"), "/release_digests.rs"));
}
pub use compiled::{COMPILED_B1_SHA256, COMPILED_LOOKUP_SHA256};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Verified, verify_for_lookup, verify_release, verify_running_arxd};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use linux::{verify_crossed_lookup_arxd, verify_unpinned_arxd};

use std::fmt;

/// A SHA-256 digest.
pub type Digest = [u8; 32];

/// The installed release directory.
pub const LIBEXEC: &str = "/usr/local/libexec/arxcovo";
/// The manifest's basename in [`LIBEXEC`].
pub const MANIFEST_NAME: &str = "release.sha256";
/// The largest accepted manifest, in bytes.
pub const MANIFEST_MAX: usize = 512;

/// One of the three pinned release binaries, in manifest order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    B1,
    Lookup,
    Arxd,
}

impl Binary {
    /// Manifest order.
    pub const ALL: [Self; 3] = [Self::B1, Self::Lookup, Self::Arxd];

    /// The installed basename, which is also the manifest name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::B1 => "arxcovo-b1",
            Self::Lookup => "arx-lookup",
            Self::Arxd => "arxd",
        }
    }
}

/// A held object that failed a release check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// The trust anchor or a directory between it and [`LIBEXEC`].
    Ancestor,
    Manifest,
    Binary(Binary),
    /// The running image (`/proc/self/exe`).
    Running,
}

/// Why a release check refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    /// This build has no compiled `arxcovo-b1` or `arx-lookup` digest.
    UnpinnedReleaseBuild,
    /// The manifest is not the exact three-line `sha256sum` list.
    MalformedManifest,
    /// The object is a symlink, not the expected type, multiply linked, has
    /// the wrong owner or mode, carries a POSIX ACL or file capability, or is
    /// oversized.
    Untrusted(Object),
    /// The object could not be opened, read or measured.
    Unreadable(Object),
    /// The binary differs from its compiled digest.
    CompiledMismatch(Binary),
    /// The binary differs from its manifest line.
    ManifestMismatch(Binary),
    /// The running image is not the installed binary it claims to be.
    RunningImage(Binary),
    /// A held object changed or was replaced during verification.
    Replaced(Object),
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let object = |object: &Object| match object {
            Object::Ancestor => "release directory ancestry",
            Object::Manifest => MANIFEST_NAME,
            Object::Binary(binary) => binary.name(),
            Object::Running => "running image",
        };
        match self {
            Self::UnpinnedReleaseBuild => f.write_str("build has no compiled release digests"),
            Self::MalformedManifest => f.write_str("malformed release manifest"),
            Self::Untrusted(o) => write!(f, "untrusted {}", object(o)),
            Self::Unreadable(o) => write!(f, "unreadable {}", object(o)),
            Self::CompiledMismatch(b) => write!(f, "{} differs from its compiled digest", b.name()),
            Self::ManifestMismatch(b) => {
                write!(f, "{} differs from the release manifest", b.name())
            }
            Self::RunningImage(b) => write!(f, "running image is not the installed {}", b.name()),
            Self::Replaced(o) => write!(f, "{} changed during verification", object(o)),
        }
    }
}

impl std::error::Error for ReleaseError {}

/// The expected compiled digests. Only [`Pins::COMPILED`] is used outside
/// tests; tests pass their own so they need no release build. Only the
/// stage-2 `arxd` policies consult them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pins {
    pub b1: Option<Digest>,
    pub lookup: Option<Digest>,
}

impl Pins {
    /// The digests compiled into this build by `build.rs`.
    pub const COMPILED: Self = Self {
        b1: COMPILED_B1_SHA256,
        lookup: COMPILED_LOOKUP_SHA256,
    };

    /// Both digests, or [`ReleaseError::UnpinnedReleaseBuild`].
    ///
    /// # Errors
    ///
    /// [`ReleaseError::UnpinnedReleaseBuild`] when either digest is `None`.
    pub fn require(self) -> Result<(Digest, Digest), ReleaseError> {
        match (self.b1, self.lookup) {
            (Some(b1), Some(lookup)) => Ok((b1, lookup)),
            _ => Err(ReleaseError::UnpinnedReleaseBuild),
        }
    }
}

/// The parsed `release.sha256`: exactly three `sha256sum` lines in
/// [`Binary::ALL`] order, `<64 lowercase hex>  <basename>\n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub b1: Digest,
    pub lookup: Digest,
    pub arxd: Digest,
}

impl Manifest {
    /// Parse the exact canonical form and nothing else.
    ///
    /// # Errors
    ///
    /// [`ReleaseError::MalformedManifest`] for empty or oversized input, a
    /// missing final newline, CRLF, a wrong line count or order, uppercase or
    /// non-hex digits, other spacing, or any name but the fixed basename.
    pub fn parse(bytes: &[u8]) -> Result<Self, ReleaseError> {
        let bad = ReleaseError::MalformedManifest;
        let body = match bytes {
            [body @ .., b'\n'] if bytes.len() <= MANIFEST_MAX => body,
            _ => return Err(bad),
        };
        let mut lines = body.split(|byte| *byte == b'\n');
        let mut digests = [[0_u8; 32]; 3];
        for (slot, binary) in digests.iter_mut().zip(Binary::ALL) {
            *slot = lines
                .next()
                .and_then(|line| parse_line(line, binary.name()))
                .ok_or(bad)?;
        }
        if lines.next().is_some() {
            return Err(bad);
        }
        let [b1, lookup, arxd] = digests;
        Ok(Self { b1, lookup, arxd })
    }

    /// The digest of `binary`.
    #[must_use]
    pub const fn digest(&self, binary: Binary) -> Digest {
        match binary {
            Binary::B1 => self.b1,
            Binary::Lookup => self.lookup,
            Binary::Arxd => self.arxd,
        }
    }

    /// The canonical bytes that [`Manifest::parse`] accepts.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(3 * (64 + 2 + 11));
        for binary in Binary::ALL {
            use std::fmt::Write as _;
            for byte in self.digest(binary) {
                write!(out, "{byte:02x}").expect("writing to a String cannot fail");
            }
            out.push_str("  ");
            out.push_str(binary.name());
            out.push('\n');
        }
        out
    }
}

fn parse_line(line: &[u8], name: &str) -> Option<Digest> {
    let (digits, rest) = line.split_at_checked(64)?;
    if rest.strip_prefix(b"  ")? != name.as_bytes() {
        return None;
    }
    decode_lower_hex(digits)
}

pub(super) fn decode_lower_hex<const N: usize>(digits: &[u8]) -> Option<[u8; N]> {
    if digits.len() != 2 * N {
        return None;
    }
    let mut out = [0; N];
    for (slot, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
