use ring::digest::{Context, SHA256};
use std::io::{self, Read};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidPath;

/// A drive-local path validated before any host path normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalPath(String);

impl LocalPath {
    /// Parses a drive-local path, normalizing separators to backslashes
    /// and preserving case.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPath`] if the raw path exceeds 240 bytes, lacks an ASCII
    /// drive letter followed by a colon and separator, or contains an invalid
    /// component such as an empty name, forbidden character, trailing dot or
    /// space, or reserved device name.
    pub fn parse(raw: &str) -> Result<Self, InvalidPath> {
        let bytes = raw.as_bytes();
        if bytes.len() > 240
            || !matches!(bytes, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
        {
            return Err(InvalidPath);
        }
        let normalized = raw.replace('/', "\\");
        if normalized.len() > 3 && !normalized[3..].split('\\').all(safe_component) {
            return Err(InvalidPath);
        }
        Ok(Self(normalized))
    }

    /// Returns the spelling with backslashes and the original case.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns whether the path names the drive root itself.
    #[must_use]
    pub fn is_drive_root(&self) -> bool {
        self.0.len() == 3
    }

    /// Checks whether the paths are equal or the child is below this path.
    /// The comparison is case-insensitive and follows component boundaries.
    #[must_use]
    pub fn contains(&self, child: &Self) -> bool {
        let root = self.0.to_ascii_lowercase();
        let child = child.0.to_ascii_lowercase();
        child == root
            || child
                .strip_prefix(&root)
                .is_some_and(|tail| self.is_drive_root() || tail.starts_with('\\'))
    }

    /// Checks whether either path contains the other.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other) || other.contains(self)
    }

    /// Appends a single path component.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPath`] if the name is invalid or the combined path
    /// exceeds the 240-byte limit.
    pub fn join(&self, name: &str) -> Result<Self, InvalidPath> {
        if !safe_component(name) {
            return Err(InvalidPath);
        }
        let separator = if self.is_drive_root() { "" } else { "\\" };
        Self::parse(&format!("{}{separator}{name}", self.0))
    }
}

fn safe_component(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    !name.is_empty()
        && !name.ends_with(['.', ' '])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'_'))
        && !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix)
                .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactRole {
    Qemu,
    /// The separately pinned patched QEMU/libslirp build for a public-egress
    /// static boot (ADR 0064). Never interchangeable with the stock `Qemu`.
    PublicEgressQemu,
    /// The read-only custodied public-egress policy artifact (ADR 0064).
    PublicEgressPolicy,
    QemuImg,
    FirmwareCode,
    VarsSeed,
    Vars,
    GuestDisk,
    StaticDisk,
    StaticVars,
    SnapshotDisk,
    SnapshotVars,
    SnapshotStagingDisk,
    SnapshotStagingVars,
    /// Settled protected `SQLite` backup leaf in the separate managed `D:` backup role (ADR 0070).
    ComposeBackup,
    /// Transient host staging leaf while streaming a Compose `SQLite` backup.
    ComposeBackupStaging,
    Golden,
    TestInstallDisk,
    WindowsSetupVars,
    UbuntuInstallIso,
    UbuntuCidata,
    UbuntuKernel,
    UbuntuInitrd,
    /// Read-only offline dependency ISO, usable only by a static Compose installer.
    ComposeDependencyMedium,
    WindowsInstallIso,
    WindowsAnswerSeed,
    WindowsDriverMedium,
    Staging,
    Scratch,
    Dll,
    Data,
}

impl ArtifactRole {
    /// Returns whether this artifact role permits writes.
    #[must_use]
    pub fn writable(self) -> bool {
        matches!(
            self,
            Self::Vars
                | Self::WindowsSetupVars
                | Self::GuestDisk
                | Self::StaticDisk
                | Self::StaticVars
                | Self::SnapshotStagingDisk
                | Self::SnapshotStagingVars
                | Self::ComposeBackupStaging
                | Self::TestInstallDisk
                | Self::Staging
                | Self::Scratch
        )
    }
}

#[derive(Clone, Debug)]
pub struct Artifact {
    role: ArtifactRole,
    path: LocalPath,
    identity: Option<FileIdentity>,
    pin: Option<ArtifactPin>,
}

impl Artifact {
    /// Declares a role and path for a recipe input.
    /// Native consumption also requires held custody.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPath`] if the path names a drive root.
    pub fn new(role: ArtifactRole, path: LocalPath) -> Result<Self, InvalidPath> {
        if path.is_drive_root() {
            return Err(InvalidPath);
        }
        Ok(Self {
            role,
            path,
            identity: None,
            pin: None,
        })
    }

    /// Returns the path bound to the requested role.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPath`] if the requested role differs from the bound role.
    pub fn path_for(&self, role: ArtifactRole) -> Result<&LocalPath, InvalidPath> {
        (self.role == role).then_some(&self.path).ok_or(InvalidPath)
    }

    /// Sets the expected object identity from staging or a recipe receipt.
    /// Callers can compare it with the identity of a retained filesystem object.
    #[must_use]
    pub fn with_identity(mut self, identity: FileIdentity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Sets the expected size and SHA-256 digest for the recipe input.
    #[must_use]
    pub fn with_pin(mut self, pin: ArtifactPin) -> Self {
        self.pin = Some(pin);
        self
    }

    pub(super) fn identity(&self) -> Option<FileIdentity> {
        self.identity
    }

    pub(super) fn pin(&self) -> Option<ArtifactPin> {
        self.pin
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    pub volume: u64,
    pub file: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPin {
    pub size: u64,
    pub sha256: [u8; 32],
}

impl ArtifactPin {
    /// Checks the stream against the pinned size and SHA-256 digest.
    ///
    /// Returns `Ok(false)` without reading if the pinned size is zero or
    /// exceeds `limit`. Otherwise reads at most one byte beyond the pinned
    /// size, saturating at `u64::MAX`. A size or digest mismatch returns
    /// `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Returns the I/O error if reading the bounded stream fails.
    pub fn verify(self, reader: impl Read, limit: u64) -> io::Result<bool> {
        // Larger than the `io::copy` default: a golden disk is gigabytes.
        const BUFFER: usize = 256 * 1024;
        if self.size == 0 || self.size > limit {
            return Ok(false);
        }
        let bound = self.size.saturating_add(1);
        let mut reader = reader.take(bound);
        let mut buffer = vec![0; usize::try_from(bound).map_or(BUFFER, |n| n.min(BUFFER))];
        let mut digest = Context::new(&SHA256);
        let mut size = 0_u64;
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    digest.update(&buffer[..read]);
                    size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(size == self.size && digest.finish().as_ref() == self.sha256)
    }
}
