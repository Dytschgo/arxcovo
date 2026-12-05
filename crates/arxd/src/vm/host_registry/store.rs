//! The registry's held content store (ADR 0087 PR 4a).
//!
//! The store is content-addressed and add-only:
//!
//! ```text
//! <root>/blobs/sha256/<64 hex>          immutable blob, named by its digest
//! <root>/repositories/<name>/<64 hex>   empty marker: manifest held for <name>
//! ```
//!
//! [`import_layout`] adds one image from an OCI image layout by manifest
//! digest. It never replaces or removes a published file, so an existing
//! blob must already hold exactly its digest's bytes. There is no delete
//! path: the store has backup-class custody and agents cannot delete it.
//! Import and hold share one set of [`Limits`]; import checks them before it
//! writes anything, so a successful import never makes the store unholdable.
//!
//! [`HeldImages::hold`] opens every enrolled manifest and every blob it names
//! through a read-only handle that denies write and delete sharing, and
//! verifies size and SHA-256 over the bytes read through that handle. The
//! registry serves only those held handles, so the served bytes cannot change
//! while the registry lives.

use super::super::public_egress::custody;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
};

/// The only manifest media type the registry stores and serves.
pub(crate) const MANIFEST_MEDIA: &str = "application/vnd.oci.image.manifest.v1+json";
pub(super) const CONFIG_MEDIA: &str = "application/vnd.oci.image.config.v1+json";
pub(super) const LAYER_MEDIA: [&str; 3] = [
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
];
/// Docker's own manifest bound.
pub(crate) const MAX_MANIFEST: u64 = 4 << 20;
pub(super) const MAX_LAYOUT_FILE: u64 = 1 << 20;
pub(super) const MAX_BLOB: u64 = 4 << 30;
pub(super) const MAX_IMAGE: u64 = 16 << 30;
pub(super) const MAX_LAYERS: usize = 128;
const MAX_INDEX_ENTRIES: usize = 64;
const MAX_NAME: usize = 64;

/// The store's shared bounds. Import enforces them before it writes and the
/// hold enforces the same ones, so an import never bricks the store.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) repositories: usize,
    pub(crate) images: usize,
    /// Unique manifest, config and layer bytes that every hold hashes at
    /// startup: the startup work budget.
    pub(crate) held_bytes: u64,
    /// Every file under `blobs/sha256`, referenced or not, including the
    /// staging files of interrupted imports.
    pub(crate) store_bytes: u64,
    pub(crate) store_files: usize,
}

impl Limits {
    pub(crate) const STORE: Self = Self {
        repositories: 16,
        images: 64,
        held_bytes: 32 << 30,
        store_bytes: 64 << 30,
        store_files: 4096,
    };
}

/// A typed refusal of an import or a hold. Nothing partial is ever served.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StoreRefusal {
    /// Not one lowercase path component in the distribution name grammar.
    Repository,
    /// The OCI layout marker or index is missing, malformed or does not
    /// name the requested manifest as an image manifest.
    Layout,
    /// The manifest is not a single-platform OCI image manifest with an OCI
    /// config and plain OCI layers, or names foreign (`urls`) content.
    Manifest,
    /// A blob's bytes do not match its digest or descriptor size.
    Digest,
    /// A size, count, startup-work or store-capacity bound was exceeded.
    Bounds,
    /// Another import holds the store's import lock.
    Busy,
    /// A `calm-life` manifest whose epoch does not follow the store's Calm
    /// Life history, or a history that is unreadable or inconsistent
    /// (ADR 0087 PR 4b).
    History,
    /// A valid OCI manifest under the reserved `calm-life` name lacks
    /// the PR 4b inventory annotation.
    CalmLifeInventoryMissing,
    /// Import writes only on the Windows VM host.
    #[cfg_attr(
        all(windows, target_arch = "x86_64"),
        allow(dead_code, reason = "constructed only off the Windows VM host")
    )]
    Unsupported,
    /// A path is a link or reparse point, not a regular file or directory,
    /// or the filesystem refused an operation.
    Custody,
}

impl From<io::Error> for StoreRefusal {
    fn from(_: io::Error) -> Self {
        Self::Custody
    }
}

/// A `sha256` content digest.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Digest([u8; 32]);

impl Digest {
    /// The canonical `sha256:<64 lowercase hex>` spelling only.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::from_hex(text.strip_prefix("sha256:")?)
    }

    pub(super) fn from_hex(hex_text: &str) -> Option<Self> {
        let mut bytes = [0; 32];
        (hex_text.len() == 64
            && hex_text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && hex::decode_to_slice(hex_text, &mut bytes).is_ok())
        .then_some(Self(bytes))
    }

    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub(super) fn of_hasher(hasher: Sha256) -> Self {
        Self(hasher.finalize().into())
    }

    pub(crate) fn hex(self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sha256:{}", self.hex())
    }
}

/// One repository name: a single lowercase distribution path component,
/// `[a-z0-9]+([._-][a-z0-9]+)*`, at most 64 bytes.
pub(crate) fn repository_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=MAX_NAME).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b"._-".contains(b))
        && !bytes
            .windows(2)
            .any(|pair| !pair[0].is_ascii_alphanumeric() && !pair[1].is_ascii_alphanumeric())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    /// Foreign content would make Docker fetch from elsewhere: refused.
    #[serde(default)]
    urls: Option<serde::de::IgnoredAny>,
}

impl Descriptor {
    fn digest(&self) -> Result<Digest, StoreRefusal> {
        if self.urls.is_some() {
            return Err(StoreRefusal::Manifest);
        }
        Digest::parse(&self.digest).ok_or(StoreRefusal::Manifest)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    #[serde(default)]
    media_type: Option<String>,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

/// The validated blob set of one image manifest: config first, then layers.
pub(super) fn manifest_blobs(bytes: &[u8]) -> Result<Vec<(Digest, u64)>, StoreRefusal> {
    let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| StoreRefusal::Manifest)?;
    if manifest.schema_version != 2
        || manifest
            .media_type
            .as_deref()
            .is_some_and(|media| media != MANIFEST_MEDIA)
        || manifest.config.media_type != CONFIG_MEDIA
        || manifest.layers.is_empty()
        || manifest
            .layers
            .iter()
            .any(|layer| !LAYER_MEDIA.contains(&layer.media_type.as_str()))
    {
        return Err(StoreRefusal::Manifest);
    }
    if manifest.layers.len() > MAX_LAYERS {
        return Err(StoreRefusal::Bounds);
    }
    let mut total = 0_u64;
    let mut blobs = Vec::with_capacity(manifest.layers.len() + 1);
    for descriptor in std::iter::once(&manifest.config).chain(&manifest.layers) {
        let digest = descriptor.digest()?;
        if descriptor.size == 0 || descriptor.size > MAX_BLOB {
            return Err(StoreRefusal::Bounds);
        }
        total = total
            .checked_add(descriptor.size)
            .filter(|total| *total <= MAX_IMAGE)
            .ok_or(StoreRefusal::Bounds)?;
        blobs.push((digest, descriptor.size));
    }
    Ok(blobs)
}

/// Opens a regular file without following links and refuses anything else.
/// On Windows the handle denies write and delete sharing.
pub(super) fn held_file(path: &Path) -> Result<File, StoreRefusal> {
    custody::check_leaf(path).map_err(|_| StoreRefusal::Custody)?;
    let file = custody::read_only(path).map_err(|_| StoreRefusal::Custody)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(StoreRefusal::Custody);
        }
    }
    if !metadata.is_file() {
        return Err(StoreRefusal::Custody);
    }
    Ok(file)
}

/// A directory that exists as a real directory, never a link or reparse
/// point.
pub(super) fn real_directory(path: &Path) -> Result<(), StoreRefusal> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(StoreRefusal::Custody);
        }
    }
    if !metadata.is_dir() {
        return Err(StoreRefusal::Custody);
    }
    Ok(())
}

/// Reads at most `limit` bytes of a held file and requires exactly `size`
/// when given.
pub(super) fn read_bounded(
    path: &Path,
    limit: u64,
    size: Option<u64>,
) -> Result<Vec<u8>, StoreRefusal> {
    let file = held_file(path)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(StoreRefusal::Bounds);
    }
    if size.is_some_and(|size| size != bytes.len() as u64) {
        return Err(StoreRefusal::Digest);
    }
    Ok(bytes)
}

/// Streams exactly `size` bytes of `source` into `sink` and checks their
/// digest. A longer or shorter source is refused.
pub(super) fn copy_verified(
    mut source: impl Read,
    mut sink: impl Write,
    digest: Digest,
    size: u64,
) -> Result<(), StoreRefusal> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 256 << 10];
    let mut copied = 0_u64;
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        copied += read as u64;
        if copied > size {
            return Err(StoreRefusal::Digest);
        }
        hasher.update(&buffer[..read]);
        sink.write_all(&buffer[..read])?;
    }
    if copied != size || Digest(hasher.finalize().into()) != digest {
        return Err(StoreRefusal::Digest);
    }
    Ok(())
}

/// An existing store blob must already hold exactly the digest's bytes.
fn verify_existing(path: &Path, digest: Digest, size: u64) -> Result<File, StoreRefusal> {
    let file = held_file(path)?;
    if file.metadata()?.len() != size {
        return Err(StoreRefusal::Digest);
    }
    copy_verified(&file, io::sink(), digest, size)?;
    Ok(file)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LayoutMarker {
    image_layout_version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LayoutIndex {
    schema_version: u32,
    manifests: Vec<Descriptor>,
}

/// One image read from an OCI image layout and validated, before anything
/// is written.
pub(super) struct SourceImage {
    /// The layout's `blobs/sha256` directory.
    pub(super) blobs: std::path::PathBuf,
    pub(super) manifest: Digest,
    pub(super) manifest_bytes: Vec<u8>,
    /// Config first, then layers.
    pub(super) contents: Vec<(Digest, u64)>,
}

impl SourceImage {
    /// The layout's `index.json` must list `manifest` as an OCI image
    /// manifest, and the manifest must pass [`manifest_blobs`].
    pub(super) fn read(layout: &Path, manifest: Digest) -> Result<Self, StoreRefusal> {
        real_directory(layout)?;
        let marker: LayoutMarker = serde_json::from_slice(&read_bounded(
            &layout.join("oci-layout"),
            MAX_LAYOUT_FILE,
            None,
        )?)
        .map_err(|_| StoreRefusal::Layout)?;
        let index: LayoutIndex = serde_json::from_slice(&read_bounded(
            &layout.join("index.json"),
            MAX_LAYOUT_FILE,
            None,
        )?)
        .map_err(|_| StoreRefusal::Layout)?;
        if marker.image_layout_version != "1.0.0"
            || index.schema_version != 2
            || index.manifests.len() > MAX_INDEX_ENTRIES
        {
            return Err(StoreRefusal::Layout);
        }
        let listed = index
            .manifests
            .iter()
            .find(|descriptor| Digest::parse(&descriptor.digest) == Some(manifest))
            .ok_or(StoreRefusal::Layout)?;
        if listed.media_type != MANIFEST_MEDIA || listed.urls.is_some() {
            return Err(StoreRefusal::Layout);
        }
        if listed.size == 0 || listed.size > MAX_MANIFEST {
            return Err(StoreRefusal::Bounds);
        }
        let blobs = layout.join("blobs").join("sha256");
        real_directory(&layout.join("blobs"))?;
        real_directory(&blobs)?;
        let manifest_bytes =
            read_bounded(&blobs.join(manifest.hex()), MAX_MANIFEST, Some(listed.size))?;
        if Digest::of(&manifest_bytes) != manifest {
            return Err(StoreRefusal::Digest);
        }
        let contents = manifest_blobs(&manifest_bytes)?;
        Ok(Self {
            blobs,
            manifest,
            manifest_bytes,
            contents,
        })
    }

    /// Every blob this image adds: its contents, then the manifest.
    pub(super) fn all_blobs(&self) -> impl Iterator<Item = (Digest, u64)> + '_ {
        self.contents.iter().copied().chain(std::iter::once((
            self.manifest,
            self.manifest_bytes.len() as u64,
        )))
    }
}

/// One imported image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ImportedImage {
    pub(crate) repository: String,
    pub(crate) manifest: Digest,
    /// Manifest, config and layer bytes.
    pub(crate) bytes: u64,
}

/// Imports one image from the OCI image layout at `layout` into the content
/// store at `store` by manifest digest, within [`Limits::STORE`]. Every
/// write goes through held, non-reparse directory handles from the drive
/// root down (`host_registry::import`). Other platforms refuse with
/// [`StoreRefusal::Unsupported`].
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn import_layout(
    store: &Path,
    layout: &Path,
    repository: &str,
    manifest: Digest,
) -> Result<ImportedImage, StoreRefusal> {
    super::import::import_layout(store, layout, repository, manifest, Limits::STORE)
}

/// Import writes only on the Windows VM host.
#[cfg(not(all(windows, target_arch = "x86_64")))]
pub(crate) fn import_layout(
    _store: &Path,
    _layout: &Path,
    _repository: &str,
    _manifest: Digest,
) -> Result<ImportedImage, StoreRefusal> {
    Err(StoreRefusal::Unsupported)
}

/// The enrolled images of a store as the hold sees them: every marker and
/// manifest is read and verified, and config and layer blobs are sized but
/// not hashed.
#[derive(Clone, Default)]
pub(super) struct Plan {
    repositories: std::collections::BTreeSet<String>,
    images: std::collections::BTreeSet<(String, Digest)>,
    referenced: HashMap<Digest, u64>,
    /// Every file under `blobs/sha256`, referenced or not.
    pub(super) inventory: Inventory,
}

/// The files under `blobs/sha256`: their names and total bytes.
#[derive(Clone, Default)]
pub(super) struct Inventory {
    pub(super) names: HashSet<String>,
    pub(super) bytes: u64,
}

/// The staging-file name prefix of an import.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) const STAGING: &str = ".import-";

impl Inventory {
    /// Reads `blobs` within the store's file-count and byte limits.
    fn read(blobs: &Path, limits: Limits) -> Result<Self, StoreRefusal> {
        let mut inventory = Self::default();
        for name in bounded_entries(blobs, limits.store_files)? {
            let metadata = fs::symlink_metadata(blobs.join(&name))?;
            if !metadata.is_file() {
                return Err(StoreRefusal::Custody);
            }
            inventory.bytes = inventory
                .bytes
                .checked_add(metadata.len())
                .ok_or(StoreRefusal::Bounds)?;
            inventory.names.insert(name);
        }
        if inventory.bytes > limits.store_bytes {
            return Err(StoreRefusal::Bounds);
        }
        Ok(inventory)
    }

    /// Whether `name` is an import staging file: the prefix and 32
    /// lowercase hex digits.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn staging(name: &str) -> bool {
        name.strip_prefix(STAGING).is_some_and(|nonce| {
            nonce.len() == 32
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }
}

/// `path` if it exists, as a real directory.
fn present_directory(path: &Path) -> Result<bool, StoreRefusal> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        _ => real_directory(path).map(|()| true),
    }
}

impl Plan {
    /// Reads the enrolled images of `store` and its blob inventory within
    /// `limits`. Hold and import share this check.
    pub(super) fn read(store: &Path, limits: Limits) -> Result<Self, StoreRefusal> {
        real_directory(store)?;
        let mut plan = Self::default();
        let blobs = store.join("blobs").join("sha256");
        if present_directory(&store.join("blobs"))? && present_directory(&blobs)? {
            plan.inventory = Inventory::read(&blobs, limits)?;
        }
        let repositories = store.join("repositories");
        if !present_directory(&repositories)? {
            plan.check(limits)?;
            return Ok(plan);
        }
        for repository in bounded_entries(&repositories, limits.repositories)? {
            if !repository_name(&repository) {
                return Err(StoreRefusal::Repository);
            }
            let directory = repositories.join(&repository);
            real_directory(&directory)?;
            for name in bounded_entries(&directory, limits.images)? {
                let manifest = Digest::from_hex(&name).ok_or(StoreRefusal::Custody)?;
                if held_file(&directory.join(&name))?.metadata()?.len() != 0 {
                    return Err(StoreRefusal::Custody);
                }
                let bytes = read_bounded(&blobs.join(manifest.hex()), MAX_MANIFEST, None)?;
                if Digest::of(&bytes) != manifest {
                    return Err(StoreRefusal::Digest);
                }
                plan.refer(manifest, bytes.len() as u64)?;
                for (digest, size) in manifest_blobs(&bytes)? {
                    if held_file(&blobs.join(digest.hex()))?.metadata()?.len() != size {
                        return Err(StoreRefusal::Digest);
                    }
                    plan.refer(digest, size)?;
                }
                plan.images.insert((repository.clone(), manifest));
            }
            plan.repositories.insert(repository);
        }
        plan.check(limits)?;
        Ok(plan)
    }

    fn refer(&mut self, digest: Digest, size: u64) -> Result<(), StoreRefusal> {
        match self.referenced.insert(digest, size) {
            Some(previous) if previous != size => Err(StoreRefusal::Digest),
            _ => Ok(()),
        }
    }

    /// The unique bytes a hold hashes.
    pub(super) fn held_bytes(&self) -> u64 {
        self.referenced.values().sum()
    }

    fn check(&self, limits: Limits) -> Result<(), StoreRefusal> {
        if self.repositories.len() > limits.repositories
            || self.images.len() > limits.images
            || self.held_bytes() > limits.held_bytes
            || self.inventory.names.len() > limits.store_files
            || self.inventory.bytes > limits.store_bytes
        {
            return Err(StoreRefusal::Bounds);
        }
        Ok(())
    }

    /// The plan after enrolling `image` under `repository`, refused unless
    /// it stays within `limits` with room for the one staging file an
    /// import writes at a time.
    pub(super) fn admit(
        &self,
        repository: &str,
        image: &SourceImage,
        limits: Limits,
    ) -> Result<Self, StoreRefusal> {
        let mut next = self.clone();
        next.repositories.insert(repository.to_owned());
        next.images.insert((repository.to_owned(), image.manifest));
        for (digest, size) in image.all_blobs() {
            next.refer(digest, size)?;
            if next.inventory.names.insert(digest.hex()) {
                next.inventory.bytes = next
                    .inventory
                    .bytes
                    .checked_add(size)
                    .ok_or(StoreRefusal::Bounds)?;
            }
        }
        next.check(limits)?;
        if next.inventory.names.len() >= limits.store_files {
            return Err(StoreRefusal::Bounds);
        }
        Ok(next)
    }
}

/// One blob held through a read-only handle whose bytes were verified.
pub(crate) struct HeldBlob {
    file: File,
    size: u64,
}

impl HeldBlob {
    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    /// Reads exactly `len` bytes at `offset` without moving a shared cursor,
    /// so concurrent requests can read one held handle.
    pub(crate) fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut chunk = vec![0_u8; len];
        let mut filled = 0;
        while filled < len {
            #[cfg(windows)]
            let read = std::os::windows::fs::FileExt::seek_read(
                &self.file,
                &mut chunk[filled..],
                offset + filled as u64,
            )?;
            #[cfg(unix)]
            let read = std::os::unix::fs::FileExt::read_at(
                &self.file,
                &mut chunk[filled..],
                offset + filled as u64,
            )?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            filled += read;
        }
        Ok(chunk)
    }
}

#[derive(Default)]
struct Repository {
    manifests: HashMap<Digest, Arc<[u8]>>,
    blobs: HashSet<Digest>,
}

/// The enrolled images of one store, held and verified for the registry's
/// lifetime. Imports made after the hold are not served until a new hold.
#[derive(Default)]
pub(crate) struct HeldImages {
    repositories: HashMap<String, Repository>,
    blobs: HashMap<Digest, Arc<HeldBlob>>,
}

impl HeldImages {
    /// Holds every image enrolled under `store/repositories` within
    /// [`Limits::STORE`]. Each manifest and every blob it names is opened
    /// read-only and verified through the held handle. Any refusal refuses
    /// the whole hold.
    pub(crate) fn hold(store: &Path) -> Result<Self, StoreRefusal> {
        Self::hold_with(store, Limits::STORE)
    }

    pub(super) fn hold_with(store: &Path, limits: Limits) -> Result<Self, StoreRefusal> {
        let plan = Plan::read(store, limits)?;
        let blobs_dir = store.join("blobs").join("sha256");
        let mut held = Self::default();
        for repository in &plan.repositories {
            held.repositories
                .insert(repository.clone(), Repository::default());
        }
        for (repository, manifest) in &plan.images {
            let manifest_blob = held.blob(&blobs_dir, *manifest, None, MAX_MANIFEST)?;
            let size = usize::try_from(manifest_blob.size).map_err(|_| StoreRefusal::Bounds)?;
            let bytes: Arc<[u8]> = manifest_blob.read_at(0, size)?.into();
            let mut contents = HashSet::new();
            for (digest, size) in manifest_blobs(&bytes)? {
                held.blob(&blobs_dir, digest, Some(size), MAX_BLOB)?;
                contents.insert(digest);
            }
            let entry = held
                .repositories
                .get_mut(repository)
                .ok_or(StoreRefusal::Custody)?;
            entry.blobs.extend(contents);
            entry.manifests.insert(*manifest, bytes);
        }
        Ok(held)
    }

    /// Holds one store blob once, verifying it through the held handle. A
    /// descriptor `size`, when given, must match; `limit` bounds the blob.
    fn blob(
        &mut self,
        directory: &Path,
        digest: Digest,
        size: Option<u64>,
        limit: u64,
    ) -> Result<Arc<HeldBlob>, StoreRefusal> {
        if let Some(blob) = self.blobs.get(&digest) {
            return if size.is_none_or(|size| size == blob.size) && blob.size <= limit {
                Ok(blob.clone())
            } else {
                Err(StoreRefusal::Digest)
            };
        }
        let path = directory.join(digest.hex());
        let actual = held_file(&path)?.metadata()?.len();
        if size.is_some_and(|size| size != actual) {
            return Err(StoreRefusal::Digest);
        }
        if actual == 0 || actual > limit {
            return Err(StoreRefusal::Bounds);
        }
        let size = actual;
        let file = verify_existing(&path, digest, size)?;
        let blob = Arc::new(HeldBlob { file, size });
        self.blobs.insert(digest, blob.clone());
        Ok(blob)
    }

    /// The bytes of a manifest held for `repository`.
    pub(crate) fn manifest(&self, repository: &str, digest: Digest) -> Option<Arc<[u8]>> {
        self.repositories
            .get(repository)?
            .manifests
            .get(&digest)
            .cloned()
    }

    /// A config or layer blob named by a manifest held for `repository`.
    pub(crate) fn blob_for(&self, repository: &str, digest: Digest) -> Option<Arc<HeldBlob>> {
        if !self.repositories.get(repository)?.blobs.contains(&digest) {
            return None;
        }
        self.blobs.get(&digest).cloned()
    }

    /// The number of held images.
    #[cfg(test)]
    pub(crate) fn images(&self) -> usize {
        self.repositories
            .values()
            .map(|repository| repository.manifests.len())
            .sum()
    }
}

/// The UTF-8 entry names of a directory, at most `limit`, sorted.
pub(super) fn bounded_entries(directory: &Path, limit: usize) -> Result<Vec<String>, StoreRefusal> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| StoreRefusal::Custody)?;
        names.push(name);
        if names.len() > limit {
            return Err(StoreRefusal::Bounds);
        }
    }
    names.sort_unstable();
    Ok(names)
}
