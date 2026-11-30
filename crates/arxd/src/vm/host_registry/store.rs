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
//! digest. It never replaces or removes a file, so an existing blob must
//! already hold exactly its digest's bytes. There is no delete path: the
//! store has backup-class custody and agents cannot delete it.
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
const CONFIG_MEDIA: &str = "application/vnd.oci.image.config.v1+json";
const LAYER_MEDIA: [&str; 3] = [
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
];
/// Docker's own manifest bound.
pub(crate) const MAX_MANIFEST: u64 = 4 << 20;
const MAX_LAYOUT_FILE: u64 = 1 << 20;
const MAX_BLOB: u64 = 4 << 30;
const MAX_IMAGE: u64 = 16 << 30;
const MAX_LAYERS: usize = 128;
const MAX_INDEX_ENTRIES: usize = 64;
const MAX_REPOSITORIES: usize = 16;
const MAX_IMAGES: usize = 64;
const MAX_NAME: usize = 64;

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
    /// A size or count bound was exceeded.
    Bounds,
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
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Digest([u8; 32]);

impl Digest {
    /// The canonical `sha256:<64 lowercase hex>` spelling only.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::from_hex(text.strip_prefix("sha256:")?)
    }

    fn from_hex(hex_text: &str) -> Option<Self> {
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
fn manifest_blobs(bytes: &[u8]) -> Result<Vec<(Digest, u64)>, StoreRefusal> {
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
fn held_file(path: &Path) -> Result<File, StoreRefusal> {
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
fn real_directory(path: &Path) -> Result<(), StoreRefusal> {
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

/// Creates `parent/name` if absent; either way it must be a real directory.
fn child_directory(parent: &Path, name: &str) -> Result<std::path::PathBuf, StoreRefusal> {
    real_directory(parent)?;
    let path = parent.join(name);
    match fs::create_dir(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    real_directory(&path)?;
    Ok(path)
}

/// Reads at most `limit` bytes of a held file and requires exactly `size`
/// when given.
fn read_bounded(path: &Path, limit: u64, size: Option<u64>) -> Result<Vec<u8>, StoreRefusal> {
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
fn copy_verified(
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

/// Adds one blob to the store without ever replacing a file: the verified
/// bytes go to a new hidden temporary file, which is hard-linked to its
/// digest name (refused if that name already exists) and then removed.
fn put_blob(
    blobs: &Path,
    digest: Digest,
    size: u64,
    source: impl Read,
) -> Result<(), StoreRefusal> {
    let target = blobs.join(digest.hex());
    match fs::symlink_metadata(&target) {
        Ok(_) => return verify_existing(&target, digest, size).map(drop),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| StoreRefusal::Custody)?;
    let temporary = blobs.join(format!(".import-{}", hex::encode(nonce)));
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        copy_verified(source, &mut file, digest, size)?;
        file.sync_all()?;
        drop(file);
        match fs::hard_link(&temporary, &target) {
            Ok(()) => Ok(()),
            // A concurrent import published the same name first.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                verify_existing(&target, digest, size).map(drop)
            }
            Err(error) => Err(error.into()),
        }
    })();
    let _ = fs::remove_file(&temporary);
    written?;
    verify_existing(&target, digest, size).map(drop)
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

/// One imported image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ImportedImage {
    pub(crate) repository: String,
    pub(crate) manifest: Digest,
    /// Manifest, config and layer bytes.
    pub(crate) bytes: u64,
}

/// Imports one image from the OCI image layout at `layout` into the content
/// store at `store` by manifest digest. The layout's `index.json` must list
/// `manifest` as an OCI image manifest. Every blob is verified while it is
/// copied. Existing store files are verified, never replaced. The manifest
/// blob and then the repository marker are written last, so a failed import
/// leaves no enrolled image.
pub(crate) fn import_layout(
    store: &Path,
    layout: &Path,
    repository: &str,
    manifest: Digest,
) -> Result<ImportedImage, StoreRefusal> {
    if !repository_name(repository) {
        return Err(StoreRefusal::Repository);
    }
    real_directory(store)?;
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
    let source = layout.join("blobs").join("sha256");
    real_directory(&layout.join("blobs"))?;
    real_directory(&source)?;
    let manifest_bytes = read_bounded(
        &source.join(manifest.hex()),
        MAX_MANIFEST,
        Some(listed.size),
    )?;
    if Digest::of(&manifest_bytes) != manifest {
        return Err(StoreRefusal::Digest);
    }
    let blobs = manifest_blobs(&manifest_bytes)?;
    let target = child_directory(&child_directory(store, "blobs")?, "sha256")?;
    let mut bytes = manifest_bytes.len() as u64;
    for (digest, size) in &blobs {
        let file = held_file(&source.join(digest.hex()))?;
        if file.metadata()?.len() != *size {
            return Err(StoreRefusal::Digest);
        }
        put_blob(&target, *digest, *size, file)?;
        bytes += size;
    }
    put_blob(
        &target,
        manifest,
        manifest_bytes.len() as u64,
        manifest_bytes.as_slice(),
    )?;
    let images = child_directory(&child_directory(store, "repositories")?, repository)?;
    let entry = images.join(manifest.hex());
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&entry)
    {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    if held_file(&entry)?.metadata()?.len() != 0 {
        return Err(StoreRefusal::Custody);
    }
    Ok(ImportedImage {
        repository: repository.to_owned(),
        manifest,
        bytes,
    })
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
    /// Holds every image enrolled under `store/repositories`. Each manifest
    /// and every blob it names is opened read-only and verified through the
    /// held handle. Any refusal refuses the whole hold.
    pub(crate) fn hold(store: &Path) -> Result<Self, StoreRefusal> {
        real_directory(store)?;
        let blobs_dir = store.join("blobs").join("sha256");
        let repositories_dir = store.join("repositories");
        let mut held = Self::default();
        match fs::symlink_metadata(&repositories_dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(held),
            _ => real_directory(&repositories_dir)?,
        }
        real_directory(&store.join("blobs"))?;
        real_directory(&blobs_dir)?;
        let mut images = 0;
        for repository in bounded_entries(&repositories_dir, MAX_REPOSITORIES)? {
            if !repository_name(&repository) {
                return Err(StoreRefusal::Repository);
            }
            let directory = repositories_dir.join(&repository);
            real_directory(&directory)?;
            let mut entry = Repository::default();
            for name in bounded_entries(&directory, MAX_IMAGES)? {
                images += 1;
                if images > MAX_IMAGES {
                    return Err(StoreRefusal::Bounds);
                }
                let manifest = Digest::from_hex(&name).ok_or(StoreRefusal::Custody)?;
                if held_file(&directory.join(&name))?.metadata()?.len() != 0 {
                    return Err(StoreRefusal::Custody);
                }
                let manifest_blob = held.blob(&blobs_dir, manifest, None, MAX_MANIFEST)?;
                let size = usize::try_from(manifest_blob.size).map_err(|_| StoreRefusal::Bounds)?;
                let bytes: Arc<[u8]> = manifest_blob.read_at(0, size)?.into();
                for (digest, size) in manifest_blobs(&bytes)? {
                    held.blob(&blobs_dir, digest, Some(size), MAX_BLOB)?;
                    entry.blobs.insert(digest);
                }
                entry.manifests.insert(manifest, bytes);
            }
            held.repositories.insert(repository, entry);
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
fn bounded_entries(directory: &Path, limit: usize) -> Result<Vec<String>, StoreRefusal> {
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
