//! Handle-bound import into the held content store (ADR 0087 PR 4a).
//!
//! Every directory from the drive root to the store, and every store
//! directory written to, is opened relative to its held parent with
//! `OBJ_DONT_REPARSE`, so a symlink or junction anywhere on the way is
//! refused and never followed. Each held directory denies delete sharing,
//! so none can be renamed or replaced while the import runs. New content is
//! written to a hidden staging file created through the held `blobs/sha256`
//! handle with no sharing. Its bytes are verified while they are written,
//! and that same file is renamed to its final name without replacement.
//! The import disposes only of staging files it created itself.
//!
//! Imports are serialized by an exclusive `import.lock` handle in the store
//! root, which the OS releases when its process ends. The shared [`Limits`]
//! are checked under that lock, before anything is written: the enrolled
//! counts and the startup hashing budget the next hold will need, and the
//! store's total file bytes and count, including staging files left by an
//! interrupted import. Re-running the same import completes an interrupted
//! one: published blobs are verified and kept, and the marker is written
//! last.

use super::super::public_egress::custody;
use super::store::{
    Digest, ImportedImage, Limits, Plan, SourceImage, StoreRefusal, bounded_entries, copy_verified,
    held_file, repository_name,
};
use crate::vm::windows::{
    hold_child_file, hold_or_create_publish_directory, hold_publish_directory,
    qualification::{create_staging, discard_staging, open_exclusive, rename_within},
};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path, Prefix},
};

const LOCK: &str = "import.lock";
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Imports one image within `limits`. See the module documentation.
pub(super) fn import_layout(
    store: &Path,
    layout: &Path,
    repository: &str,
    manifest: Digest,
    limits: Limits,
) -> Result<ImportedImage, StoreRefusal> {
    if !repository_name(repository) {
        return Err(StoreRefusal::Repository);
    }
    let image = SourceImage::read(layout, manifest)?;
    let chain = walk(store)?;
    let root = chain.last().ok_or(StoreRefusal::Custody)?;
    let _lock = open_exclusive(root, LOCK).map_err(|error| {
        if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
            StoreRefusal::Busy
        } else {
            StoreRefusal::Custody
        }
    })?;
    // Every component of `store` is now held and free of reparse points,
    // so its path names exactly the held objects while the chain lives.
    Plan::read(store, limits)?.admit(repository, &image, limits)?;
    let blobs = hold_or_create_publish_directory(
        &hold_or_create_publish_directory(root, "blobs")?,
        "sha256",
    )?;
    capacity(store, &image, limits)?;
    let mut bytes = 0;
    for (digest, size) in &image.contents {
        let source = held_file(&image.blobs.join(digest.hex()))?;
        if source.metadata()?.len() != *size {
            return Err(StoreRefusal::Digest);
        }
        put_blob(&blobs, *digest, *size, source)?;
        bytes += size;
    }
    put_blob(
        &blobs,
        manifest,
        image.manifest_bytes.len() as u64,
        image.manifest_bytes.as_slice(),
    )?;
    bytes += image.manifest_bytes.len() as u64;
    let repositories = hold_or_create_publish_directory(root, "repositories")?;
    let images = hold_or_create_publish_directory(&repositories, repository)?;
    put_marker(&blobs, &images, manifest)?;
    Ok(ImportedImage {
        repository: repository.to_owned(),
        manifest,
        bytes,
    })
}

/// Holds every directory of `store` from its drive root, never following a
/// reparse point. The last handle is the store root.
fn walk(store: &Path) -> Result<Vec<File>, StoreRefusal> {
    let mut components = store.components();
    let letter = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return Err(StoreRefusal::Custody),
        },
        _ => return Err(StoreRefusal::Custody),
    };
    if components.next() != Some(Component::RootDir) {
        return Err(StoreRefusal::Custody);
    }
    let drive = format!("{}:\\", char::from(letter));
    let mut chain = vec![custody::directory(Path::new(&drive)).map_err(|_| StoreRefusal::Custody)?];
    for component in components {
        let Component::Normal(name) = component else {
            return Err(StoreRefusal::Custody);
        };
        let name = name.to_str().ok_or(StoreRefusal::Custody)?;
        let parent = chain.last().ok_or(StoreRefusal::Custody)?;
        chain.push(hold_publish_directory(parent, name).map_err(|_| StoreRefusal::Custody)?);
    }
    if chain.len() < 2 {
        return Err(StoreRefusal::Custody);
    }
    Ok(chain)
}

/// The store's total file bytes and count after this import stay within
/// `limits`, counting every file under `blobs/sha256`, referenced or not.
fn capacity(store: &Path, image: &SourceImage, limits: Limits) -> Result<(), StoreRefusal> {
    let blobs = store.join("blobs").join("sha256");
    let names = bounded_entries(&blobs, limits.store_files)?;
    let mut bytes = 0_u64;
    for name in &names {
        let metadata = fs::symlink_metadata(blobs.join(name))?;
        if !metadata.is_file() {
            return Err(StoreRefusal::Custody);
        }
        bytes += metadata.len();
    }
    let mut files = names.len();
    for (digest, size) in image.all_blobs() {
        if !names.contains(&digest.hex()) {
            files += 1;
            bytes += size;
        }
    }
    // One staging file exists while each new file is written.
    if files + 1 > limits.store_files || bytes > limits.store_bytes {
        return Err(StoreRefusal::Bounds);
    }
    Ok(())
}

/// The bytes of a held file are exactly `digest`'s.
fn verify_held(file: &File, digest: Digest, size: u64) -> Result<(), StoreRefusal> {
    if file.metadata()?.len() != size {
        return Err(StoreRefusal::Digest);
    }
    copy_verified(file, io::sink(), digest, size)
}

fn staging_name() -> Result<String, StoreRefusal> {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| StoreRefusal::Custody)?;
    Ok(format!(".import-{}", hex::encode(nonce)))
}

enum Published {
    Renamed,
    Existing,
}

/// Renames the staging file to `name` under `dir` without replacement. An
/// existing name must already be acceptable to `existing`.
fn publish(
    staging: &File,
    dir: &File,
    name: &str,
    existing: impl FnOnce(&File) -> Result<(), StoreRefusal>,
) -> Result<Published, StoreRefusal> {
    match rename_within(staging, dir, name) {
        Ok(()) => Ok(Published::Renamed),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            existing(&hold_child_file(dir, name)?)?;
            Ok(Published::Existing)
        }
        Err(error) => Err(error.into()),
    }
}

/// Runs `stage` on a new staging file in `blobs` and disposes of it unless
/// it was renamed to its final name.
fn staged(
    blobs: &File,
    stage: impl FnOnce(&File) -> Result<Published, StoreRefusal>,
) -> Result<(), StoreRefusal> {
    let staging = create_staging(blobs, &staging_name()?)?;
    let outcome = stage(&staging);
    if !matches!(outcome, Ok(Published::Renamed)) {
        let _ = discard_staging(&staging);
    }
    outcome.map(drop)
}

/// Adds one verified blob, or verifies the one already published.
fn put_blob(
    blobs: &File,
    digest: Digest,
    size: u64,
    source: impl Read,
) -> Result<(), StoreRefusal> {
    let name = digest.hex();
    match hold_child_file(blobs, &name) {
        Ok(existing) => return verify_held(&existing, digest, size),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    staged(blobs, |staging| {
        copy_verified(source, staging, digest, size)?;
        staging.sync_all()?;
        publish(staging, blobs, &name, |existing| {
            verify_held(existing, digest, size)
        })
    })
}

/// Enrolls the manifest in its repository with an empty marker, staged in
/// `blobs` so no staging file is ever left among the markers.
fn put_marker(blobs: &File, images: &File, manifest: Digest) -> Result<(), StoreRefusal> {
    let name = manifest.hex();
    let empty = |existing: &File| -> Result<(), StoreRefusal> {
        if existing.metadata()?.len() == 0 {
            Ok(())
        } else {
            Err(StoreRefusal::Custody)
        }
    };
    match hold_child_file(images, &name) {
        Ok(existing) => return empty(&existing),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    staged(blobs, |staging| {
        staging.sync_all()?;
        publish(staging, images, &name, empty)
    })
}
