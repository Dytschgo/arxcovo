//! Handle-bound import into the held content store (ADR 0087 PR 4a).
//!
//! Every directory from the drive root to the store, and every store
//! directory written to, is opened relative to its held parent with
//! `OBJ_DONT_REPARSE`, so a symlink or junction anywhere on the way is
//! never followed. A reparse point that is itself the opened name is opened
//! as itself, so every held handle is also checked not to be one, and is
//! refused if it is. Each held directory denies delete sharing,
//! so none can be renamed or replaced while the import runs. New content is
//! written to a hidden staging file created through the held `blobs/sha256`
//! handle with no sharing. Its bytes are verified while they are written,
//! and that same file is renamed to its final name without replacement.
//! The import disposes only of staging files it created itself.
//!
//! Imports are serialized by an exclusive `import.lock` handle in the store
//! root, which the OS releases when its process ends. Under that lock, any
//! staging file left by an interrupted import is necessarily abandoned, so
//! it is disposed of first. The shared [`Limits`] are then checked, before
//! anything else is written: the enrolled counts, the startup hashing
//! budget, and the blob directory's file count and bytes, with room for the
//! one staging file the import writes at a time. The hold checks the same
//! limits. Re-running an interrupted import completes it: published blobs
//! are verified and kept, and the marker is written last. A refused import
//! leaves at most the empty `import.lock`.
//!
//! The plan and inventory reads use the store's path. Every component of
//! that path is held, canonical and free of reparse points, and the store
//! root reopened by path must be the held root, so the path names exactly
//! the held objects while the import runs.

use super::super::public_egress::custody;
use super::store::{
    Digest, ImportedImage, Inventory, Limits, Plan, STAGING, SourceImage, StoreRefusal,
    bounded_entries, copy_verified, held_file, repository_name,
};
use crate::vm::windows::{
    hold_child_file, hold_or_create_publish_directory, hold_publish_directory,
    qualification::{
        create_staging, discard_abandoned, discard_staging, open_exclusive, rename_within,
    },
};
use std::{
    fs::File,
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
    // Every component of `store` is now held, canonical and free of reparse
    // points; the path must also reopen to the held root itself.
    let held = custody::directory_identity(root).map_err(|_| StoreRefusal::Custody)?;
    let named = custody::directory(store)
        .and_then(|named| custody::directory_identity(&named))
        .map_err(|_| StoreRefusal::Custody)?;
    if held != named {
        return Err(StoreRefusal::Custody);
    }
    let calm_life = repository == super::assemble::REPOSITORY;
    // A legacy store can have markers without an import lock. Refuse invalid
    // Calm Life history or input before creating the first lock file.
    if calm_life
        && store
            .join(LOCK)
            .symlink_metadata()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        super::assemble::admit_import(store, &image.manifest_bytes)?;
    }
    let _lock = open_exclusive(root, LOCK).map_err(|error| {
        if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
            StoreRefusal::Busy
        } else {
            StoreRefusal::Custody
        }
    })?;
    // Recheck under the lock before any staging maintenance or publication.
    if calm_life {
        super::assemble::admit_import(store, &image.manifest_bytes)?;
    }
    discard_abandoned_staging(store, root, limits)?;
    Plan::read(store, limits)?.admit(repository, &image, limits)?;
    let blobs = store_directory(&store_directory(root, "blobs")?, "sha256")?;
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
    let repositories = store_directory(root, "repositories")?;
    let images = store_directory(&repositories, repository)?;
    put_marker(&blobs, &images, manifest)?;
    Ok(ImportedImage {
        repository: repository.to_owned(),
        manifest,
        bytes,
    })
}

/// Holds every directory of `store` from its drive root, never following a
/// reparse point. The last handle is the store root.
pub(super) fn walk(store: &Path) -> Result<Vec<File>, StoreRefusal> {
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
        // Win32 path parsing drops a trailing dot or space and NT does not,
        // so such a name could reopen as another object.
        if name.ends_with(['.', ' ']) {
            return Err(StoreRefusal::Custody);
        }
        let parent = chain.last().ok_or(StoreRefusal::Custody)?;
        let next = hold_publish_directory(parent, name).map_err(|_| StoreRefusal::Custody)?;
        chain.push(not_reparse(next, true)?);
    }
    if chain.len() < 2 {
        return Err(StoreRefusal::Custody);
    }
    Ok(chain)
}

/// A held handle that is not itself a reparse point, of the expected kind.
fn not_reparse(file: File, directory: bool) -> Result<File, StoreRefusal> {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & REPARSE_POINT != 0 || metadata.is_dir() != directory {
        return Err(StoreRefusal::Custody);
    }
    Ok(file)
}

/// Opens, or creates when absent, one real store directory under `parent`.
pub(super) fn store_directory(parent: &File, name: &str) -> Result<File, StoreRefusal> {
    not_reparse(hold_or_create_publish_directory(parent, name)?, true)
}

/// The regular, non-reparse file `name` under `dir`, if it exists.
fn existing_file(dir: &File, name: &str) -> Result<Option<File>, StoreRefusal> {
    match hold_child_file(dir, name) {
        Ok(file) => not_reparse(file, false).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Disposes of every staging file an interrupted import left in an existing
/// `blobs/sha256`, through its held handle. Called only under the import
/// lock, when no other import can own one. Creates nothing.
fn discard_abandoned_staging(
    store: &Path,
    root: &File,
    limits: Limits,
) -> Result<(), StoreRefusal> {
    let Some(blobs) = existing_directory(root, "blobs")? else {
        return Ok(());
    };
    let Some(sha256) = existing_directory(&blobs, "sha256")? else {
        return Ok(());
    };
    let path = store.join("blobs").join("sha256");
    // Bounded by the hold's file limit plus the one staging slot.
    for name in bounded_entries(&path, limits.store_files.saturating_add(1))? {
        if Inventory::staging(&name) {
            discard_abandoned(&sha256, &name)?;
        }
    }
    Ok(())
}

/// One existing, real directory under `parent`, held as a publish
/// destination; `None` when absent.
fn existing_directory(parent: &File, name: &str) -> Result<Option<File>, StoreRefusal> {
    match hold_publish_directory(parent, name) {
        Ok(directory) => not_reparse(directory, true).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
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
    Ok(format!("{STAGING}{}", hex::encode(nonce)))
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
            existing(&existing_file(dir, name)?.ok_or(StoreRefusal::Custody)?)?;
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
    if let Some(existing) = existing_file(blobs, &name)? {
        return verify_held(&existing, digest, size);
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
    if let Some(existing) = existing_file(images, &name)? {
        return empty(&existing);
    }
    staged(blobs, |staging| {
        staging.sync_all()?;
        publish(staging, images, &name, empty)
    })
}
