//! Held directories for the assembler (ADR 0087 PR 4b).
//!
//! On the Windows VM host every directory from the drive root down is held
//! by a handle that never shares delete, so no held directory can be
//! renamed, replaced or redirected while the assembler runs. Children are
//! opened relative to their held parent with `OBJ_DONT_REPARSE`, so a
//! symlink or junction is never followed, and every held handle is checked
//! not to be a reparse point itself. Every file read must be its file's
//! only name, so a hard link cannot alias a file outside the held tree. A
//! held directory's entries are listed through its path only after that
//! path reopens to the held directory's own identity, as the PR 4a store
//! reads do. New directories are created with a single create-only open and
//! held from creation. Files the assembler creates are created only under
//! new names, held with delete access and no sharing, and disposed of only
//! through those handles. Directories are never deleted.
//!
//! Other platforms use a portable path backend with the same interface. It
//! holds no directories, so it cannot pin the output against a rename, but
//! it removes a created file only while its path still names that same
//! file. It exists so the determinism tests run on every CI platform; the
//! commands refuse there ([`AssembleRefusal::Unsupported`]), as
//! `registry-import` does.

use super::AssembleRefusal;
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

/// The kind of one directory entry, as the listing sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Directory,
    File,
    /// A link, reparse point or special file: never opened.
    Other,
}

/// The identity of one held directory.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) type Identity = crate::vm::paths::FileIdentity;
#[cfg(unix)]
pub(super) type Identity = (u64, u64);
#[cfg(not(any(unix, all(windows, target_arch = "x86_64"))))]
pub(super) type Identity = PathBuf;

fn not_found(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

/// Whether `metadata` is a link or a Windows reparse point.
fn linked(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    metadata.file_type().is_symlink()
}

fn kind(metadata: &fs::Metadata) -> Kind {
    if linked(metadata) {
        Kind::Other
    } else if metadata.is_dir() {
        Kind::Directory
    } else if metadata.is_file() {
        Kind::File
    } else {
        Kind::Other
    }
}

/// A held handle of the expected kind that is not a reparse point.
fn checked(file: File, directory: bool) -> Result<File, AssembleRefusal> {
    let metadata = file.metadata()?;
    if kind(&metadata)
        != if directory {
            Kind::Directory
        } else {
            Kind::File
        }
    {
        return Err(AssembleRefusal::Path);
    }
    Ok(file)
}

/// One file this run created. Dropped without [`Created::keep`], it is
/// disposed of through its own handle.
pub(super) struct Created {
    file: File,
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    path: PathBuf,
    kept: bool,
}

impl Created {
    pub(super) fn file(&self) -> &File {
        &self.file
    }

    pub(super) fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Created {
    fn drop(&mut self) {
        if !self.kept {
            #[cfg(all(windows, target_arch = "x86_64"))]
            let _ = crate::vm::windows::qualification::discard_staging(&self.file);
            #[cfg(not(all(windows, target_arch = "x86_64")))]
            if self.still_named() {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
impl Created {
    /// Whether the recorded path still names exactly the file this run
    /// created, so a foreign file that took the name is never removed.
    /// Without a file identity to compare, nothing is removed.
    fn still_named(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            match (self.file.metadata(), fs::symlink_metadata(&self.path)) {
                (Ok(created), Ok(named)) => {
                    named.is_file() && created.dev() == named.dev() && created.ino() == named.ino()
                }
                _ => false,
            }
        }
        #[cfg(not(unix))]
        false
    }
}

/// One held handle and the held directory above it, so a held directory
/// keeps every ancestor held for its lifetime.
#[cfg(all(windows, target_arch = "x86_64"))]
struct Node {
    handle: File,
    parent: Option<std::sync::Arc<Node>>,
}

/// One held directory.
pub(super) struct HeldDir {
    #[cfg(all(windows, target_arch = "x86_64"))]
    node: std::sync::Arc<Node>,
    path: PathBuf,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl HeldDir {
    /// Holds an existing directory and every ancestor from its drive root.
    pub(super) fn open(path: &Path) -> Result<Self, AssembleRefusal> {
        let chain = super::super::import::walk(path).map_err(|_| AssembleRefusal::Path)?;
        let mut node = None;
        for handle in chain {
            node = Some(std::sync::Arc::new(Node {
                handle,
                parent: node,
            }));
        }
        Ok(Self {
            node: node.ok_or(AssembleRefusal::Path)?,
            path: path.to_path_buf(),
        })
    }

    fn handle(&self) -> &File {
        &self.node.handle
    }

    fn adopt(&self, handle: File, name: &str) -> Self {
        Self {
            node: std::sync::Arc::new(Node {
                handle,
                parent: Some(self.node.clone()),
            }),
            path: self.path.join(name),
        }
    }

    /// An existing real child directory, held read-only, or `None`.
    pub(super) fn child(&self, name: &str) -> Result<Option<Self>, AssembleRefusal> {
        match crate::vm::windows::hold_child_directory(self.handle(), name) {
            Ok(handle) => Ok(Some(self.adopt(checked(handle, true)?, name))),
            Err(error) if not_found(&error) => Ok(None),
            Err(_) => Err(AssembleRefusal::Path),
        }
    }

    /// An existing regular child file that is its file's only name, held
    /// read-only without write or delete sharing, or `None`.
    pub(super) fn file(&self, name: &str) -> Result<Option<File>, AssembleRefusal> {
        match crate::vm::windows::hold_child_file(self.handle(), name) {
            Ok(file) => {
                let file = checked(file, false)?;
                crate::vm::windows::offline_read::assembler_custody::sole_name(&file)
                    .map_err(|_| AssembleRefusal::Path)?;
                Ok(Some(file))
            }
            Err(error) if not_found(&error) => Ok(None),
            Err(_) => Err(AssembleRefusal::Path),
        }
    }

    /// The path must name exactly this held directory before it is listed.
    fn verify_path(&self) -> Result<(), AssembleRefusal> {
        use super::super::super::public_egress::custody;
        let named = custody::directory(&self.path)
            .and_then(|named| custody::directory_identity(&named))
            .map_err(|_| AssembleRefusal::Path)?;
        if self.identity()? == named {
            Ok(())
        } else {
            Err(AssembleRefusal::Path)
        }
    }

    /// This directory's identity.
    pub(super) fn identity(&self) -> Result<Identity, AssembleRefusal> {
        super::super::super::public_egress::custody::directory_identity(self.handle())
            .map_err(|_| AssembleRefusal::Path)
    }

    /// The identities of this directory and every held ancestor.
    pub(super) fn chain(&self) -> Result<Vec<Identity>, AssembleRefusal> {
        use super::super::super::public_egress::custody;
        let mut identities = Vec::new();
        let mut node = Some(&self.node);
        while let Some(current) = node {
            identities.push(
                custody::directory_identity(&current.handle).map_err(|_| AssembleRefusal::Path)?,
            );
            node = current.parent.as_ref();
        }
        Ok(identities)
    }

    /// Creates the new child directory `name` with one create-only open and
    /// holds it from creation. An existing name is refused.
    pub(super) fn create_child(&self, name: &str) -> Result<Self, AssembleRefusal> {
        let handle = crate::vm::windows::offline_read::assembler_custody::create_new_directory(
            self.handle(),
            name,
        )
        .map_err(|_| AssembleRefusal::Output)?;
        Ok(self.adopt(checked(handle, true)?, name))
    }

    /// Creates the new file `name`. An existing name is refused.
    pub(super) fn create_file(&self, name: &str) -> Result<Created, AssembleRefusal> {
        let file = crate::vm::windows::qualification::create_staging(self.handle(), name)
            .map_err(|_| AssembleRefusal::Output)?;
        Ok(Created { file, kept: false })
    }

    /// Renames a file created in this directory to the new name `name`.
    pub(super) fn publish(&self, created: &mut Created, name: &str) -> Result<(), AssembleRefusal> {
        crate::vm::windows::qualification::rename_within(&created.file, self.handle(), name)
            .map_err(|_| AssembleRefusal::Output)
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
impl HeldDir {
    pub(super) fn open(path: &Path) -> Result<Self, AssembleRefusal> {
        crate::config::checked_path(path).map_err(|_| AssembleRefusal::Path)?;
        if kind(&fs::symlink_metadata(path)?) != Kind::Directory {
            return Err(AssembleRefusal::Path);
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    pub(super) fn child(&self, name: &str) -> Result<Option<Self>, AssembleRefusal> {
        let path = self.path.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if kind(&metadata) == Kind::Directory => Ok(Some(Self { path })),
            Ok(_) => Err(AssembleRefusal::Path),
            Err(error) if not_found(&error) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn file(&self, name: &str) -> Result<Option<File>, AssembleRefusal> {
        let path = self.path.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if kind(&metadata) == Kind::File => {}
            Ok(_) => return Err(AssembleRefusal::Path),
            Err(error) if not_found(&error) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let file = super::super::super::public_egress::custody::read_only(&path)
            .map_err(|_| AssembleRefusal::Path)?;
        let file = checked(file, false)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if file.metadata()?.nlink() != 1 {
                return Err(AssembleRefusal::Path);
            }
        }
        Ok(Some(file))
    }

    #[allow(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "the held backend checks and can refuse"
    )]
    fn verify_path(&self) -> Result<(), AssembleRefusal> {
        Ok(())
    }

    fn identity_of(path: &Path) -> Result<Identity, AssembleRefusal> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::symlink_metadata(path)?;
            Ok((metadata.dev(), metadata.ino()))
        }
        #[cfg(not(unix))]
        Ok(fs::canonicalize(path)?)
    }

    pub(super) fn identity(&self) -> Result<Identity, AssembleRefusal> {
        Self::identity_of(&self.path)
    }

    pub(super) fn chain(&self) -> Result<Vec<Identity>, AssembleRefusal> {
        self.path.ancestors().map(Self::identity_of).collect()
    }

    pub(super) fn create_child(&self, name: &str) -> Result<Self, AssembleRefusal> {
        let path = self.path.join(name);
        fs::create_dir(&path).map_err(|_| AssembleRefusal::Output)?;
        Ok(Self { path })
    }

    pub(super) fn create_file(&self, name: &str) -> Result<Created, AssembleRefusal> {
        let path = self.path.join(name);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| AssembleRefusal::Output)?;
        Ok(Created {
            file,
            path,
            kept: false,
        })
    }

    pub(super) fn publish(&self, created: &mut Created, name: &str) -> Result<(), AssembleRefusal> {
        let path = self.path.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            return Err(AssembleRefusal::Output);
        }
        fs::rename(&created.path, &path).map_err(|_| AssembleRefusal::Output)?;
        created.path = path;
        Ok(())
    }
}

impl HeldDir {
    /// The UTF-8 entry names of this held directory and their kinds, at
    /// most `limit`, sorted by name.
    pub(super) fn entries(&self, limit: usize) -> Result<Vec<(String, Kind)>, AssembleRefusal> {
        self.verify_path()?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| AssembleRefusal::Path)?;
            if entries.len() == limit {
                return Err(AssembleRefusal::Bounds);
            }
            let kind = kind(&fs::symlink_metadata(entry.path())?);
            entries.push((name, kind));
        }
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    /// Whether this directory is `other` or lies inside it.
    pub(super) fn within(&self, other: &Self) -> Result<bool, AssembleRefusal> {
        let other = other.identity()?;
        Ok(self.chain()?.contains(&other))
    }
}
