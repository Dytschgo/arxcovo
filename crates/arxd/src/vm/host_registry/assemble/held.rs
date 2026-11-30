//! Held directories for the assembler (ADR 0087 PR 4b).
//!
//! On the Windows VM host every directory from the drive root down is held
//! by a handle that never shares delete, so no held directory can be
//! renamed, replaced or redirected while the assembler runs. Children are
//! opened relative to their held parent with `OBJ_DONT_REPARSE`, so a
//! symlink or junction is never followed, and every held handle is checked
//! not to be a reparse point itself. A held directory's entries are listed
//! through its path only after that path reopens to the held directory's
//! own identity, as the PR 4a store reads do. Files the assembler creates
//! are created only under new names, held with delete access and no
//! sharing, and disposed of only through those handles. Directories are
//! never deleted.
//!
//! Other platforms use a portable path backend with the same interface. It
//! exists so the determinism tests run on every CI platform; the commands
//! refuse there ([`AssembleRefusal::Unsupported`]), as `registry-import`
//! does.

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
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// One held handle and the held directory above it, so a held directory
/// keeps every ancestor held for its lifetime.
#[cfg(all(windows, target_arch = "x86_64"))]
struct Node {
    handle: File,
    _parent: Option<std::sync::Arc<Node>>,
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
                _parent: node,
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
                _parent: Some(self.node.clone()),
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

    /// An existing regular child file, held read-only without write or
    /// delete sharing, or `None`.
    pub(super) fn file(&self, name: &str) -> Result<Option<File>, AssembleRefusal> {
        match crate::vm::windows::hold_child_file(self.handle(), name) {
            Ok(file) => checked(file, false).map(Some),
            Err(error) if not_found(&error) => Ok(None),
            Err(_) => Err(AssembleRefusal::Path),
        }
    }

    /// The path must name exactly this held directory before it is listed.
    fn verify_path(&self) -> Result<(), AssembleRefusal> {
        use super::super::super::public_egress::custody;
        let held = custody::directory_identity(self.handle()).map_err(|_| AssembleRefusal::Path)?;
        let named = custody::directory(&self.path)
            .and_then(|named| custody::directory_identity(&named))
            .map_err(|_| AssembleRefusal::Path)?;
        if held == named {
            Ok(())
        } else {
            Err(AssembleRefusal::Path)
        }
    }

    /// Creates the new, empty child directory `name`, held as a publish
    /// destination. An existing name is refused.
    pub(super) fn create_child(&self, name: &str) -> Result<Self, AssembleRefusal> {
        use crate::vm::windows::{hold_or_create_publish_directory, hold_publish_directory};
        match hold_publish_directory(self.handle(), name) {
            Err(error) if not_found(&error) => {}
            _ => return Err(AssembleRefusal::Output),
        }
        let handle = hold_or_create_publish_directory(self.handle(), name)
            .map_err(|_| AssembleRefusal::Output)?;
        let child = self.adopt(checked(handle, true)?, name);
        match child.entries(1) {
            Ok(entries) if entries.is_empty() => Ok(child),
            _ => Err(AssembleRefusal::Output),
        }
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
        checked(file, false).map(Some)
    }

    #[allow(clippy::unnecessary_wraps, reason = "the held backend can refuse")]
    fn verify_path(&self) -> Result<(), AssembleRefusal> {
        Ok(())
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
}
