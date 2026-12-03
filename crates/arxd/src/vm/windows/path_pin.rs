//! Volume-root, relative no-follow path custody, and file identity pinning.

use super::{ptr_of, qualification, wide};
use crate::{
    vm::{
        paths::{ArtifactPin, ArtifactRole, FileIdentity, LocalPath},
        qemu_args::InstallerArtifact,
        runtime::NativeRefusal,
        selection_epoch::Invalidation,
    },
    win32::{owned, succeeded},
};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr::{null, null_mut},
};
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    },
};
use windows_sys::Win32::{
    Foundation::{OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING},
    Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_STANDARD_INFO, FILE_TYPE_DISK, FileAttributeTagInfo, FileIdInfo, FileStandardInfo,
        GetDriveTypeW, GetFileInformationByHandleEx, GetFileType, GetVolumeInformationByHandleW,
        GetVolumeNameForVolumeMountPointW, READ_CONTROL, SYNCHRONIZE,
    },
    System::IO::IO_STATUS_BLOCK,
};

pub(super) struct PathPin {
    pub(super) _ancestors: Vec<File>,
    pub(super) leaf: File,
    pub(super) identity: FileIdentity,
    pub(super) allocated: u64,
    pub(super) path: LocalPath,
    pub(super) mutable: bool,
    pub(super) verified_content: Option<ArtifactPin>,
}

pub(super) const MAX_SETUP_VARS_BYTES: u64 = 16 * 1024 * 1024;

impl PathPin {
    pub(super) fn open(
        path: &LocalPath,
        directory: bool,
        mutable: bool,
    ) -> Result<Self, NativeRefusal> {
        Self::pin(path, directory, mutable, false).map_err(|_| NativeRefusal::PathCustodyUnverified)
    }

    pub(super) fn create(path: &LocalPath) -> Result<Self, NativeRefusal> {
        Self::pin(path, false, true, true).map_err(|_| NativeRefusal::PathCustodyUnverified)
    }

    pub(super) fn pin(
        path: &LocalPath,
        directory: bool,
        mutable: bool,
        create: bool,
    ) -> io::Result<Self> {
        Self::pin_observed(path, directory, mutable, create, &mut |_| {})
    }

    /// Walks from the volume root, opening each component relative to the
    /// already-checked parent handle that the pin keeps open. `observe` runs
    /// after each directory is pinned; tests use it to race the walk.
    pub(super) fn pin_observed(
        path: &LocalPath,
        directory: bool,
        mutable: bool,
        create: bool,
        observe: &mut dyn FnMut(&str),
    ) -> io::Result<Self> {
        let raw = path.as_str();
        let root = &raw[..3];
        // A drive alias for a network, optical, or removable device is refused.
        if unsafe { GetDriveTypeW(wide(root).as_ptr()) } != 3 {
            return Err(io::Error::other("expected a fixed local volume"));
        }
        // The volume root is the only open by absolute name, and it must be
        // the volume's own root object.
        let root_file = open_directory(root)?;
        let (root_identity, root_allocated) = file_identity(&root_file, true)?;
        verify_ntfs(&root_file)?;
        verify_volume_root(root, root_identity)?;
        if raw.len() == 3 {
            if create || !directory {
                return Err(io::Error::other("the volume root is a directory"));
            }
            return Ok(Self {
                _ancestors: Vec::new(),
                leaf: root_file,
                identity: root_identity,
                allocated: root_allocated,
                path: path.clone(),
                mutable,
                verified_content: None,
            });
        }
        observe(root);
        let names: Vec<&str> = raw[3..].split('\\').collect();
        let mut ancestors = vec![root_file];
        let mut end = 2;
        for (index, name) in names.iter().enumerate() {
            end += 1 + name.len();
            let last = index + 1 == names.len();
            let node = if last && !directory {
                Node::File
            } else {
                Node::Directory
            };
            let parent = ancestors.last().expect("the volume root is pinned");
            let file = open_relative(parent, name, node, last && mutable, last && create)?;
            let (identity, allocated) = file_identity(&file, node == Node::Directory)?;
            if identity.volume != root_identity.volume {
                return Err(io::Error::other("unexpected volume transition"));
            }
            if last {
                // Reopen through the same held parent and compare the object.
                let check = open_relative(parent, name, node, mutable, false)?;
                if file_identity(&check, directory)?.0 != identity {
                    return Err(io::Error::other("path binding changed"));
                }
                return Ok(Self {
                    _ancestors: ancestors,
                    leaf: file,
                    identity,
                    allocated,
                    path: path.clone(),
                    mutable,
                    verified_content: None,
                });
            }
            ancestors.push(file);
            observe(&raw[..end]);
        }
        Err(io::Error::other("path has no leaf"))
    }

    /// Verify the recipe pin through the retained object before launch.
    pub(super) fn verify_content(
        &mut self,
        expected: ArtifactPin,
        limit: u64,
    ) -> Result<(), NativeRefusal> {
        use std::io::{Seek, SeekFrom};
        self.verified_content = None;
        let verified = self
            .leaf
            .seek(SeekFrom::Start(0))
            .and_then(|_| expected.verify(&self.leaf, limit));
        if !matches!(verified, Ok(true)) {
            return Err(NativeRefusal::PathCustodyUnverified);
        }
        self.verified_content = Some(expected);
        Ok(())
    }

    pub(super) fn reopen_without_writer(&self) -> io::Result<File> {
        let parent = self
            ._ancestors
            .last()
            .ok_or_else(|| io::Error::other("no held parent"))?;
        let name = self.path.as_str().rsplit('\\').next().unwrap_or_default();
        let file = open_relative(parent, name, Node::File, false, false)?;
        if file_identity(&file, false)?.0 != self.identity {
            return Err(io::Error::other("pinned identity changed"));
        }
        Ok(file)
    }
}

pub(super) fn bind_installer_pin(
    expected: &InstallerArtifact<'_>,
    pins: &[PathPin],
) -> Result<(usize, Option<ArtifactPin>), NativeRefusal> {
    let index = pins
        .iter()
        .position(|pin| {
            pin.path
                .as_str()
                .eq_ignore_ascii_case(expected.path.as_str())
                && pin.identity == expected.identity
                && pin.mutable == expected.role.writable()
        })
        .ok_or(NativeRefusal::PathCustodyUnverified)?;
    if expected.role == ArtifactRole::WindowsSetupVars {
        let digest = expected.pin.ok_or(NativeRefusal::PathCustodyUnverified)?;
        return Ok((index, Some(digest)));
    }
    if expected
        .pin
        .is_some_and(|digest| pins[index].verified_content != Some(digest))
    {
        return Err(NativeRefusal::PathCustodyUnverified);
    }
    Ok((index, None))
}

/// The ordinary pin retains the object and ancestors while this additional
/// handle excludes writers during verification and suspended creation.
pub(super) fn guard_setup_vars(pin: &PathPin, digest: ArtifactPin) -> Result<File, NativeRefusal> {
    let guard = pin
        .reopen_without_writer()
        .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
    if !matches!(digest.verify(&guard, MAX_SETUP_VARS_BYTES), Ok(true)) {
        return Err(NativeRefusal::PathCustodyUnverified);
    }
    Ok(guard)
}

/// No-follow read open of a directory by absolute name. Only volume roots
/// are opened this way.
pub(super) fn open_directory(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | READ_CONTROL)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Node {
    Directory,
    File,
}

pub(crate) fn hold_child_directory(parent: &File, name: &str) -> io::Result<File> {
    open_relative(parent, name, Node::Directory, false, false)
}

/// Holds a directory that a verified file will be renamed into. The I/O
/// manager opens a rename target's parent for write, so every handle already
/// held on that directory must share write or the rename fails with a sharing
/// violation. Delete sharing is still never granted, so the directory's own
/// name stays pinned while it is held. Use only for a publish destination;
/// every other pin stays read-share-only so nothing can be renamed into it.
pub(crate) fn hold_publish_directory(parent: &File, name: &str) -> io::Result<File> {
    open_relative(parent, name, Node::Directory, true, false)
}

/// Opens, or creates when absent, one directory under a held parent as a
/// publish destination. No reparse point is followed (ADR 0087 PR 4a store).
pub(crate) fn hold_or_create_publish_directory(parent: &File, name: &str) -> io::Result<File> {
    match open_relative(parent, name, Node::Directory, true, false) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            open_relative(parent, name, Node::Directory, true, true)
        }
        opened => opened,
    }
}

/// Opens one regular file under a held parent read-only, denying write and
/// delete sharing, without following a reparse point.
pub(crate) fn hold_child_file(parent: &File, name: &str) -> io::Result<File> {
    open_relative(parent, name, Node::File, false, false)
}

pub(crate) fn read_private_child(parent: &File, name: &str, volume: u64) -> io::Result<File> {
    let file = open_relative(parent, name, Node::File, false, false)?;
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || file_identity(&file, false)?.0.volume != volume
    {
        return Err(io::Error::other("invalid private file"));
    }
    qualification::require_held_private(&file)?;
    Ok(file)
}

pub(crate) fn open_private_child_for_rename(parent: &File, name: &str) -> io::Result<File> {
    let file = open_relative_delete(parent, name, Node::File)?;
    if file_identity(&file, false)?.0.volume != file_identity(parent, true)?.0.volume {
        return Err(io::Error::other("invalid private file"));
    }
    qualification::require_held_private(&file)?;
    Ok(file)
}

/// Opens one name relative to a held, already-checked directory handle. The
/// parent's current name is never parsed again, a reparse point on the named
/// object is opened rather than followed, and any reparse encountered fails.
pub(super) fn open_relative(
    parent: &File,
    name: &str,
    node: Node,
    mutable: bool,
    create: bool,
) -> io::Result<File> {
    // Every branch requests data access, so the pin participates in sharing
    // checks: no branch shares delete, so rename and delete of a pinned
    // object are refused. A writable leaf shares write for its consumer.
    let access = if create {
        FILE_GENERIC_WRITE | FILE_GENERIC_READ
    } else {
        FILE_GENERIC_READ | READ_CONTROL
    };
    let share = FILE_SHARE_READ | if mutable { FILE_SHARE_WRITE } else { 0 };
    let kind = match node {
        Node::Directory => FILE_DIRECTORY_FILE,
        Node::File => FILE_NON_DIRECTORY_FILE,
    };
    nt_open_relative(
        parent,
        name,
        access,
        share,
        if create { FILE_CREATE } else { FILE_OPEN },
        kind,
    )
}

/// Exclusive no-follow delete open of one name relative to a held, checked
/// parent directory. Unlike `open_relative` (which pins objects without
/// `FILE_SHARE_DELETE`), this helper requests read and delete access with
/// `share = 0`, excluding any existing or competing reader, writer or deleter
/// through identity verification, durable intent commit and `delete_on_close`.
pub(super) fn open_relative_delete(parent: &File, name: &str, node: Node) -> io::Result<File> {
    let kind = match node {
        Node::Directory => FILE_DIRECTORY_FILE,
        Node::File => FILE_NON_DIRECTORY_FILE,
    };
    nt_open_relative(
        parent,
        name,
        FILE_GENERIC_READ | READ_CONTROL | DELETE,
        0,
        FILE_OPEN,
        kind,
    )
}

/// Attribute-only, no-follow open of one name of either kind. It requests
/// no data access, so it neither conflicts with nor grants a sharing mode.
/// Callers use it only to classify presence and never to adopt the object.
pub(super) fn probe_relative(parent: &File, name: &str) -> io::Result<File> {
    nt_open_relative(
        parent,
        name,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        0,
    )
}

pub(super) fn nt_open_relative(
    parent: &File,
    name: &str,
    access: u32,
    share: u32,
    disposition: u32,
    kind: u32,
) -> io::Result<File> {
    if name.is_empty() || name.contains(['\\', '/', ':']) {
        return Err(io::Error::other("not a single path component"));
    }
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(units.len() * 2).map_err(io::Error::other)?;
    let object = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>())
            .expect("OBJECT_ATTRIBUTES size fits in u32"),
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const object,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let options = FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | kind;
    let mut handle = null_mut();
    // Zero is a valid initial state for this output-only status block.
    let mut status_block: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // The name buffer, attributes and parent handle outlive this call.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status_block,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options,
            null(),
            0,
        )
    };
    if status < 0 {
        // Translate the NTSTATUS for the typed custody refusal.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    // NtCreateFile succeeded and transferred a fresh handle.
    Ok(File::from(unsafe { owned(handle) }?))
}

pub(super) fn verify_ntfs(root: &File) -> io::Result<()> {
    let mut fs = [0u16; 16];
    // The output buffer is sized in UTF-16 units and other outputs are unused.
    succeeded(unsafe {
        GetVolumeInformationByHandleW(
            root.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            fs.as_mut_ptr(),
            u32::try_from(fs.len()).expect("volume filesystem name buffer fits in u32"),
        )
    })?;
    if &fs[..5] != wide("NTFS").as_slice() {
        return Err(io::Error::other("expected NTFS"));
    }
    Ok(())
}

/// Typed outcome for handle-identity queries so custody checks can separate
/// measured file-state violations from OS or I/O failures.
#[derive(Debug)]
pub(super) enum FileIdentityError {
    /// Measured forbidden attribute, wrong node type, delete-pending, or extra hard link.
    Unsafe,
    /// Win32 API or I/O failure while querying the handle.
    Io(io::Error),
}

impl FileIdentityError {
    pub(super) fn into_io(self) -> io::Error {
        match self {
            Self::Unsafe => io::Error::other("unsafe file type or alias"),
            Self::Io(error) => error,
        }
    }
}

/// Typed outcome for volume-root and drive-binding checks feeding the
/// selection epoch. Only a positive measured mismatch confirms drift.
#[derive(Debug)]
pub(in crate::vm::windows) enum CustodyCheckError {
    /// Positive measured mismatch against the qualified volume or object identity.
    Mismatch,
    /// Win32 API or I/O failure; fails closed without claiming drift.
    Unavailable(io::Error),
}

impl CustodyCheckError {
    pub(in crate::vm::windows) fn into_invalidation(self, reason: NativeRefusal) -> Invalidation {
        match self {
            Self::Mismatch => Invalidation::Confirmed(reason),
            Self::Unavailable(_) => Invalidation::Indeterminate(reason),
        }
    }

    pub(super) fn into_io(self) -> io::Error {
        match self {
            Self::Mismatch => io::Error::other("drive letter is not a volume root"),
            Self::Unavailable(error) => error,
        }
    }
}

impl From<FileIdentityError> for CustodyCheckError {
    fn from(error: FileIdentityError) -> Self {
        match error {
            FileIdentityError::Unsafe => Self::Mismatch,
            FileIdentityError::Io(io_error) => Self::Unavailable(io_error),
        }
    }
}

/// A SUBST or other drive-letter alias for a folder is not a volume mount
/// point. The pinned drive-letter root must be the volume's own root object.
pub(crate) fn verify_volume_root(root: &str, pinned: FileIdentity) -> io::Result<()> {
    verify_volume_root_typed(root, pinned).map_err(CustodyCheckError::into_io)
}

pub(in crate::vm::windows) fn verify_volume_root_typed(
    root: &str,
    pinned: FileIdentity,
) -> Result<(), CustodyCheckError> {
    verify_volume_root_with(
        root,
        pinned,
        |mount_point| {
            let mut name = [0u16; 64];
            // The fixed buffer exceeds the 49-unit `\\?\Volume{GUID}\` name.
            succeeded(unsafe {
                GetVolumeNameForVolumeMountPointW(
                    wide(mount_point).as_ptr(),
                    name.as_mut_ptr(),
                    u32::try_from(name.len()).expect("volume name buffer fits in u32"),
                )
            })?;
            let end = name
                .iter()
                .position(|&unit| unit == 0)
                .ok_or_else(|| io::Error::other("unterminated volume name"))?;
            let volume = String::from_utf16(&name[..end]).map_err(io::Error::other)?;
            if !volume.starts_with(r"\\?\Volume{") || !volume.ends_with(r"}\") {
                return Err(io::Error::other("unexpected volume name"));
            }
            Ok(volume)
        },
        |volume| {
            let dir = open_directory(volume).map_err(FileIdentityError::Io)?;
            Ok(file_identity_typed(&dir, true)?.0)
        },
    )
}

pub(super) fn verify_volume_root_with(
    root: &str,
    pinned: FileIdentity,
    resolve: impl FnOnce(&str) -> io::Result<String>,
    read_root: impl FnOnce(&str) -> Result<FileIdentity, FileIdentityError>,
) -> Result<(), CustodyCheckError> {
    let volume = resolve(root).map_err(CustodyCheckError::Unavailable)?;
    let actual = read_root(&volume).map_err(CustodyCheckError::from)?;
    if actual != pinned {
        return Err(CustodyCheckError::Mismatch);
    }
    Ok(())
}

pub(super) fn file_identity(file: &File, directory: bool) -> io::Result<(FileIdentity, u64)> {
    file_identity_typed(file, directory).map_err(FileIdentityError::into_io)
}

pub(super) fn file_identity_typed(
    file: &File,
    directory: bool,
) -> Result<(FileIdentity, u64), FileIdentityError> {
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    let mut standard = FILE_STANDARD_INFO::default();
    let mut id = FILE_ID_INFO::default();
    // Each request writes the matching fixed-size output structure.
    unsafe {
        for (class, buffer, size) in [
            (FileAttributeTagInfo, ptr_of(&mut tag), size_of_val(&tag)),
            (
                FileStandardInfo,
                ptr_of(&mut standard),
                size_of_val(&standard),
            ),
            (FileIdInfo, ptr_of(&mut id), size_of_val(&id)),
        ] {
            succeeded(GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                buffer,
                u32::try_from(size).expect("file information struct fits in u32"),
            ))
            .map_err(FileIdentityError::Io)?;
        }
    }
    if tag.FileAttributes
        & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)
        != 0
        || standard.Directory != directory
        || standard.DeletePending
        || (!directory && standard.NumberOfLinks != 1)
    {
        return Err(FileIdentityError::Unsafe);
    }
    let allocated = u64::try_from(standard.AllocationSize)
        .map_err(|error| FileIdentityError::Io(io::Error::other(error)))?;
    Ok((
        FileIdentity {
            volume: id.VolumeSerialNumber,
            file: id.FileId.Identifier,
        },
        allocated,
    ))
}
