//! Candidate Windows mechanisms. The runtime has no production issuer.
#![allow(
    dead_code,
    reason = "private native adapter awaits owner qualification and slice 4 wiring"
)]

use super::{
    guest::GuestChannel,
    paths::{ArtifactPin, ArtifactRole, FileIdentity, LocalPath},
    qemu_args::{CommandPlan, InstallerArtifact, PlanKind, SerialName},
    qmp::{ChannelError, Qmp, guarded_stdin::PipeCancellation},
    runtime::{
        FRESHNESS, InstallerFailure, InstallerFailureReason, InstallerStage, NativeRefusal,
        StopDisposition, StopEvidence, fresh_observation,
    },
    selection_epoch::Invalidation,
};
use crate::{
    security::vm_acl,
    service::Shutdown,
    win32::{Attributes, current_process_token, owned, process_token, succeeded, token_data},
};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, IntoRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    },
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authentication::Identity::*, Authorization::ConvertStringSidToSidW, *},
    Storage::FileSystem::*,
    System::{
        IO::{CancelSynchronousIo, IO_STATUS_BLOCK},
        JobObjects::*,
        Pipes::*,
        RemoteDesktop::*,
        SystemInformation::*,
        Threading::*,
    },
};

mod desktop;
mod guarded_stdin;
mod host_memory;
pub(super) mod offline_read;
pub mod qualification;
use host_memory::{measured_host_memory, measured_host_resources};
use qualification::WorkspaceCustody;

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

struct PathPin {
    _ancestors: Vec<File>,
    leaf: File,
    identity: FileIdentity,
    allocated: u64,
    path: LocalPath,
    mutable: bool,
    verified_content: Option<ArtifactPin>,
}

const MAX_SETUP_VARS_BYTES: u64 = 16 * 1024 * 1024;

impl PathPin {
    fn open(path: &LocalPath, directory: bool, mutable: bool) -> Result<Self, NativeRefusal> {
        Self::pin(path, directory, mutable, false).map_err(|_| NativeRefusal::PathCustodyUnverified)
    }

    fn create(path: &LocalPath) -> Result<Self, NativeRefusal> {
        Self::pin(path, false, true, true).map_err(|_| NativeRefusal::PathCustodyUnverified)
    }

    fn pin(path: &LocalPath, directory: bool, mutable: bool, create: bool) -> io::Result<Self> {
        Self::pin_observed(path, directory, mutable, create, &mut |_| {})
    }

    /// Walks from the volume root, opening each component relative to the
    /// already-checked parent handle that the pin keeps open. `observe` runs
    /// after each directory is pinned; tests use it to race the walk.
    fn pin_observed(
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
    fn verify_content(&mut self, expected: ArtifactPin, limit: u64) -> Result<(), NativeRefusal> {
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

    fn reopen_without_writer(&self) -> io::Result<File> {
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

fn bind_installer_pin(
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
fn guard_setup_vars(pin: &PathPin, digest: ArtifactPin) -> Result<File, NativeRefusal> {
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
fn open_directory(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | READ_CONTROL)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Node {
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
fn open_relative(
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
fn open_relative_delete(parent: &File, name: &str, node: Node) -> io::Result<File> {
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
fn probe_relative(parent: &File, name: &str) -> io::Result<File> {
    nt_open_relative(
        parent,
        name,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        0,
    )
}

fn nt_open_relative(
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
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &object,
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
            &mut handle,
            access,
            &attributes,
            &mut status_block,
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
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    // NtCreateFile succeeded and transferred a fresh handle.
    Ok(File::from(unsafe { owned(handle) }?))
}

fn verify_ntfs(root: &File) -> io::Result<()> {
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
            fs.len() as u32,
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
enum FileIdentityError {
    /// Measured forbidden attribute, wrong node type, delete-pending, or extra hard link.
    Unsafe,
    /// Win32 API or I/O failure while querying the handle.
    Io(io::Error),
}

impl FileIdentityError {
    fn into_io(self) -> io::Error {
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

    fn into_io(self) -> io::Error {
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
                    name.len() as u32,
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

fn verify_volume_root_with(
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

fn file_identity(file: &File, directory: bool) -> io::Result<(FileIdentity, u64)> {
    file_identity_typed(file, directory).map_err(FileIdentityError::into_io)
}

fn file_identity_typed(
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
                size as u32,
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

fn ptr_of<T>(value: &mut T) -> *mut core::ffi::c_void {
    std::ptr::from_mut(value).cast()
}

// The shared attribute guard, with the VM's creation-time image policy.
impl Attributes {
    fn insert_paused_policy(&mut self) -> io::Result<()> {
        // Enforce no remote/Low-label images and prefer System32 from creation.
        let image_policy = (1u64 << 52) | (1u64 << 56) | (1u64 << 60);
        self.insert_words(
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
            &[image_policy as usize],
            size_of::<u64>(),
        )?;
        // PROCESS_CREATION_CHILD_PROCESS_RESTRICTED, a DWORD policy.
        self.insert_words(
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
            &[1],
            size_of::<u32>(),
        )
    }
}

struct Job(OwnedHandle);

impl Job {
    fn new(memory_limit: usize, cpu_rate: Option<u32>) -> io::Result<Self> {
        Self::with_process_limit(memory_limit, cpu_rate, None)
    }

    fn with_process_limit(
        memory_limit: usize,
        cpu_rate: Option<u32>,
        processes: Option<u32>,
    ) -> io::Result<Self> {
        if memory_limit == 0 || cpu_rate.is_some_and(|rate| !(1..=5000).contains(&rate)) {
            return Err(io::Error::other("invalid Job limits"));
        }
        // An unnamed Job with default non-inheritable handle attributes.
        let job = Self(unsafe { owned(CreateJobObjectW(null(), null())) }?);
        let extended = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | if processes.is_some() {
                        JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                    } else {
                        0
                    },
                ActiveProcessLimit: processes.unwrap_or(0),
                ..Default::default()
            },
            JobMemoryLimit: memory_limit,
            ..Default::default()
        };
        job.set(JobObjectExtendedLimitInformation, &extended)?;
        if let Some(rate) = cpu_rate {
            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: rate },
            };
            job.set(JobObjectCpuRateControlInformation, &cpu)?;
        }
        job.verify_limits(memory_limit, cpu_rate, processes)?;
        Ok(job)
    }

    fn verify_empty_noninheritable(&self) -> io::Result<()> {
        let mut flags = 0;
        succeeded(unsafe { GetHandleInformation(self.0.as_raw_handle(), &mut flags) })?;
        if flags & HANDLE_FLAG_INHERIT != 0 || self.active()? != 0 {
            return Err(io::Error::other("Job is inheritable or occupied"));
        }
        Ok(())
    }

    fn verify_limits(
        &self,
        memory_limit: usize,
        cpu_rate: Option<u32>,
        processes: Option<u32>,
    ) -> io::Result<()> {
        let expected_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | if processes.is_some() {
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            } else {
                0
            };
        if let Some(rate) = cpu_rate {
            let expected_cpu_flags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            let mut actual = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
            self.query(JobObjectCpuRateControlInformation, &mut actual)?;
            // Hard-cap flags select the CpuRate union member.
            if actual.ControlFlags != expected_cpu_flags
                || unsafe { actual.Anonymous.CpuRate } != rate
            {
                return Err(io::Error::other("Job CPU cap unavailable"));
            }
        }
        let mut actual = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        self.query(JobObjectExtendedLimitInformation, &mut actual)?;
        if actual.BasicLimitInformation.LimitFlags != expected_flags
            || actual.JobMemoryLimit != memory_limit
            || processes
                .is_some_and(|limit| actual.BasicLimitInformation.ActiveProcessLimit != limit)
        {
            return Err(io::Error::other("Job containment flags unavailable"));
        }
        Ok(())
    }

    fn set<T>(&self, class: JOBOBJECTINFOCLASS, info: &T) -> io::Result<()> {
        // Callers supply the structure belonging to the information class.
        succeeded(unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                class,
                std::ptr::from_ref(info).cast(),
                size_of::<T>() as u32,
            )
        })
    }

    fn query<T>(&self, class: JOBOBJECTINFOCLASS, info: &mut T) -> io::Result<()> {
        // Callers supply the structure belonging to the information class.
        succeeded(unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                class,
                ptr_of(info),
                size_of::<T>() as u32,
                null_mut(),
            )
        })
    }

    fn active(&self) -> io::Result<u32> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        self.query(JobObjectBasicAccountingInformation, &mut accounting)?;
        Ok(accounting.ActiveProcesses)
    }

    fn terminate(&self) -> io::Result<()> {
        // This is our unnamed Job, never a process opened by PID.
        succeeded(unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) })
    }
}

struct Stdio {
    input: OwnedHandle,
    output: OwnedHandle,
    error: OwnedHandle,
}

impl Stdio {
    fn private(attributes: &SECURITY_ATTRIBUTES) -> io::Result<(Self, Self)> {
        let (input, parent_input) = anonymous_pipe(attributes, false)?;
        let (parent_output, output) = anonymous_pipe(attributes, true)?;
        let (parent_error, error) = anonymous_pipe(attributes, true)?;
        Ok((
            Self {
                input,
                output,
                error,
            },
            Self {
                input: parent_input,
                output: parent_output,
                error: parent_error,
            },
        ))
    }

    fn handles(&self) -> [HANDLE; 3] {
        [
            self.input.as_raw_handle(),
            self.output.as_raw_handle(),
            self.error.as_raw_handle(),
        ]
    }
}

fn anonymous_pipe(
    attributes: &SECURITY_ATTRIBUTES,
    parent_reads: bool,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read = null_mut();
    let mut write = null_mut();
    // The caller supplies an explicit descriptor for both pipe endpoints.
    succeeded(unsafe { CreatePipe(&mut read, &mut write, attributes, 4096) })?;
    // CreatePipe successfully transferred both handles.
    let (read, write) = unsafe { (owned(read)?, owned(write)?) };
    let child = if parent_reads { &write } else { &read };
    // The parent ends keep their original non-inheritable flags.
    succeeded(unsafe {
        SetHandleInformation(
            child.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    })?;
    Ok((read, write))
}

struct Child {
    job: Job,
    process: OwnedHandle,
    suspended: Option<OwnedHandle>,
    _desktop: Option<desktop::LaunchDesktop>,
}

impl Child {
    fn verify_live(&self) -> io::Result<u32> {
        let mut member = 0;
        // Both handles are held from creation and cannot alias a reused PID.
        unsafe {
            succeeded(IsProcessInJob(
                self.process.as_raw_handle(),
                self.job.0.as_raw_handle(),
                &mut member,
            ))?;
            let pid = GetProcessId(self.process.as_raw_handle());
            if member == 0
                || pid == 0
                || WaitForSingleObject(self.process.as_raw_handle(), 0) != WAIT_TIMEOUT
            {
                return Err(io::Error::other("owned child is not live in its Job"));
            }
            Ok(pid)
        }
    }

    fn resume(&mut self) -> io::Result<()> {
        self.verify_live()?;
        self.release_suspended()
    }

    /// Releases the retained primary thread without any further checks; the
    /// caller verifies the live Job immediately before.
    fn release_suspended(&mut self) -> io::Result<()> {
        let thread = self
            .suspended
            .take()
            .ok_or_else(|| io::Error::other("child already resumed"))?;
        // Only the retained primary thread may be released.
        if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
            return Err(io::Error::other("unexpected child suspend count"));
        }
        Ok(())
    }

    fn exited(&self) -> io::Result<bool> {
        wait(&self.process, 0)
    }

    async fn reap(&self, deadline: tokio::time::Instant) -> io::Result<()> {
        loop {
            if self.exited()? && self.job.active()? == 0 {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            tokio::time::sleep_until(
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(10)),
            )
            .await;
        }
    }
}

use crate::win32::process_signaled as wait;

#[cfg(test)]
pub(crate) fn wait_on_process_for_test(process: &OwnedHandle, millis: u32) -> io::Result<bool> {
    wait(process, millis)
}

/// The only argv sources. Production launches take a sealed `CommandPlan`
/// under the restricted token; tests may re-execute their own binary.
enum Launch<'a> {
    Restricted {
        token: &'a VmToken,
        plan: &'a CommandPlan<'a>,
    },
    Paused {
        token: &'a VmToken,
        image: &'a LocalPath,
        args: &'a [String],
    },
    #[cfg(test)]
    Fixture { image: &'a Path, args: &'a [String] },
    #[cfg(test)]
    ContainedFixture {
        image: &'a Path,
        args: &'a [String],
        legacy_console: bool,
        token: Option<&'a VmToken>,
        interactive: bool,
    },
}

/// Creation-time Job assignment. Every production launch names one Job.
enum Assignment<'a> {
    Job(&'a Job),
    /// Test-only control that isolates the Job-list attribute when an outer
    /// runner Job may refuse nesting. It never resumes the created process.
    #[cfg(test)]
    ControlWithoutJob,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SpawnStage {
    Recipe,
    Attributes,
    Create,
    Verify,
}

#[derive(Debug)]
struct SpawnError {
    stage: SpawnStage,
    error: io::Error,
    partial: Option<PartialChild>,
}

struct PartialChild {
    _process: Option<OwnedHandle>,
    _thread: Option<OwnedHandle>,
    _desktop: Option<desktop::LaunchDesktop>,
}

impl std::fmt::Debug for PartialChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartialChild").finish_non_exhaustive()
    }
}

fn at(stage: SpawnStage) -> impl FnOnce(io::Error) -> SpawnError {
    move |error| SpawnError {
        stage,
        error,
        partial: None,
    }
}

fn spawn(
    launch: Launch<'_>,
    cwd: &Path,
    environment: &[u16],
    job: Job,
    stdio: Stdio,
) -> Result<Child, (SpawnError, Job)> {
    match create_suspended(&launch, cwd, environment, Assignment::Job(&job), &stdio) {
        Ok((process, thread, desktop)) => Ok(Child {
            job,
            process,
            suspended: Some(thread),
            _desktop: desktop,
        }),
        Err(error) => Err((error, job)),
    }
}

fn create_suspended(
    launch: &Launch<'_>,
    cwd: &Path,
    environment: &[u16],
    assignment: Assignment<'_>,
    stdio: &Stdio,
) -> Result<(OwnedHandle, OwnedHandle, Option<desktop::LaunchDesktop>), SpawnError> {
    let (image, args): (&Path, &[String]) = match launch {
        Launch::Restricted { plan, .. } => (Path::new(plan.image().as_str()), plan.args()),
        Launch::Paused { image, args, .. } => (Path::new(image.as_str()), args),
        #[cfg(test)]
        Launch::Fixture { image, args } | Launch::ContainedFixture { image, args, .. } => {
            (image, args)
        }
    };
    let recipe = |message| at(SpawnStage::Recipe)(io::Error::other(message));
    if !image.is_absolute() || !cwd.is_absolute() || !environment.ends_with(&[0, 0]) {
        return Err(recipe("invalid launch recipe"));
    }
    let image = wide(image);
    let cwd = wide(cwd);
    if image[..image.len() - 1].contains(&0) || cwd[..cwd.len() - 1].contains(&0) {
        return Err(recipe("invalid launch path"));
    }
    let mut command = Vec::new();
    quote_arg(&mut command, &image[..image.len() - 1]).map_err(at(SpawnStage::Recipe))?;
    for arg in args {
        command.push(b' ' as u16);
        quote_arg(&mut command, &arg.encode_utf16().collect::<Vec<_>>())
            .map_err(at(SpawnStage::Recipe))?;
    }
    command.push(0);
    if command.len() > 32_767 {
        return Err(recipe("command line too long"));
    }
    let handles = stdio.handles();
    let contained = matches!(launch, Launch::Paused { .. } | Launch::Restricted { .. });
    #[cfg(test)]
    let contained = contained || matches!(launch, Launch::ContainedFixture { .. });
    let mut attributes =
        Attributes::new(if contained { 4 } else { 2 }).map_err(at(SpawnStage::Attributes))?;
    if contained {
        attributes
            .insert_paused_policy()
            .map_err(at(SpawnStage::Attributes))?;
    }
    for (index, handle) in handles.iter().copied().enumerate() {
        let mut flags = 0;
        // Verify the exact distinct child ends and their inheritance flags.
        succeeded(unsafe { GetHandleInformation(handle, &mut flags) })
            .map_err(at(SpawnStage::Attributes))?;
        if handles[..index].contains(&handle) || flags & HANDLE_FLAG_INHERIT == 0 {
            return Err(at(SpawnStage::Attributes)(io::Error::other(
                "invalid inherited handle list",
            )));
        }
    }
    // The guard copies and owns each value until after list destruction.
    match assignment {
        Assignment::Job(job) => attributes
            .insert(
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                &[job.0.as_raw_handle()],
            )
            .map_err(at(SpawnStage::Attributes))?,
        #[cfg(test)]
        Assignment::ControlWithoutJob => {}
    }
    attributes
        .insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, &handles)
        .map_err(at(SpawnStage::Attributes))?;
    let desktop = match launch {
        Launch::Paused { token, .. } | Launch::Restricted { token, .. } => {
            Some(desktop::LaunchDesktop::new(token).map_err(at(SpawnStage::Attributes))?)
        }
        // Negative controls vary one launch property at a time: the legacy
        // console probe keeps the production private desktop.
        #[cfg(test)]
        Launch::ContainedFixture {
            token: Some(token),
            interactive: false,
            ..
        } => Some(desktop::LaunchDesktop::new(token).map_err(at(SpawnStage::Attributes))?),
        #[cfg(test)]
        Launch::Fixture { .. } | Launch::ContainedFixture { .. } => None,
    };
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    if let Some(desktop) = &desktop {
        startup.StartupInfo.lpDesktop = desktop.path.as_ptr().cast_mut();
    }
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = handles;
    #[cfg(test)]
    let interactive_desktop = wide(r"WinSta0\Default");
    #[cfg(test)]
    if matches!(
        launch,
        Launch::ContainedFixture {
            interactive: true,
            ..
        }
    ) {
        startup.StartupInfo.lpDesktop = interactive_desktop.as_ptr().cast_mut();
    }
    startup.lpAttributeList = attributes.pointer();
    let mut process = PROCESS_INFORMATION::default();
    // CREATE_NO_WINDOW can fail console initialization when the child
    // process policy is enforced. Start VM processes detached from consoles.
    let console = if contained {
        DETACHED_PROCESS
    } else {
        CREATE_NO_WINDOW
    };
    #[cfg(test)]
    let console = if matches!(
        launch,
        Launch::ContainedFixture {
            legacy_console: true,
            ..
        }
    ) {
        CREATE_NO_WINDOW
    } else {
        console
    };
    let flags =
        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | console;
    // All arrays, command buffer, and attribute storage remain live for this call.
    let command = command.as_mut_ptr();
    let information = std::ptr::from_mut(&mut process);
    let create_as_user = |token: &VmToken| unsafe {
        CreateProcessAsUserW(
            token.token.as_raw_handle(),
            image.as_ptr(),
            command,
            null(),
            null(),
            1,
            flags,
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            information,
        )
    };
    succeeded(match launch {
        Launch::Restricted { token, .. } | Launch::Paused { token, .. } => create_as_user(token),
        #[cfg(test)]
        Launch::ContainedFixture {
            token: Some(token), ..
        } => create_as_user(token),
        #[cfg(test)]
        Launch::Fixture { .. } | Launch::ContainedFixture { .. } => unsafe {
            CreateProcessW(
                image.as_ptr(),
                command,
                null(),
                null(),
                1,
                flags,
                environment.as_ptr().cast(),
                cwd.as_ptr(),
                &startup.StartupInfo,
                information,
            )
        },
    })
    .map_err(at(SpawnStage::Create))?;
    drop(attributes);
    // The kernel has created both handles and assigned the Job before any child instruction.
    let (process, thread) = unsafe { (owned(process.hProcess), owned(process.hThread)) };
    match (process, thread) {
        (Ok(process), Ok(thread)) => Ok((process, thread, desktop)),
        (process, thread) => Err(SpawnError {
            stage: SpawnStage::Verify,
            error: io::Error::other("process created without both handles"),
            partial: Some(PartialChild {
                _process: process.ok(),
                _thread: thread.ok(),
                _desktop: desktop,
            }),
        }),
    }
}

fn quote_arg(out: &mut Vec<u16>, arg: &[u16]) -> io::Result<()> {
    if arg.contains(&0) {
        return Err(io::Error::other("embedded NUL in argument"));
    }
    let (quote, slash) = (u16::from(b'"'), u16::from(b'\\'));
    out.push(quote);
    let mut slashes = 0;
    for &unit in arg {
        if unit == slash {
            slashes += 1;
        } else {
            out.extend(std::iter::repeat_n(
                slash,
                if unit == quote {
                    slashes * 2 + 1
                } else {
                    slashes
                },
            ));
            out.push(unit);
            slashes = 0;
        }
    }
    out.extend(std::iter::repeat_n(slash, slashes * 2));
    out.push(quote);
    Ok(())
}

/// Begin this connection alongside stdio drain, before awaiting any QMP record.
async fn connect_serial(
    name: &SerialName,
    child: &Child,
    owner: PSID,
    acl: &[vm_acl::Entry],
    cancel: &Shutdown,
    deadline: tokio::time::Instant,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, NativeRefusal> {
    let reason = NativeRefusal::GuestEndpointUnverified;
    let path = wide(format!(r"\\.\pipe\{}", name.basename()));
    loop {
        if cancel.is_cancelled() || tokio::time::Instant::now() >= deadline {
            return Err(reason);
        }
        child.verify_live().map_err(|_| reason)?;
        // The client can exchange data and inspect the descriptor, but has no
        // FILE_APPEND_DATA/FILE_CREATE_PIPE_INSTANCE or impersonation rights.
        let raw = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_READ_DATA
                    | FILE_WRITE_DATA
                    | FILE_READ_ATTRIBUTES
                    | READ_CONTROL
                    | SYNCHRONIZE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                null_mut(),
            )
        };
        // The fresh handle, if valid, is owned here until verified and registered.
        match unsafe { owned(raw) } {
            Ok(handle) => {
                prove_serial_peer(&handle, child, owner, acl)?;
                // CreateFileW provided a unique overlapped handle; Tokio takes ownership.
                return unsafe {
                    tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(
                        handle.into_raw_handle(),
                    )
                }
                .map_err(|_| reason);
            }
            Err(error) if matches!(error.raw_os_error(), Some(2 | 231)) => {}
            Err(_) => return Err(reason),
        }
        tokio::select! {
            _ = cancel.cancelled() => return Err(reason),
            _ = tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + Duration::from_millis(10))) => {}
        }
    }
}

fn prove_serial_peer(
    handle: &impl AsRawHandle,
    child: &Child,
    owner: PSID,
    acl: &[vm_acl::Entry],
) -> Result<(), NativeRefusal> {
    let reason = NativeRefusal::GuestEndpointUnverified;
    let expected = child.verify_live().map_err(|_| reason)?;
    let mut pid = 0;
    // The descriptor and server identity are both queried on this exact handle.
    let verified = unsafe {
        GetNamedPipeServerProcessId(handle.as_raw_handle(), &mut pid) != 0
            && pid == expected
            && vm_acl::exact(handle, owner, acl)
    };
    if !verified || child.verify_live().map_err(|_| reason)? != expected {
        return Err(reason);
    }
    Ok(())
}

fn host_resources() -> Result<(u32, u64), NativeRefusal> {
    measured_host_resources().map_err(|_| NativeRefusal::ReservesUnverified)
}

fn disk_free(root: &LocalPath) -> Result<(u64, u64), NativeRefusal> {
    let pin = PathPin::open(root, true, false)?;
    let (mut available, mut total, mut free) = (0, 0, 0);
    // The root remains pinned while the name-based API gathers its two free-space observations.
    let result = unsafe {
        GetDiskFreeSpaceExW(
            wide(root.as_str()).as_ptr(),
            &mut available,
            &mut total,
            &mut free,
        )
    };
    drop(pin);
    if result == 0 || free > total || available > total {
        return Err(NativeRefusal::DiskCeilingUnverified);
    }
    Ok((available.min(free), total))
}

struct LocalSid(PSID);

// A LocalAlloc SID has no thread affinity. This owner exposes the retained
// address only to read-only SID operations and frees it on exclusive drop.
unsafe impl Send for LocalSid {}
unsafe impl Sync for LocalSid {}

impl LocalSid {
    fn parse(text: &str) -> io::Result<Self> {
        let mut sid = null_mut();
        // The returned SID is owned by the caller and uses LocalFree.
        succeeded(unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) })?;
        Ok(Self(sid))
    }
}

impl Drop for LocalSid {
    fn drop(&mut self) {
        // ConvertStringSidToSidW allocated this SID.
        unsafe { LocalFree(self.0) };
    }
}

struct Identity {
    logon: Vec<usize>,
    authentication: LUID,
    session: u32,
}

impl Identity {
    fn logon_sid(&self) -> PSID {
        // Constructed only after verifying TokenLogonSid returned one group.
        unsafe { (*self.logon.as_ptr().cast::<TOKEN_GROUPS>()).Groups[0].Sid }
    }

    fn same_logon(&self, other: &Self) -> bool {
        // Both SIDs remain backed by the token query allocations.
        let same_sid = unsafe { EqualSid(self.logon_sid(), other.logon_sid()) != 0 };
        same_sid
            && self.session == other.session
            && self.authentication.LowPart == other.authentication.LowPart
            && self.authentication.HighPart == other.authentication.HighPart
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TokenMode {
    Dedicated,
    CurrentUser,
}

impl TokenMode {
    fn accepts_elevation(self, kind: TOKEN_ELEVATION_TYPE) -> bool {
        kind == TokenElevationTypeDefault
            || (self == Self::CurrentUser && kind == TokenElevationTypeLimited)
    }

    fn accepts_groups(self, entries: &[SID_AND_ATTRIBUTES]) -> bool {
        use windows_sys::Win32::System::SystemServices::*;
        let allowed = (SE_GROUP_MANDATORY
            | SE_GROUP_ENABLED_BY_DEFAULT
            | SE_GROUP_ENABLED
            | SE_GROUP_OWNER
            | SE_GROUP_USE_FOR_DENY_ONLY
            | SE_GROUP_INTEGRITY
            | SE_GROUP_INTEGRITY_ENABLED
            | SE_GROUP_LOGON_ID) as u32;
        entries.iter().all(|entry| {
            // These group SIDs come from the bounded token information query.
            let (admin, hyperv, system) = unsafe {
                (
                    IsWellKnownSid(entry.Sid, WinBuiltinAdministratorsSid) != 0,
                    IsWellKnownSid(entry.Sid, WinBuiltinHyperVAdminsSid) != 0,
                    IsWellKnownSid(entry.Sid, WinLocalSystemSid) != 0,
                )
            };
            !system
                && (self == Self::Dedicated || entry.Attributes & !allowed == 0)
                && (!(admin || hyperv)
                    || (self == Self::CurrentUser
                        && entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY as u32 != 0
                        && entry.Attributes
                            & (SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT) as u32
                            == 0))
        })
    }
}

/// The documented TokenGroups layout, bounded by its backing buffer.
fn token_entries(groups: &[usize]) -> io::Result<&[SID_AND_ATTRIBUTES]> {
    let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    if size_of_val(groups) < offset {
        return Err(io::Error::other("invalid token group buffer"));
    }
    // The buffer starts with a TOKEN_GROUPS header and the count is checked
    // against the remaining bytes before the slice is formed.
    unsafe {
        let token_groups = groups.as_ptr().cast::<TOKEN_GROUPS>();
        let count = (*token_groups).GroupCount as usize;
        if count > (size_of_val(groups) - offset) / size_of::<SID_AND_ATTRIBUTES>() {
            return Err(io::Error::other("invalid token group count"));
        }
        Ok(std::slice::from_raw_parts(
            std::ptr::addr_of!((*token_groups).Groups).cast::<SID_AND_ATTRIBUTES>(),
            count,
        ))
    }
}

/// An owned copy of every group SID and its exact attribute mask.
fn captured_groups(entries: &[SID_AND_ATTRIBUTES]) -> io::Result<Vec<(Vec<u8>, u32)>> {
    entries
        .iter()
        .map(|entry| {
            // Each SID is checked for validity before its length is trusted.
            unsafe {
                if IsValidSid(entry.Sid) == 0 {
                    return Err(io::Error::other("invalid token group SID"));
                }
                let len = GetLengthSid(entry.Sid) as usize;
                let bytes = std::slice::from_raw_parts(entry.Sid.cast::<u8>(), len).to_vec();
                Ok((bytes, entry.Attributes))
            }
        })
        .collect()
}

/// The restricted child must carry exactly the captured parent groups and
/// masks: same SIDs, same order, same attributes.
fn verify_groups_typed(
    expected: &[(Vec<u8>, u32)],
    entries: &[SID_AND_ATTRIBUTES],
) -> Result<(), TokenCheckError> {
    let actual = captured_groups(entries).map_err(TokenCheckError::Io)?;
    if actual != expected {
        return Err(TokenCheckError::Mismatch(
            "VM child token groups differ from the policy",
        ));
    }
    Ok(())
}

/// Typed outcome for execution-profile and token checks feeding the
/// selection epoch. Permanent policy/profile mismatches confirm drift;
/// Win32/LSA failures and an inactive console session stay indeterminate.
#[derive(Debug)]
enum TokenCheckError {
    /// Positive measured mismatch in token identity, profile, groups,
    /// privileges, restrictions, logon, impersonation or child default DACL.
    Mismatch(&'static str),
    /// The owner's console session is not currently active (e.g. session switch
    /// or disconnect). Fails closed without claiming permanent profile drift.
    ConsoleInactive,
    /// Win32 or LSA API/I/O failure; no drift is claimed.
    Io(io::Error),
}

impl TokenCheckError {
    fn into_invalidation(self) -> Invalidation {
        let reason = NativeRefusal::IdentityUnverified;
        match self {
            Self::Mismatch(_) => Invalidation::Confirmed(reason),
            Self::ConsoleInactive | Self::Io(_) => Invalidation::Indeterminate(reason),
        }
    }

    fn into_io(self) -> io::Error {
        match self {
            Self::Mismatch(message) => io::Error::other(message),
            Self::ConsoleInactive => io::Error::other("unqualified VM token"),
            Self::Io(error) => error,
        }
    }
}

fn require_unimpersonated() -> io::Result<()> {
    require_unimpersonated_typed().map_err(TokenCheckError::into_io)
}

fn require_unimpersonated_typed() -> Result<(), TokenCheckError> {
    let mut impersonation = null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut impersonation) } != 0 {
        drop(unsafe { owned(impersonation) }.map_err(TokenCheckError::Io)?);
        return Err(TokenCheckError::Mismatch(
            "impersonation is outside the VM token policy",
        ));
    }
    if unsafe { GetLastError() } != ERROR_NO_TOKEN {
        return Err(TokenCheckError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn token_identity(
    token: &OwnedHandle,
    account: &LocalSid,
    restricted: bool,
    mode: TokenMode,
) -> io::Result<Identity> {
    inspect_token_identity(token, account, restricted, mode, true)
}

/// The read-only console witness can query the anchored owner token while
/// another session is active. Every effect gate uses token_identity above.
fn inspect_token_identity(
    token: &OwnedHandle,
    account: &LocalSid,
    restricted: bool,
    mode: TokenMode,
    require_active_console: bool,
) -> io::Result<Identity> {
    inspect_token_identity_typed(token, account, restricted, mode, require_active_console)
        .map_err(TokenCheckError::into_io)
}

fn inspect_token_identity_typed(
    token: &OwnedHandle,
    account: &LocalSid,
    restricted: bool,
    mode: TokenMode,
    require_active_console: bool,
) -> Result<Identity, TokenCheckError> {
    let user = token_data(token, TokenUser).map_err(TokenCheckError::Io)?;
    let integrity = token_data(token, TokenIntegrityLevel).map_err(TokenCheckError::Io)?;
    let elevation = token_data(token, TokenElevation).map_err(TokenCheckError::Io)?;
    let elevation_kind = token_data(token, TokenElevationType).map_err(TokenCheckError::Io)?;
    let session = token_data(token, TokenSessionId).map_err(TokenCheckError::Io)?[0] as u32;
    let stats = token_data(token, TokenStatistics).map_err(TokenCheckError::Io)?;
    let groups = token_data(token, TokenGroups).map_err(TokenCheckError::Io)?;
    let logon = token_data(token, TokenLogonSid).map_err(TokenCheckError::Io)?;
    if restricted && mode == TokenMode::CurrentUser {
        let restrictions = token_data(token, TokenRestrictedSids).map_err(TokenCheckError::Io)?;
        // The query owns the pointed-to SID. Require only the enrolled user
        // in the write restriction list, as supplied to CreateRestrictedToken.
        let exact = unsafe {
            let groups = &*restrictions.as_ptr().cast::<TOKEN_GROUPS>();
            groups.GroupCount == 1 && EqualSid(groups.Groups[0].Sid, account.0) != 0
        };
        if !exact {
            return Err(TokenCheckError::Mismatch(
                "unexpected VM token restrictions",
            ));
        }
    }
    // These are the documented layouts of the respective token information
    // classes, and each kernel-returned SID stays within its backing buffer.
    unsafe {
        let actual_user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let integrity = (*integrity.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())
            .Label
            .Sid;
        let stats = &*stats.as_ptr().cast::<TOKEN_STATISTICS>();
        let entries = token_entries(&groups).map_err(TokenCheckError::Io)?;
        if IsWellKnownSid(actual_user, WinLocalSystemSid) != 0
            || EqualSid(actual_user, account.0) == 0
            || IsWellKnownSid(integrity, WinMediumLabelSid) == 0
            || elevation[0] != 0
            || !mode.accepts_elevation(elevation_kind[0] as i32)
            || session == 0
            || stats.TokenType != TokenPrimary
            || (IsTokenRestricted(token.as_raw_handle()) != 0) != restricted
            || (*logon.as_ptr().cast::<TOKEN_GROUPS>()).GroupCount != 1
            || !mode.accepts_groups(entries)
        {
            return Err(TokenCheckError::Mismatch("unqualified VM token"));
        }
        let mut data = null_mut();
        if LsaGetLogonSessionData(&stats.AuthenticationId, &mut data) != 0 || data.is_null() {
            return Err(TokenCheckError::Io(io::Error::other(
                "unavailable logon session",
            )));
        }
        let local = !(*data).Sid.is_null()
            && EqualSid((*data).Sid, actual_user) != 0
            && (*data).Session == session
            && (*data).LogonType == 2; // SECURITY_LOGON_TYPE::Interactive
        LsaFreeReturnBuffer(data.cast());
        if !local {
            return Err(TokenCheckError::Mismatch("unqualified VM logon"));
        }
        verify_privileges_typed(token, restricted && mode == TokenMode::CurrentUser)?;
        if require_active_console
            && mode == TokenMode::CurrentUser
            && WTSGetActiveConsoleSessionId() != session
        {
            return Err(TokenCheckError::ConsoleInactive);
        }
        Ok(Identity {
            logon,
            authentication: stats.AuthenticationId,
            session,
        })
    }
}

fn verify_privileges_typed(
    token: &OwnedHandle,
    current_user_child: bool,
) -> Result<(), TokenCheckError> {
    let data = token_data(token, TokenPrivileges).map_err(TokenCheckError::Io)?;
    let privileges = data.as_ptr().cast::<TOKEN_PRIVILEGES>();
    // The kernel returned a variable-length array with this layout.
    let entries = unsafe {
        let count = (*privileges).PrivilegeCount as usize;
        let offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
        if count > (size_of_val(data.as_slice()) - offset) / size_of::<LUID_AND_ATTRIBUTES>() {
            return Err(TokenCheckError::Io(io::Error::other(
                "invalid token privilege count",
            )));
        }
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*privileges).Privileges).cast::<LUID_AND_ATTRIBUTES>(),
            count,
        )
    };
    for entry in entries {
        let mut name = [0u16; 64];
        let mut size = name.len() as u32;
        // Resolve only a local privilege ID into the fixed buffer.
        succeeded(unsafe {
            LookupPrivilegeNameW(null(), &entry.Luid, name.as_mut_ptr(), &mut size)
        })
        .map_err(TokenCheckError::Io)?;
        let name = String::from_utf16(&name[..size as usize])
            .map_err(|error| TokenCheckError::Io(io::Error::other(error)))?;
        if name != "SeChangeNotifyPrivilege"
            && (current_user_child
                || entry.Attributes & SE_PRIVILEGE_ENABLED != 0
                || !matches!(
                    name.as_str(),
                    "SeShutdownPrivilege"
                        | "SeUndockPrivilege"
                        | "SeIncreaseWorkingSetPrivilege"
                        | "SeTimeZonePrivilege"
                ))
        {
            return Err(TokenCheckError::Mismatch("unqualified VM token privilege"));
        }
    }
    Ok(())
}

const PIPE_CLIENT: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

struct VmToken {
    token: OwnedHandle,
    account: LocalSid,
    network: LocalSid,
    system: LocalSid,
    identity: Identity,
    mode: TokenMode,
    /// The parent's group SIDs and masks, captured as the child policy.
    groups: Vec<(Vec<u8>, u32)>,
}

impl VmToken {
    fn derive(owner: &str, account: &str) -> Result<Self, NativeRefusal> {
        Self::derive_checked(owner, account).map_err(|_| NativeRefusal::IdentityUnverified)
    }

    fn derive_checked(owner: &str, account: &str) -> io::Result<Self> {
        let owner = LocalSid::parse(owner)?;
        let account = LocalSid::parse(account)?;
        // Both SIDs are locally parsed, and the caller's process handle is a pseudo-handle.
        if unsafe { EqualSid(owner.0, account.0) } != 0 {
            return Err(io::Error::other("owner and supervisor must differ"));
        }
        Self::derive_for(account, TokenMode::Dedicated)
    }

    fn derive_current_user(account: LocalSid) -> io::Result<Self> {
        require_unimpersonated()?;
        Self::derive_for(account, TokenMode::CurrentUser)
    }

    #[cfg(test)]
    fn test_current_user() -> Self {
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let (_, user) = tests::current_user();
        let logon = token_data(&token, TokenLogonSid).unwrap();
        assert_eq!(
            unsafe { (*logon.as_ptr().cast::<TOKEN_GROUPS>()).GroupCount },
            1
        );
        let stats = token_data(&token, TokenStatistics).unwrap();
        let authentication =
            unsafe { (*stats.as_ptr().cast::<TOKEN_STATISTICS>()).AuthenticationId };
        let session = token_data(&token, TokenSessionId).unwrap()[0] as u32;
        Self {
            token,
            account: LocalSid::parse(&user).unwrap(),
            network: LocalSid::parse("S-1-5-2").unwrap(),
            system: LocalSid::parse("S-1-5-18").unwrap(),
            identity: Identity {
                logon,
                authentication,
                session,
            },
            mode: TokenMode::CurrentUser,
            groups: Vec::new(),
        }
    }

    fn derive_for(account: LocalSid, mode: TokenMode) -> io::Result<Self> {
        let supervisor = current_process_token(
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
        )?;
        let identity = token_identity(&supervisor, &account, false, mode)?;
        let groups = captured_groups(token_entries(&token_data(&supervisor, TokenGroups)?)?)?;
        let mut token = null_mut();
        let restricting = SID_AND_ATTRIBUTES {
            Sid: account.0,
            Attributes: 0,
        };
        // The account SID is retained. Write access also requires this explicit SID.
        succeeded(unsafe {
            CreateRestrictedToken(
                supervisor.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED,
                0,
                null(),
                0,
                null(),
                1,
                &restricting,
                &mut token,
            )
        })?;
        // CreateRestrictedToken transferred ownership.
        let token = unsafe { owned(token) }?;
        let candidate = Self {
            token,
            account,
            network: LocalSid::parse("S-1-5-2")?,
            system: LocalSid::parse("S-1-5-18")?,
            identity,
            mode,
            groups,
        };
        candidate.install_default_acl()?;
        candidate.verify(&candidate.token)?;
        Ok(candidate)
    }

    /// Private local profile key. Only a scope-bound dependency digest goes
    /// into published evidence.
    fn profile_key(&self) -> io::Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        if self.mode != TokenMode::CurrentUser {
            return Err(io::Error::other("current-user profile required"));
        }
        let mut hash = Sha256::new();
        hash.update(b"arx-vm-execution-profile-v1/current_user");
        for sid in [self.account.0, self.identity.logon_sid()] {
            // Both SIDs are retained by the validated token snapshot.
            let sid = unsafe {
                if IsValidSid(sid) == 0 {
                    return Err(io::Error::other("invalid profile SID"));
                }
                std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize)
            };
            hash.update([sid.len() as u8]);
            hash.update(sid);
        }
        let luid = self.identity.authentication;
        hash.update(luid.LowPart.to_le_bytes());
        hash.update(luid.HighPart.to_le_bytes());
        hash.update(self.identity.session.to_le_bytes());
        for (sid, flags) in &self.groups {
            hash.update([sid.len() as u8]);
            hash.update(sid);
            hash.update(flags.to_le_bytes());
        }
        Ok(hash.finalize().into())
    }

    fn verify_current_profile(&self) -> Result<(), TokenCheckError> {
        self.verify_current_profile_with(
            require_unimpersonated_typed,
            || {
                let parent = current_process_token(TOKEN_QUERY).map_err(TokenCheckError::Io)?;
                let current =
                    inspect_token_identity_typed(&parent, &self.account, false, self.mode, true)?;
                let groups_data = token_data(&parent, TokenGroups).map_err(TokenCheckError::Io)?;
                let entries = token_entries(&groups_data).map_err(TokenCheckError::Io)?;
                let groups = captured_groups(entries).map_err(TokenCheckError::Io)?;
                Ok((current, groups))
            },
            || self.verify_typed(&self.token),
        )
    }

    fn verify_current_profile_with(
        &self,
        check_unimpersonated: impl FnOnce() -> Result<(), TokenCheckError>,
        read_parent: impl FnOnce() -> Result<(Identity, Vec<(Vec<u8>, u32)>), TokenCheckError>,
        verify_child: impl FnOnce() -> Result<(), TokenCheckError>,
    ) -> Result<(), TokenCheckError> {
        check_unimpersonated()?;
        let (current, groups) = read_parent()?;
        if !self.identity.same_logon(&current) || groups != self.groups {
            return Err(TokenCheckError::Mismatch("VM parent profile changed"));
        }
        verify_child()
    }

    fn entries(&self) -> [vm_acl::Entry; 4] {
        [
            vm_acl::Entry {
                deny: true,
                sid: self.network.0,
                mask: FILE_ALL_ACCESS,
            },
            vm_acl::Entry {
                deny: false,
                sid: self.account.0,
                mask: FILE_ALL_ACCESS,
            },
            vm_acl::Entry {
                deny: false,
                sid: self.identity.logon_sid(),
                mask: PIPE_CLIENT,
            },
            vm_acl::Entry {
                deny: false,
                sid: self.system.0,
                mask: FILE_ALL_ACCESS,
            },
        ]
    }

    fn install_default_acl(&self) -> io::Result<()> {
        let mut acl_storage = [0usize; 128];
        let acl = acl_storage.as_mut_ptr().cast::<ACL>();
        // Each ACE references a SID owned by self; Windows copies it into the ACL.
        unsafe {
            succeeded(InitializeAcl(
                acl,
                size_of_val(&acl_storage) as u32,
                ACL_REVISION,
            ))?;
            for entry in self.entries() {
                let append = if entry.deny {
                    AddAccessDeniedAce
                } else {
                    AddAccessAllowedAce
                };
                succeeded(append(acl, ACL_REVISION, entry.mask, entry.sid))?;
            }
            let info = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
            succeeded(SetTokenInformation(
                self.token.as_raw_handle(),
                TokenDefaultDacl,
                std::ptr::from_ref(&info).cast(),
                size_of_val(&info) as u32,
            ))
        }
    }

    fn verify(&self, token: &OwnedHandle) -> io::Result<()> {
        self.verify_typed(token).map_err(TokenCheckError::into_io)
    }

    fn verify_typed(&self, token: &OwnedHandle) -> Result<(), TokenCheckError> {
        let observed = inspect_token_identity_typed(token, &self.account, true, self.mode, true)?;
        let groups_data = token_data(token, TokenGroups).map_err(TokenCheckError::Io)?;
        let entries = token_entries(&groups_data).map_err(TokenCheckError::Io)?;
        verify_groups_typed(&self.groups, entries)?;
        if !observed.same_logon(&self.identity) {
            return Err(TokenCheckError::Mismatch(
                "VM child token differs from the qualified policy",
            ));
        }
        let data = token_data(token, TokenDefaultDacl).map_err(TokenCheckError::Io)?;
        // Both identities and the ACL remain backed by the token query allocations.
        let acl_matches = unsafe {
            vm_acl::matches_typed(
                (*data.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl,
                &self.entries(),
            )
        }
        .map_err(TokenCheckError::Io)?;
        if !acl_matches {
            return Err(TokenCheckError::Mismatch(
                "VM child token differs from the qualified policy",
            ));
        }
        Ok(())
    }
}

struct WtsBuffer<T>(*mut T);

impl<T> Drop for WtsBuffer<T> {
    fn drop(&mut self) {
        // The WTS query or enumeration owns the compatible allocation.
        unsafe { WTSFreeMemory(self.0.cast()) };
    }
}

fn wts_session(id: u32) -> Option<WTSINFOEX_LEVEL1_W> {
    let mut buffer = WtsBuffer(null_mut());
    let mut size = 0;
    // Only the local host and typed session info are queried.
    let ok = unsafe {
        WTSQuerySessionInformationW(null_mut(), id, WTSSessionInfoEx, &mut buffer.0, &mut size)
    };
    if ok == 0 || buffer.0.is_null() || (size as usize) < size_of::<WTSINFOEXW>() {
        return None;
    }
    // The aligned buffer and reported level identify the active union member.
    let raw = unsafe { &*buffer.0.cast::<WTSINFOEXW>() };
    if raw.Level != 1 {
        return None;
    }
    // Level 1 selects precisely this union member.
    Some(unsafe { raw.Data.WTSInfoExLevel1 })
}

fn wts_owner_idle(owner: &LocalSid) -> Result<bool, NativeRefusal> {
    let reason = NativeRefusal::OwnerActivityUnverified;
    let mut computer = [0u16; 64];
    let mut len = computer.len() as u32;
    let mut buffer = WtsBuffer(null_mut());
    let mut count = 0;
    // Resolve the local SAM name and enumerate local WTS sessions only.
    unsafe {
        if GetComputerNameExW(ComputerNameNetBIOS, computer.as_mut_ptr(), &mut len) == 0
            || WTSEnumerateSessionsW(null_mut(), 0, 1, &mut buffer.0, &mut count) == 0
            || buffer.0.is_null()
            || !(1..=128).contains(&count)
        {
            return Err(reason);
        }
    }
    let computer = String::from_utf16(&computer[..len as usize]).map_err(|_| reason)?;
    // Enumeration gave count records in this allocation.
    let sessions = unsafe { std::slice::from_raw_parts(buffer.0, count as usize) };
    let mut found = false;
    let mut idle = true;
    for session in sessions
        .iter()
        .filter(|session| session.SessionId != 0 && session.State != WTSListen)
    {
        let sample = wts_session(session.SessionId).ok_or(reason)?;
        let local = wts_text(&sample.DomainName).ok_or(reason)?;
        let user = wts_text(&sample.UserName).ok_or(reason)?;
        if user.is_empty() || !local.eq_ignore_ascii_case(&computer) {
            continue;
        }
        let mut sid = [0usize; 16];
        let mut sid_size = size_of_val(&sid) as u32;
        let mut domain = [0u16; 64];
        let mut domain_size = domain.len() as u32;
        let mut kind = 0;
        // The account string is explicitly qualified by the verified local SAM.
        let matches = unsafe {
            if LookupAccountNameW(
                null(),
                wide(format!("{computer}\\{user}")).as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_size,
                domain.as_mut_ptr(),
                &mut domain_size,
                &mut kind,
            ) == 0
                || kind != SidTypeUser
                || !wts_text(&domain).is_some_and(|name| name.eq_ignore_ascii_case(&computer))
            {
                return Err(reason);
            }
            EqualSid(sid.as_mut_ptr().cast(), owner.0) != 0
        };
        if !matches {
            continue;
        }
        let current = wts_session(session.SessionId).ok_or(reason)?;
        if current.SessionId != session.SessionId
            || sample.SessionId != current.SessionId
            || sample.LogonTime <= 0
            || sample.LogonTime != current.LogonTime
            || sample.DomainName != current.DomainName
            || sample.UserName != current.UserName
            || current.SessionState != WTSActive
            || current.SessionFlags != WTS_SESSIONSTATE_UNLOCK as i32
            || current.LastInputTime < current.LogonTime
        {
            return Err(reason);
        }
        let mut time = FILETIME::default();
        // WTS and FILETIME are both in 100 ns units.
        unsafe { GetSystemTimeAsFileTime(&mut time) };
        let now = ((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)) as i64;
        if now
            .checked_sub(current.CurrentTime)
            .is_none_or(|age| !(0..=50_000_000).contains(&age))
        {
            return Err(reason);
        }
        let elapsed = current
            .CurrentTime
            .checked_sub(current.LastInputTime)
            .filter(|&time| time >= 0)
            .ok_or(reason)?;
        found = true;
        idle &= elapsed >= 6_000_000_000;
    }
    if found { Ok(idle) } else { Err(reason) }
}

fn wts_text(buffer: &[u16]) -> Option<String> {
    String::from_utf16(&buffer[..buffer.iter().position(|&unit| unit == 0)?]).ok()
}

struct Worker(std::thread::JoinHandle<io::Result<()>>);

impl Worker {
    fn start(
        name: &str,
        work: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(work)
            .map(Self)
    }

    fn cancel_io(&self) {
        // The retained thread handle belongs to this one synchronous I/O worker.
        unsafe { CancelSynchronousIo(self.0.as_raw_handle()) };
    }
}

/// Pipe workers hold only a receiver. Closing the owner wakes an idle worker
/// even when another thread is holding a read guard on the watch value.
struct WorkerShutdown(tokio::sync::watch::Receiver<bool>);

impl From<&Shutdown> for WorkerShutdown {
    fn from(cancel: &Shutdown) -> Self {
        Self(cancel.subscribe())
    }
}

impl PipeCancellation for WorkerShutdown {
    fn is_cancelled(&self) -> bool {
        self.0.has_changed().is_err() || *self.0.borrow()
    }
}

impl WorkerShutdown {
    async fn cancelled(&self) {
        let _ = self.0.clone().wait_for(|cancelled| *cancelled).await;
    }
}

#[derive(Default)]
struct WorkerSet {
    cancel: Shutdown,
    workers: Vec<Worker>,
    release: WorkerRelease,
}

#[derive(Default, PartialEq, Eq)]
enum WorkerRelease {
    #[default]
    Ordinary,
    GuardedPending,
    GuardedReleased,
}

impl WorkerSet {
    fn stop(&self) {
        self.cancel.cancel();
        self.cancel_io();
    }

    fn cancel_io(&self) {
        for worker in &self.workers {
            worker.cancel_io();
        }
    }

    async fn wait_stopped(&self, deadline: tokio::time::Instant) -> io::Result<()> {
        while self.workers.iter().any(|worker| !worker.0.is_finished()) {
            // A cancellation can race a worker entering its next system call.
            // Repeat until the threads finish or the launch must be quarantined.
            self.stop();
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            tokio::time::sleep_until(
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(5)),
            )
            .await;
        }
        Ok(())
    }

    async fn join(mut self, deadline: tokio::time::Instant) -> io::Result<()> {
        match self.join_all(deadline).await? {
            WorkersEnded { failed: false } => Ok(()),
            WorkersEnded { failed: true } => Err(io::Error::other("stdio worker failed")),
        }
    }

    /// Joins every handle, even after one worker returned an error or
    /// panicked. A timeout keeps all handles for a later attempt. `Ok` proves
    /// that every worker ended; `failed` separately reports how they ended.
    async fn join_all(&mut self, deadline: tokio::time::Instant) -> io::Result<WorkersEnded> {
        self.wait_stopped(deadline).await?;
        let mut failed = false;
        for worker in self.workers.drain(..) {
            failed |= !matches!(worker.0.join(), Ok(Ok(())));
        }
        Ok(WorkersEnded { failed })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WorkersEnded {
    failed: bool,
}

impl Drop for WorkerSet {
    fn drop(&mut self) {
        if self.release == WorkerRelease::Ordinary {
            self.stop();
        } else {
            // Guarded Drop takes no application locks and joins no workers.
            // Dropping the last stop sender synchronously wakes workers in
            // Handle::block_on through Tokio's bounded internal waiter-list
            // and parking critical sections, as with other channel drops.
            self.cancel_io();
        }
    }
}

/// Evidence for host dispatch of the startup `cont`. Once armed, only the
/// stdin worker changes it, and it decides each transition at the pipe write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Dispatch {
    /// No startup window; writes are not tracked.
    Idle,
    /// A fresh sample allows dispatch until this deadline.
    Armed(std::time::Instant),
    /// A write started before the deadline and has not returned yet.
    Writing(std::time::Instant),
    /// Every write in the window started and completed before the deadline.
    WrittenInTime(std::time::Instant),
    /// The worker reached the pipe after the deadline and wrote nothing.
    Expired,
    /// A write completed late or failed, or the worker stopped mid-window.
    Ambiguous,
}

/// Freshness gate for the startup `cont`. Boot arms it from a fresh sample,
/// the stdin worker records what happened at each write, and boot accepts the
/// QMP acknowledgement only when the settled state is `WrittenInTime`. The
/// acknowledgement itself never changes the state. This bounds when the host
/// dispatches `cont`; when the guest starts executing belongs to QEMU.
struct DispatchGate {
    state: tokio::sync::watch::Sender<Dispatch>,
    #[cfg(test)]
    test: GateHooks,
}

#[cfg(test)]
#[derive(Default)]
struct GateHooks {
    /// Injected monotonic time; `None` uses the real clock.
    clock: std::sync::Mutex<Option<std::time::Instant>>,
    /// Called with `true` before and `false` after each tracked write.
    checkpoint: std::sync::Mutex<Option<Checkpoint>>,
    /// Signals the worker's attempt to acquire the dispatch-state lock.
    before_write_lock: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

#[cfg(test)]
type Checkpoint = Box<dyn Fn(bool) + Send>;

impl Default for DispatchGate {
    fn default() -> Self {
        Self {
            state: tokio::sync::watch::Sender::new(Dispatch::Idle),
            #[cfg(test)]
            test: GateHooks::default(),
        }
    }
}

impl DispatchGate {
    fn now(&self) -> std::time::Instant {
        #[cfg(test)]
        if let Some(now) = *self.test.clock.lock().unwrap() {
            return now;
        }
        std::time::Instant::now()
    }

    #[cfg(test)]
    fn checkpoint(&self, before_write: bool) {
        if let Some(hook) = &*self.test.checkpoint.lock().unwrap() {
            hook(before_write);
        }
    }

    fn current(&self) -> Dispatch {
        *self.state.borrow()
    }

    /// Boot: arm from a sample captured after the prelaunch status receipt.
    /// A stale sample, or a gate that is not idle, refuses without arming.
    fn arm(&self, captured: std::time::Instant) -> Result<(), NativeRefusal> {
        self.arm_until(captured, None)
    }

    fn arm_until(
        &self,
        captured: std::time::Instant,
        cutoff: Option<std::time::Instant>,
    ) -> Result<(), NativeRefusal> {
        let deadline = captured + FRESHNESS;
        let deadline = cutoff.map_or(deadline, |cutoff| deadline.min(cutoff));
        let armed = self.state.send_if_modified(|state| {
            let now = self.now();
            if *state != Dispatch::Idle || now < captured || now >= deadline {
                return false;
            }
            *state = Dispatch::Armed(deadline);
            true
        });
        if armed {
            Ok(())
        } else {
            Err(NativeRefusal::ReservesUnverified)
        }
    }

    /// Worker: take write permission from the locked state. A timestamp
    /// observed while waiting for the lock cannot authorize a pipe write.
    fn begin_write(&self) -> bool {
        #[cfg(test)]
        if let Some(signal) = self.test.before_write_lock.lock().unwrap().take() {
            let _ = signal.send(());
        }
        let mut start = false;
        self.state.send_modify(|state| match *state {
            Dispatch::Idle => start = true,
            Dispatch::Armed(deadline) | Dispatch::WrittenInTime(deadline) => {
                start = self.now() < deadline;
                *state = if start {
                    Dispatch::Writing(deadline)
                } else {
                    Dispatch::Expired
                };
            }
            // A single worker never overlaps writes; treat it as unknown.
            Dispatch::Writing(_) => *state = Dispatch::Ambiguous,
            Dispatch::Expired | Dispatch::Ambiguous => {}
        });
        start
    }

    /// Worker: recheck at the pipe handoff, including after a short write
    /// or interruption. Keep the state lock out of the blocking pipe call.
    fn write_pipe(
        &self,
        pipe: &mut impl std::io::Write,
        mut bytes: &[u8],
        cancel: &impl PipeCancellation,
    ) -> io::Result<bool> {
        while !bytes.is_empty() {
            let current = self.state.borrow();
            if cancel.is_cancelled() {
                return Ok(false);
            }
            let fresh = match *current {
                Dispatch::Idle => true,
                Dispatch::Writing(deadline) => self.now() < deadline,
                _ => false,
            };
            drop(current);
            if !fresh {
                return Ok(false);
            }
            match pipe.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }

    /// Worker: record whether the write it started completed in time.
    fn end_write(&self, completed: bool) {
        self.state.send_modify(|state| {
            if let Dispatch::Writing(deadline) = *state {
                *state = if completed && self.now() < deadline {
                    Dispatch::WrittenInTime(deadline)
                } else {
                    Dispatch::Ambiguous
                };
            }
        });
    }

    /// Worker exit: an armed or in-flight window can no longer be confirmed.
    fn worker_stopped(&self) {
        self.state.send_modify(|state| {
            if matches!(*state, Dispatch::Armed(_) | Dispatch::Writing(_)) {
                *state = Dispatch::Ambiguous;
            }
        });
    }

    fn tripped(&self) -> bool {
        matches!(self.current(), Dispatch::Expired | Dispatch::Ambiguous)
    }

    /// Boot, after the QMP acknowledgement: wait until the worker has finished
    /// any write it started, then accept only `WrittenInTime` and disarm.
    /// Every other outcome leaves the gate tripped.
    async fn settle(&self, limit: Duration) -> Result<(), NativeRefusal> {
        self.settle_observed(limit)
            .await
            .map_err(|_| NativeRefusal::ReservesUnverified)
    }

    async fn settle_observed(&self, limit: Duration) -> Result<(), (Dispatch, bool)> {
        let mut watch = self.state.subscribe();
        let finished = matches!(
            tokio::time::timeout(
                limit,
                watch.wait_for(|state| !matches!(state, Dispatch::Writing(_)))
            )
            .await,
            Ok(Ok(_))
        );
        let mut refusal = None;
        self.state.send_modify(|state| match *state {
            Dispatch::WrittenInTime(_) if finished => *state = Dispatch::Idle,
            observed => {
                refusal = Some((observed, finished));
                if !matches!(observed, Dispatch::Expired | Dispatch::Ambiguous) {
                    *state = Dispatch::Ambiguous;
                }
            }
        });
        refusal.map_or(Ok(()), Err)
    }
}

/// Marks an armed window unconfirmable however the stdin worker exits.
struct WorkerStop(std::sync::Arc<DispatchGate>);

impl Drop for WorkerStop {
    fn drop(&mut self) {
        self.0.worker_stopped();
    }
}

/// Async end of the child's stdout. A native read failure in the output
/// worker crosses the bridge as an I/O error. The closed duplex half alone
/// would otherwise look like the peer's end of stream.
struct PipeOutput {
    stream: tokio::io::DuplexStream,
    failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl tokio::io::AsyncRead for PipeOutput {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::{sync::atomic::Ordering, task::Poll};
        let filled = buf.filled().len();
        let this = &mut *self;
        let polled = std::pin::Pin::new(&mut this.stream).poll_read(cx, buf);
        // Buffered bytes still drain first; only the end itself is classified.
        if matches!(polled, Poll::Ready(Ok(())))
            && buf.filled().len() == filled
            && buf.remaining() > 0
            && this.failed.load(Ordering::Acquire)
        {
            return Poll::Ready(Err(io::ErrorKind::Other.into()));
        }
        polled
    }
}

/// Stdout worker. It publishes a read failure before it closes the bridge,
/// so the reader classifies the end it observes as I/O, not EOF.
fn start_output(
    mut pipe: impl std::io::Read + Send + 'static,
    cancel: WorkerShutdown,
    executor: tokio::runtime::Handle,
) -> io::Result<(PipeOutput, Worker)> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::AsyncWriteExt;

    let (stream, mut output) = tokio::io::duplex(8192);
    let failed = std::sync::Arc::new(AtomicBool::new(false));
    let outcome = failed.clone();
    let worker = Worker::start("arx-vm-output", move || {
        let mut bytes = [0; 4096];
        while !cancel.is_cancelled() {
            let count = match read_pipe(&mut pipe, &mut bytes, &cancel) {
                Ok(Some(count)) => count,
                Ok(None) => break,
                Err(error) => {
                    outcome.store(true, Ordering::Release);
                    drop(output);
                    return Err(error);
                }
            };
            let result = executor.block_on(async {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Ok(()),
                    result = output.write_all(&bytes[..count]) => result,
                }
            });
            if result.is_err() {
                break;
            }
        }
        Ok(())
    })?;
    Ok((PipeOutput { stream, failed }, worker))
}

/// Asynchronous write end of the held child stdin pipe.
///
/// Production, installer, and full-profile launches use `Direct` (unchanged
/// `DuplexStream`); opted-in guarded fixture launches use `Guarded`, whose
/// startup writes close atomically with respect to `enter_guarded_mode()`.
enum PipeInput {
    Direct(tokio::io::DuplexStream),
    Guarded(guarded_stdin::StartupStdinWriter),
}

impl tokio::io::AsyncWrite for PipeInput {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Direct(stream) => stream.is_write_vectored(),
            Self::Guarded(writer) => writer.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_write_vectored(cx, bufs),
        }
    }
}

/// Bounded asynchronous ends of the synchronous pipes. A full output buffer
/// applies backpressure, and stderr is drained without retaining peer bytes.
fn start_stdio(
    stdio: Stdio,
    gate: std::sync::Arc<DispatchGate>,
) -> io::Result<(PipeOutput, PipeInput, WorkerSet)> {
    let mut workers = WorkerSet::default();
    let (read, write) = attach_stdio(stdio, gate, &mut workers)?;
    Ok((read, write, workers))
}

/// Every successfully started worker is recorded even if a later attach fails.
fn attach_stdio(
    stdio: Stdio,
    gate: std::sync::Arc<DispatchGate>,
    set: &mut WorkerSet,
) -> io::Result<BootIo> {
    attach_stdio_with_guarded(stdio, gate, None, set)
}

/// Latches guarded-stdin poison if stdio attach or early launch validation
/// returns an error or unwinds before ownership transfers to `CheckedLaunchCore`.
struct PoisonOnEarlyAttach(Option<std::sync::Arc<std::sync::atomic::AtomicBool>>);

impl PoisonOnEarlyAttach {
    fn take(&mut self) -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        self.0.take()
    }
}

impl Drop for PoisonOnEarlyAttach {
    fn drop(&mut self) {
        if let Some(flag) = &self.0 {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Only opted-in fixture launches supply `guarded`; production QMP, installer,
/// and full-profile boots pass `None` and stay on the unchanged input worker.
fn attach_stdio_with_guarded(
    stdio: Stdio,
    gate: std::sync::Arc<DispatchGate>,
    guarded: Option<super::qmp::guarded_stdin::GuardedStdinQueue>,
    set: &mut WorkerSet,
) -> io::Result<BootIo> {
    use tokio::io::{AsyncReadExt, duplex};

    let mut early_poison = PoisonOnEarlyAttach(
        guarded
            .as_ref()
            .map(|queue| std::sync::Arc::clone(&queue.poisoned)),
    );
    let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;

    if guarded.is_some() {
        set.release = WorkerRelease::GuardedPending;
    }
    let (reader, output) = start_output(
        File::from(stdio.output),
        WorkerShutdown::from(&set.cancel),
        runtime.clone(),
    )?;
    set.workers.push(output);
    let cancel = WorkerShutdown::from(&set.cancel);
    let (writer, input_worker) = if let Some(queue) = guarded {
        let (writer, input, startup_gate) = guarded_stdin::startup_stdin_pair();
        let worker = Worker::start("arx-vm-input", move || {
            guarded_stdin::run_guarded_stdin_worker(
                File::from(stdio.input),
                input,
                &startup_gate,
                queue,
                &gate,
                cancel,
                &runtime,
            )
        })?;
        (PipeInput::Guarded(writer), worker)
    } else {
        let (writer, mut input) = duplex(8192);
        let worker = Worker::start("arx-vm-input", move || {
            let _stopped = WorkerStop(gate.clone());
            let mut pipe = File::from(stdio.input);
            let mut bytes = [0; 4096];
            while !cancel.is_cancelled() {
                let count = runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => Ok(0),
                        result = input.read(&mut bytes) => result,
                    }
                })?;
                if count == 0 || cancel.is_cancelled() {
                    break;
                }
                // Past the armed deadline nothing is written and stdin closes.
                if !gate.begin_write() {
                    break;
                }
                #[cfg(test)]
                gate.checkpoint(true);
                let written = gate.write_pipe(&mut pipe, &bytes[..count], &cancel);
                #[cfg(test)]
                gate.checkpoint(false);
                // The worker, not the QMP reply, records whether it was in time.
                gate.end_write(matches!(written, Ok(true)));
                match written {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error)
                        if cancel.is_cancelled() || error.kind() == io::ErrorKind::BrokenPipe =>
                    {
                        break;
                    }
                    Err(error) => return Err(error),
                }
                // A late completion is ambiguous delivery: stop and close stdin.
                if gate.tripped() {
                    break;
                }
            }
            Ok(())
        })?;
        (PipeInput::Direct(writer), worker)
    };
    set.workers.push(input_worker);
    let cancel = WorkerShutdown::from(&set.cancel);
    set.workers.push(Worker::start("arx-vm-error", move || {
        let mut pipe = File::from(stdio.error);
        let mut bytes = [0; 4096];
        while !cancel.is_cancelled() && read_pipe(&mut pipe, &mut bytes, &cancel)?.is_some() {}
        Ok(())
    })?);
    let _ = early_poison.take();
    Ok((reader, writer))
}

fn read_pipe(
    pipe: &mut impl std::io::Read,
    bytes: &mut [u8],
    cancel: &WorkerShutdown,
) -> io::Result<Option<usize>> {
    match pipe.read(bytes) {
        Ok(0) => Ok(None),
        Ok(count) => Ok(Some(count)),
        Err(error) if cancel.is_cancelled() || error.kind() == io::ErrorKind::BrokenPipe => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl VmToken {
    fn stdio(&self) -> io::Result<(Stdio, Stdio)> {
        let mut acl_storage = [0usize; 128];
        let acl = acl_storage.as_mut_ptr().cast::<ACL>();
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        // This descriptor is consumed synchronously by CreatePipe. Only the
        // exclusive supervisor and SYSTEM get access by name.
        unsafe {
            succeeded(InitializeAcl(
                acl,
                size_of_val(&acl_storage) as u32,
                ACL_REVISION,
            ))?;
            succeeded(AddAccessDeniedAce(
                acl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                self.network.0,
            ))?;
            succeeded(AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                self.account.0,
            ))?;
            succeeded(AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                self.system.0,
            ))?;
            succeeded(InitializeSecurityDescriptor(ptr_of(&mut descriptor), 1))?;
            succeeded(SetSecurityDescriptorDacl(
                ptr_of(&mut descriptor),
                1,
                acl,
                0,
            ))?;
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr_of(&mut descriptor),
            bInheritHandle: 0,
        };
        Stdio::private(&attrs)
    }
}

fn verify_image(
    child: &Child,
    expected: &LocalPath,
    identity: FileIdentity,
) -> Result<(), NativeRefusal> {
    let reason = NativeRefusal::DistributionUnverified;
    let mut name = [0u16; 512];
    let mut size = name.len() as u32;
    succeeded(unsafe {
        QueryFullProcessImageNameW(
            child.process.as_raw_handle(),
            0,
            name.as_mut_ptr(),
            &mut size,
        )
    })
    .map_err(|_| reason)?;
    let name = String::from_utf16(name.get(..size as usize).ok_or(reason)?).map_err(|_| reason)?;
    if !name.eq_ignore_ascii_case(expected.as_str())
        || PathPin::open(expected, false, false)?.identity != identity
    {
        return Err(reason);
    }
    Ok(())
}

fn verify_child_policy(child: &Child, token: &VmToken) -> Result<(), NativeRefusal> {
    let reason = NativeRefusal::JobUnverified;
    child.verify_live().map_err(|_| reason)?;
    if !matches!(child.job.active(), Ok(1)) {
        return Err(reason);
    }
    let actual = process_token(child.process.as_raw_handle(), TOKEN_QUERY)
        .map_err(|_| NativeRefusal::IdentityUnverified)?;
    token
        .verify(&actual)
        .map_err(|_| NativeRefusal::IdentityUnverified)?;
    for (policy, flags) in [
        (ProcessChildProcessPolicy, 1u32),
        (ProcessImageLoadPolicy, 0b111),
    ] {
        let mut actual = 0u32;
        succeeded(unsafe {
            GetProcessMitigationPolicy(
                child.process.as_raw_handle(),
                policy,
                ptr_of(&mut actual),
                size_of_val(&actual),
            )
        })
        .map_err(|_| reason)?;
        if actual & flags != flags {
            return Err(reason);
        }
    }
    Ok(())
}

/// Read the host's configured IPv4 DNS resolvers via `iphlpapi.dll`
/// `GetNetworkParams`, matching libslirp's Windows resolver source for `10.0.2.3`.
fn host_dns_servers() -> io::Result<Vec<std::net::IpAddr>> {
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    #[repr(C)]
    struct IpAddrString {
        next: *const IpAddrString,
        ip_address: [u8; 16],
        ip_mask: [u8; 16],
        context: u32,
    }

    #[repr(C)]
    struct FixedInfoHeader {
        host_name: [u8; 132],
        domain_name: [u8; 132],
        current_dns_server: *const IpAddrString,
        dns_server_list: IpAddrString,
    }

    const MAX_BUF: usize = 64 * 1024;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;

    let lib = unsafe {
        LoadLibraryExW(
            wide("iphlpapi.dll").as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if lib.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let entry = unsafe { GetProcAddress(lib, c"GetNetworkParams".as_ptr().cast()) }
            .ok_or_else(|| io::Error::other("GetNetworkParams unavailable"))?;
        type GetNetworkParamsFn = unsafe extern "system" fn(*mut u8, *mut u32) -> u32;
        let query: GetNetworkParamsFn = unsafe { std::mem::transmute(entry) };
        let mut size = size_of::<FixedInfoHeader>() as u32;
        let mut buf = vec![0u8; size as usize];
        let mut status = unsafe { query(buf.as_mut_ptr(), &mut size) };
        if status == ERROR_BUFFER_OVERFLOW {
            let needed = size as usize;
            if needed < size_of::<FixedInfoHeader>() || needed > MAX_BUF {
                return Err(io::Error::other("GetNetworkParams buffer out of bounds"));
            }
            buf.resize(needed, 0);
            status = unsafe { query(buf.as_mut_ptr(), &mut size) };
        }
        if status != ERROR_SUCCESS || buf.len() < size_of::<FixedInfoHeader>() {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let base = buf.as_ptr() as usize;
        let end = base + buf.len();
        let mut out = Vec::new();
        let header = unsafe { &*buf.as_ptr().cast::<FixedInfoHeader>() };
        let mut current: *const IpAddrString = &header.dns_server_list;
        for _ in 0..32 {
            if current.is_null() {
                break;
            }
            let addr = current as usize;
            if addr < base
                || addr + size_of::<IpAddrString>() > end
                || !addr.is_multiple_of(align_of::<IpAddrString>())
            {
                return Err(io::Error::other("DNS resolver node out of bounds"));
            }
            let node = unsafe { &*current };
            let len = node
                .ip_address
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(node.ip_address.len());
            if let Ok(text) = std::str::from_utf8(&node.ip_address[..len])
                && let Ok(ip) = text.trim().parse::<std::net::Ipv4Addr>()
                && !ip.is_unspecified()
            {
                out.push(std::net::IpAddr::V4(ip));
            }
            current = node.next;
        }
        Ok(out)
    })();
    unsafe { FreeLibrary(lib) };
    result
}

/// The checked stock inventory and protected, empty startup namespace.
struct StockLaunch<'a> {
    bundle: &'a qualification::inventory::Bundle,
    token: &'a VmToken,
    cwd: PathPin,
}

impl StockLaunch<'_> {
    fn recheck(&self) -> Result<(), NativeRefusal> {
        use qualification::inventory;
        require_unimpersonated().map_err(|_| NativeRefusal::IdentityUnverified)?;
        inventory::validate_launch_namespace(
            self.bundle,
            &self.cwd,
            self.token.account.0,
            inventory::safe_dll_search(),
        )
    }

    /// Re-verify bundle, search namespace, workspace custody and every
    /// consumed input pin at the create edge and after prelaunch.
    fn recheck_all(
        &self,
        pins: &[PathPin],
        workspace: Option<&WorkspaceCustody<'_>>,
    ) -> Result<(), NativeRefusal> {
        use qualification::inventory::binding;
        let custody = NativeRefusal::PathCustodyUnverified;
        self.recheck()?;
        if let Some(workspace) = workspace {
            workspace.verify()?;
        }
        for pin in pins {
            binding(pin)?;
            let is_dir = pin.leaf.metadata().map_err(|_| custody)?.is_dir();
            let (current_id, _) = file_identity(&pin.leaf, is_dir).map_err(|_| custody)?;
            if current_id != pin.identity {
                return Err(custody);
            }
            if let Some(expected) = pin.verified_content
                && pin.leaf.metadata().map_err(|_| custody)?.len() != expected.size
            {
                return Err(custody);
            }
        }
        Ok(())
    }

    fn verify_inputs(
        bundle: &qualification::inventory::Bundle,
        cwd: &LocalPath,
        plan: &CommandPlan<'_>,
        pins: &[PathPin],
        workspace: &WorkspaceCustody<'_>,
        docker: bool,
    ) -> Result<Vec<usize>, NativeRefusal> {
        use ArtifactRole::*;
        use qualification::inventory::binding;
        use std::io::{Read, Seek, SeekFrom};

        let custody = NativeRefusal::PathCustodyUnverified;
        workspace.verify()?;
        let workspace_path = workspace.path();
        if cwd == workspace_path {
            return Err(custody);
        }
        if pins.len() != plan.inputs().len() || workspace_path.overlaps(&bundle.root.path) {
            return Err(custody);
        }
        let mut identities = Vec::with_capacity(pins.len());
        let mut writers = Vec::new();
        let mut images = Vec::new();
        let mut golden = None;
        for (role, artifact) in plan.inputs() {
            let role = *role;
            let path = artifact.path_for(role).map_err(|_| custody)?;
            let (i, pin) = pins
                .iter()
                .enumerate()
                .find(|(_, pin)| pin.path == *path)
                .ok_or(custody)?;
            if identities.contains(&pin.identity) || path.overlaps(cwd) {
                return Err(custody);
            }
            identities.push(pin.identity);
            binding(pin)?;
            match role {
                Qemu | PublicEgressQemu | QemuImg if role != PublicEgressQemu || docker => {
                    let leaf = if role != QemuImg {
                        "qemu-system-x86_64.exe"
                    } else {
                        "qemu-img.exe"
                    };
                    let expected = bundle.root.path.join(leaf).map_err(|_| custody)?;
                    if path != &expected
                        || path != plan.image()
                        || pin.identity != bundle.identity(leaf)?
                        || pin.mutable
                        || (role == PublicEgressQemu
                            && (artifact.identity() != Some(pin.identity)
                                || artifact.pin().is_none()
                                || artifact.pin() != pin.verified_content))
                    {
                        return Err(NativeRefusal::DistributionUnverified);
                    }
                }
                Data => {
                    let expected = bundle.root.path.join("share").map_err(|_| custody)?;
                    if path != &expected
                        || pin.identity != bundle.directory_identity("share")?
                        || pin.mutable
                    {
                        return Err(NativeRefusal::DistributionUnverified);
                    }
                }
                PublicEgressQemu | PublicEgressPolicy | StaticDisk | StaticVars if !docker => {
                    return Err(NativeRefusal::NetworkFenceUnverified);
                }
                Scratch | Dll => {
                    return Err(NativeRefusal::NetworkFenceUnverified);
                }
                _ => {
                    let inspection = plan.reads_snapshot_disk(role);
                    let writable = role.writable() && !inspection;
                    if artifact.identity() != Some(pin.identity) || pin.mutable != writable {
                        return Err(custody);
                    }
                    if writable || inspection {
                        if !workspace_path.contains(path)
                            || pin.identity.volume != workspace.volume()
                        {
                            return Err(custody);
                        }
                        if writable {
                            writers.push(i);
                        }
                    } else if artifact.pin().is_none() || artifact.pin() != pin.verified_content {
                        return Err(custody);
                    }
                    match role {
                        Golden => golden = Some(pin),
                        GuestDisk | TestInstallDisk | StaticDisk | SnapshotDisk
                        | SnapshotStagingDisk => images.push(pin),
                        Staging if !pin.leaf.metadata().is_ok_and(|m| m.len() == 0) => {
                            return Err(custody);
                        }
                        _ => {}
                    }
                }
            }
        }
        let inspect = |pin: &PathPin, backing: Option<&LocalPath>| {
            let mut file = &pin.leaf;
            let mut header = vec![0; super::qemu_img::CLUSTER];
            file.seek(SeekFrom::Start(0))
                .and_then(|_| file.read_exact(&mut header))
                .map_err(|_| custody)?;
            super::qemu_img::inspect_header(&header, backing).map_err(|_| custody)
        };
        let golden_size = golden.map(|pin| inspect(pin, None)).transpose()?;
        for disk in images {
            let size = inspect(disk, golden.map(|pin| &pin.path))?;
            if (docker && size != 32 << 30) || golden_size.is_some_and(|expected| size != expected)
            {
                return Err(custody);
            }
        }
        Ok(writers)
    }
}

struct LaunchInputs<'a, 'plan> {
    plan: CommandPlan<'plan>,
    cwd: &'plan LocalPath,
    workspace: WorkspaceCustody<'a>,
    bundle: &'a qualification::inventory::Bundle,
    memory: usize,
    cpu_rate: u32,
    installer: Option<InstallerStage>,
    finalization_slots: Option<super::PairSlots>,
    // The issuer must retain all executable, firmware, DLL/data, media,
    // volume and writable slot custody here, including their ancestors.
    pins: Vec<PathPin>,
}

/// Private checked execution core shared below separate daemon and qualifier
/// entry points. Neither entry can mint or convert into the other's authority.
struct CheckedLaunchCore<'a> {
    child: Child,
    workers: WorkerSet,
    shutdown_observed: Option<(bool, bool)>,
    workers_ended: Option<WorkersEnded>,
    gate: std::sync::Arc<DispatchGate>,
    /// Shared poison latch from the opted-in guarded stdin worker (`None` for
    /// production, installer, and full-profile launches).
    guarded_poisoned: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pins: std::sync::Arc<[PathPin]>,
    setup_vars_handoff: Option<File>,
    writers: Vec<usize>,
    memory: usize,
    cpu_rate: u32,
    stock: StockLaunch<'a>,
    workspace: WorkspaceCustody<'a>,
    finalization: Option<(super::PairSlots, [usize; 2])>,
    kind: PlanKind,
    installer: Option<InstallerStage>,
}

impl Drop for CheckedLaunchCore<'_> {
    fn drop(&mut self) {
        if self.workers.release == WorkerRelease::GuardedPending
            && let Some(flag) = &self.guarded_poisoned
        {
            flag.store(true, std::sync::atomic::Ordering::Release);
            if !matches!(self.child.job.active(), Ok(0)) {
                let _ = self.child.job.terminate();
            }
        }
    }
}

/// Creation custody comes from the kernel create edge, independent of the
/// refusal reason. Keeping the Job also preserves kill-on-close.
enum LaunchCreation {
    NeverCreated,
    Created(Box<CreatedChild>),
    Unconfirmed {
        job: Job,
        _partial: Option<PartialChild>,
    },
}

struct CreatedChild {
    child: Child,
    /// Retains every unjoined worker handle until settlement drains them.
    workers: WorkerSet,
    worker_failed: bool,
}

impl CreatedChild {
    /// Confirms an exited child, an empty Job and that every stdio worker
    /// ended. Any failure leaves the remaining custody for a later attempt.
    async fn settle(&mut self, deadline: tokio::time::Instant) -> io::Result<()> {
        self.workers.stop();
        if !self.child.exited()? || self.child.job.active()? != 0 {
            self.child.job.terminate()?;
        }
        // Reaping confirms both the child exit and an empty Job.
        self.child.reap(deadline).await?;
        let ended = self.workers.join_all(deadline).await?;
        self.worker_failed |= ended.failed;
        Ok(())
    }
}

struct HoldRefusal {
    reason: NativeRefusal,
    creation: LaunchCreation,
}

impl From<NativeRefusal> for HoldRefusal {
    fn from(reason: NativeRefusal) -> Self {
        Self {
            reason,
            creation: LaunchCreation::NeverCreated,
        }
    }
}

impl HoldRefusal {
    fn from_spawn((error, job): (SpawnError, Job)) -> Self {
        let reason = NativeRefusal::JobUnverified;
        if error.stage == SpawnStage::Verify || !matches!(job.active(), Ok(0)) {
            let _ = job.terminate();
            Self {
                reason,
                creation: LaunchCreation::Unconfirmed {
                    job,
                    _partial: error.partial,
                },
            }
        } else {
            reason.into()
        }
    }

    fn created(reason: NativeRefusal, child: Child, workers: WorkerSet) -> Self {
        workers.stop();
        let _ = child.job.terminate();
        Self {
            reason,
            creation: LaunchCreation::Created(Box::new(CreatedChild {
                child,
                workers,
                worker_failed: false,
            })),
        }
    }
}

fn attach_checked_child(
    child: Child,
    verify: impl FnOnce(&Child) -> Result<(), NativeRefusal>,
    attach: impl FnOnce(&mut WorkerSet) -> Result<BootIo, NativeRefusal>,
) -> Result<(Child, WorkerSet, BootIo), HoldRefusal> {
    let mut workers = WorkerSet::default();
    match verify(&child).and_then(|()| attach(&mut workers)) {
        Ok(io) => Ok((child, workers, io)),
        Err(reason) => Err(HoldRefusal::created(reason, child, workers)),
    }
}

impl<'a> CheckedLaunchCore<'a> {
    fn hold_checked<T>(
        token: &'a VmToken,
        inputs: LaunchInputs<'a, '_>,
        refresh: impl FnOnce(&CommandPlan<'_>) -> Result<(std::time::Instant, T), NativeRefusal>,
        before_spawn: impl FnOnce() -> Result<(), NativeRefusal>,
    ) -> Result<(Self, BootIo, T), HoldRefusal> {
        Self::hold_checked_for(token, inputs, refresh, before_spawn, false)
    }

    fn hold_checked_for<T>(
        token: &'a VmToken,
        inputs: LaunchInputs<'a, '_>,
        refresh: impl FnOnce(&CommandPlan<'_>) -> Result<(std::time::Instant, T), NativeRefusal>,
        before_spawn: impl FnOnce() -> Result<(), NativeRefusal>,
        docker: bool,
    ) -> Result<(Self, BootIo, T), HoldRefusal> {
        Self::hold_checked_with_guarded_stdin(token, inputs, refresh, before_spawn, docker, None)
    }

    fn hold_checked_with_guarded_stdin<T>(
        token: &'a VmToken,
        inputs: LaunchInputs<'a, '_>,
        refresh: impl FnOnce(&CommandPlan<'_>) -> Result<(std::time::Instant, T), NativeRefusal>,
        before_spawn: impl FnOnce() -> Result<(), NativeRefusal>,
        docker: bool,
        guarded_stdin: Option<super::qmp::guarded_stdin::GuardedStdinQueue>,
    ) -> Result<(Self, BootIo, T), HoldRefusal> {
        let mut early_poison = PoisonOnEarlyAttach(
            guarded_stdin
                .as_ref()
                .map(|queue| std::sync::Arc::clone(&queue.poisoned)),
        );
        let kind = inputs.plan.kind();
        if guarded_stdin.is_some() && (!docker || kind != PlanKind::PublicEgressBoot) {
            return Err(NativeRefusal::NetworkFenceUnverified.into());
        }
        // ADR 0064: a public-egress plan also stays closed until its patched
        // build, policy custody and route evidence have native qualification.
        if matches!(
            kind,
            PlanKind::StaticWebBoot
                | PlanKind::PublicEgressBoot
                | PlanKind::StaticComposeInstaller
                | PlanKind::StaticComposeDetached
        ) && !docker
        {
            return Err(NativeRefusal::NetworkFenceUnverified.into());
        }
        match (kind, inputs.installer) {
            (PlanKind::InstallerBoot(phase), Some(stage))
                if phase == stage.phase() && tokio::time::Instant::now() >= stage.deadline() =>
            {
                return Err(NativeRefusal::InstallerDeadlineExpired.into());
            }
            (PlanKind::InstallerBoot(phase), Some(stage)) if phase == stage.phase() => {}
            (PlanKind::StaticComposeInstaller, Some(stage))
                if stage.phase() == super::runtime::InstallerPhase::UbuntuInstall
                    && tokio::time::Instant::now() < stage.deadline() => {}
            (PlanKind::InstallerBoot(_) | PlanKind::StaticComposeInstaller, _) | (_, Some(_)) => {
                return Err(NativeRefusal::InstallerPhaseMismatch.into());
            }
            _ => {}
        }
        let stock = StockLaunch {
            bundle: inputs.bundle,
            token,
            cwd: PathPin::open(inputs.cwd, true, false)?,
        };
        let writers = StockLaunch::verify_inputs(
            stock.bundle,
            &stock.cwd.path,
            &inputs.plan,
            &inputs.pins,
            &inputs.workspace,
            docker,
        )?;
        use super::runtime::InstallerPhase;
        let finalization = match (kind, inputs.finalization_slots) {
            (PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize), Some(slots)) => {
                let index = |role| {
                    inputs
                        .plan
                        .installer_artifacts()
                        .iter()
                        .find(|input| input.role == role)
                        .and_then(|input| {
                            inputs.pins.iter().position(|pin| pin.path == *input.path)
                        })
                        .ok_or(NativeRefusal::PathCustodyUnverified)
                };
                Some((
                    slots,
                    [
                        index(ArtifactRole::TestInstallDisk)?,
                        index(ArtifactRole::Vars)?,
                    ],
                ))
            }
            (PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize), None) | (_, Some(_)) => {
                return Err(NativeRefusal::InstallerPhaseMismatch.into());
            }
            (_, None) => None,
        };
        let mut setup_vars = None;
        for expected in inputs.plan.installer_artifacts() {
            let (index, setup_digest) = bind_installer_pin(expected, &inputs.pins)?;
            if let Some(digest) = setup_digest {
                setup_vars = Some((index, digest));
            }
        }
        if matches!(
            kind,
            PlanKind::InstallerBoot(InstallerPhase::UbuntuInstall)
                | PlanKind::StaticComposeInstaller
                | PlanKind::Boot
        ) {
            // The foreground preparation pins the initial stock VARS bytes,
            // or an installed boot pins its authorized VARS copy. Retain
            // writer exclusion until QEMU opens its writable copy.
            let vars_role = if kind == PlanKind::StaticComposeInstaller {
                ArtifactRole::StaticVars
            } else {
                ArtifactRole::Vars
            };
            if let Some((_, vars)) = inputs
                .plan
                .inputs()
                .iter()
                .find(|(role, _)| *role == vars_role)
                && let Some(digest) = vars.pin()
            {
                let path = vars
                    .path_for(vars_role)
                    .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
                let index = inputs
                    .pins
                    .iter()
                    .position(|pin| &pin.path == path)
                    .ok_or(NativeRefusal::PathCustodyUnverified)?;
                setup_vars = Some((index, digest));
            }
        }
        let gate = std::sync::Arc::new(DispatchGate::default());
        let (stdio, parent) = token.stdio().map_err(|_| NativeRefusal::QmpUnverified)?;
        let job = Job::with_process_limit(inputs.memory, Some(inputs.cpu_rate), Some(1))
            .map_err(|_| NativeRefusal::JobUnverified)?;
        let environment = qualification::inventory::restricted_environment(inputs.cwd)?;
        let setup_vars_handoff = setup_vars
            .map(|(index, digest)| guard_setup_vars(&inputs.pins[index], digest))
            .transpose()?;
        if inputs
            .installer
            .is_some_and(|stage| tokio::time::Instant::now() >= stage.deadline())
        {
            return Err(NativeRefusal::InstallerDeadlineExpired.into());
        }
        // Recheck all consumed inputs, bundle and workspace custody right at
        // the actual process-creation edge.
        stock.recheck_all(&inputs.pins, Some(&inputs.workspace))?;
        let (captured, authority) = refresh(&inputs.plan)?;
        // The checked Job is unnamed, owned by this stack frame, omitted
        // from stdio inheritance and assigned by the kernel at creation.
        job.verify_empty_noninheritable()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        before_spawn()?;
        fresh_observation(
            captured,
            std::time::Instant::now(),
            NativeRefusal::ReservesUnverified,
        )?;
        let child = spawn(
            Launch::Restricted {
                token,
                plan: &inputs.plan,
            },
            Path::new(inputs.cwd.as_str()),
            &environment,
            job,
            stdio,
        )
        .map_err(HoldRefusal::from_spawn)?;
        let (child, workers, (read, write)) = attach_checked_child(
            child,
            |child| {
                child
                    .verify_live()
                    .map_err(|_| NativeRefusal::JobUnverified)?;
                let program = if matches!(
                    kind,
                    PlanKind::Boot
                        | PlanKind::StaticWebBoot
                        | PlanKind::InstallerBoot(_)
                        | PlanKind::PublicEgressBoot
                        | PlanKind::StaticComposeInstaller
                        | PlanKind::StaticComposeDetached
                ) {
                    "qemu-system-x86_64.exe"
                } else {
                    "qemu-img.exe"
                };
                let expected_image = inputs.bundle.identity(program)?;
                verify_image(child, inputs.plan.image(), expected_image)?;
                verify_child_policy(child, token)?;
                child
                    .job
                    .verify_limits(inputs.memory, Some(inputs.cpu_rate), Some(1))
                    .map_err(|_| NativeRefusal::JobUnverified)
            },
            |workers| {
                attach_stdio_with_guarded(parent, gate.clone(), guarded_stdin, workers)
                    .map_err(|_| NativeRefusal::QmpUnverified)
            },
        )?;
        let guarded_poisoned = early_poison.take();
        Ok((
            Self {
                child,
                workers,
                shutdown_observed: None,
                workers_ended: None,
                gate,
                guarded_poisoned,
                pins: inputs.pins.into(),
                setup_vars_handoff,
                writers,
                memory: inputs.memory,
                cpu_rate: inputs.cpu_rate,
                stock,
                workspace: inputs.workspace,
                finalization,
                kind,
                installer: inputs.installer,
            },
            (read, write),
            authority,
        ))
    }
}

type PipeQmp = Qmp<PipeOutput, PipeInput>;
type SerialGuest = GuestChannel<tokio::net::windows::named_pipe::NamedPipeClient>;
type BootIo = (PipeOutput, PipeInput);
type HeldRelease = (StopDisposition, Option<HeldWriters>);

const LIVE_POLL: Duration = Duration::from_secs(1);

/// Keep polling the same operation and prefer refusal over a simultaneous
/// result. The caller owns teardown after this future releases its I/O borrows.
async fn monitor_running<T, E>(
    work: impl std::future::Future<Output = Result<T, E>>,
    mut observe: impl FnMut() -> Result<(), E>,
    cancel: &Shutdown,
    deadline: tokio::time::Instant,
    interrupted: impl Fn(ChannelError) -> E,
) -> Result<T, E> {
    use tokio::time::Instant;
    tokio::pin!(work);
    let check = || {
        if cancel.is_cancelled() {
            Err(interrupted(ChannelError::Cancelled))
        } else if Instant::now() >= deadline {
            Err(interrupted(ChannelError::Timeout))
        } else {
            Ok(())
        }
    };
    check()?;
    // An observer refusal, like a work result, still takes the terminal
    // sample and yields to cancellation or expiry before it is returned.
    let result = match observe() {
        Err(error) => Err(error),
        Ok(()) => loop {
            check()?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break Err(interrupted(ChannelError::Cancelled)),
                _ = tokio::time::sleep_until(deadline) => break Err(interrupted(ChannelError::Timeout)),
                _ = tokio::time::sleep(LIVE_POLL) => {
                    if let Err(error) = observe() {
                        break Err(error);
                    }
                }
                result = &mut work => break result,
            }
        },
    };
    let terminal = observe();
    check()?;
    result.and_then(|value| terminal.map(|()| value))
}

/// Runs the installed setup phase under the live monitor. The setup future
/// stamps its accepted `cont` itself, so the monitor's terminal sample and
/// any later scheduling count against the guest-ready budget it returns.
async fn monitor_setup<T>(
    setup: impl std::future::Future<Output = Result<T, NativeRefusal>>,
    observe: impl FnMut() -> Result<(), NativeRefusal>,
    cancel: &Shutdown,
    setup_by: tokio::time::Instant,
    boot_by: tokio::time::Instant,
) -> Result<(T, tokio::time::Instant), NativeRefusal> {
    let (value, accepted) = monitor_running(
        async {
            let value = setup.await?;
            Ok::<_, NativeRefusal>((value, tokio::time::Instant::now()))
        },
        observe,
        cancel,
        setup_by,
        |_| NativeRefusal::QmpUnverified,
    )
    .await?;
    Ok((value, guest_ready_cutoff(boot_by, accepted)))
}

/// Release keeps its own teardown budget so custody evidence is collected
/// after a refusal too. Output is accepted only if a host sample taken after
/// release settles succeeds and its capture time is still fresh, and then
/// cancellation and the original cutoff, checked after that sample, still
/// allow it; this is the same order as the common monitor tail. The held
/// release is returned in either case.
async fn accept_after_release<T, E, R, S>(
    result: Result<T, E>,
    release: impl std::future::Future<Output = R>,
    cancel: &Shutdown,
    deadline: tokio::time::Instant,
    recheck: impl FnOnce() -> S,
    stale: E,
    interrupted: impl Fn(ChannelError) -> E,
) -> (Result<T, E>, R)
where
    S: std::future::Future<Output = Result<std::time::Instant, E>>,
{
    let release = release.await;
    let result = match result {
        Ok(value) => {
            let sample = recheck().await.and_then(|captured| {
                fresh_observation(
                    captured,
                    std::time::Instant::now(),
                    NativeRefusal::ReservesUnverified,
                )
                .map_err(|_| stale)
            });
            if cancel.is_cancelled() {
                Err(interrupted(ChannelError::Cancelled))
            } else if tokio::time::Instant::now() >= deadline {
                Err(interrupted(ChannelError::Timeout))
            } else {
                sample.map(|()| value)
            }
        }
        Err(error) => Err(error),
    };
    (result, release)
}

trait InstallerChild {
    fn observe(&self, captured: std::time::Instant) -> Result<(), NativeRefusal>;
    async fn dispatch(
        &self,
        qmp: &mut PipeQmp,
        cancel: &Shutdown,
        stage: InstallerStage,
        refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), InstallerFailureReason>;
    async fn exit(&self, by: tokio::time::Instant) -> Result<(), InstallerFailureReason>;
}

impl InstallerChild for CheckedLaunchCore<'_> {
    fn observe(&self, captured: std::time::Instant) -> Result<(), NativeRefusal> {
        self.check_running(|| Ok(captured), true)
    }

    async fn dispatch(
        &self,
        qmp: &mut PipeQmp,
        cancel: &Shutdown,
        stage: InstallerStage,
        mut refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), InstallerFailureReason> {
        self.dispatch_cont(qmp, cancel, &mut refresh, Some(stage.deadline()))
            .await
    }

    async fn exit(&self, by: tokio::time::Instant) -> Result<(), InstallerFailureReason> {
        self.child
            .reap(by)
            .await
            .map_err(|_| InstallerFailureReason::ReleaseUnverified)?;
        (self.child.exit_code() == Ok(0))
            .then_some(())
            .ok_or(InstallerFailureReason::ProcessFailed)
    }
}

async fn installer_session(
    child: &impl InstallerChild,
    stage: InstallerStage,
    (read, write): BootIo,
    cancel: &Shutdown,
    refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
) -> Result<(), InstallerFailureReason> {
    use InstallerFailureReason as Failure;
    use tokio::time::Instant;
    let refresh = std::cell::RefCell::new(refresh);
    monitor_running(
        async {
            let mut qmp = Qmp::installer_handshake(read, write, cancel, stage).await?;
            qmp.verify_whpx(cancel).await.map_err(|error| match error {
                ChannelError::Timeout | ChannelError::Cancelled => Failure::from(error),
                _ => Failure::Native(NativeRefusal::WhpxUnverified),
            })?;
            child
                .dispatch(&mut qmp, cancel, stage, || refresh.borrow_mut()())
                .await?;
            qmp.observe_installer_shutdown(cancel).await?;
            // Keep QMP stdin open until the owned child exits.
            let by = stage
                .deadline()
                .min(Instant::now() + Duration::from_secs(2));
            let exited = tokio::time::timeout_at(by, child.exit(by))
                .await
                .map_err(|_| Failure::Timeout)?;
            // Expiry wins: an exit observed at or after the grace cutoff is
            // late even when it was already ready when polled.
            if Instant::now() >= by {
                return Err(Failure::Timeout);
            }
            exited
        },
        || {
            refresh.borrow_mut()()
                .and_then(|captured| child.observe(captured))
                .map_err(Failure::Native)
        },
        cancel,
        stage.deadline(),
        Failure::from,
    )
    .await
}

enum BootOutcome {
    Installed(Box<(PipeQmp, SerialGuest)>),
    InstallerReleased(Option<offline_read::ReleasedPair>, HeldWriters),
}

enum BootFailure {
    Native(NativeRefusal),
    Installer(InstallerFailure, Option<HeldWriters>),
}

impl From<ChannelError> for InstallerFailureReason {
    fn from(error: ChannelError) -> Self {
        match error {
            ChannelError::Timeout => Self::Timeout,
            ChannelError::Cancelled => Self::Cancelled,
            error => Self::Protocol(error),
        }
    }
}

fn helper_release_deadline(
    kind: PlanKind,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> tokio::time::Instant {
    let release_by = now + Duration::from_secs(5);
    if kind == PlanKind::InspectWritable {
        release_by.min(deadline)
    } else {
        release_by
    }
}

impl CheckedLaunchCore<'_> {
    fn guarded_stdin_poisoned(&self) -> bool {
        self.guarded_poisoned
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }

    fn check_running(
        &self,
        refresh: impl FnOnce() -> Result<std::time::Instant, NativeRefusal>,
        allow_exited: bool,
    ) -> Result<(), NativeRefusal> {
        let job_error = NativeRefusal::JobUnverified;
        if self.guarded_stdin_poisoned() {
            return Err(job_error);
        }
        let captured = refresh()?;
        self.stock.recheck_all(&self.pins, Some(&self.workspace))?;
        self.child
            .job
            .verify_limits(self.memory, Some(self.cpu_rate), Some(1))
            .map_err(|_| job_error)?;
        let live = self
            .child
            .verify_live()
            .map_err(|_| job_error)
            .and_then(|_| verify_child_policy(&self.child, self.stock.token));
        if let Err(reason) = live
            && !(allow_exited
                && self.child.exited().is_ok_and(|exited| exited)
                && matches!(self.child.job.active(), Ok(0)))
        {
            return Err(reason);
        }
        fresh_observation(
            captured,
            std::time::Instant::now(),
            NativeRefusal::ReservesUnverified,
        )
    }

    async fn helper(
        &mut self,
        io: BootIo,
        cancel: &Shutdown,
        deadline: tokio::time::Instant,
        refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (Result<Vec<u8>, NativeRefusal>, StopDisposition) {
        let (output, (disposition, _)) = self
            .helper_held(io, cancel, deadline, refresh, verify_release)
            .await;
        (output, disposition)
    }

    async fn helper_held(
        &mut self,
        (mut read, write): BootIo,
        cancel: &Shutdown,
        deadline: tokio::time::Instant,
        mut refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (Result<Vec<u8>, NativeRefusal>, HeldRelease) {
        use tokio::io::AsyncReadExt;
        let refused = NativeRefusal::JobUnverified;
        let work = async {
            if !matches!(
                self.kind,
                PlanKind::Inspect
                    | PlanKind::QualifierCreate
                    | PlanKind::InspectWritable
                    | PlanKind::Mutate
            ) {
                return Err(NativeRefusal::QualificationMissing);
            }
            self.stock.recheck_all(&self.pins, Some(&self.workspace))?;
            self.child
                .resume_checked_by(cancel, deadline, &mut refresh)?;
            monitor_running(
                async {
                    let mut output = Vec::new();
                    (&mut read)
                        .take(16 * 1024 + 1)
                        .read_to_end(&mut output)
                        .await
                        .map_err(|_| refused)?;
                    self.child.reap(deadline).await.map_err(|_| refused)?;
                    if output.len() > 16 * 1024 || self.child.exit_code()? != 0 {
                        return Err(refused);
                    }
                    Ok(output)
                },
                || self.check_running(&mut refresh, true),
                cancel,
                deadline,
                |_| refused,
            )
            .await
        };
        let result = work.await;
        drop(write);
        if result.is_err() && self.child.job.terminate().is_err() {
            return (result, (StopDisposition::ChargedQuarantine, None));
        }
        let successful = result.is_ok();
        let release_by = helper_release_deadline(self.kind, tokio::time::Instant::now(), deadline);
        accept_after_release(
            result,
            self.release_evidence_held(successful, successful, release_by, verify_release),
            cancel,
            deadline,
            || std::future::ready(refresh()),
            NativeRefusal::ReservesUnverified,
            |_| refused,
        )
        .await
    }

    async fn boot(
        &mut self,
        endpoint: Option<(&VmToken, &SerialName)>,
        io: BootIo,
        cancel: &Shutdown,
        revalidate: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<BootOutcome, BootFailure> {
        let cutoff = tokio::time::Instant::now()
            + Duration::from_secs(60)
            + super::guest::GUEST_READY_BUDGET;
        self.boot_until(
            endpoint.map(|(token, serial)| (token, serial, cutoff)),
            io,
            cancel,
            revalidate,
            verify_release,
        )
        .await
    }

    async fn boot_until(
        &mut self,
        endpoint: Option<(&VmToken, &SerialName, tokio::time::Instant)>,
        io: BootIo,
        cancel: &Shutdown,
        mut revalidate: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<BootOutcome, BootFailure> {
        if let Some(stage) = self.installer {
            return self
                .boot_installer(stage, io, cancel, &mut revalidate, verify_release)
                .await
                .map_err(|(failure, held)| BootFailure::Installer(failure, held));
        }
        let (token, serial, boot_by) = endpoint
            .filter(|_| self.kind == PlanKind::Boot)
            .ok_or(BootFailure::Native(NativeRefusal::QmpUnverified))?;
        let setup_by = setup_cutoff(boot_by, tokio::time::Instant::now());
        self.child
            .resume_checked_with_handoff(cancel, Some(setup_by), &mut revalidate, || {
                // A pinned VARS copy stays writer-excluded until QEMU opens
                // its writable pflash by name after resume.
                drop(self.setup_vars_handoff.take());
            })
            .map_err(BootFailure::Native)?;
        let refresh = std::cell::RefCell::new(revalidate);
        let ((mut qmp, pipe), ready_by) = monitor_setup(
            async {
                // QEMU can wait for a serial client before sending QMP greeting.
                let pipe = connect_serial(
                    serial,
                    &self.child,
                    token.account.0,
                    &token.entries(),
                    cancel,
                    setup_by.min(tokio::time::Instant::now() + Duration::from_secs(10)),
                )
                .await?;
                let (read, write) = io;
                let mut qmp = Qmp::handshake(read, write, cancel)
                    .await
                    .map_err(|_| NativeRefusal::QmpUnverified)?;
                qmp.verify_whpx(cancel)
                    .await
                    .map_err(|_| NativeRefusal::WhpxUnverified)?;
                self.dispatch_cont(
                    &mut qmp,
                    cancel,
                    &mut || refresh.borrow_mut()(),
                    Some(setup_by),
                )
                .await
                .map_err(|error| match error {
                    InstallerFailureReason::Native(reason) => reason,
                    _ => NativeRefusal::QmpUnverified,
                })?;
                Ok((qmp, pipe))
            },
            || self.check_running(&mut *refresh.borrow_mut(), false),
            cancel,
            setup_by,
            boot_by,
        )
        .await
        .map_err(BootFailure::Native)?;
        // The guest-ready phase started at the accepted `cont`.
        let guest = monitor_running(
            async {
                GuestChannel::ready(pipe, &mut qmp, cancel)
                    .await
                    .map_err(|_| NativeRefusal::GuestEndpointUnverified)
            },
            || self.check_running(&mut *refresh.borrow_mut(), false),
            cancel,
            ready_by,
            |_| NativeRefusal::GuestEndpointUnverified,
        )
        .await
        .map_err(BootFailure::Native)?;
        Ok(BootOutcome::Installed(Box::new((qmp, guest))))
    }

    async fn dispatch_cont(
        &self,
        qmp: &mut PipeQmp,
        cancel: &Shutdown,
        revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        cutoff: Option<tokio::time::Instant>,
    ) -> Result<(), InstallerFailureReason> {
        // Resample between the prelaunch status receipt and `cont`, rechecking
        // bundle, search namespace and all consumed input pins before arming.
        let mut refused = None;
        let gate = self.gate.clone();
        let released = qmp
            .release_startup_hold(cancel, || {
                let armed = self
                    .stock
                    .recheck_all(&self.pins, Some(&self.workspace))
                    .and_then(|()| revalidate())
                    .and_then(|captured| match cutoff {
                        Some(deadline) => gate.arm_until(captured, Some(deadline.into_std())),
                        None => gate.arm(captured),
                    });
                match armed {
                    Ok(()) => true,
                    Err(reason) => {
                        refused = Some(reason);
                        false
                    }
                }
            })
            .await;
        released.map_err(|error| {
            refused.map_or_else(|| error.into(), InstallerFailureReason::Native)
        })?;
        // The acknowledgement does not touch the gate. Accept it only once the
        // worker has finished its write and recorded it as in time.
        let grace = Duration::from_secs(2);
        if let Some(deadline) = cutoff {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(InstallerFailureReason::Cancelled),
                _ = tokio::time::sleep_until(deadline) => return Err(InstallerFailureReason::Timeout),
                result = self.gate.settle(grace) => result,
            }
        } else {
            self.gate.settle(grace).await
        }
        .map_err(InstallerFailureReason::Native)
    }

    async fn monitor_cont_guarded(
        &self,
        handoff: guarded_stdin::GuardedContHandoff<PipeOutput, PipeInput>,
        cancel: &Shutdown,
        revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        observe: impl FnMut() -> Result<(), NativeRefusal>,
        cutoff: super::qmp::guarded_stdin::TrialCutoff,
    ) -> Result<PipeQmp, NativeRefusal> {
        guarded_stdin::monitor_cont_and_enter_guarded(
            &self.gate,
            handoff,
            cancel,
            &mut || {
                self.stock
                    .recheck_all(&self.pins, Some(&self.workspace))
                    .and_then(|()| revalidate())
            },
            observe,
            cutoff,
        )
        .await
    }

    async fn boot_installer(
        &mut self,
        stage: InstallerStage,
        io: BootIo,
        cancel: &Shutdown,
        revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<BootOutcome, (InstallerFailure, Option<HeldWriters>)> {
        use InstallerFailureReason as Failure;
        use tokio::time::Instant;
        let grace = Duration::from_secs(2);
        let deadline = stage.deadline();
        let result = async {
            if cancel.is_cancelled() {
                return Err(Failure::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(Failure::Timeout);
            }
            self.child
                .resume_checked_with_handoff(cancel, Some(deadline), revalidate, || {
                    // QEMU opens writable pflash by name after resume. The
                    // original object and ancestry pin stays held across it.
                    drop(self.setup_vars_handoff.take());
                })
                .map_err(Failure::Native)?;
            installer_session(self, stage, io, cancel, &mut *revalidate).await
        }
        .await;

        let release_by = match result {
            Ok(()) => deadline.min(Instant::now() + grace),
            Err(reason) => {
                // Failure teardown has an independent bound after stage expiry.
                if self.child.job.terminate().is_err() {
                    return Err((
                        InstallerFailure {
                            phase: stage.phase(),
                            reason,
                            recovery: StopDisposition::ChargedQuarantine,
                        },
                        None,
                    ));
                }
                Instant::now() + grace
            }
        };
        let successful = result.is_ok();
        let mut result = result;
        let (observed, held) = {
            let release =
                self.release_evidence_held(successful, successful, release_by, verify_release);
            tokio::pin!(release);
            // Schedule the next sample after the previous one returns so a
            // slow observation cannot starve the independently bounded release.
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled(), if result.is_ok() => result = Err(Failure::Cancelled),
                    _ = tokio::time::sleep(LIVE_POLL), if result.is_ok() => {
                        result = revalidate().map(|_| ()).map_err(Failure::Native);
                    }
                    proof = &mut release => break proof,
                }
            }
        };
        if result.is_ok() {
            result = self
                .check_running(revalidate, true)
                .map_err(Failure::Native);
        }
        if let Err(failure) = stage.complete(result, observed, cancel.is_cancelled()) {
            return Err((failure, held));
        }
        let unverified = || {
            (
                InstallerFailure {
                    phase: stage.phase(),
                    reason: Failure::ReleaseUnverified,
                    recovery: StopDisposition::ChargedQuarantine,
                },
                None,
            )
        };
        let held = held.ok_or_else(unverified)?;
        let released = match self.finalization {
            Some((slots, indices)) => {
                let readers =
                    offline_read::ReleasedPair::hold(slots, self.pins.clone(), indices, observed)
                        .map_err(|_| unverified())?;
                Some(readers)
            }
            None => None,
        };
        Ok(BootOutcome::InstallerReleased(released, held))
    }

    /// Every caller, including a failed boot, must reconcile this owned launch.
    /// On inconclusive evidence the caller retains the pinned generation.
    async fn stop(
        &mut self,
        qmp: Option<PipeQmp>,
        cancel: &Shutdown,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> StopDisposition {
        self.stop_held(qmp, cancel, verify_release).await.0
    }

    async fn stop_held(
        &mut self,
        qmp: Option<PipeQmp>,
        cancel: &Shutdown,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (StopDisposition, Option<HeldWriters>) {
        let (guest_shutdown, clean_process_exit) = match self.shutdown_observed {
            Some(_) => {
                if self.guarded_stdin_poisoned() {
                    self.shutdown_observed = Some((false, false));
                }
                let job_empty = matches!(self.child.job.active(), Ok(0));
                let (workers, job) = (&self.workers, &self.child.job);
                match retry_shutdown_observation(&mut self.shutdown_observed, job_empty, || {
                    workers.stop();
                    job.terminate()
                }) {
                    Some(observed) => observed,
                    None => return (StopDisposition::ChargedQuarantine, None),
                }
            }
            None => {
                let guest_shutdown = if self.guarded_stdin_poisoned() {
                    false
                } else {
                    match qmp {
                        Some(qmp) => qmp.powerdown(cancel).await.is_ok(),
                        None => false,
                    }
                };
                let grace = tokio::time::Instant::now() + Duration::from_secs(2);
                let clean_process_exit = if guest_shutdown && self.child.reap(grace).await.is_ok() {
                    self.child.exit_code() == Ok(0)
                } else {
                    self.workers.stop();
                    if !matches!(self.child.job.active(), Ok(0))
                        && self.child.job.terminate().is_err()
                    {
                        return (StopDisposition::ChargedQuarantine, None);
                    }
                    false
                };
                self.shutdown_observed = Some((guest_shutdown, clean_process_exit));
                (guest_shutdown, clean_process_exit)
            }
        };
        self.release_evidence_held(
            guest_shutdown,
            clean_process_exit,
            tokio::time::Instant::now() + Duration::from_secs(2),
            verify_release,
        )
        .await
    }

    fn writer_reopener(&self) -> impl Fn() -> io::Result<HeldWriters> + Clone + Send + 'static {
        let pins = self.pins.clone();
        let writers = self.writers.clone();
        move || {
            let guards = writers
                .iter()
                .map(|&index| pins[index].reopen_without_writer())
                .collect::<io::Result<Vec<_>>>()?;
            // Keep every pin and the additional writer exclusions
            // through the read-only generation check.
            Ok((pins.clone(), guards))
        }
    }

    async fn release_evidence_held(
        &mut self,
        guest_shutdown: bool,
        clean_process_exit: bool,
        deadline: tokio::time::Instant,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (StopDisposition, Option<HeldWriters>) {
        let reopen = self.writer_reopener();
        release_checked_child(
            ReleaseChild {
                child: &mut self.child,
                workers: &mut self.workers,
                workers_ended: &mut self.workers_ended,
                guarded_poisoned: self.guarded_poisoned.as_deref(),
            },
            guest_shutdown,
            clean_process_exit,
            deadline,
            reopen,
            verify_release,
        )
        .await
    }
}

struct ReleaseChild<'a> {
    child: &'a mut Child,
    workers: &'a mut WorkerSet,
    workers_ended: &'a mut Option<WorkersEnded>,
    guarded_poisoned: Option<&'a std::sync::atomic::AtomicBool>,
}

/// Latches guarded-stdin poison if a checked release future is dropped or
/// unwound mid-await before returning a disposition. Any subsequent retry on
/// that launch then sees poison and cannot report `CleanRelease`; if the owner
/// itself drops, `CheckedLaunchCore::drop` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// yields a non-clean, uncertain outcome.
struct PoisonOnDroppedRelease<'a> {
    guarded_poisoned: Option<&'a std::sync::atomic::AtomicBool>,
    completed: bool,
}

impl Drop for PoisonOnDroppedRelease<'_> {
    fn drop(&mut self) {
        if !self.completed
            && let Some(flag) = self.guarded_poisoned
        {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Checked release path shared by `CheckedLaunchCore::release_evidence_held`
/// and every guarded-stdin owner (#523, #525, `stop_held`, native drain).
///
/// Whenever the guarded stdin worker has latched poison (before release,
/// during reap/worker-join, or during async writer verification), this path
/// refuses any clean release, stops stdio workers, forces checked termination
/// of any live owning Job (`ChargedQuarantine` if termination or custody
/// cannot be verified), and re-checks poison as the final synchronous step
/// after every `.await` immediately before returning (`DirtyRelease` or
/// `ChargedQuarantine`, never `CleanRelease`).
async fn release_checked_child(
    target: ReleaseChild<'_>,
    mut guest_shutdown: bool,
    mut clean_process_exit: bool,
    deadline: tokio::time::Instant,
    reopen_writers: impl FnOnce() -> io::Result<HeldWriters> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> (StopDisposition, Option<HeldWriters>) {
    let guarded_poisoned = target.guarded_poisoned;
    if guarded_poisoned.is_some() {
        target.workers.release = WorkerRelease::GuardedPending;
    }
    let mut drop_guard = PoisonOnDroppedRelease {
        guarded_poisoned,
        completed: false,
    };
    let is_poisoned =
        || guarded_poisoned.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
    if is_poisoned() {
        guest_shutdown = false;
        clean_process_exit = false;
        target.workers.stop();
        if !matches!(target.child.job.active(), Ok(0)) && target.child.job.terminate().is_err() {
            drop_guard.completed = true;
            return (StopDisposition::ChargedQuarantine, None);
        }
    }
    let mut observed = StopEvidence {
        guest_shutdown,
        clean_process_exit,
        ..StopEvidence::default()
    };
    observed.process_exited = target.child.reap(deadline).await.is_ok();
    observed.job_empty = matches!(target.child.job.active(), Ok(0));
    if target.workers_ended.is_none() {
        *target.workers_ended = target.workers.join_all(deadline).await.ok();
    }
    if let Some(ended) = *target.workers_ended {
        observed.workers_joined = true;
        observed.clean_process_exit &= !ended.failed;
    }
    if is_poisoned() {
        observed.guest_shutdown = false;
        observed.clean_process_exit = false;
        if !observed.job_empty {
            if target.child.job.terminate().is_err() {
                drop_guard.completed = true;
                return (StopDisposition::ChargedQuarantine, None);
            }
            observed.process_exited = target.child.reap(deadline).await.is_ok();
            observed.job_empty = matches!(target.child.job.active(), Ok(0));
        }
    }
    let (disposition, held) = finish_release_held_checked(
        observed,
        deadline,
        guarded_poisoned,
        reopen_writers,
        verify_release,
    )
    .await;
    // Final synchronous poison check after every `.await`: no CleanRelease can
    // ever be returned if poison latched during async writer verification.
    let result = if is_poisoned() {
        if !matches!(target.child.job.active(), Ok(0)) {
            target.workers.stop();
            let _ = target.child.job.terminate();
            (StopDisposition::ChargedQuarantine, None)
        } else if disposition == StopDisposition::CleanRelease {
            (StopDisposition::DirtyRelease, held)
        } else {
            (disposition, held)
        }
    } else {
        (disposition, held)
    };
    if guarded_poisoned.is_some() && result.0 != StopDisposition::ChargedQuarantine {
        target.workers.release = WorkerRelease::GuardedReleased;
    }
    drop_guard.completed = true;
    result
}

type HeldWriters = (std::sync::Arc<[PathPin]>, Vec<File>);

/// The installed setup phase (resume through accepted `cont`) never outlives
/// 60 seconds or the start's own cutoff.
fn setup_cutoff(boot_by: tokio::time::Instant, now: tokio::time::Instant) -> tokio::time::Instant {
    boot_by.min(now + Duration::from_secs(60))
}

/// The guest-ready phase starts at the accepted `cont` and never outlives
/// `GUEST_READY_BUDGET` or the start's own cutoff.
fn guest_ready_cutoff(
    boot_by: tokio::time::Instant,
    accepted: tokio::time::Instant,
) -> tokio::time::Instant {
    boot_by.min(accepted + super::guest::GUEST_READY_BUDGET)
}

/// Returns the shutdown observation for a stop retry and whether the retry
/// must terminate a Job that is no longer empty.
fn demote_on_live_job(
    (guest_shutdown, clean_process_exit): (bool, bool),
    job_empty: bool,
) -> ((bool, bool), bool) {
    if job_empty {
        ((guest_shutdown, clean_process_exit), false)
    } else {
        ((guest_shutdown, false), true)
    }
}

/// A stop retry reuses the cached graceful observation only while the Job
/// stays empty. A survivor demotes it to a dirty exit, and the demotion is
/// cached before termination is attempted, so a failed terminate cannot
/// restore the clean result on a later retry. `None` keeps the charge.
fn retry_shutdown_observation(
    cache: &mut Option<(bool, bool)>,
    job_empty: bool,
    terminate: impl FnOnce() -> io::Result<()>,
) -> Option<(bool, bool)> {
    let (observed, survivor) = demote_on_live_job((*cache)?, job_empty);
    *cache = Some(observed);
    if survivor && terminate().is_err() {
        return None;
    }
    Some(observed)
}

/// The worker owns custody and can only report evidence. The async caller
/// alone accepts it and decides release. A detached worker may finish I/O,
/// but a closed receiver suppresses any new callback or accepted proof.
async fn finish_release<T: Send + 'static>(
    observed: StopEvidence,
    deadline: tokio::time::Instant,
    reopen: impl FnOnce() -> io::Result<T> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> StopDisposition {
    finish_release_held(observed, deadline, reopen, verify_release)
        .await
        .0
}

async fn finish_release_held<T: Send + 'static>(
    observed: StopEvidence,
    deadline: tokio::time::Instant,
    reopen: impl FnOnce() -> io::Result<T> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> (StopDisposition, Option<T>) {
    finish_release_held_checked(observed, deadline, None, reopen, verify_release).await
}

async fn finish_release_held_checked<T: Send + 'static>(
    mut observed: StopEvidence,
    deadline: tokio::time::Instant,
    guarded_poisoned: Option<&std::sync::atomic::AtomicBool>,
    reopen: impl FnOnce() -> io::Result<T> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> (StopDisposition, Option<T>) {
    use tokio::time::{Instant, sleep_until};
    if !observed.ready_to_verify_release() || Instant::now() >= deadline {
        return (StopDisposition::ChargedQuarantine, None);
    }
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let Ok(worker) = Worker::start("arx-vm-release", move || {
        if tx.is_closed() {
            return Ok(());
        }
        let guard = reopen()?;
        let verified = !tx.is_closed() && verify_release();
        let _ = tx.send(verified.then_some(guard));
        Ok(())
    }) else {
        return (StopDisposition::ChargedQuarantine, None);
    };
    let verified = tokio::select! {
        biased;
        _ = sleep_until(deadline) => {
            rx.close();
            worker.cancel_io();
            None
        }
        evidence = &mut rx => evidence.ok().flatten().filter(|_| Instant::now() < deadline),
    };
    observed.verify_release(|| verified.is_some());
    // Final synchronous poison check immediately before constructing any
    // `StopDisposition`: poison latched during async writer verification never
    // constructs `CleanRelease`.
    if guarded_poisoned.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
        observed.guest_shutdown = false;
        observed.clean_process_exit = false;
    }
    (observed.disposition(), verified)
}

impl Child {
    fn exit_code(&self) -> Result<u32, NativeRefusal> {
        let mut code = 0;
        // The caller has already observed a signaled held process.
        succeeded(unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) })
            .map_err(|_| NativeRefusal::JobUnverified)?;
        Ok(code)
    }
}

impl Child {
    /// Checks cancellation, the live held child and a fresh resource sample,
    /// then releases the suspended thread. Nothing runs between the resource
    /// check and `ResumeThread` except the held-child liveness recheck.
    #[cfg(test)]
    fn resume_checked(
        &mut self,
        cancel: &Shutdown,
        revalidate: &mut dyn FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        self.resume_checked_with_handoff(cancel, None, revalidate, || {})
    }

    /// Resume only while the exclusive effect cutoff is still ahead. The
    /// cutoff and cancellation are checked after revalidation, immediately
    /// before the thread is released, so a slow sample cannot let the child
    /// start late.
    fn resume_checked_by(
        &mut self,
        cancel: &Shutdown,
        cutoff: tokio::time::Instant,
        revalidate: &mut dyn FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        self.resume_checked_with_handoff(cancel, Some(cutoff), revalidate, || {})
    }

    fn resume_checked_with_handoff(
        &mut self,
        cancel: &Shutdown,
        cutoff: Option<tokio::time::Instant>,
        revalidate: &mut dyn FnMut() -> Result<std::time::Instant, NativeRefusal>,
        handoff: impl FnOnce(),
    ) -> Result<(), NativeRefusal> {
        if cancel.is_cancelled() {
            return Err(NativeRefusal::JobUnverified);
        }
        self.verify_live()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        let captured = revalidate()?;
        fresh_observation(
            captured,
            std::time::Instant::now(),
            NativeRefusal::ReservesUnverified,
        )?;
        let fenced = || {
            cutoff.is_some_and(|cutoff| {
                cancel.is_cancelled() || tokio::time::Instant::now() >= cutoff
            })
        };
        if fenced() {
            return Err(NativeRefusal::JobUnverified);
        }
        handoff();
        // Release edge: the handoff may block, so cancellation and the cutoff
        // are checked again after the final Job verification. Nothing that can
        // wait sits between this check and ResumeThread.
        self.verify_live()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        if fenced() {
            return Err(NativeRefusal::JobUnverified);
        }
        self.release_suspended()
            .map_err(|_| NativeRefusal::JobUnverified)
    }
}

fn launch_environment(loader: &LocalPath, scratch: &LocalPath) -> io::Result<Vec<u16>> {
    let mut root = [0u16; 260];
    // Use the system directory API instead of an inherited environment value.
    let size = unsafe { GetSystemWindowsDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
    if size == 0 || size >= root.len() {
        return Err(io::Error::other("unavailable system root"));
    }
    let root = String::from_utf16(&root[..size]).map_err(io::Error::other)?;
    let mut environment = Vec::new();
    for (key, value) in [
        ("PATH", format!("{};{root}\\System32", loader.as_str())),
        ("SystemRoot", root.clone()),
        ("TEMP", scratch.as_str().to_owned()),
        ("TMP", scratch.as_str().to_owned()),
        ("WINDIR", root),
    ] {
        environment.extend(format!("{key}={value}").encode_utf16());
        environment.push(0);
    }
    environment.push(0);
    Ok(environment)
}

fn allocated_under(root: &LocalPath, expected: u64, limit: usize) -> Result<u64, NativeRefusal> {
    let reason = NativeRefusal::DiskCeilingUnverified;
    let mut todo = vec![root.clone()];
    let mut count = 0;
    let mut total = 0u64;
    while let Some(directory) = todo.pop() {
        let dir = PathPin::open(&directory, true, false).map_err(|_| reason)?;
        if dir.identity.volume != expected {
            return Err(reason);
        }
        total = total.checked_add(dir.allocated).ok_or(reason)?;
        for entry in std::fs::read_dir(directory.as_str()).map_err(|_| reason)? {
            count += 1;
            if count > limit.min(16_384) {
                return Err(reason);
            }
            let entry = entry.map_err(|_| reason)?;
            let name = entry.file_name();
            let path = directory
                .join(name.to_str().ok_or(reason)?)
                .map_err(|_| reason)?;
            if entry.file_type().map_err(|_| reason)?.is_dir() {
                todo.push(path);
            } else {
                let leaf = PathPin::open(&path, false, true).map_err(|_| reason)?;
                if leaf.identity.volume != expected {
                    return Err(reason);
                }
                total = total.checked_add(leaf.allocated).ok_or(reason)?;
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod monitor_tests;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::fixture_junction;
#[cfg(test)]
use tests::{assert_admission_closed, open_test_epoch, unused_drive_root};
