//! Callable ADR0012 adapter. No CLI, SCM, installation or dispatch wiring.
pub(super) use super::owner_transactions::Failure;
pub(super) mod dashboard;
use super::{
    config::{MAX_CONFIG_BYTES, ServiceConfig},
    layout::{self, Error, Layout, Platform, Policy},
    native,
    owner_scm::Deregistered,
    owner_transactions::{
        self, BatchObservation, BatchRight, Configure, OwnerRecord, OwnerStore, RightReport,
    },
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE,
        STATUS_OBJECT_NAME_NOT_FOUND, SetLastError,
    },
    Security::{
        AdjustTokenPrivileges,
        Authentication::Identity::{
            LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights, LsaClose,
            LsaEnumerateAccountRights, LsaFreeMemory, LsaOpenPolicy, LsaRemoveAccountRights,
            POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
        },
        CheckTokenMembership, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
    },
    Storage::FileSystem::{
        CREATE_NEW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileRenameInfoEx, OPEN_EXISTING, READ_CONTROL, SetFileInformationByHandle,
    },
};

// FILE_RENAME_INFO_EX flags (not exported by windows-sys 0.61).
const RENAME_REPLACE_IF_EXISTS: u32 = 0x1;
const RENAME_POSIX_SEMANTICS: u32 = 0x2;
const PRIVATE_DESCRIPTOR: &str = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
pub(super) use crate::win32::LocalSecurity as Local;
use crate::win32::{
    SidRef, current_process_token, drive_type, file_information, last_error, sid_bytes, sid_wide,
    token_data,
};

pub(super) fn descriptor(text: &str) -> Result<Local, Failure> {
    Local::parse(text).map_err(|_| Failure::Io)
}
/// Fixed tokens only, including native session preconditions.
#[derive(Debug)]
pub enum OpenError {
    Layout(Error),
    Store(Failure),
}
impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Layout(e) => e.fmt(f),
            Self::Store(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for OpenError {}
impl From<Error> for OpenError {
    fn from(e: Error) -> Self {
        Self::Layout(e)
    }
}
impl From<Failure> for OpenError {
    fn from(e: Failure) -> Self {
        Self::Store(e)
    }
}

// No runtime identity or layout selector. Fixture policy exists only in test builds.
pub(super) enum ProtectionPolicy {
    Production,
    #[cfg(test)]
    FixtureOwner(String),
}

impl ProtectionPolicy {
    pub(super) fn production() -> Self {
        Self::Production
    }

    pub(super) fn check(&self, f: &File, directory: bool) -> Result<(), Failure> {
        structural(f, directory)?;
        let p = native::windows_protection(f).map_err(|_| Failure::RecoveryRequired)?;
        match self {
            Self::Production => layout::check_protection(
                Platform::Windows,
                if directory {
                    Policy::PrivateDirectory
                } else {
                    Policy::PrivateFile
                },
                true,
                &p,
            )
            .map_err(|_| Failure::RecoveryRequired),
            #[cfg(test)]
            Self::FixtureOwner(who) => {
                use layout::{Ace, Protection};
                match p {
                    Protection::Windows {
                        owner,
                        protected: true,
                        dacl_present: true,
                        aces,
                    } if owner == *who
                        && !aces.is_empty()
                        && aces
                            .iter()
                            .all(|a| matches!(a, Ace::Allow { sid, .. } if sid == who)) =>
                    {
                        Ok(())
                    }
                    _ => Err(Failure::RecoveryRequired),
                }
            }
        }
    }

    pub(super) fn creation_descriptor(&self) -> String {
        match self {
            Self::Production => PRIVATE_DESCRIPTOR.into(),
            #[cfg(test)]
            Self::FixtureOwner(who) => format!("O:{who}D:P(A;;FA;;;{who})"),
        }
    }
}
fn raw_open(
    path: &Path,
    access: u32,
    share: u32,
    create: u32,
    sd: Option<&Local>,
) -> Result<File, Failure> {
    crate::win32::open_file(path, access, share, create, sd).map_err(|e| open_failure(&e))
}
fn open_failure(error: &std::io::Error) -> Failure {
    match error.raw_os_error().and_then(|n| u32::try_from(n).ok()) {
        Some(ERROR_SHARING_VIOLATION) => Failure::Busy,
        _ => Failure::Io,
    }
}

pub(super) fn structural(f: &File, directory: bool) -> Result<(), Failure> {
    let Some(info) = file_information(f.as_handle()) else {
        return Err(Failure::RecoveryRequired);
    };
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(Failure::RecoveryRequired);
    }
    Ok(())
}
pub(super) fn identity(f: &File) -> Result<(u64, [u8; 16]), Failure> {
    let id = crate::win32::file_id(f.as_handle()).map_err(|_| Failure::Io)?;
    Ok((id.VolumeSerialNumber, id.FileId.Identifier))
}
fn read(f: &mut File, cap: usize, policy: &ProtectionPolicy) -> Result<Vec<u8>, Failure> {
    policy.check(f, false)?;
    f.seek(SeekFrom::Start(0)).map_err(|_| Failure::Io)?;
    let mut b = Vec::new();
    Read::by_ref(f)
        .take((cap + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|_| Failure::Io)?;
    policy.check(f, false)?;
    if b.len() > cap {
        return Err(Failure::RecoveryRequired);
    }
    Ok(b)
}
fn optional(path: &Path, access: u32, share: u32) -> Result<Option<File>, Failure> {
    // Capture absence from the same CreateFile call; never use exists()/metadata.
    match crate::win32::open_file(path, access, share, OPEN_EXISTING, None) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.raw_os_error() == i32::try_from(ERROR_FILE_NOT_FOUND).ok() => Ok(None),
        Err(e) => Err(open_failure(&e)),
    }
}
fn discard(f: &File) -> Result<(), Failure> {
    let flags: u32 = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
    crate::win32::mark_delete_ex(f.as_handle(), flags).map_err(|_| Failure::Io)
}
pub(super) fn pin_chain(path: &Path, final_policy: Option<Policy>) -> Result<Vec<File>, OpenError> {
    walk_chain(
        path,
        final_policy,
        &|f| {
            layout::check_protection(
                Platform::Windows,
                final_policy.ok_or(Error::Layout)?,
                true,
                &native::windows_protection(f)?,
            )
        },
        &layout::check_windows_ancestor,
    )
}

fn pin_private_dirs<P: AsRef<Path>>(
    paths: impl IntoIterator<Item = P>,
    policy: &ProtectionPolicy,
    check_ancestor: impl Fn(&layout::Protection) -> Result<(), Error>,
) -> Result<Vec<File>, OpenError> {
    let mut pins = Vec::new();
    for path in paths {
        pins.extend(
            walk_chain(
                path.as_ref(),
                Some(Policy::PrivateDirectory),
                &|f| policy.check(f, true).map_err(|_| Error::Permissions),
                &check_ancestor,
            )
            .map_err(|error| match error {
                // The private-directory admission contract uses Permissions; the
                // binary pin walk retains its original structural store error.
                OpenError::Store(Failure::RecoveryRequired) => Error::Permissions.into(),
                other => other,
            })?,
        );
    }
    Ok(pins)
}

pub(super) fn walk_chain(
    path: &Path,
    final_policy: Option<Policy>,
    check_leaf: &impl Fn(&File) -> Result<(), Error>,
    check_ancestor: &impl Fn(&layout::Protection) -> Result<(), Error>,
) -> Result<Vec<File>, OpenError> {
    native::components(path, true)?;
    let mut paths = path.ancestors().collect::<Vec<_>>();
    paths.reverse();
    let mut pins = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        if p.as_os_str().is_empty() {
            continue;
        }
        let leaf = i == paths.len() - 1;
        if i == 0
            && drive_type(
                &p.as_os_str()
                    .encode_wide()
                    .chain(Some(0))
                    .collect::<Vec<_>>(),
            ) != 3
        {
            return Err(Error::Layout.into());
        }
        let directory = !leaf || final_policy != Some(Policy::BinaryIntegrity);
        let f = raw_open(
            p,
            READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ
                | if leaf && directory && final_policy.is_some() {
                    FILE_SHARE_WRITE
                } else {
                    0
                },
            OPEN_EXISTING,
            None,
        )?;
        structural(&f, directory)?;
        if leaf && final_policy.is_some() {
            check_leaf(&f)?;
        } else {
            check_ancestor(&native::windows_protection(&f)?)?;
        }
        pins.push(f);
    }
    Ok(pins)
}

/// Holds authority for the entire transaction; lock closes after staging/pins.
pub struct WindowsOwnerSession {
    store: WindowsOwnerStore,
    right: WindowsBatchRight,
}
/// Constructible only as part of a validated owner session.
struct WindowsOwnerStore {
    staged: Option<Staged>,
    files: ProtectedFiles,
    layout: Layout,
    _pins: Vec<File>,
    _lock: File,
}
struct ProtectedFiles {
    root: PathBuf,
    policy: ProtectionPolicy,
}
struct Staged {
    file: File,
    target: PathBuf,
    expected: Option<[u8; 32]>,
    bytes: Vec<u8>,
    old: Option<File>,
    cap: usize,
}
/// Binary-only authority; construction never enables privilege or opens a store.
pub struct OwnerGuard {
    layout: Layout,
    pins: Vec<File>,
}
impl OwnerGuard {
    pub(super) fn layout(&self) -> &Layout {
        &self.layout
    }
    pub(super) fn binary_directory(&self) -> Result<&File, OpenError> {
        // acquire pins the whole image chain, followed by the running image.
        self.pins
            .get(self.pins.len().checked_sub(3).ok_or(Error::Layout)?)
            .ok_or_else(|| Error::Layout.into())
    }
    pub(super) fn into_install_pins(self) -> Vec<File> {
        self.pins
    }
    /// # Errors
    ///
    /// Returns [`OpenError`] when the caller is not the owner or the binary pin fails.
    pub fn acquire() -> Result<Self, OpenError> {
        owner_required()?;
        let layout = Layout::system()?;
        let mut pins = pin_chain(layout.binary(), Some(Policy::BinaryIntegrity))?;
        let image = raw_open(
            &std::env::current_exe().map_err(|_| Error::Layout)?,
            READ_CONTROL | FILE_READ_DATA,
            FILE_SHARE_READ,
            OPEN_EXISTING,
            None,
        )?;
        if identity(&image)? != identity(pins.last().ok_or(Error::Layout)?)? {
            return Err(Error::Layout.into());
        }
        pins.push(image);
        Ok(Self { layout, pins })
    }
}
impl WindowsOwnerSession {
    /// # Errors
    ///
    /// Returns [`OpenError`] when private directories cannot be pinned or recovery fails.
    pub fn open(guard: OwnerGuard) -> Result<Self, OpenError> {
        let OwnerGuard { layout, mut pins } = guard;
        let policy = ProtectionPolicy::production();
        pins.extend(pin_private_dirs(
            layout.private_dirs(),
            &policy,
            layout::check_windows_ancestor,
        )?);
        enable_restore()?;
        let root = layout.config().parent().ok_or(Error::Layout)?.to_owned();
        let lock = optional(&root.join("owner.lock"), READ_CONTROL | FILE_READ_DATA, 0)?
            .ok_or(Error::Layout)?;
        let store = WindowsOwnerStore::with_lock(root, layout, policy, pins, lock)?;
        let mut session = Self {
            store,
            right: WindowsBatchRight { _private: () },
        };
        owner_transactions::recover(&mut session.store, &mut session.right)?;
        Ok(session)
    }
    /// # Errors
    ///
    /// Returns [`Failure`] when the pinned owner config cannot be read.
    pub fn read_config(&mut self) -> Result<Option<Vec<u8>>, Failure> {
        self.store.read_config()
    }
    /// # Errors
    ///
    /// Returns [`Failure`] when the SID's batch right cannot be observed.
    pub fn observe_batch(&mut self, sid: &str) -> Result<BatchObservation, Failure> {
        owner_transactions::observe_batch(sid, &mut self.store, &mut self.right)
    }
    /// # Errors
    ///
    /// Returns [`Failure`] when the configure transaction cannot commit.
    pub fn configure(&mut self, req: &Configure) -> Result<(), Failure> {
        owner_transactions::configure(req, &mut self.store, &mut self.right)
    }
    #[cfg(not(test))]
    pub(super) fn configure_owner(
        &mut self,
        request: &super::config::OwnerConfigureRequest<'_>,
        resolver: &impl super::config::Resolver,
        tokens: &impl super::config::OwnerTokens,
    ) -> Result<(), OpenError> {
        self.store.write_owner_config(request, resolver, tokens)
    }
    /// # Errors
    ///
    /// Returns [`OpenError`] when private directories cannot be pinned or the right cannot be cleared.
    pub fn uninstall(guard: OwnerGuard, proof: Deregistered) -> Result<RightReport, OpenError> {
        let OwnerGuard { layout, mut pins } = guard;
        let policy = ProtectionPolicy::production();
        pins.extend(pin_private_dirs(
            layout.private_dirs(),
            &policy,
            layout::check_windows_ancestor,
        )?);
        enable_restore()?;
        let root = layout.config().parent().ok_or(Error::Layout)?.to_owned();
        let lock = optional(&root.join("owner.lock"), READ_CONTROL | FILE_READ_DATA, 0)?
            .ok_or(Error::Layout)?;
        let mut store = WindowsOwnerStore::with_lock(root, layout, policy, pins, lock)?;
        Ok(uninstall_locked(
            proof,
            &mut store,
            &mut WindowsBatchRight { _private: () },
        )?)
    }
}
fn uninstall_locked(
    _proof: Deregistered,
    store: &mut impl OwnerStore,
    right: &mut impl BatchRight,
) -> Result<RightReport, Failure> {
    owner_transactions::recover(store, right)?;
    owner_transactions::uninstall_right(store, right)
}
impl WindowsOwnerStore {
    #[cfg(test)]
    fn locked(
        root: PathBuf,
        layout: Layout,
        policy: ProtectionPolicy,
        pins: Vec<File>,
    ) -> Result<Self, Failure> {
        let lock = raw_open(
            &root.join("owner.lock"),
            READ_CONTROL | FILE_READ_DATA,
            0,
            OPEN_EXISTING,
            None,
        )?;
        Self::with_lock(root, layout, policy, pins, lock)
    }
    fn with_lock(
        root: PathBuf,
        layout: Layout,
        policy: ProtectionPolicy,
        pins: Vec<File>,
        lock: File,
    ) -> Result<Self, Failure> {
        policy.check(&lock, false)?;
        if lock.metadata().map_err(|_| Failure::Io)?.len() != 0 {
            return Err(Failure::RecoveryRequired);
        }
        let s = Self {
            staged: None,
            files: ProtectedFiles { root, policy },
            layout,
            _pins: pins,
            _lock: lock,
        };
        s.files.cleanup("owner-record.json.staging")?;
        s.files.cleanup("arxd.json.staging")?;
        Ok(s)
    }
    /// Exact protected bytes only; parsing the config mirror grants no authority.
    pub fn read_config(&mut self) -> Result<Option<Vec<u8>>, Failure> {
        let Some(mut file) = optional(
            &self.files.root.join("arxd.json"),
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
        )?
        else {
            return Ok(None);
        };
        read(&mut file, MAX_CONFIG_BYTES, &self.files.policy).map(Some)
    }
    fn write_owner_config(
        &mut self,
        request: &super::config::OwnerConfigureRequest<'_>,
        resolver: &impl super::config::Resolver,
        tokens: &impl super::config::OwnerTokens,
    ) -> Result<(), OpenError> {
        let config = ServiceConfig::from_owner_request(request, &self.layout, resolver, tokens)?;
        let previous = self.read_config()?;
        if let Some(bytes) = &previous {
            let old = ServiceConfig::parse(bytes, &self.layout, resolver)?;
            if old.owner_identity() != config.owner_identity() {
                return Err(Error::Identity.into());
            }
        }
        let bytes = config.serialized(false)?;
        let staged = self.files.stage(
            "arxd.json",
            &bytes,
            previous.as_deref().map(digest),
            MAX_CONFIG_BYTES,
        )?;
        Ok(self.files.publish(staged)?)
    }
}
impl ProtectedFiles {
    fn cleanup(&self, name: &str) -> Result<(), Failure> {
        if let Some(f) = optional(
            &self.root.join(name),
            READ_CONTROL | FILE_READ_DATA | DELETE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
        )? {
            self.policy.check(&f, false)?;
            discard(&f)?;
        }
        Ok(())
    }
    fn target(
        &self,
        path: &Path,
        expected: Option<[u8; 32]>,
        cap: usize,
    ) -> Result<Option<File>, Failure> {
        let mut f = optional(
            path,
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
        )?;
        match (expected, f.as_mut()) {
            (None, None) => {}
            (Some(h), Some(f)) => {
                if digest(&read(f, cap, &self.policy)?) != h {
                    return Err(Failure::Conflict);
                }
            }
            _ => return Err(Failure::Conflict),
        }
        Ok(f)
    }
    fn stage(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<[u8; 32]>,
        cap: usize,
    ) -> Result<Staged, Failure> {
        if bytes.len() > cap {
            return Err(Failure::RecoveryRequired);
        }
        let target = self.root.join(name);
        let sd = descriptor(&self.policy.creation_descriptor())?;
        let mut file = raw_open(
            &self.root.join(format!("{name}.staging")),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            CREATE_NEW,
            Some(&sd),
        )?;
        let prepared = (|| {
            self.policy.check(&file, false)?;
            file.write_all(bytes).map_err(|_| Failure::Io)?;
            file.sync_all().map_err(|_| Failure::Io)?;
            self.policy.check(&file, false)?;
            self.target(&target, expected, cap)
        })();
        match prepared {
            Ok(old) => Ok(Staged {
                file,
                target,
                expected,
                bytes: bytes.into(),
                old,
                cap,
            }),
            Err(e) => {
                self.policy.check(&file, false)?;
                discard(&file)?;
                Err(e)
            }
        }
    }
    fn publish(&self, mut s: Staged) -> Result<(), Failure> {
        let mut rename_attempted = false;
        let result = (|| {
            self.policy.check(&s.file, false)?;
            if read(&mut s.file, s.cap, &self.policy)? != s.bytes {
                return Err(Failure::Conflict);
            }
            let staging_path = self.root.join(format!(
                "{}.staging",
                s.target
                    .file_name()
                    .and_then(|v| v.to_str())
                    .ok_or(Failure::Io)?
            ));
            let source = raw_open(
                &staging_path,
                READ_CONTROL | FILE_READ_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                OPEN_EXISTING,
                None,
            )?;
            self.policy.check(&source, false)?;
            if identity(&source)? != identity(&s.file)? {
                return Err(Failure::Conflict);
            }
            let fresh = self.target(&s.target, s.expected, s.cap)?;
            if fresh.as_ref().map(identity).transpose()?
                != s.old.as_ref().map(identity).transpose()?
            {
                return Err(Failure::Conflict);
            }
            let id = identity(&s.file)?;
            let flags = if s.expected.is_some() {
                RENAME_REPLACE_IF_EXISTS | RENAME_POSIX_SEMANTICS
            } else {
                0
            };
            let (mut buf, size) = rename_info(&s.target, flags);
            let size_u32 = u32::try_from(size).map_err(|_| Failure::Io)?;
            rename_attempted = true;
            // SAFETY: the open file and the aligned rename buffer remain live,
            // and the declared size includes the terminated name.
            if unsafe {
                SetFileInformationByHandle(
                    s.file.as_raw_handle(),
                    FileRenameInfoEx,
                    buf.as_mut_ptr().cast(),
                    size_u32,
                )
            } == 0
            {
                return Err(Failure::Io);
            }
            // Once rename starts every error has unknown publication outcome.
            (|| {
                let mut published = raw_open(
                    &s.target,
                    GENERIC_READ | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    OPEN_EXISTING,
                    None,
                )?;
                if identity(&published)? != id
                    || read(&mut published, s.cap, &self.policy)? != s.bytes
                {
                    return Err(Failure::Io);
                }
                Ok(())
            })()
            .map_err(|_| Failure::Io)
        })();
        if result.is_err() && !rename_attempted {
            self.policy.check(&s.file, false)?;
            discard(&s.file)?;
        }
        result
    }
}
/// `FILE_RENAME_INFO` for a full target path with a null root: a zeroed, fully
/// initialised buffer and the byte size declared to `SetFileInformationByHandle`.
/// `FileNameLength` excludes the terminator, but the Win32 wrapper reads
/// `FileName` up to a NUL, so the zeroed terminator lies inside the declared
/// size and allocation.
///
/// The header and name are written as native-endian bytes at their field
/// offsets and then packed into `usize` words, so the buffer is aligned for
/// the header without any typed write. A null `RootDirectory` is the zeroed
/// pointer field.
fn rename_info(target: &Path, flags: u32) -> (Vec<usize>, usize) {
    const WORD: usize = std::mem::size_of::<usize>();
    let name: Vec<u16> = target.as_os_str().encode_wide().collect();
    let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = offset + (name.len() + 1) * 2;
    let file_name_len = u32::try_from(name.len() * 2).expect("rename target fits in u32");
    let mut bytes = vec![0u8; size.next_multiple_of(WORD)];
    // `Flags` shares the union at the start of the header.
    bytes[std::mem::offset_of!(FILE_RENAME_INFO, Anonymous)..][..4]
        .copy_from_slice(&flags.to_ne_bytes());
    bytes[std::mem::offset_of!(FILE_RENAME_INFO, FileNameLength)..][..4]
        .copy_from_slice(&file_name_len.to_ne_bytes());
    for (pair, unit) in bytes[offset..].as_chunks_mut::<2>().0.iter_mut().zip(&name) {
        *pair = unit.to_ne_bytes();
    }
    let buf = bytes
        .as_chunks::<WORD>()
        .0
        .iter()
        .copied()
        .map(usize::from_ne_bytes)
        .collect();
    (buf, size)
}
impl OwnerStore for WindowsOwnerStore {
    fn record(&mut self) -> Result<Option<(OwnerRecord, [u8; 32])>, Failure> {
        let Some(mut f) = optional(
            &self.files.root.join("owner-record.json"),
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
        )?
        else {
            return Ok(None);
        };
        let b = read(&mut f, 512, &self.files.policy)?;
        Ok(Some((OwnerRecord::decode(&b)?, digest(&b))))
    }
    fn replace_record(
        &mut self,
        expected: Option<[u8; 32]>,
        next: &OwnerRecord,
    ) -> Result<[u8; 32], Failure> {
        let b = next.encode()?;
        OwnerRecord::decode(&b)?;
        let staged = self.files.stage("owner-record.json", &b, expected, 512)?;
        self.files.publish(staged)?;
        Ok(digest(&b))
    }
    fn stage_config(&mut self, bytes: &[u8], expected: Option<[u8; 32]>) -> Result<(), Failure> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(Failure::RecoveryRequired);
        }
        if self.staged.is_some() {
            return Err(Failure::Conflict);
        }
        // NativeResolver is fixed; owner-only parse rechecks account pins and
        // metadata. Service startup does not call this path.
        ServiceConfig::parse(bytes, &self.layout, &native::NativeResolver)
            .map_err(|_| Failure::InvalidPlan)?;
        self.staged = Some(
            self.files
                .stage("arxd.json", bytes, expected, MAX_CONFIG_BYTES)?,
        );
        Ok(())
    }
    fn publish_config(&mut self) -> Result<(), Failure> {
        let s = self.staged.take().ok_or(Failure::InvalidPlan)?;
        self.files.publish(s)
    }
}

/// `BUILTIN\Administrators` (`S-1-5-32-544`): revision 1, two sub-authorities,
/// NT authority 5, then `SECURITY_BUILTIN_DOMAIN_RID` (32) and
/// `DOMAIN_ALIAS_RID_ADMINS` (544).
const ADMINISTRATORS: [u32; 4] = [
    u32::from_ne_bytes([1, 2, 0, 0]),
    u32::from_ne_bytes([0, 0, 0, 5]),
    32,
    544,
];

/// `TOKEN_ELEVATION.TokenIsElevated`, the native-endian `DWORD` at the start
/// of a `TokenElevation` buffer. A buffer too short to hold it is not elevated.
fn token_is_elevated(data: &[usize]) -> bool {
    data.first()
        .and_then(|word| word.to_ne_bytes().first_chunk::<4>().copied())
        .is_some_and(|flag| u32::from_ne_bytes(flag) != 0)
}

fn owner_required() -> Result<(), Error> {
    let token = current_process_token(TOKEN_QUERY).map_err(|_| Error::OwnerRequired)?;
    let elevated = token_data(&token, TokenElevation).is_ok_and(|data| token_is_elevated(&data));
    drop(token);
    let admins = SidRef::from_words(&ADMINISTRATORS).ok_or(Error::OwnerRequired)?;
    let mut enabled = 0;
    // SAFETY: the SID view borrows the constant and `enabled` is a live out
    // `BOOL`. A null token preserves the effective-token membership check.
    if !elevated
        || unsafe { CheckTokenMembership(null_mut(), admins.as_ptr(), &raw mut enabled) } == 0
        || enabled == 0
    {
        return Err(Error::OwnerRequired);
    }
    Ok(())
}
pub(super) fn enable_restore() -> Result<(), Error> {
    let token = current_process_token(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)
        .map_err(|_| Error::OwnerRequired)?;
    let name = wide("SeRestorePrivilege");
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    // SAFETY: the terminated name, writable LUID, and one-entry privileges
    // buffer live through their calls. Win32 updates the live token in place.
    let adjusted = unsafe {
        let found = LookupPrivilegeValueW(
            null(),
            name.as_ptr(),
            &raw mut privileges.Privileges[0].Luid,
        );
        SetLastError(0);
        found != 0
            && AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &raw const privileges,
                0,
                null_mut(),
                null_mut(),
            ) != 0
    };
    // AdjustTokenPrivileges can succeed with ERROR_NOT_ALL_ASSIGNED.
    let error = last_error();
    if adjusted && error == 0 {
        Ok(())
    } else {
        Err(Error::OwnerRequired)
    }
}

/// Narrow direct-right adapter; obtainable only through the locked session.
struct WindowsBatchRight {
    _private: (),
}
struct Lsa(LSA_HANDLE);
impl Drop for Lsa {
    fn drop(&mut self) {
        unsafe {
            LsaClose(self.0);
        }
    }
}
struct LsaMemory(*mut core::ffi::c_void);
impl Drop for LsaMemory {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                LsaFreeMemory(self.0);
            }
        }
    }
}
/// An ordinary account SID, `S-1-5-21-a-b-c-d`, in its binary layout:
/// revision 1, five sub-authorities, NT authority 5, then 21 and the four
/// validated parts. Constructed only by [`sid`].
struct AccountSid([u32; 7]);

impl AccountSid {
    /// The bounded view of the owned words. [`sid`] admitted these exact words
    /// through `SidRef::from_words` and `IsValidSid`, so this is never null.
    fn view(&self) -> SidRef<'_> {
        SidRef::from_words(&self.0).unwrap_or_else(SidRef::null)
    }
}

/// The binary words of a canonical `S-1-5-21-a-b-c-d` string; `None` for
/// any other shape or a part beyond `u32`.
fn account_words(value: &str) -> Option<[u32; 7]> {
    let mut words = [
        u32::from_ne_bytes([1, 5, 0, 0]),
        u32::from_ne_bytes([0, 0, 0, 5]),
        21,
        0,
        0,
        0,
        0,
    ];
    let mut parts = value.strip_prefix("S-1-5-21-")?.split('-');
    for word in &mut words[3..] {
        *word = parts.next()?.parse().ok()?;
    }
    parts.next().is_none().then_some(words)
}

fn sid(value: &str) -> Result<AccountSid, Failure> {
    // Reuse the engine's canonical ordinary-SID validation without exposing data.
    if value.len() > 52 {
        return Err(Failure::InvalidPlan);
    }
    let record = serde_json::json!({"version":1,"sid":value,"state":"none"});
    OwnerRecord::decode(&serde_json::to_vec(&record).map_err(|_| Failure::InvalidPlan)?)
        .map_err(|_| Failure::InvalidPlan)?;
    let s = AccountSid(account_words(value).ok_or(Failure::InvalidPlan)?);
    // Windows must accept the SID and render it back to exactly the validated
    // text, so the LSA sees the account the record names.
    let view = SidRef::from_words(&s.0).ok_or(Failure::InvalidPlan)?;
    if sid_bytes(view).is_none()
        || sid_wide(view, 64).map_err(|_| Failure::InvalidPlan)?
            != value.encode_utf16().collect::<Vec<_>>()
    {
        return Err(Failure::InvalidPlan);
    }
    Ok(s)
}
fn policy(mutate: bool) -> Result<Lsa, Failure> {
    let attrs = LSA_OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>())
            .expect("size fits in u32"),
        ..Default::default()
    };
    let mut h = 0;
    if unsafe {
        LsaOpenPolicy(
            null(),
            &raw const attrs,
            (POLICY_LOOKUP_NAMES | if mutate { POLICY_CREATE_ACCOUNT } else { 0 }).cast_unsigned(),
            &raw mut h,
        )
    } != 0
    {
        return Err(Failure::Io);
    }
    Ok(Lsa(h))
}
/// # Safety
/// On success with a count between 1 and 64 and a non-null pointer, it must
/// describe an aligned array of that many initialized entries. Each nonempty
/// buffer whose lengths pass validation must be aligned and readable for
/// `Length` bytes as UTF-16 code units.
unsafe fn observed(status: i32, p: *const LSA_UNICODE_STRING, count: u32) -> Result<bool, Failure> {
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(false);
    }
    if status != 0 || count > 64 {
        return Err(Failure::Io);
    }
    if count == 0 {
        return Ok(false);
    }
    if p.is_null() {
        return Err(Failure::Io);
    }

    // SAFETY: the caller keeps the array and its name buffers alive. Validate
    // each counted name before reading it, including entries after a match.
    unsafe {
        std::slice::from_raw_parts(p, count as usize)
            .iter()
            .try_fold(false, |present, entry| {
                let units = right_units(entry)?;
                let name = if units == 0 {
                    &[]
                } else {
                    std::slice::from_raw_parts(entry.Buffer, units)
                };
                Ok(present || name.iter().copied().eq("SeBatchLogonRight".encode_utf16()))
            })
    }
}

/// The UTF-16 unit count of one enumerated right, checked before its buffer
/// is read: at most 64 units, even byte lengths within an even capacity, and
/// a non-null buffer whenever the name is nonempty.
fn right_units(entry: &LSA_UNICODE_STRING) -> Result<usize, Failure> {
    if entry.Length > 128
        || !entry.Length.is_multiple_of(2)
        || entry.MaximumLength < entry.Length
        || !entry.MaximumLength.is_multiple_of(2)
        || (entry.Length > 0 && entry.Buffer.is_null())
    {
        return Err(Failure::Io);
    }
    Ok(usize::from(entry.Length / 2))
}

impl BatchRight for WindowsBatchRight {
    fn observe(&mut self, value: &str) -> Result<bool, Failure> {
        let s = sid(value)?;
        let p = policy(false)?;
        let mut names = null_mut();
        let mut count = 0;
        // SAFETY: the policy, SID and output storage are live for the call.
        // A successful call supplies the array and count, and the guard keeps
        // the array allocated through the read.
        unsafe {
            let status =
                LsaEnumerateAccountRights(p.0, s.view().as_ptr(), &raw mut names, &raw mut count);
            let _memory = LsaMemory(names.cast());
            observed(status, names, count)
        }
    }
    fn grant(&mut self, value: &str) -> Result<(), Failure> {
        mutate(value, true)
    }
    fn revoke(&mut self, value: &str) -> Result<(), Failure> {
        mutate(value, false)
    }
}
fn mutate(value: &str, add: bool) -> Result<(), Failure> {
    let s = sid(value)?;
    let p = policy(true)?;
    let mut name = wide("SeBatchLogonRight");
    let right = LSA_UNICODE_STRING {
        Length: u16::try_from((name.len() - 1) * 2).map_err(|_| Failure::Io)?,
        MaximumLength: u16::try_from(name.len() * 2).map_err(|_| Failure::Io)?,
        Buffer: name.as_mut_ptr(),
    };
    let account = s.view().as_ptr();
    let status = unsafe {
        if add {
            LsaAddAccountRights(p.0, account, &raw const right, 1)
        } else {
            LsaRemoveAccountRights(p.0, account, false, &raw const right, 1)
        }
    };
    mutation_status(status)
}
fn mutation_status(status: i32) -> Result<(), Failure> {
    if status == 0 {
        Ok(())
    } else {
        Err(Failure::Io)
    }
}
#[cfg(test)]
#[path = "owner_windows_tests.rs"]
mod tests;

#[cfg(test)]
pub(super) use tests::unprotect_install_fixture;

// The CLI borrows this seam without new session or batch authority.
pub(super) trait ConfigureSession {
    fn read_config(&mut self) -> Result<Option<Vec<u8>>, Failure>;
    fn observe_batch(&mut self, sid: &str) -> Result<BatchObservation, Failure>;
    fn configure(&mut self, req: &Configure) -> Result<(), Failure>;
}
impl ConfigureSession for WindowsOwnerSession {
    fn read_config(&mut self) -> Result<Option<Vec<u8>>, Failure> {
        WindowsOwnerSession::read_config(self)
    }
    fn observe_batch(&mut self, sid: &str) -> Result<BatchObservation, Failure> {
        WindowsOwnerSession::observe_batch(self, sid)
    }
    fn configure(&mut self, req: &Configure) -> Result<(), Failure> {
        WindowsOwnerSession::configure(self, req)
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use crate::win32::is_well_known_sid;
    use windows_sys::Win32::Security::WinBuiltinAdministratorsSid;

    fn text(view: SidRef<'_>) -> String {
        String::from_utf16(&sid_wide(view, 64).unwrap()).unwrap()
    }

    #[test]
    fn administrators_words_are_the_builtin_alias() {
        let view = SidRef::from_words(&ADMINISTRATORS).unwrap();
        assert!(is_well_known_sid(view, WinBuiltinAdministratorsSid));
        assert_eq!(text(view), "S-1-5-32-544");
        assert_eq!(sid_bytes(view).map(<[u8]>::len), Some(16));
    }

    #[test]
    fn token_elevation_reads_only_the_leading_dword() {
        let word = |bytes: [u8; 4]| {
            let mut all = [0u8; size_of::<usize>()];
            all[..4].copy_from_slice(&bytes);
            usize::from_ne_bytes(all)
        };
        assert!(!token_is_elevated(&[]));
        assert!(!token_is_elevated(&[0]));
        assert!(token_is_elevated(&[word(1u32.to_ne_bytes())]));
        assert!(token_is_elevated(&[word(0x8000_0000u32.to_ne_bytes())]));
        // Padding after the DWORD and later words grant nothing.
        let mut padded = [0u8; size_of::<usize>()];
        padded[size_of::<usize>() - 1] = 1;
        let padded = usize::from_ne_bytes(padded);
        assert_eq!(token_is_elevated(&[padded, 1]), size_of::<usize>() == 4);
        // The live process token decodes either way without a typed read.
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let data = token_data(&token, TokenElevation).unwrap();
        assert_eq!(token_is_elevated(&data), data[0] != 0);
    }

    #[test]
    fn account_sid_round_trips_through_windows() {
        for value in [
            "S-1-5-21-1-2-3-4",
            "S-1-5-21-0-0-0-0",
            "S-1-5-21-4294967295-4294967295-4294967295-4294967295",
        ] {
            let s = sid(value).unwrap();
            assert_eq!(text(s.view()), value);
            assert_eq!(sid_bytes(s.view()).map(<[u8]>::len), Some(28));
        }
        assert_eq!(
            account_words("S-1-5-21-1-2-3-500"),
            Some([
                u32::from_ne_bytes([1, 5, 0, 0]),
                u32::from_ne_bytes([0, 0, 0, 5]),
                21,
                1,
                2,
                3,
                500
            ])
        );
    }

    #[test]
    fn account_sid_refuses_every_other_shape() {
        for value in [
            "",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-4-5",
            "S-1-5-21-01-2-3-4",
            "S-1-5-21-1-2-3-x",
            "S-1-5-21-1-2-3-",
            "S-1-5-21-4294967296-1-2-3",
            "s-1-5-21-1-2-3-4",
            "S-1-5-21-1-2-3-4 ",
            "S-1-5-21-+1-2-3-4",
        ] {
            assert!(matches!(sid(value), Err(Failure::InvalidPlan)), "{value:?}");
        }
        for value in [
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-4-5",
            "S-1-5-21-1-2-3-4294967296",
        ] {
            assert_eq!(account_words(value), None, "{value:?}");
        }
    }

    #[test]
    fn right_units_bounds_each_counted_name_before_any_read() {
        let mut storage = [0u16; 65];
        let entry = |length: u16, maximum: u16, buffer: *mut u16| LSA_UNICODE_STRING {
            Length: length,
            MaximumLength: maximum,
            Buffer: buffer,
        };
        let live = storage.as_mut_ptr();
        assert_eq!(right_units(&entry(0, 0, null_mut())), Ok(0));
        assert_eq!(right_units(&entry(34, 36, live)), Ok(17));
        assert_eq!(right_units(&entry(128, 130, live)), Ok(64));
        for (name, bad) in [
            ("over 64 units", entry(130, 130, live)),
            ("odd length", entry(3, 4, live)),
            ("capacity below length", entry(4, 2, live)),
            ("odd capacity", entry(4, 5, live)),
            ("nonempty null buffer", entry(2, 2, null_mut())),
        ] {
            assert_eq!(right_units(&bad), Err(Failure::Io), "{name}");
        }
    }
}
