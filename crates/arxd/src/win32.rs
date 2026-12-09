//! Small Win32 helpers shared by the VM launcher, the tunnel connector, the
//! local endpoint and the ADR 0086 owner-worker launcher. Each helper owns its
//! handles from the moment they exist and states the invariant it relies on.
#![cfg(windows)]
pub(crate) use std::process::id as current_process_id;
use std::{
    ffi::c_void,
    fs::File,
    io,
    marker::PhantomData,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{from_mut, from_ref, null, null_mut},
};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_NAME, ERROR_INVALID_SID, GetHandleInformation, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree, SetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW,
        },
        EqualSid, GetLengthSid, GetTokenInformation, IsValidSid, IsWellKnownSid, PSID,
        SECURITY_ATTRIBUTES, TOKEN_ACCESS_MASK, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL,
        TOKEN_USER, WELL_KNOWN_SID_TYPE,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_TAG_INFO,
        FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_ID_INFO,
        FILE_STANDARD_INFO, FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo,
        FileDispositionInfoEx, FileIdInfo, FileStandardInfo, GetDriveTypeW,
        GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
        SetFileInformationByHandle,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        RemoteDesktop::WTSGetActiveConsoleSessionId,
        Threading::{
            DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken,
            ResumeThread, UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
};

pub(crate) fn process_signaled(handle: &OwnedHandle, millis: u32) -> io::Result<bool> {
    signaled(handle.as_handle(), millis)
}

/// `WaitForSingleObject` on a handle the caller keeps alive for the wait.
#[must_use = "the wait result or the wait error"]
pub(crate) fn signaled(handle: BorrowedHandle<'_>, millis: u32) -> io::Result<bool> {
    // SAFETY: `handle` is borrowed and is not closed by this wait.
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), millis) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(crate) fn succeeded(ok: windows_sys::core::BOOL) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Takes a fresh, uniquely owned Win32 handle.
pub(crate) unsafe fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // The caller transfers ownership of the valid handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

/// One token information class in a `usize`-aligned, bounded buffer.
pub(crate) fn token_data(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
) -> io::Result<Vec<usize>> {
    let query = |buffer: &mut [usize], size: &mut u32| {
        let (address, capacity) = if buffer.is_empty() {
            (null_mut(), 0)
        } else {
            assert!(size_of_val(buffer) >= *size as usize);
            (buffer.as_mut_ptr().cast(), *size)
        };
        // SAFETY: the token is borrowed. The first call uses null and zero to
        // get the size. The second call writes at most capacity bytes into the
        // aligned buffer, which stays alive for any interior SID views.
        unsafe { GetTokenInformation(token.as_raw_handle(), class, address, capacity, size) }
    };
    let mut size = 0;
    query(&mut [], &mut size);
    if size == 0 || size > 65_536 {
        return Err(io::Error::other("unavailable token information"));
    }
    let mut result = vec![0; (size as usize).div_ceil(size_of::<usize>())];
    succeeded(query(&mut result, &mut size))?;
    Ok(result)
}

pub(crate) fn process_token(process: HANDLE, access: TOKEN_ACCESS_MASK) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // Request only the access needed at the current trust boundary.
    succeeded(unsafe { OpenProcessToken(process, access, &raw mut token) })?;
    // OpenProcessToken transferred a new handle.
    unsafe { owned(token) }
}

/// The current process's primary token with exactly `access`.
pub(crate) fn current_process_token(access: TOKEN_ACCESS_MASK) -> io::Result<OwnedHandle> {
    // The current-process pseudo-handle is always valid and needs no close.
    process_token(current_process(), access)
}

/// The current-process pseudo-handle. It is always valid and must not be closed.
#[must_use]
pub(crate) fn current_process() -> HANDLE {
    // SAFETY: `GetCurrentProcess` returns a constant pseudo-handle, not an owned
    // handle. Closing it is undefined; callers only borrow it for one call.
    unsafe { GetCurrentProcess() }
}

/// `GetLastError` for the calling thread. Call this immediately after the
/// failing Win32 call, before any other Win32 call on this thread.
#[must_use]
pub(crate) fn last_error() -> u32 {
    // SAFETY: `GetLastError` reads thread-local state and returns a code.
    unsafe { GetLastError() }
}

/// A SID borrowed for `'a`. Construct it only from an allocation that owns or
/// holds the SID for that lifetime.
#[derive(Clone, Copy)]
pub(crate) struct SidRef<'a> {
    sid: PSID,
    _lifetime: PhantomData<&'a [u8]>,
}

impl SidRef<'_> {
    /// A view of no SID. Every helper here refuses it, and `EqualSid` does too.
    #[must_use]
    pub(crate) const fn null() -> Self {
        Self {
            sid: null_mut(),
            _lifetime: PhantomData,
        }
    }

    /// # Safety
    /// `sid` is null or points at a SID that remains valid for `'a`.
    pub(crate) unsafe fn from_raw(sid: PSID) -> Self {
        Self {
            sid,
            _lifetime: PhantomData,
        }
    }

    #[must_use]
    pub(crate) fn as_ptr(self) -> PSID {
        self.sid
    }

    #[must_use]
    pub(crate) fn is_null(self) -> bool {
        self.sid.is_null()
    }
}

impl<'a> SidRef<'a> {
    /// A read-only view of the SID at the start of `words`, such as a buffer
    /// `LookupAccountNameW` filled. `None` unless the header says revision 1
    /// (`SID_REVISION`) with at most 15 (`SID_MAX_SUB_AUTHORITIES`)
    /// sub-authorities, and the 8-byte header plus every declared
    /// sub-authority lies inside `words`. Every reader here therefore stays
    /// inside the borrowed buffer, so no `unsafe` caller promise is needed.
    #[must_use]
    pub(crate) fn from_words(words: &'a [u32]) -> Option<Self> {
        let [revision, count, ..] = words.first()?.to_ne_bytes();
        let count = usize::from(count);
        if revision != 1 || count > 15 || 8 + 4 * count > size_of_val(words) {
            return None;
        }
        Some(Self {
            sid: words.as_ptr().cast_mut().cast(),
            _lifetime: PhantomData,
        })
    }
}

// `TOKEN_MANDATORY_LABEL` is laid out exactly like `TOKEN_USER`: one
// `SID_AND_ATTRIBUTES` whose SID pointer is at the same offset.
const _: () = assert!(
    size_of::<TOKEN_MANDATORY_LABEL>() == size_of::<TOKEN_USER>()
        && std::mem::offset_of!(TOKEN_MANDATORY_LABEL, Label.Sid)
            == std::mem::offset_of!(TOKEN_USER, User.Sid)
);

/// A token's `TokenUser` or `TokenIntegrityLevel` buffer. Both classes start
/// with one `SID_AND_ATTRIBUTES`, and its SID pointer stays inside this
/// allocation.
pub(crate) struct TokenUserBuffer(Vec<usize>);

impl TokenUserBuffer {
    pub(crate) fn query(token: &OwnedHandle) -> io::Result<Self> {
        Self::query_class(token, windows_sys::Win32::Security::TokenUser)
    }

    /// The token's mandatory integrity label, read as its `TOKEN_MANDATORY_LABEL`.
    pub(crate) fn query_integrity(token: &OwnedHandle) -> io::Result<Self> {
        Self::query_class(token, windows_sys::Win32::Security::TokenIntegrityLevel)
    }

    /// Only the two classes above, whose layouts the assertion above pins.
    fn query_class(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Self> {
        let data = token_data(token, class)?;
        if size_of_val(data.as_slice()) < size_of::<TOKEN_USER>() {
            return Err(io::Error::other("unavailable token information"));
        }
        Ok(Self(data))
    }

    #[must_use]
    pub(crate) fn sid(&self) -> SidRef<'_> {
        // SAFETY: `query_class` only returns a buffer `GetTokenInformation`
        // filled for `TokenUser` or `TokenIntegrityLevel`, and that buffer is
        // at least one `TOKEN_USER`, whose SID pointer is at the same offset as
        // in `TOKEN_MANDATORY_LABEL`. The SID it records lives in this
        // allocation until `self` is dropped.
        unsafe {
            let sid = self
                .0
                .as_ptr()
                .byte_add(std::mem::offset_of!(TOKEN_USER, User.Sid))
                .cast::<PSID>()
                .read();
            SidRef::from_raw(sid)
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn into_vec(self) -> Vec<usize> {
        self.0
    }
}

/// `EqualSid`'s `BOOL`. `FALSE` means the SIDs differ or one is not a valid SID.
/// `GetLastError` is left as this call set it. A null view is `FALSE` without
/// calling Win32, because `EqualSid` dereferences both pointers.
#[must_use]
pub(crate) fn equal_sid(left: SidRef<'_>, right: SidRef<'_>) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    // SAFETY: each non-null `SidRef` borrows a SID for this call. `EqualSid`
    // does not retain either pointer.
    unsafe { EqualSid(left.as_ptr(), right.as_ptr()) }
}

/// `IsWellKnownSid`. A null view is never a well-known SID and does not call
/// Win32.
#[must_use]
pub(crate) fn is_well_known_sid(sid: SidRef<'_>, kind: WELL_KNOWN_SID_TYPE) -> bool {
    // SAFETY: the non-null `SidRef` borrows a SID for this call. The API does
    // not retain the pointer.
    !sid.is_null() && unsafe { IsWellKnownSid(sid.as_ptr(), kind) } != 0
}

/// The bytes of a valid SID, borrowed for the view's lifetime. `None` is a null
/// view or one `IsValidSid` rejects; its length is never trusted before that.
#[must_use]
pub(crate) fn sid_bytes(sid: SidRef<'_>) -> Option<&[u8]> {
    if sid.is_null() {
        return None;
    }
    // SAFETY: the `SidRef` borrows a SID allocation for `'_`. `IsValidSid`
    // checks its revision and sub-authority count, so `GetLengthSid` then
    // reports a length inside that allocation.
    unsafe {
        if IsValidSid(sid.as_ptr()) == 0 {
            return None;
        }
        let len = GetLengthSid(sid.as_ptr()) as usize;
        Some(std::slice::from_raw_parts(sid.as_ptr().cast::<u8>(), len))
    }
}

/// UTF-16 units of `ConvertSidToStringSidW`, without the terminator. A null
/// view is `ERROR_INVALID_SID` without calling Win32.
/// Failure of the conversion is `last_os_error` and leaves `GetLastError` in
/// that error. No NUL inside `max_units` is an error. The `LocalAlloc` buffer
/// is freed before this returns.
#[must_use = "the converted SID text or the conversion error"]
pub(crate) fn sid_wide(sid: SidRef<'_>, max_units: usize) -> io::Result<Vec<u16>> {
    if sid.is_null() {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(ERROR_INVALID_SID).expect("error code fits in i32"),
        ));
    }
    let sid = sid.as_ptr();
    let mut text = null_mut();
    // SAFETY: `sid` is borrowed for the call. Success transfers one `LocalAlloc`
    // string, copied below and freed by `LocalSecurity`'s drop before return.
    // A failed conversion allocates nothing. `GetLastError` is read only on
    // that failure, before any later Win32 call.
    let copied = unsafe {
        if ConvertSidToStringSidW(sid, &raw mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        if text.is_null() {
            return Err(io::Error::other("sid string"));
        }
        let owned = LocalSecurity(text.cast());
        let wide = owned.as_ptr().cast::<u16>();
        let mut len = 0;
        while len < max_units && *wide.add(len) != 0 {
            len += 1;
        }
        if len == max_units {
            None
        } else {
            Some(std::slice::from_raw_parts(wide, len).to_vec())
        }
    };
    copied.ok_or_else(|| io::Error::other("unterminated sid"))
}

/// `GetDriveTypeW`. A missing terminator returns `1` (`DRIVE_NO_ROOT_DIR`)
/// and does not call Win32.
#[must_use]
pub(crate) fn drive_type(root: &[u16]) -> u32 {
    if root.last() != Some(&0) {
        return 1;
    }
    // SAFETY: `root` is NUL-terminated and borrowed for the call.
    unsafe { GetDriveTypeW(root.as_ptr()) }
}

/// `CreateDirectoryW`'s `BOOL`. The descriptor, when present, is borrowed for
/// the call. A missing NUL sets `ERROR_INVALID_NAME` and returns `0`.
#[must_use]
pub(crate) fn create_directory(name: &[u16], security: Option<&LocalSecurity>) -> i32 {
    if name.last() == Some(&0)
        && let Ok(attributes) = security.map(|item| item.attributes(false)).transpose()
    {
        // SAFETY: the terminated path and optional attributes live through the
        // call. The API copies the descriptor before returning.
        unsafe { CreateDirectoryW(name.as_ptr(), attributes.as_ref().map_or(null(), from_ref)) }
    } else {
        // SAFETY: `SetLastError` writes the calling thread's last-error code.
        unsafe { SetLastError(ERROR_INVALID_NAME) };
        0
    }
}

/// `GetFileType`. `FILE_TYPE_UNKNOWN` (`0`) means either a valid handle whose
/// type is unknown (`GetLastError() == NO_ERROR`) or a failed call
/// (`GetLastError() != NO_ERROR`).
#[must_use]
pub(crate) fn file_type(handle: BorrowedHandle<'_>) -> u32 {
    // SAFETY: `handle` is a borrowed kernel handle and is not closed here.
    unsafe { GetFileType(handle.as_raw_handle()) }
}

/// `GetFileInformationByHandle`. `None` is an API failure and leaves
/// `GetLastError` as that call set it.
#[must_use = "none means the file query failed"]
pub(crate) fn file_information(handle: BorrowedHandle<'_>) -> Option<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `info` is a live out-buffer. `handle` is borrowed and not closed.
    let ok = unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) };
    if ok == 0 { None } else { Some(info) }
}

/// `GetHandleInformation`. Failure is `last_os_error` from that call.
#[must_use = "the handle flags or the query error"]
pub(crate) fn handle_flags(handle: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut flags = 0;
    // SAFETY: `flags` is a live out `u32`. `handle` is borrowed and not closed.
    succeeded(unsafe { GetHandleInformation(handle.as_raw_handle(), &raw mut flags) })?;
    Ok(flags)
}

/// `GetExitCodeProcess`, including `STILL_ACTIVE` (`259`) for a live process.
#[must_use = "the process exit code or the query error"]
pub(crate) fn process_exit_code(process: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut code = 0;
    // SAFETY: `code` is a live out `u32`. `process` is borrowed and not closed.
    succeeded(unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) })?;
    Ok(code)
}

/// `ResumeThread`. `u32::MAX` is failure and leaves `GetLastError` set.
#[must_use]
pub(crate) fn resume_thread(thread: &OwnedHandle) -> u32 {
    // SAFETY: `thread` is the caller's owned initial-thread handle and stays
    // open through the call. `ResumeThread` changes that thread's suspend count.
    unsafe { ResumeThread(thread.as_raw_handle()) }
}

/// The active console session, or `0xFFFF_FFFF` when there is none.
#[must_use]
pub(crate) fn active_console_session_id() -> u32 {
    // SAFETY: the call returns a session id and retains no memory.
    unsafe { WTSGetActiveConsoleSessionId() }
}

/// An unnamed, non-inheritable Job that kills every member when its last
/// handle closes.
pub(crate) fn kill_on_close_job() -> io::Result<OwnedHandle> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let size = u32::try_from(size_of_val(&limits)).map_err(io::Error::other)?;
    // The new handle is owned at once, and the limit structure of this class
    // outlives the call that reads it.
    unsafe {
        let job = owned(CreateJobObjectW(null(), null()))?;
        succeeded(SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size,
        ))?;
        Ok(job)
    }
}

/// Owns one `LocalAlloc` pointer: a converted descriptor or SID, a descriptor
/// a Win32 query returned, or converted SID text. `Drop` calls `LocalFree`
/// exactly once. Null is a no-op.
pub(crate) struct LocalSecurity(*mut core::ffi::c_void);

impl LocalSecurity {
    pub(crate) fn parse(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = null_mut();
        // The NUL-terminated string and out pointer are live for the call.
        succeeded(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &raw mut descriptor,
                null_mut(),
            )
        })?;
        Ok(Self(descriptor))
    }

    pub(crate) fn sid(text: &str) -> io::Result<Self> {
        let text: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        let mut sid = null_mut();
        // The NUL-terminated input and the out pointer live through conversion.
        succeeded(unsafe { ConvertStringSidToSidW(text.as_ptr(), &raw mut sid) })?;
        Ok(Self(sid))
    }

    /// Takes ownership of an allocation a Win32 query returned, such as the
    /// descriptor from `GetSecurityInfo`, so it is freed exactly once on drop.
    ///
    /// # Safety
    /// `allocation` is null or a unique `LocalAlloc` pointer that no other
    /// owner frees.
    pub(crate) unsafe fn from_raw(allocation: *mut c_void) -> Self {
        Self(allocation)
    }

    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    fn attributes(&self, inherit: bool) -> io::Result<SECURITY_ATTRIBUTES> {
        Ok(SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: self.as_ptr(),
            bInheritHandle: i32::from(inherit),
        })
    }
}

impl Drop for LocalSecurity {
    fn drop(&mut self) {
        // SAFETY: a conversion or `from_raw` transferred this unique LocalAlloc
        // pointer, or null, for which `LocalFree` is a documented no-op.
        unsafe { LocalFree(self.0) };
    }
}

/// Open one filesystem object without traversing a leaf reparse point.
/// Callers enforce any required ancestor and handle-based protection checks.
pub(crate) fn open_file(
    path: &Path,
    access: u32,
    share: u32,
    disposition: u32,
    descriptor: Option<&LocalSecurity>,
) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    create_file(
        &name,
        access,
        share,
        descriptor,
        false,
        disposition,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    )
    .map(File::from)
}

/// `CreateFileW`. `name` must be NUL-terminated; a missing NUL does not call
/// Win32. The descriptor, when present, is borrowed for the call. Success
/// transfers one fresh handle.
#[must_use = "the opened handle or the open error"]
pub(crate) fn create_file(
    name: &[u16],
    access: u32,
    share: u32,
    security: Option<&LocalSecurity>,
    inherit: bool,
    disposition: u32,
    flags: u32,
) -> io::Result<OwnedHandle> {
    if name.last() != Some(&0) {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(ERROR_INVALID_NAME).expect("error code fits in i32"),
        ));
    }
    let described = security.map(|item| item.attributes(inherit)).transpose()?;
    let inherit_only = (security.is_none() && inherit).then(|| SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    });
    let attributes = described.as_ref().or(inherit_only.as_ref());
    // SAFETY: the path and optional attributes live through the call. The API
    // copies the descriptor before returning. Success transfers a fresh handle.
    unsafe {
        owned(CreateFileW(
            name.as_ptr(),
            access,
            share,
            attributes.map_or(null(), std::ptr::from_ref),
            disposition,
            flags,
            null_mut(),
        ))
    }
}

/// Create a named-pipe server instance with an explicit SDDL descriptor and
/// non-inheritable attributes.
pub(crate) fn pipe_server(
    name: &str,
    sddl: &str,
    options: &ServerOptions,
) -> io::Result<NamedPipeServer> {
    let descriptor = LocalSecurity::parse(sddl)?;
    let mut attributes = descriptor.attributes(false)?;
    // The descriptor and attributes remain live through pipe creation.
    unsafe { options.create_with_security_attributes_raw(name, (&raw mut attributes).cast()) }
}

/// Set a `WinSock` integer option before a Tokio TCP socket is bound.
pub(crate) fn socket_option(
    socket: &tokio::net::TcpSocket,
    option: i32,
    value: i32,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, setsockopt,
    };
    let size = i32::try_from(size_of_val(&value)).map_err(io::Error::other)?;
    let raw_socket = usize::try_from(socket.as_raw_socket()).map_err(io::Error::other)?;
    // The socket is borrowed and the i32 matches the WinSock option payload.
    unsafe {
        if setsockopt(
            raw_socket,
            SOL_SOCKET,
            option,
            (&raw const value).cast(),
            size,
        ) == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
    }
    Ok(())
}

/// Owns a proc-thread attribute list and every value it references. Values
/// are copied into boxed slices whose heap addresses never move. `Drop`
/// destroys the list in its body, and Rust drops the fields, including the
/// values, only afterwards. Every exit path, including creation errors,
/// therefore keeps each value live through `DeleteProcThreadAttributeList`.
pub(crate) struct Attributes {
    storage: Vec<usize>,
    values: Vec<Box<[usize]>>,
}

impl Attributes {
    pub(crate) fn new(count: u32) -> io::Result<Self> {
        let initialize = |storage: &mut [usize], bytes: &mut usize| {
            let list = if storage.is_empty() {
                null_mut()
            } else {
                assert!(size_of_val(storage) >= *bytes);
                storage.as_mut_ptr().cast()
            };
            // SAFETY: null requests the size. For initialization, the aligned
            // storage is large enough and lives through list destruction.
            unsafe { InitializeProcThreadAttributeList(list, count, 0, bytes) }
        };
        let mut bytes = 0;
        initialize(&mut [], &mut bytes);
        if bytes == 0 || bytes > 65_536 {
            return Err(io::Error::other("invalid attribute list size"));
        }
        let mut storage = vec![0; bytes.div_ceil(size_of::<usize>())];
        succeeded(initialize(&mut storage, &mut bytes))?;
        Ok(Self {
            storage,
            values: Vec::with_capacity(count as usize),
        })
    }

    pub(crate) fn pointer(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }

    #[cfg(test)]
    pub(crate) fn values(&self) -> &[Box<[usize]>] {
        &self.values
    }

    pub(crate) fn insert(&mut self, attribute: usize, handles: &[HANDLE]) -> io::Result<()> {
        let words: Vec<_> = handles.iter().map(|handle| *handle as usize).collect();
        self.insert_words(attribute, &words, size_of_val(handles))
    }

    /// Adds one attribute whose value is `words`, copied and retained by this
    /// guard until the list is destroyed. `size` must be the byte length
    /// `attribute` documents for its value; a zero size or one beyond `words`
    /// is refused. Any handle in `words` must stay open until the process
    /// creation that uses this list has returned.
    pub(crate) fn insert_words(
        &mut self,
        attribute: usize,
        words: &[usize],
        size: usize,
    ) -> io::Result<()> {
        if size == 0 || size > size_of_val(words) {
            return Err(io::Error::other("attribute value size"));
        }
        // Retain the copy before the list can reference it, so even a failed
        // update leaves no dangling value.
        self.values.push(words.into());
        let value = self.values.last().expect("value retained above");
        let address = value.as_ptr();
        // The boxed value lives in this guard until after list destruction.
        succeeded(unsafe {
            UpdateProcThreadAttribute(
                self.pointer(),
                0,
                attribute,
                address.cast(),
                size,
                null_mut(),
                null_mut(),
            )
        })
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // Created by InitializeProcThreadAttributeList in this allocation.
        // `self.values` is dropped only after this body returns.
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

/// One `GetExtendedTcpTable` listener snapshot (`TCP_TABLE_OWNER_PID_LISTENER`).
/// See [`tcp_table`].
pub(crate) fn tcp_listener_table(family: u32, row_words: usize) -> io::Result<Vec<u32>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::TCP_TABLE_OWNER_PID_LISTENER;
    tcp_table(family, TCP_TABLE_OWNER_PID_LISTENER, row_words)
}

/// One `GetExtendedTcpTable` snapshot of `class` for `family` (`AF_INET` 2 or
/// `AF_INET6` 23), as rows of `row_words` 32-bit words without the leading
/// count. Table churn between the sizing call and the read, an oversize table
/// or a short read is an error, never a partial table.
pub(crate) fn tcp_table(
    family: u32,
    class: windows_sys::Win32::NetworkManagement::IpHelper::TCP_TABLE_CLASS,
    row_words: usize,
) -> io::Result<Vec<u32>> {
    use windows_sys::Win32::{
        Foundation::ERROR_INSUFFICIENT_BUFFER, NetworkManagement::IpHelper::GetExtendedTcpTable,
    };
    let query = |buffer: &mut [u32], bytes: &mut u32| {
        let address = if buffer.is_empty() {
            null_mut()
        } else {
            assert!(size_of_val(buffer) >= *bytes as usize);
            buffer.as_mut_ptr().cast()
        };
        // SAFETY: null requests the required byte count. Otherwise the aligned
        // buffer holds at least the supplied byte count and lives through the call.
        unsafe { GetExtendedTcpTable(address, bytes, 0, family, class, 0) }
    };
    let refused = || io::Error::new(io::ErrorKind::InvalidData, "TCP table unavailable");
    let mut bytes = 0;
    if query(&mut [], &mut bytes) != ERROR_INSUFFICIENT_BUFFER
        || !(4..=1024 * 1024).contains(&bytes)
    {
        return Err(refused());
    }
    let capacity = bytes;
    let mut data = vec![0u32; (capacity as usize).div_ceil(size_of::<u32>())];
    if query(&mut data, &mut bytes) != 0 || bytes > capacity {
        return Err(refused());
    }
    let rows = listener_row_words(&data, bytes as usize, row_words).ok_or_else(refused)?;
    data.truncate(rows.len() + 1);
    data.remove(0);
    Ok(data)
}

fn listener_row_words(data: &[u32], bytes: usize, row_words: usize) -> Option<&[u32]> {
    if bytes > size_of_val(data) {
        return None;
    }
    let data = &data[..bytes / size_of::<u32>()];
    let (&count, rows) = data.split_first()?;
    rows.get(..(count as usize).checked_mul(row_words)?)
}

/// Unnamed event. `inherit` publishes it to children; otherwise the attributes
/// pointer is null.
#[cfg(test)]
#[must_use = "the event or the creation error"]
pub(crate) fn create_event(
    manual_reset: bool,
    initial_state: bool,
    inherit: bool,
) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::System::Threading::CreateEventW;
    let attributes = inherit.then(|| SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    });
    // SAFETY: optional attributes live through the call. Success transfers one
    // fresh event handle. No name is published.
    unsafe {
        owned(CreateEventW(
            attributes.as_ref().map_or(null(), std::ptr::from_ref),
            i32::from(manual_reset),
            i32::from(initial_state),
            null(),
        ))
    }
}

/// `OpenProcess` with `bInheritHandle = FALSE`. Success transfers one handle.
#[cfg(test)]
#[must_use = "the process handle or the open error"]
pub(crate) fn open_process(access: u32, pid: u32) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::System::Threading::OpenProcess;
    // SAFETY: the pid names an existing process or the call fails. Success
    // transfers a fresh handle. It is not inheritable.
    unsafe { owned(OpenProcess(access, 0, pid)) }
}

/// `TerminateProcess`. The handle stays open so the caller can observe the exit.
#[must_use = "the termination result"]
pub(crate) fn terminate_process(process: BorrowedHandle<'_>, code: u32) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::TerminateProcess;
    // SAFETY: `process` is borrowed and is not closed here.
    succeeded(unsafe { TerminateProcess(process.as_raw_handle(), code) })
}

/// `TerminateJobObject` for a job the caller still owns.
#[must_use = "the termination result"]
pub(crate) fn terminate_job(job: BorrowedHandle<'_>, code: u32) -> io::Result<()> {
    use windows_sys::Win32::System::JobObjects::TerminateJobObject;
    // SAFETY: `job` is borrowed and is not closed here.
    succeeded(unsafe { TerminateJobObject(job.as_raw_handle(), code) })
}

enum FileInfoQuery<'a> {
    Id(&'a mut FILE_ID_INFO),
    Standard(&'a mut FILE_STANDARD_INFO),
    AttributeTag(&'a mut FILE_ATTRIBUTE_TAG_INFO),
}

fn query_file_info(handle: BorrowedHandle<'_>, query: FileInfoQuery<'_>) -> io::Result<()> {
    fn buffer<T>(info: &mut T) -> (*mut c_void, usize) {
        (from_mut(info).cast(), size_of::<T>())
    }

    let (class, (address, size)) = match query {
        FileInfoQuery::Id(info) => (FileIdInfo, buffer(info)),
        FileInfoQuery::Standard(info) => (FileStandardInfo, buffer(info)),
        FileInfoQuery::AttributeTag(info) => (FileAttributeTagInfo, buffer(info)),
    };
    let size = u32::try_from(size).map_err(io::Error::other)?;
    // SAFETY: each class is paired above with its writable Win32 buffer.
    // The buffer and borrowed handle live through the call.
    succeeded(unsafe { GetFileInformationByHandleEx(handle.as_raw_handle(), class, address, size) })
}

/// `FileIdInfo` for a borrowed file handle.
#[must_use = "the file id or the query error"]
pub(crate) fn file_id(handle: BorrowedHandle<'_>) -> io::Result<FILE_ID_INFO> {
    let mut info = FILE_ID_INFO::default();
    query_file_info(handle, FileInfoQuery::Id(&mut info))?;
    Ok(info)
}

/// `FileStandardInfo` for a borrowed file handle.
#[must_use = "the standard info or the query error"]
pub(crate) fn file_standard(handle: BorrowedHandle<'_>) -> io::Result<FILE_STANDARD_INFO> {
    let mut info = FILE_STANDARD_INFO::default();
    query_file_info(handle, FileInfoQuery::Standard(&mut info))?;
    Ok(info)
}

/// `FileAttributeTagInfo` for a borrowed file handle.
#[must_use = "the attribute tag or the query error"]
pub(crate) fn file_attribute_tag(
    handle: BorrowedHandle<'_>,
) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    query_file_info(handle, FileInfoQuery::AttributeTag(&mut info))?;
    Ok(info)
}

/// GUID-form final path, without the terminator. `max_units` is the caller's
/// cap; a longer name is an error and is not truncated into a success.
#[must_use = "the final path or the query error"]
pub(crate) fn final_path_guid(
    handle: BorrowedHandle<'_>,
    max_units: usize,
) -> io::Result<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_GUID};
    if !(1..=32_768).contains(&max_units) {
        return Err(io::Error::other("path buffer"));
    }
    let mut output = vec![0u16; max_units];
    let units = u32::try_from(max_units).expect("cap fits in u32");
    // SAFETY: `output` is a live UTF-16 buffer. `handle` is borrowed and not closed.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            handle.as_raw_handle(),
            output.as_mut_ptr(),
            units,
            VOLUME_NAME_GUID,
        )
    };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = usize::try_from(length).map_err(io::Error::other)?;
    if length >= max_units {
        return Err(io::Error::other("path truncated"));
    }
    output.truncate(length);
    Ok(output)
}

/// `GetSystemWindowsDirectoryW`, without the terminator. A result that does not
/// fit in `max_units` is an error.
#[must_use = "the system directory or the query error"]
pub(crate) fn system_windows_directory(max_units: usize) -> io::Result<Vec<u16>> {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    if !(1..=32_768).contains(&max_units) {
        return Err(io::Error::other("path buffer"));
    }
    let mut output = vec![0u16; max_units];
    let units = u32::try_from(max_units).expect("cap fits in u32");
    // SAFETY: `output` is a live UTF-16 buffer. The API writes a NUL inside it
    // when the directory fits.
    let length = unsafe { GetSystemWindowsDirectoryW(output.as_mut_ptr(), units) };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = usize::try_from(length).map_err(io::Error::other)?;
    if length >= max_units {
        return Err(io::Error::other("path truncated"));
    }
    output.truncate(length);
    Ok(output)
}

/// `GetVolumeNameForVolumeMountPointW`, without the terminator. `root` must
/// already be NUL-terminated. A missing NUL does not call Win32.
#[must_use = "the volume name or the query error"]
pub(crate) fn volume_name_for_mount(root: &[u16], max_units: usize) -> io::Result<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;
    if root.last() != Some(&0) || !(1..=32_768).contains(&max_units) {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(ERROR_INVALID_NAME).expect("error code fits in i32"),
        ));
    }
    let mut output = vec![0u16; max_units];
    let units = u32::try_from(max_units).expect("cap fits in u32");
    // SAFETY: `root` is NUL-terminated and `output` is a live buffer, both
    // borrowed for the call.
    succeeded(unsafe {
        GetVolumeNameForVolumeMountPointW(root.as_ptr(), output.as_mut_ptr(), units)
    })?;
    let end = output
        .iter()
        .position(|&unit| unit == 0)
        .ok_or_else(|| io::Error::other("unterminated volume name"))?;
    output.truncate(end);
    Ok(output)
}

/// `RegGetValueW` of one `HKLM` `REG_DWORD`. `subkey` and `name` must already
/// be NUL-terminated. A failing registry status is returned as `raw_os_error`
/// without a following Win32 call.
#[must_use = "the dword or the registry status"]
pub(crate) fn hklm_dword(subkey: &[u16], name: &[u16]) -> io::Result<u32> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };
    if subkey.last() != Some(&0) || name.last() != Some(&0) {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(ERROR_INVALID_NAME).expect("error code fits in i32"),
        ));
    }
    let mut value = 0u32;
    let mut size = u32::try_from(size_of_val(&value)).expect("size fits in u32");
    // SAFETY: both names are NUL-terminated. `value` is a live DWORD out-buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut value).cast(),
            &raw mut size,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    if size != 4 {
        return Err(io::Error::other("registry dword"));
    }
    Ok(value)
}

/// Server process id of a named-pipe handle the caller keeps open.
#[must_use = "the server pid or the query error"]
pub(crate) fn named_pipe_server_process_id(pipe: BorrowedHandle<'_>) -> io::Result<u32> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut pid = 0;
    // SAFETY: `pipe` is borrowed and `pid` is a live out `u32`.
    succeeded(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut pid) })?;
    Ok(pid)
}

/// `FlushFileBuffers` on a borrowed file handle.
#[must_use = "the flush result"]
pub(crate) fn flush_file_buffers(handle: BorrowedHandle<'_>) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;
    // SAFETY: `handle` is borrowed and is not closed here.
    succeeded(unsafe { FlushFileBuffers(handle.as_raw_handle()) })
}

/// `GenerateConsoleCtrlEvent` for a process group of this console.
#[must_use = "the event result"]
pub(crate) fn generate_console_ctrl_event(event: u32, process_group: u32) -> io::Result<()> {
    use windows_sys::Win32::System::Console::GenerateConsoleCtrlEvent;
    // SAFETY: the event and group are integers. No pointer is retained.
    succeeded(unsafe { GenerateConsoleCtrlEvent(event, process_group) })
}

#[derive(Clone, Copy)]
enum FileInfoUpdate<'a> {
    Disposition(&'a FILE_DISPOSITION_INFO),
    DispositionEx(&'a FILE_DISPOSITION_INFO_EX),
    Basic(&'a FILE_BASIC_INFO),
}

fn update_file_info(handle: BorrowedHandle<'_>, update: FileInfoUpdate<'_>) -> io::Result<()> {
    fn buffer<T>(info: &T) -> (*const c_void, usize) {
        (from_ref(info).cast(), size_of::<T>())
    }

    let (class, (address, size)) = match update {
        FileInfoUpdate::Disposition(info) => (FileDispositionInfo, buffer(info)),
        FileInfoUpdate::DispositionEx(info) => (FileDispositionInfoEx, buffer(info)),
        FileInfoUpdate::Basic(info) => (FileBasicInfo, buffer(info)),
    };
    let size = u32::try_from(size).map_err(io::Error::other)?;
    // SAFETY: each class is paired above with its Win32 input buffer.
    // The buffer and borrowed handle live through the call.
    succeeded(unsafe { SetFileInformationByHandle(handle.as_raw_handle(), class, address, size) })
}

/// Classic `FileDispositionInfo` delete-on-close mark.
#[must_use = "the disposition result"]
pub(crate) fn mark_delete(handle: BorrowedHandle<'_>) -> io::Result<()> {
    update_file_info(
        handle,
        FileInfoUpdate::Disposition(&FILE_DISPOSITION_INFO { DeleteFile: true }),
    )
}

/// `FileDispositionInfoEx`. `flags` is the disposition bit set stored in the
/// single `Flags` field.
#[must_use = "the disposition result"]
pub(crate) fn mark_delete_ex(handle: BorrowedHandle<'_>, flags: u32) -> io::Result<()> {
    update_file_info(
        handle,
        FileInfoUpdate::DispositionEx(&FILE_DISPOSITION_INFO_EX { Flags: flags }),
    )
}

/// Set `FILE_ATTRIBUTE_NORMAL` and leave the four timestamps unchanged (`0`).
#[must_use = "the attribute result"]
pub(crate) fn set_normal_attributes(handle: BorrowedHandle<'_>) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    update_file_info(
        handle,
        FileInfoUpdate::Basic(&FILE_BASIC_INFO {
            FileAttributes: FILE_ATTRIBUTE_NORMAL,
            ..FILE_BASIC_INFO::default()
        }),
    )
}

/// Relative `NtCreateFile` that does not follow a reparse point in `name`.
/// `name` is a length-counted UTF-16 component, not a NUL-terminated path.
/// The case-insensitive, don't-reparse object attributes are fixed here.
/// Success transfers one handle. Failure is the DOS mapping of the NTSTATUS,
/// captured before the status block is dropped.
#[must_use = "the opened handle or the open error"]
pub(crate) fn nt_open_child(
    parent: BorrowedHandle<'_>,
    name: &[u16],
    access: u32,
    file_attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
) -> io::Result<OwnedHandle> {
    use windows_sys::Wdk::{Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem::NtCreateFile};
    use windows_sys::Win32::{
        Foundation::{
            OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        System::IO::IO_STATUS_BLOCK,
    };
    if name.len() > usize::from(u16::MAX) / 2 {
        return Err(io::Error::other("name too long"));
    }
    let bytes = u16::try_from(name.len() * 2).map_err(io::Error::other)?;
    let mut units = name.to_vec();
    let object = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("size fits in u32"),
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const object,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // `units` and `parent` live through the call. The object name is not retained.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status_block,
            null(),
            file_attributes,
            share,
            disposition,
            options,
            null(),
            0,
        )
    };
    if status < 0 {
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(
            i32::try_from(code).unwrap_or(i32::MAX),
        ));
    }
    // `NtCreateFile` reports failure in the status, not `GetLastError`.
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("invalid handle returned"));
    }
    unsafe { owned(handle) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::{AsHandle, BorrowedHandle};
    use windows_sys::Win32::Security::TOKEN_QUERY;

    // Tests pass only `LocalSecurity::sid` allocations, owned until drop.
    fn owned_sid(security: &LocalSecurity) -> SidRef<'_> {
        unsafe { SidRef::from_raw(security.as_ptr().cast()) }
    }

    #[test]
    fn listener_rows_obey_the_reported_byte_length_and_count() {
        let data = [2, 10, 11, 20, 21, 99];
        assert_eq!(listener_row_words(&data, 20, 2), Some(&data[1..5]));
        assert_eq!(listener_row_words(&data, 24, 2), Some(&data[1..5]));
        assert_eq!(listener_row_words(&data, 19, 2), None);
        assert_eq!(listener_row_words(&data, 25, 2), None);
        assert_eq!(listener_row_words(&data, 3, 2), None);
        assert_eq!(listener_row_words(&data, 20, usize::MAX), None);
        assert_eq!(listener_row_words(&[0], 4, 2), Some([].as_slice()));
    }

    #[test]
    fn listener_table_contains_the_live_loopback_listener() {
        use std::net::{Ipv4Addr, TcpListener};
        use windows_sys::Win32::Networking::WinSock::AF_INET;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let [high, low] = listener.local_addr().unwrap().port().to_be_bytes();
        let address = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
        // Windows can return a size error if unrelated listeners appear
        // between the two queries.
        let rows = (0..4)
            .find_map(|_| tcp_listener_table(u32::from(AF_INET), 6).ok())
            .expect("IPv4 listener table");
        assert!(rows.chunks_exact(6).any(|row| {
            let [first, second, ..] = row[2].to_ne_bytes();
            row[1] == address && [first, second] == [high, low] && row[5] == current_process_id()
        }));
    }

    #[test]
    fn system_sid_round_trips_and_compares() {
        let sid = LocalSecurity::sid("S-1-5-18").unwrap();
        let other = LocalSecurity::sid("S-1-5-18").unwrap();
        let local = LocalSecurity::sid("S-1-5-19").unwrap();
        let wide = sid_wide(owned_sid(&sid), 184).unwrap();
        assert_eq!(String::from_utf16(&wide).unwrap(), "S-1-5-18");
        assert_ne!(equal_sid(owned_sid(&sid), owned_sid(&other)), 0);
        assert_eq!(equal_sid(owned_sid(&sid), owned_sid(&local)), 0);
    }

    #[test]
    fn well_known_sid_and_sid_bytes_read_only_valid_sids() {
        use windows_sys::Win32::Security::{
            WinBuiltinAdministratorsSid, WinLocalSystemSid, WinMediumLabelSid,
        };
        let system = LocalSecurity::sid("S-1-5-18").unwrap();
        let admins = LocalSecurity::sid("S-1-5-32-544").unwrap();
        assert!(is_well_known_sid(owned_sid(&system), WinLocalSystemSid));
        assert!(!is_well_known_sid(
            owned_sid(&system),
            WinBuiltinAdministratorsSid
        ));
        assert!(is_well_known_sid(
            owned_sid(&admins),
            WinBuiltinAdministratorsSid
        ));
        // Revision 1, one sub-authority, NT authority (5), RID 18.
        assert_eq!(
            sid_bytes(owned_sid(&system)),
            Some([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0].as_slice())
        );
        assert_eq!(sid_bytes(owned_sid(&admins)).map(<[u8]>::len), Some(16));
        // A null view is refused without calling Win32.
        let empty = LocalSecurity(null_mut());
        assert!(!is_well_known_sid(owned_sid(&empty), WinLocalSystemSid));
        assert!(sid_bytes(owned_sid(&empty)).is_none());
        assert!(SidRef::null().is_null());
        assert_eq!(equal_sid(SidRef::null(), owned_sid(&system)), 0);
        assert_eq!(equal_sid(owned_sid(&system), SidRef::null()), 0);
        assert_eq!(equal_sid(SidRef::null(), SidRef::null()), 0);
        let error = sid_wide(SidRef::null(), 184).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(1337));
        // The integrity class reads its label SID through the same buffer.
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let label = TokenUserBuffer::query_integrity(&token).unwrap();
        let text = String::from_utf16(&sid_wide(label.sid(), 184).unwrap()).unwrap();
        assert!(text.starts_with("S-1-16-"), "{text}");
        assert!(!is_well_known_sid(label.sid(), WinLocalSystemSid));
        let user = TokenUserBuffer::query(&token).unwrap();
        assert!(!is_well_known_sid(user.sid(), WinMediumLabelSid));
        assert!(sid_bytes(user.sid()).is_some_and(|bytes| bytes[0] == 1));
    }

    /// SID bytes packed into the `u32` words `LookupAccountNameW` fills.
    fn sid_words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .chunks(4)
            .map(|chunk| {
                let mut word = [0; 4];
                word[..chunk.len()].copy_from_slice(chunk);
                u32::from_ne_bytes(word)
            })
            .collect()
    }

    #[test]
    fn sid_words_view_only_a_complete_revision_one_sid() {
        // Revision 1, one sub-authority, NT authority (5), RID 18.
        let system = sid_words(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        let view = SidRef::from_words(&system).unwrap();
        assert_eq!(
            sid_bytes(view),
            Some([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0].as_slice())
        );
        assert_eq!(
            String::from_utf16(&sid_wide(view, 184).unwrap()).unwrap(),
            "S-1-5-18"
        );
        let converted = LocalSecurity::sid("S-1-5-18").unwrap();
        assert_ne!(equal_sid(view, owned_sid(&converted)), 0);
        // A larger lookup buffer is fine: only the declared length is read.
        let mut padded = system.clone();
        padded.extend([u32::MAX; 14]);
        assert_eq!(
            sid_bytes(SidRef::from_words(&padded).unwrap()).map(<[u8]>::len),
            Some(12)
        );
        // Fifteen sub-authorities is the 68-byte maximum and fits exactly.
        let mut largest = vec![1, 15, 0, 0, 0, 0, 0, 5];
        largest.extend([0xff; 60]);
        assert_eq!(
            sid_bytes(SidRef::from_words(&sid_words(&largest)).unwrap()).map(<[u8]>::len),
            Some(68)
        );
        // Empty, header-only, wrong revision, too many sub-authorities, and a
        // declared sub-authority past the buffer are all refused.
        assert!(SidRef::from_words(&[]).is_none());
        assert!(SidRef::from_words(&sid_words(&[1, 0, 0, 0])).is_none());
        assert!(SidRef::from_words(&sid_words(&[2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])).is_none());
        let mut sixteen = vec![1, 16, 0, 0, 0, 0, 0, 5];
        sixteen.extend([0; 64]);
        assert!(SidRef::from_words(&sid_words(&sixteen)).is_none());
        assert!(SidRef::from_words(&sid_words(&[1, 2, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])).is_none());
        // Revision 1 with zero sub-authorities is an 8-byte SID.
        let bare = sid_words(&[1, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(
            sid_bytes(SidRef::from_words(&bare).unwrap()).map(<[u8]>::len),
            Some(8)
        );
    }

    #[test]
    fn unterminated_drive_root_does_not_call_win32() {
        assert_eq!(drive_type(&[u16::from(b'C'), u16::from(b':')]), 1);
    }

    #[test]
    fn unterminated_directory_sets_invalid_name() {
        assert_eq!(create_directory(&[u16::from(b'C')], None), 0);
        assert_eq!(last_error(), ERROR_INVALID_NAME);
    }

    #[test]
    fn current_token_user_and_exit_code() {
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let user = TokenUserBuffer::query(&token).unwrap();
        let wide = sid_wide(user.sid(), 184).unwrap();
        assert!(String::from_utf16(&wide).unwrap().starts_with("S-1-"));
        // SAFETY: the current-process pseudo-handle is valid for this query
        // and must not be closed.
        let code =
            process_exit_code(unsafe { BorrowedHandle::borrow_raw(current_process()) }).unwrap();
        assert_eq!(code, 259);
        assert!(handle_flags(token.as_handle()).is_ok());
        let _session = active_console_session_id();
    }

    #[test]
    fn capped_sid_without_a_terminator_is_rejected() {
        let sid = LocalSecurity::sid("S-1-5-18").unwrap();
        let error = sid_wide(owned_sid(&sid), 0).unwrap_err();
        assert!(error.raw_os_error().is_none());
    }

    #[test]
    fn created_directory_and_std_file_report_disk_identity() {
        use std::os::windows::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("arx-win32-{}", current_process_id()));
        let _ = std::fs::remove_dir_all(&dir);
        let name: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        assert_ne!(create_directory(&name, None), 0);
        let file_path = dir.join("leaf");
        let file = std::fs::File::create(&file_path).unwrap();
        assert_eq!(file_type(file.as_handle()), 1);
        let info = file_information(file.as_handle()).unwrap();
        assert_eq!(info.nNumberOfLinks, 1);
        drop(file);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unterminated_create_file_does_not_call_win32() {
        let error = create_file(&[], 0, 0, None, false, 0, 0).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(123));
    }

    #[test]
    fn created_file_reports_id_final_path_and_event_wait() {
        use std::io::Read;
        use windows_sys::{
            Wdk::Storage::FileSystem::{
                FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
                FILE_SYNCHRONOUS_IO_NONALERT,
            },
            Win32::{
                Foundation::ERROR_FILE_NOT_FOUND,
                Storage::FileSystem::{
                    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ,
                    FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                    OPEN_EXISTING, SYNCHRONIZE,
                },
            },
        };
        let dir = std::env::temp_dir().join(format!("arx-win32-file-{}", current_process_id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("leaf.txt");
        std::fs::write(&path, b"id").unwrap();
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let created = create_file(
            &name,
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            false,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
        )
        .unwrap();
        let id = file_id(created.as_handle()).unwrap();
        assert_ne!(id.VolumeSerialNumber, 0);
        let standard = file_standard(created.as_handle()).unwrap();
        assert_eq!(standard.EndOfFile, 2);
        assert_eq!(standard.NumberOfLinks, 1);
        assert_eq!(
            file_attribute_tag(created.as_handle()).unwrap().ReparseTag,
            0
        );
        let final_path = final_path_guid(created.as_handle(), 512).unwrap();
        let text = String::from_utf16(&final_path).unwrap();
        assert!(text.starts_with(r"\\?\Volume{"));
        let parent_name: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let parent = create_file(
            &parent_name,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            false,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
        .unwrap();
        let open = |name: &str| {
            nt_open_child(
                parent.as_handle(),
                &name.encode_utf16().collect::<Vec<_>>(),
                FILE_GENERIC_READ,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            )
        };
        let missing = open("missing.txt").unwrap_err();
        assert_eq!(
            missing.raw_os_error(),
            Some(ERROR_FILE_NOT_FOUND.cast_signed())
        );
        let child = open("leaf.txt").unwrap();
        let mut opened = File::from(child);
        let mut body = String::new();
        opened.read_to_string(&mut body).unwrap();
        assert_eq!(body, "id");
        let event = create_event(true, true, false).unwrap();
        assert!(signaled(event.as_handle(), 0).unwrap());
        let _ = system_windows_directory(260).unwrap();
        drop(opened);
        drop(created);
        drop(parent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_info_updates_attributes_and_marks_delete_on_close() {
        use windows_sys::Win32::Storage::FileSystem::{
            CREATE_NEW, DELETE, FILE_ATTRIBUTE_HIDDEN, FILE_DISPOSITION_FLAG_DELETE,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_WRITE_ATTRIBUTES,
        };

        let dir = tempfile::tempdir().unwrap();
        for (leaf, mark) in [
            (
                "classic",
                mark_delete as fn(BorrowedHandle<'_>) -> io::Result<()>,
            ),
            ("extended", |handle| {
                mark_delete_ex(handle, FILE_DISPOSITION_FLAG_DELETE)
            }),
        ] {
            let path = dir.path().join(leaf);
            let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let file = create_file(
                &name,
                DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_DELETE,
                None,
                false,
                CREATE_NEW,
                FILE_ATTRIBUTE_HIDDEN,
            )
            .unwrap();
            let handle = file.as_handle();
            let attributes = || file_attribute_tag(handle).unwrap().FileAttributes;
            assert_ne!(attributes() & FILE_ATTRIBUTE_HIDDEN, 0);
            set_normal_attributes(handle).unwrap();
            assert_eq!(attributes() & FILE_ATTRIBUTE_HIDDEN, 0);
            mark(handle).unwrap();
            assert!(file_standard(handle).unwrap().DeletePending);
            drop(file);
            assert!(!path.try_exists().unwrap());
        }
    }
}
