//! Small Win32 helpers shared by the VM launcher, the tunnel connector, the
//! local endpoint and the ADR 0086 owner-worker launcher. Each helper owns its
//! handles from the moment they exist and states the invariant it relies on.
#![cfg(windows)]
use std::{
    fs::File,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_NAME, GetHandleInformation, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        LocalFree, SetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW,
        },
        EqualSid, GetTokenInformation, PSID, SECURITY_ATTRIBUTES, TOKEN_ACCESS_MASK,
        TOKEN_INFORMATION_CLASS, TOKEN_USER,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, GetDriveTypeW,
        GetFileInformationByHandle, GetFileType,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        RemoteDesktop::WTSGetActiveConsoleSessionId,
        Threading::{
            DeleteProcThreadAttributeList, GetCurrentProcess, GetCurrentProcessId,
            GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
            OpenProcessToken, ResumeThread, UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
};

pub(crate) fn process_signaled(handle: &OwnedHandle, millis: u32) -> io::Result<bool> {
    // SAFETY: the owned process handle is retained throughout the wait.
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
    let mut size = 0;
    // The first query supplies the needed allocation size.
    unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &raw mut size) };
    if size == 0 || size > 65_536 {
        return Err(io::Error::other("unavailable token information"));
    }
    let mut result = vec![0; (size as usize).div_ceil(size_of::<usize>())];
    // The aligned allocation remains alive while its interior SID views are used.
    succeeded(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            result.as_mut_ptr().cast(),
            size,
            &raw mut size,
        )
    })?;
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

/// The calling process id. The call has no failure mode.
#[must_use]
pub(crate) fn current_process_id() -> u32 {
    // SAFETY: `GetCurrentProcessId` reads the calling process and returns a `u32`.
    unsafe { GetCurrentProcessId() }
}

/// `GetLastError` for the calling thread. Call this immediately after the
/// failing Win32 call, before any other Win32 call on this thread.
#[must_use]
pub(crate) fn last_error() -> u32 {
    // SAFETY: `GetLastError` reads thread-local state and returns a code.
    unsafe { GetLastError() }
}

/// `EqualSid`'s `BOOL`. `FALSE` means the SIDs differ or one is not a valid SID.
/// `GetLastError` is left as this call set it.
#[must_use]
pub(crate) fn equal_sid(left: PSID, right: PSID) -> i32 {
    // SAFETY: both pointers are borrowed for the call. `EqualSid` does not
    // retain them. Null is rejected by the API; a non-SID pointer is the
    // caller's invariant, the same one every direct `EqualSid` site already had.
    unsafe { EqualSid(left, right) }
}

/// The `Sid` pointer inside a `TokenUser` buffer from [`token_data`].
/// A buffer shorter than `TOKEN_USER` yields null. The pointer is valid only
/// while `data` is alive.
#[must_use]
pub(crate) fn token_user_sid(data: &[usize]) -> PSID {
    if size_of_val(data) < size_of::<TOKEN_USER>() {
        return null_mut();
    }
    // SAFETY: `data` is usize-aligned and large enough to hold `TOKEN_USER`.
    // The read copies the `Sid` pointer out of that prefix; it does not
    // dereference the SID bytes.
    unsafe { (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid }
}

/// UTF-16 units of `ConvertSidToStringSidW`, without the terminator.
/// Failure of the conversion is `last_os_error` and leaves `GetLastError` in
/// that error. No NUL inside `max_units` is an error. The `LocalAlloc` buffer
/// is freed before this returns.
#[must_use = "the converted SID text or the conversion error"]
pub(crate) fn sid_wide(sid: PSID, max_units: usize) -> io::Result<Vec<u16>> {
    let mut text = null_mut();
    // SAFETY: `sid` is borrowed for the call. Success transfers one `LocalAlloc`
    // string, copied below and freed by `LocalAlloc`'s drop before return.
    // A failed conversion allocates nothing. `GetLastError` is read only on
    // that failure, before any later Win32 call.
    let copied = unsafe {
        if ConvertSidToStringSidW(sid, &raw mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        if text.is_null() {
            return Err(io::Error::other("sid string"));
        }
        let owned = LocalAlloc::from_api(text.cast());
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

/// `GetDriveTypeW`. `root` must be NUL-terminated. A missing terminator
/// returns `1` (`DRIVE_NO_ROOT_DIR`) and does not call Win32.
#[must_use]
pub(crate) fn drive_type(root: &[u16]) -> u32 {
    // SAFETY: a missing NUL never reaches `GetDriveTypeW`. A terminated root
    // is borrowed for the call.
    unsafe {
        if root.last() != Some(&0) {
            return 1;
        }
        GetDriveTypeW(root.as_ptr())
    }
}

/// `CreateDirectoryW`'s `BOOL`. Attributes, when present, are borrowed for the
/// call. A missing NUL sets `ERROR_INVALID_NAME` and returns `0`.
#[must_use]
pub(crate) fn create_directory(name: &[u16], security: Option<&SECURITY_ATTRIBUTES>) -> i32 {
    // SAFETY: the path and optional attributes live through the call. The API
    // copies what it needs before returning, so the caller may free the
    // descriptor afterwards.
    unsafe {
        if name.last() != Some(&0) {
            SetLastError(ERROR_INVALID_NAME);
            return 0;
        }
        CreateDirectoryW(name.as_ptr(), security.map_or(null(), std::ptr::from_ref))
    }
}

/// `GetFileType`. `FILE_TYPE_UNKNOWN` (`0`) reports a handle the kernel rejected.
#[must_use]
pub(crate) fn file_type(handle: HANDLE) -> u32 {
    // SAFETY: the kernel validates `handle`. The call does not retain it.
    unsafe { GetFileType(handle) }
}

/// `GetFileInformationByHandle`. `None` is an API failure and leaves
/// `GetLastError` as that call set it.
#[must_use = "none means the file query failed"]
pub(crate) fn file_information(handle: HANDLE) -> Option<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `info` is a live out-buffer. The kernel validates `handle`.
    let ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
    if ok == 0 { None } else { Some(info) }
}

/// `GetHandleInformation`. Failure is `last_os_error` from that call.
#[must_use = "the handle flags or the query error"]
pub(crate) fn handle_flags(handle: HANDLE) -> io::Result<u32> {
    let mut flags = 0;
    // SAFETY: `flags` is a live out `u32`. The kernel validates `handle`.
    succeeded(unsafe { GetHandleInformation(handle, &raw mut flags) })?;
    Ok(flags)
}

/// `GetExitCodeProcess`, including `STILL_ACTIVE` (`259`) for a live process.
#[must_use = "the process exit code or the query error"]
pub(crate) fn process_exit_code(process: HANDLE) -> io::Result<u32> {
    let mut code = 0;
    // SAFETY: `code` is a live out `u32`. The kernel validates `process`.
    succeeded(unsafe { GetExitCodeProcess(process, &raw mut code) })?;
    Ok(code)
}

/// `ResumeThread`. `u32::MAX` is failure and leaves `GetLastError` set.
#[must_use]
pub(crate) fn resume_thread(thread: HANDLE) -> u32 {
    // SAFETY: the kernel validates `thread`. A resumed thread is the caller's
    // owned initial-thread handle.
    unsafe { ResumeThread(thread) }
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

/// Owns one `LocalAlloc` pointer. `Drop` calls `LocalFree`. Null is a no-op.
struct LocalAlloc(*mut core::ffi::c_void);

impl LocalAlloc {
    fn from_api(ptr: *mut core::ffi::c_void) -> Self {
        Self(ptr)
    }

    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0
    }
}

impl Drop for LocalAlloc {
    fn drop(&mut self) {
        // SAFETY: null, or the unique `LocalAlloc` pointer transferred by a
        // Win32 conversion. `LocalFree(null)` is a documented no-op.
        unsafe { LocalFree(self.0) };
    }
}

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

    pub(crate) fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0
    }

    #[must_use = "the security attributes borrow this descriptor"]
    pub(crate) fn attributes(&self) -> io::Result<SECURITY_ATTRIBUTES> {
        Ok(SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        })
    }
}

impl Drop for LocalSecurity {
    fn drop(&mut self) {
        // The conversion allocated this descriptor with LocalAlloc.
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
    let attributes = descriptor.map(LocalSecurity::attributes).transpose()?;
    // The string, descriptor and optional attributes live through the call.
    // A successful call transfers a fresh handle.
    unsafe {
        owned(CreateFileW(
            name.as_ptr(),
            access,
            share,
            attributes.as_ref().map_or(null(), std::ptr::from_ref),
            disposition,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        ))
        .map(File::from)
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
    let mut attributes = descriptor.attributes()?;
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
    // The socket is borrowed and the i32 matches the WinSock option payload.
    unsafe {
        if setsockopt(
            socket.as_raw_socket() as usize,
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
        let mut bytes = 0;
        // The first call obtains the required size.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &raw mut bytes) };
        if bytes == 0 || bytes > 65_536 {
            return Err(io::Error::other("invalid attribute list size"));
        }
        let mut storage = vec![0; bytes.div_ceil(size_of::<usize>())];
        // The heap allocation is aligned and lives until DeleteProcThreadAttributeList.
        succeeded(unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &raw mut bytes)
        })?;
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

/// One `GetExtendedTcpTable` listener snapshot (`TCP_TABLE_OWNER_PID_LISTENER`)
/// for `family` (`AF_INET` 2 or `AF_INET6` 23), as rows of `row_words` 32-bit
/// words without the leading count. Table churn between the sizing call and
/// the read, an oversize table or a short read is an error, never a partial
/// table.
pub(crate) fn tcp_listener_table(family: u32, row_words: usize) -> io::Result<Vec<u32>> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    const OWNER_PID_LISTENER: i32 = 3;
    let refused = || io::Error::new(io::ErrorKind::InvalidData, "listener table unavailable");
    let mut bytes = 0;
    // Call once for the size and refuse table churn, oversize or short reads.
    let sizing = unsafe {
        GetExtendedTcpTable(null_mut(), &raw mut bytes, 0, family, OWNER_PID_LISTENER, 0)
    };
    if sizing != ERROR_INSUFFICIENT_BUFFER || !(4..=1024 * 1024).contains(&bytes) {
        return Err(refused());
    }
    let capacity = bytes as usize;
    let mut data = vec![0u32; capacity.div_ceil(4)];
    let result = unsafe {
        GetExtendedTcpTable(
            data.as_mut_ptr().cast(),
            &raw mut bytes,
            0,
            family,
            OWNER_PID_LISTENER,
            0,
        )
    };
    let words = (data[0] as usize)
        .checked_mul(row_words)
        .ok_or_else(refused)?;
    let needed = words
        .checked_add(1)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(refused)?;
    if result != 0 || bytes as usize > capacity || needed > bytes as usize {
        return Err(refused());
    }
    data.truncate(words + 1);
    data.remove(0);
    Ok(data)
}

// Win32_NetworkManagement_IpHelper is outside the manifest fence.
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut std::ffi::c_void,
        size: *mut u32,
        order: windows_sys::core::BOOL,
        family: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::{TOKEN_QUERY, TokenUser};

    #[test]
    fn current_process_id_matches_std() {
        assert_eq!(current_process_id(), std::process::id());
    }

    #[test]
    fn system_sid_round_trips_and_compares() {
        let sid = LocalSecurity::sid("S-1-5-18").unwrap();
        let other = LocalSecurity::sid("S-1-5-18").unwrap();
        let local = LocalSecurity::sid("S-1-5-19").unwrap();
        let wide = sid_wide(sid.as_ptr().cast(), 184).unwrap();
        assert_eq!(String::from_utf16(&wide).unwrap(), "S-1-5-18");
        assert_ne!(equal_sid(sid.as_ptr().cast(), other.as_ptr().cast()), 0);
        assert_eq!(equal_sid(sid.as_ptr().cast(), local.as_ptr().cast()), 0);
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
        let data = token_data(&token, TokenUser).unwrap();
        let sid = token_user_sid(&data);
        let wide = sid_wide(sid, 184).unwrap();
        assert!(String::from_utf16(&wide).unwrap().starts_with("S-1-"));
        assert!(token_user_sid(&[]).is_null());
        assert_eq!(process_exit_code(current_process()).unwrap(), 259);
        assert!(handle_flags(token.as_raw_handle()).is_ok());
        assert_eq!(resume_thread(null_mut()), u32::MAX);
        let _session = active_console_session_id();
    }

    #[test]
    fn capped_sid_without_a_terminator_is_rejected() {
        let sid = LocalSecurity::sid("S-1-5-18").unwrap();
        let error = sid_wide(sid.as_ptr().cast(), 0).unwrap_err();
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
        assert_eq!(file_type(file.as_raw_handle()), 1);
        let info = file_information(file.as_raw_handle()).unwrap();
        assert_eq!(info.nNumberOfLinks, 1);
        drop(file);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
