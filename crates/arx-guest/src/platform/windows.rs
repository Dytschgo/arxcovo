//! Windows guest service. Only the dispatcher owns the protocol endpoint.
//! Launch workers can create a suspended child but cannot run it or hold the port.

use std::cell::Cell;
use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use arx_guest::{MAX_SCRIPT, ScriptExecution, ScriptExecutor, ScriptOutcome};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_NO_TOKEN, ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, GENERIC_ALL,
        GENERIC_WRITE, HANDLE, LUID, LocalFree,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, AccessCheck,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_OBJECT_TYPE,
        },
        CreateRestrictedToken, CreateWellKnownSid, DACL_SECURITY_INFORMATION, DuplicateTokenEx,
        EqualSid, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl,
        GetSecurityDescriptorOwner, GetSecurityDescriptorSacl, GetTokenInformation,
        IsTokenRestricted, IsWellKnownSid, LABEL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
        LookupAccountNameW, LookupPrivilegeValueW, OBJECT_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SID,
        SID_AND_ATTRIBUTES, SYSTEM_MANDATORY_LABEL_ACE, SecurityImpersonation,
        SetKernelObjectSecurity, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE,
        TOKEN_GROUPS, TOKEN_IMPERSONATE, TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN,
        TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
        TokenDefaultDacl, TokenElevation, TokenElevationType, TokenElevationTypeDefault,
        TokenGroups, TokenImpersonation, TokenIntegrityLevel, TokenLinkedToken, TokenOwner,
        TokenPrimary, TokenPrivileges, TokenSessionId, TokenType, TokenUser, WELL_KNOWN_SID_TYPE,
        WinBuiltinAdministratorsSid, WinBuiltinBackupOperatorsSid, WinBuiltinPowerUsersSid,
        WinLocalAccountAndAdministratorSid, WinLocalServiceSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        CreateDirectoryW, DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileAttributeTagInfo,
        GetFileInformationByHandleEx, READ_CONTROL, SetFileAttributesW, WRITE_DAC, WRITE_OWNER,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_BASIC_LIMIT_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        LibraryLoader::GetModuleFileNameW,
        SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW},
        SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, MAXIMUM_ALLOWED, SECURITY_MANDATORY_LOW_RID,
            SECURITY_MANDATORY_SYSTEM_RID, SID_MAX_SUB_AUTHORITIES,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
            GetCurrentThread, GetExitCodeProcess, InitializeProcThreadAttributeList,
            LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, OpenProcessToken, OpenThreadToken,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            PROCESS_CREATE_PROCESS, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_INFORMATION,
            PROCESS_VM_OPERATION, PROCESS_VM_WRITE, ResumeThread, STARTF_USESTDHANDLES,
            STARTUPINFOEXW, STARTUPINFOW, SetThreadToken, UpdateProcThreadAttribute,
        },
    },
};

mod dispatcher;
#[cfg(test)]
mod ffi_tests;
mod named_pipe;
mod native;
mod overlapped;
mod policy;
mod scm;
#[cfg(test)]
mod tests;

pub(crate) use dispatcher::serve_service;
use named_pipe::stdin_pipe;
#[cfg(test)]
use native::cancel_deadline;
use native::{
    Bounded, HandleInheritance, Wait, bounded, handle, join_ready, millis_left, open_existing,
    signaled, succeeded, wait_for, wide,
};
use overlapped::TransferError;
use policy::{POLICY_VALUES, PolicyValue, policy_conflict};
use scm::check_scm;

const SERVICE_NAME: &[u16] = &[97, 114, 120, 45, 103, 117, 101, 115, 116, 0];
const MAX_PATH_UNITS: usize = 1024;
const CLEANUP_BUDGET: Duration = Duration::from_secs(2);
const CLEANUP_UNKNOWN: &str = "script cleanup unverified";

const JOB_PROCESSES: u32 = 16;
const JOB_PROCESS_MEMORY: usize = 256 * 1024 * 1024;
const JOB_MEMORY: usize = 512 * 1024 * 1024;
const JOB_FLAGS: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
    | JOB_OBJECT_LIMIT_JOB_MEMORY;
// The wrapper uses no cmdlets, so it never triggers module discovery. Windows
// PowerShell 5.1 appends Program Files and Documents to any inherited
// PSModulePath. Resetting it here keeps the caller's command discovery
// system-only ($PSHOME\Modules).
const WRAPPER: &str = "$ErrorActionPreference='Stop'; try { \
    $env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules'); \
    $inputStream=[Console]::OpenStandardInput(); \
    $bytes=[byte[]]::new(4097); $length=0; \
    while ($length -lt $bytes.Length) { \
        $read=$inputStream.Read($bytes,$length,$bytes.Length-$length); \
        if ($read -eq 0) { break }; $length+=$read \
    }; \
    if ($length -eq 0 -or $length -eq $bytes.Length) { exit 1 }; \
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes,0,$length); \
    if ($text.IndexOf([char]0) -ge 0) { exit 1 }; \
    & ([scriptblock]::Create($text)); \
    if ($?) { exit 0 }; exit 1 \
} catch { exit 1 }";
const _: () = assert!(MAX_SCRIPT == 4096);

fn refused() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn must(value: bool) -> io::Result<()> {
    if value { Ok(()) } else { Err(refused()) }
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut units: Vec<_> = path.as_os_str().encode_wide().collect();
    must(path.is_absolute() && units.len() < MAX_PATH_UNITS && !units.contains(&0))?;
    units.push(0);
    Ok(units)
}

#[derive(Clone, Copy)]
enum SystemPath {
    Windows,
    System,
    Executable,
}

fn fixed_path(path: SystemPath) -> io::Result<PathBuf> {
    let mut buf = [0; MAX_PATH_UNITS];
    let capacity = u32::try_from(buf.len()).expect("path buffer fits in u32");
    let out = buf.as_mut_ptr();
    // SAFETY: all three queries receive the same bounded, writable UTF-16
    // storage. A null module selects the current executable.
    let count = unsafe {
        match path {
            SystemPath::Windows => GetWindowsDirectoryW(out, capacity),
            SystemPath::System => GetSystemDirectoryW(out, capacity),
            SystemPath::Executable => GetModuleFileNameW(null_mut(), out, capacity),
        }
    } as usize;
    must((1..buf.len()).contains(&count) && !buf[..count].contains(&0))?;
    let path = PathBuf::from(String::from_utf16(&buf[..count]).map_err(|_| refused())?);
    must(path.is_absolute())?;
    Ok(path)
}

fn system_paths() -> io::Result<(PathBuf, PathBuf)> {
    let windows = fixed_path(SystemPath::Windows)?;
    let system = fixed_path(SystemPath::System)?;
    must(
        windows
            .join("System32")
            .to_str()
            .zip(system.to_str())
            .is_some_and(|(expected, actual)| expected.eq_ignore_ascii_case(actual))
            && cfg!(target_arch = "x86_64"),
    )?;
    Ok((windows, system))
}

#[derive(Clone, Copy)]
enum TokenSource<'a> {
    CurrentProcess,
    CurrentThread,
    Process(BorrowedHandle<'a>),
    Thread(BorrowedHandle<'a>),
    Impersonation(BorrowedHandle<'a>),
}

fn open_token(source: TokenSource<'_>, access: u32) -> io::Result<OwnedHandle> {
    let mut raw = null_mut();
    // SAFETY: inputs are live borrowed handles or current pseudo handles. All
    // operations write one owned token handle to the initialized slot on success.
    unsafe {
        let result = succeeded(match source {
            TokenSource::CurrentProcess => {
                OpenProcessToken(GetCurrentProcess(), access, &raw mut raw)
            }
            TokenSource::CurrentThread => {
                OpenThreadToken(GetCurrentThread(), access, 1, &raw mut raw)
            }
            TokenSource::Process(process) => {
                OpenProcessToken(process.as_raw_handle(), access, &raw mut raw)
            }
            TokenSource::Thread(thread) => {
                OpenThreadToken(thread.as_raw_handle(), access, 1, &raw mut raw)
            }
            TokenSource::Impersonation(token) => DuplicateTokenEx(
                token.as_raw_handle(),
                access,
                null(),
                SecurityImpersonation,
                TokenImpersonation,
                &raw mut raw,
            ),
        });
        opened_token(result, || handle(raw))
    }
}

fn opened_token(
    result: io::Result<()>,
    adopt: impl FnOnce() -> io::Result<OwnedHandle>,
) -> io::Result<OwnedHandle> {
    result?;
    // Only a failed native open may report ERROR_NO_TOKEN. If it succeeded
    // with an invalid output, reject it independently of the last error.
    adopt().map_err(|_| refused())
}

#[derive(Clone, Copy)]
#[repr(i32)]
enum TokenBufferClass {
    User = TokenUser,
    Groups = TokenGroups,
    Privileges = TokenPrivileges,
    Integrity = TokenIntegrityLevel,
    Owner = TokenOwner,
    DefaultDacl = TokenDefaultDacl,
}

#[derive(Clone, Copy)]
#[repr(i32)]
enum TokenDwordClass {
    Elevation = TokenElevation,
    ElevationType = TokenElevationType,
    SessionId = TokenSessionId,
    Type = TokenType,
}

enum TokenOutput<'a> {
    Buffer(TokenBufferClass, &'a mut [usize]),
    Dword(TokenDwordClass, &'a mut u32),
    Linked(&'a mut Option<OwnedHandle>),
}

fn token_information(
    token: &OwnedHandle,
    mut output: TokenOutput<'_>,
    bytes: &mut u32,
) -> io::Result<()> {
    let mut raw_linked = TOKEN_LINKED_TOKEN::default();
    let (class, out, capacity) = match &mut output {
        TokenOutput::Buffer(class, buffer) => {
            let out = if buffer.is_empty() {
                null_mut()
            } else {
                buffer.as_mut_ptr().cast()
            };
            (
                *class as TOKEN_INFORMATION_CLASS,
                out,
                (*bytes as usize).min(size_of_val(*buffer)),
            )
        }
        TokenOutput::Dword(class, value) => (
            *class as TOKEN_INFORMATION_CLASS,
            std::ptr::from_mut(*value).cast(),
            size_of::<u32>(),
        ),
        TokenOutput::Linked(_) => (
            TokenLinkedToken,
            (&raw mut raw_linked).cast(),
            size_of::<TOKEN_LINKED_TOKEN>(),
        ),
    };
    let capacity = u32::try_from(capacity).expect("token buffer size fits in u32");
    // SAFETY: each output supplies aligned writable storage of its declared
    // size, or a null pointer and zero capacity for a size query. The handle and
    // all outputs remain live until Win32 returns. A successful TokenLinkedToken
    // query transfers ownership of the returned handle to this call site.
    unsafe {
        succeeded(GetTokenInformation(
            token.as_raw_handle(),
            class,
            out,
            capacity,
            bytes,
        ))?;
        if let TokenOutput::Linked(owner) = output {
            *owner = handle(raw_linked.LinkedToken).ok();
        }
    }
    Ok(())
}

struct TokenBuffer {
    words: Vec<usize>,
    bytes: usize,
    class: TokenBufferClass,
}

impl TokenBuffer {
    #[cfg(test)]
    fn as_ptr(&self) -> *const usize {
        self.words.as_ptr()
    }

    // The variable data starts at the pointer in the native header.
    fn embedded_bytes(&self) -> io::Result<&[u8]> {
        const {
            assert!(offset_of!(TOKEN_USER, User.Sid) == 0);
            assert!(offset_of!(TOKEN_OWNER, Owner) == 0);
            assert!(offset_of!(TOKEN_MANDATORY_LABEL, Label.Sid) == 0);
            assert!(offset_of!(TOKEN_DEFAULT_DACL, DefaultDacl) == 0);
        }
        let base = self.words.as_ptr();
        let address = *self.words.first().ok_or_else(refused)?;
        let offset = address.checked_sub(base.addr()).ok_or_else(refused)?;
        let bytes = self.bytes.min(size_of_val(self.words.as_slice()));
        must(
            (size_of::<usize>()..bytes).contains(&offset)
                && offset.is_multiple_of(align_of::<u32>()),
        )?;
        // SAFETY: the word allocation is initialized. Rebase the checked offset
        // on that allocation's provenance and bound the view by the query length.
        Ok(unsafe { std::slice::from_raw_parts(base.byte_add(offset).cast(), bytes - offset) })
    }

    fn sid(&self) -> io::Result<Sid<'_>> {
        must(matches!(
            self.class,
            TokenBufferClass::User | TokenBufferClass::Owner | TokenBufferClass::Integrity
        ))?;
        Sid::parse(self.embedded_bytes()?)
    }
}

fn token_buffer(token: &OwnedHandle, class: TokenBufferClass) -> io::Result<TokenBuffer> {
    let mut bytes = 0;
    let _ = token_information(token, TokenOutput::Buffer(class, &mut []), &mut bytes);
    must((1..=65536).contains(&bytes))?;
    let capacity = bytes;
    let mut words = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    token_information(token, TokenOutput::Buffer(class, &mut words), &mut bytes)?;
    must((1..=capacity).contains(&bytes))?;
    Ok(TokenBuffer {
        words,
        bytes: bytes as usize,
        class,
    })
}

fn token_dword(token: &OwnedHandle, class: TokenDwordClass) -> io::Result<u32> {
    let mut value = 0;
    token_information(token, TokenOutput::Dword(class, &mut value), &mut 0)?;
    Ok(value)
}

fn sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<[u32; 17]> {
    let mut buffer = [0u32; 17];
    let mut bytes = u32::try_from(size_of_val(&buffer)).expect("size fits in u32");
    // SAFETY: aligned SECURITY_MAX_SID_SIZE output, no domain needed.
    succeeded(unsafe {
        CreateWellKnownSid(kind, null_mut(), buffer.as_mut_ptr().cast(), &raw mut bytes)
    })?;
    Ok(buffer)
}

fn service_sid() -> io::Result<[u32; 17]> {
    let name = wide(r"NT SERVICE\arx-guest");
    let mut buffer = [0u32; 17];
    let mut bytes = u32::try_from(size_of_val(&buffer)).expect("size fits in u32");
    let mut domain = [0; 64];
    let mut domain_len = u32::try_from(domain.len()).expect("domain buffer fits in u32");
    let mut use_type = 0;
    // SAFETY: fixed local account name and bounded output buffers.
    succeeded(unsafe {
        LookupAccountNameW(
            null(),
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &raw mut bytes,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut use_type,
        )
    })?;
    Ok(buffer)
}

#[derive(PartialEq, Eq)]
struct Sid<'a>(&'a [u8]);

impl<'a> Sid<'a> {
    const HEADER: usize = offset_of!(SID, SubAuthority);

    fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let [1, count, ..] = bytes else {
            return Err(refused());
        };
        must(u32::from(*count) <= SID_MAX_SUB_AUTHORITIES)?;
        let len = Self::HEADER + usize::from(*count) * size_of::<u32>();
        Ok(Self(bytes.get(..len).ok_or_else(refused)?))
    }

    fn psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    fn single_rid(&self) -> io::Result<u32> {
        let rid = self.0[Self::HEADER..].try_into().map_err(|_| refused())?;
        Ok(u32::from_le_bytes(rid))
    }
}

fn token_user_is(token: &OwnedHandle, kind: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let user = token_buffer(token, TokenBufferClass::User)?;
    let known = sid(kind)?.map(u32::to_le_bytes);
    Ok(user.sid()? == Sid::parse(known.as_flattened())?)
}

/// An entry in a Windows token buffer prefixed by a DWORD count.
///
/// # Safety
/// The entry must be nonzero-sized, contain no interior mutability, and be
/// valid for all initialized bit patterns. Its offset must be the documented
/// trailing-array offset of the native structure.
unsafe trait TokenEntry: Copy {
    const OFFSET: usize;
}

// SAFETY: the entry contains only a raw pointer and DWORD attributes.
unsafe impl TokenEntry for SID_AND_ATTRIBUTES {
    const OFFSET: usize = offset_of!(TOKEN_GROUPS, Groups);
}

// SAFETY: the LUID and attributes contain only integer fields.
unsafe impl TokenEntry for LUID_AND_ATTRIBUTES {
    const OFFSET: usize = offset_of!(TOKEN_PRIVILEGES, Privileges);
}

fn token_entries<T: TokenEntry>(buffer: &TokenBuffer) -> io::Result<&[T]> {
    const {
        assert!(T::OFFSET.is_multiple_of(align_of::<T>()));
        assert!(align_of::<T>() <= align_of::<usize>());
    }
    let bytes = buffer.bytes.min(size_of_val(buffer.words.as_slice()));
    must(bytes >= size_of::<u32>())?;
    let base = buffer.words.as_ptr();
    // SAFETY: a nonempty word buffer covers the count. T is valid for any
    // initialized bits. Bound the array and offset the original allocation
    // pointer so it covers the entire trailing array.
    unsafe {
        let count = *base.cast::<u32>() as usize;
        if count == 0 {
            return Ok(&[]);
        }
        let remaining = bytes.checked_sub(T::OFFSET).ok_or_else(refused)?;
        must(count <= remaining / size_of::<T>())?;
        Ok(std::slice::from_raw_parts(
            base.byte_add(T::OFFSET).cast(),
            count,
        ))
    }
}

fn group_attributes(token: &OwnedHandle, sid: PSID) -> io::Result<Option<u32>> {
    let buffer = token_buffer(token, TokenBufferClass::Groups)?;
    Ok(token_entries::<SID_AND_ATTRIBUTES>(&buffer)?
        .iter()
        .find_map(|group| {
            // SAFETY: both SIDs remain live during the comparison.
            (unsafe { EqualSid(group.Sid, sid) } != 0).then_some(group.Attributes)
        }))
}

const GROUP_ENABLED: u32 = 0x0000_0004;
const GROUP_DENY_ONLY: u32 = 0x0000_0010;
const GROUP_INTEGRITY: u32 = 0x0000_0020;
const LABEL_NO_WRITE_UP: u32 = 1;
// CreateRestrictedToken preserves the source handle's access rights.
const TOKEN_SOURCE_ACCESS: u32 =
    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY;

fn integrity_rid(token: &OwnedHandle) -> io::Result<u32> {
    token_buffer(token, TokenBufferClass::Integrity)?
        .sid()?
        .single_rid()
}

/// SCM starts `LocalService` processes at System integrity. Medium or High would
/// mean the binary is not running as the provisioned built-in service.
fn authority_integrity_ok(rid: u32) -> bool {
    rid == SECURITY_MANDATORY_SYSTEM_RID as u32
}

fn privilege_entries(buffer: &TokenBuffer) -> io::Result<&[LUID_AND_ATTRIBUTES]> {
    token_entries(buffer)
}

fn only_privileges(token: &OwnedHandle, names: &[&str]) -> io::Result<()> {
    let mut allowed = Vec::with_capacity(names.len());
    for name in names {
        let name = wide(name);
        let mut luid = LUID::default();
        // SAFETY: terminated local privilege name and writable LUID.
        succeeded(unsafe { LookupPrivilegeValueW(null(), name.as_ptr(), &raw mut luid) })?;
        allowed.push(luid);
    }
    let buffer = token_buffer(token, TokenBufferClass::Privileges)?;
    must(privilege_entries(&buffer)?.iter().all(|entry| {
        allowed
            .iter()
            .any(|luid| entry.Luid.HighPart == luid.HighPart && entry.Luid.LowPart == luid.LowPart)
    }))
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut raw = null_mut();
    // SAFETY: callers provide a valid SID from a live buffer. On success Windows
    // returns a NUL-terminated string to read before releasing it with LocalFree.
    let text = unsafe {
        succeeded(ConvertSidToStringSidW(sid, &raw mut raw))?;
        let len = (0..256).position(|i| *raw.add(i) == 0);
        let text = len.map(|len| String::from_utf16(std::slice::from_raw_parts(raw, len)));
        LocalFree(raw.cast());
        text
    };
    match text {
        Some(Ok(text)) if text.starts_with("S-1-") => Ok(text),
        _ => Err(refused()),
    }
}

fn token_user_string(token: &OwnedHandle) -> io::Result<String> {
    let user = token_buffer(token, TokenBufferClass::User)?;
    sid_string(user.sid()?.psid())
}

fn token_owner_is_user(token: &OwnedHandle) -> io::Result<bool> {
    let owner = token_buffer(token, TokenBufferClass::Owner)?;
    let user = token_buffer(token, TokenBufferClass::User)?;
    Ok(owner.sid()? == user.sid()?)
}

/// The script token's default DACL: SYSTEM and the token user only. Without it
/// a child can fail console start-up (0xC0000142) on objects it creates itself.
fn default_dacl_sddl(user: &str) -> String {
    format!("D:(A;;GA;;;SY)(A;;GA;;;{user})")
}

fn allowed_ace_sid(bytes: &[u8]) -> io::Result<(Sid<'_>, &[u8])> {
    const SID_START: usize = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    const { assert!(SID_START == 8) }
    let [kind, 0, lo, hi, a, b, c, d, ..] = *bytes else {
        return Err(refused());
    };
    let size = usize::from(u16::from_le_bytes([lo, hi]));
    must(
        u32::from(kind) == ACCESS_ALLOWED_ACE_TYPE
            && u32::from_le_bytes([a, b, c, d]) == GENERIC_ALL
            && size >= SID_START + Sid::HEADER + size_of::<u32>()
            && size.is_multiple_of(align_of::<u32>()),
    )?;
    let (ace, rest) = bytes.split_at_checked(size).ok_or_else(refused)?;
    Ok((Sid::parse(&ace[SID_START..])?, rest))
}

fn verify_default_dacl(token: &OwnedHandle) -> io::Result<()> {
    // S-1-5-18, with the NT authority and the LocalSystem RID.
    const SYSTEM: Sid<'static> = Sid(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    const { assert!(offset_of!(ACL, AclSize) == 2 && offset_of!(ACL, AceCount) == 4) }
    let buffer = token_buffer(token, TokenBufferClass::DefaultDacl)?;
    let bytes = buffer.embedded_bytes()?;
    let [_, _, lo, hi, 2, 0, ..] = *bytes else {
        return Err(refused());
    };
    let size = usize::from(u16::from_le_bytes([lo, hi]));
    let (first, rest) = allowed_ace_sid(bytes.get(size_of::<ACL>()..size).ok_or_else(refused)?)?;
    let (second, _) = allowed_ace_sid(rest)?;
    let user = token_buffer(token, TokenBufferClass::User)?;
    let user = user.sid()?;
    must(
        user != SYSTEM
            && ((first == SYSTEM && second == user) || (first == user && second == SYSTEM)),
    )
}

fn no_thread_token(thread: Option<BorrowedHandle<'_>>) -> io::Result<()> {
    let source = thread.map_or(TokenSource::CurrentThread, TokenSource::Thread);
    match open_token(source, TOKEN_QUERY) {
        Ok(_) => Err(refused()),
        Err(error) => must(error.raw_os_error() == Some(ERROR_NO_TOKEN.cast_signed())),
    }
}

fn elevation_type_ok(kind: u32) -> bool {
    kind == TokenElevationTypeDefault as u32
}

fn no_linked_token(token: &OwnedHandle) -> io::Result<()> {
    // Primary check: only a default-type token has no UAC split partner.
    must(elevation_type_ok(token_dword(
        token,
        TokenDwordClass::ElevationType,
    )?))?;
    let mut linked = None;
    let query = token_information(token, TokenOutput::Linked(&mut linked), &mut 0);
    check_linked_token(query.map(|()| linked))
}

fn check_linked_token(query: io::Result<Option<OwnedHandle>>) -> io::Result<()> {
    // Failure codes vary by token origin. Any success refuses and releases
    // the returned handle when present.
    match query {
        Ok(linked) => {
            drop(linked);
            Err(refused())
        }
        Err(_) => Ok(()),
    }
}

/// Groups that become deny-only in every script token. `CreateRestrictedToken`
/// ignores entries the source token does not contain.
const DENY_ONLY_GROUPS: [WELL_KNOWN_SID_TYPE; 4] = [
    WinBuiltinAdministratorsSid,
    WinLocalAccountAndAdministratorSid,
    WinBuiltinPowerUsersSid,
    WinBuiltinBackupOperatorsSid,
];

/// ADR 0059 script identity: a Low-integrity primary token derived from the
/// caller's token, with sensitive groups deny-only, every privilege deleted and
/// an explicit default DACL. There are no restricting SIDs: the designed
/// `WRITE_RESTRICTED` profile cannot start the PowerShell CLR (0x80070005).
fn restrict_token(source: &OwnedHandle, deny_only: &[PSID]) -> io::Result<OwnedHandle> {
    #[repr(C)]
    struct LowIntegrityLabel {
        header: TOKEN_MANDATORY_LABEL,
        sid: [u32; 3],
    }

    let mut groups = Vec::with_capacity(DENY_ONLY_GROUPS.len());
    for kind in DENY_ONLY_GROUPS {
        groups.push(sid(kind)?);
    }
    let disabled: Vec<_> = groups
        .iter_mut()
        .map(|group| -> PSID { group.as_mut_ptr().cast() })
        .chain(deny_only.iter().copied())
        .map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        })
        .collect();
    let privileges = token_buffer(source, TokenBufferClass::Privileges)?;
    let delete = privilege_entries(&privileges)?;
    let mut raw = null_mut();
    let disabled_len = u32::try_from(disabled.len()).map_err(io::Error::other)?;
    let delete_len = u32::try_from(delete.len()).map_err(io::Error::other)?;
    // SAFETY: the source handle, SID buffers and arrays live through creation.
    // Own the returned handle before configuring it so any later error closes
    // it. The label and its SID occupy one allocation covering the declared
    // input size. The owner SID and default ACL also outlive their setters.
    let token = unsafe {
        succeeded(CreateRestrictedToken(
            source.as_raw_handle(),
            0,
            disabled_len,
            disabled.as_ptr(),
            delete_len,
            delete.as_ptr(),
            0,
            null(),
            &raw mut raw,
        ))?;
        let token = handle(raw)?;
        // S-1-16-4096, with one subauthority in a SID of known size.
        let mut low = LowIntegrityLabel {
            header: TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: null_mut(),
                    Attributes: GROUP_INTEGRITY,
                },
            },
            sid: [
                u32::from_le_bytes([1, 1, 0, 0]),
                u32::from_le_bytes([0, 0, 0, 16]),
                SECURITY_MANDATORY_LOW_RID as u32,
            ],
        };
        let label = &raw mut low;
        (*label).header.Label.Sid = (&raw mut (*label).sid).cast();
        let label_size = offset_of!(LowIntegrityLabel, sid) + size_of::<[u32; 3]>();
        succeeded(SetTokenInformation(
            token.as_raw_handle(),
            TokenIntegrityLevel,
            label.cast(),
            u32::try_from(label_size).expect("size fits in u32"),
        ))?;
        // An elevated administrator token defaults object ownership to its
        // deny-only Administrators group. Own script objects as the user.
        let user = token_buffer(&token, TokenBufferClass::User)?;
        let owner = TOKEN_OWNER {
            Owner: user.sid()?.psid(),
        };
        succeeded(SetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            (&raw const owner).cast(),
            u32::try_from(size_of_val(&owner)).expect("size fits in u32"),
        ))?;
        let dacl = Descriptor::from_sddl(&default_dacl_sddl(&sid_string(owner.Owner)?))?;
        let default = TOKEN_DEFAULT_DACL {
            DefaultDacl: dacl.dacl()?,
        };
        succeeded(SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const default).cast(),
            u32::try_from(size_of_val(&default)).expect("size fits in u32"),
        ))?;
        token
    };
    verify_restrictions(&token)?;
    Ok(token)
}

fn no_restricting_sids(token: &OwnedHandle) -> bool {
    // SAFETY: the live token handle has TOKEN_QUERY. IsTokenRestricted checks
    // for restricting SIDs, which ADR 0059 omits so MIC decides write access.
    (unsafe { IsTokenRestricted(token.as_raw_handle()) }) == 0
}

fn verify_restrictions(token: &OwnedHandle) -> io::Result<()> {
    must(no_restricting_sids(token))?;
    must(token_dword(token, TokenDwordClass::Type)? == TokenPrimary as u32)?;
    must(integrity_rid(token)? == SECURITY_MANDATORY_LOW_RID as u32)?;
    only_privileges(token, &[])?;
    must(token_owner_is_user(token)?)?;
    for kind in DENY_ONLY_GROUPS {
        let mut group = sid(kind)?;
        must(
            group_attributes(token, group.as_mut_ptr().cast())?
                .is_none_or(|flags| flags & GROUP_DENY_ONLY != 0 && flags & GROUP_ENABLED == 0),
        )?;
    }
    verify_default_dacl(token)
}

fn verify_service_child_token(token: &OwnedHandle, service_sid: &[u32; 17]) -> io::Result<()> {
    verify_restrictions(token)?;
    must(
        token_user_is(token, WinLocalServiceSid)?
            && token_dword(token, TokenDwordClass::SessionId)? == 0
            && token_dword(token, TokenDwordClass::Elevation)? == 0,
    )?;
    let flags = group_attributes(token, service_sid.as_ptr().cast_mut().cast())?;
    must(flags.is_some_and(|flags| flags & GROUP_DENY_ONLY != 0 && flags & GROUP_ENABLED == 0))?;
    no_linked_token(token)
}

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: security APIs returned a LocalFree-owned allocation.
        unsafe { LocalFree(self.0) };
    }
}

impl Descriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(sddl);
        let mut value = null_mut();
        // SAFETY: fixed terminated SDDL and initialized output slot.
        succeeded(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut value,
                null_mut(),
            )
        })?;
        Ok(Self(value))
    }

    fn object(
        h: HANDLE,
        kind: SE_OBJECT_TYPE,
        flags: OBJECT_SECURITY_INFORMATION,
    ) -> io::Result<Self> {
        let mut value = null_mut();
        // SAFETY: handle supports READ_CONTROL and descriptor is allocated by Windows.
        let error = unsafe {
            GetSecurityInfo(
                h,
                kind,
                flags,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &raw mut value,
            )
        };
        if error == ERROR_SUCCESS {
            Ok(Self(value))
        } else {
            Err(io::Error::from_raw_os_error(error.cast_signed()))
        }
    }

    fn dacl(&self) -> io::Result<*mut ACL> {
        let mut present = 0;
        let mut acl = null_mut();
        let mut defaulted = 0;
        // SAFETY: the returned ACL points into the retained descriptor.
        succeeded(unsafe {
            GetSecurityDescriptorDacl(self.0, &raw mut present, &raw mut acl, &raw mut defaulted)
        })?;
        must(present != 0 && !acl.is_null())?;
        Ok(acl)
    }

    fn admin_owner(&self) -> io::Result<()> {
        let mut owner = null_mut();
        let mut defaulted = 0;
        // SAFETY: the output SID references the retained descriptor and is
        // tested only after the successful query and null check.
        unsafe {
            succeeded(GetSecurityDescriptorOwner(
                self.0,
                &raw mut owner,
                &raw mut defaulted,
            ))?;
            must(
                !owner.is_null()
                    && (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                        || IsWellKnownSid(owner, WinLocalSystemSid) != 0),
            )
        }
    }

    fn low_label(&self) -> io::Result<()> {
        let mut acl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        // SAFETY: the descriptor keeps the SACL and ACE live. The presence and
        // count checks precede GetAce. The header checks cover the mask and the
        // SID, which is reached through the original pointer's trailing bytes.
        unsafe {
            succeeded(GetSecurityDescriptorSacl(
                self.0,
                &raw mut present,
                &raw mut acl,
                &raw mut defaulted,
            ))?;
            must(present != 0 && !acl.is_null() && (*acl).AceCount == 1)?;
            let mut ace = null_mut();
            succeeded(GetAce(acl, 0, &raw mut ace))?;
            let header = *ace.cast::<ACE_HEADER>();
            let sid_offset = offset_of!(SYSTEM_MANDATORY_LABEL_ACE, SidStart);
            let sid_size = Sid::HEADER + size_of::<u32>();
            must(header.AceType == 0x11 && usize::from(header.AceSize) >= sid_offset + sid_size)?;
            let sid = ace.byte_add(sid_offset).cast();
            // Keep the read within the fixed header and first subauthority.
            let sid = Sid::parse(std::slice::from_raw_parts(sid, sid_size))?;
            let rid = sid.single_rid()?;
            must(rid == SECURITY_MANDATORY_LOW_RID as u32)?;
            let mask = (*ace.cast::<SYSTEM_MANDATORY_LABEL_ACE>()).Mask;
            must(mask & LABEL_NO_WRITE_UP != 0)
        }
    }

    fn allowed(&self, token: &OwnedHandle, mapping: GENERIC_MAPPING) -> io::Result<u32> {
        let mut privileges = [0usize; 32];
        let mut bytes = u32::try_from(size_of_val(&privileges)).expect("size fits in u32");
        let mut granted = 0;
        let mut access = 0;
        // SAFETY: descriptor and impersonation token are retained and all outputs are aligned.
        succeeded(unsafe {
            AccessCheck(
                self.0,
                token.as_raw_handle(),
                MAXIMUM_ALLOWED,
                &raw const mapping,
                privileges.as_mut_ptr().cast(),
                &raw mut bytes,
                &raw mut granted,
                &raw mut access,
            )
        })?;
        Ok(if access != 0 { granted } else { 0 })
    }
}

fn impersonation_token(token: &OwnedHandle) -> io::Result<OwnedHandle> {
    open_token(
        TokenSource::Impersonation(token.as_handle()),
        TOKEN_QUERY | TOKEN_IMPERSONATE,
    )
}

fn set_current_thread_token(token: Option<&OwnedHandle>) -> io::Result<()> {
    let token = token.map_or(null_mut(), OwnedHandle::as_raw_handle);
    // SAFETY: a live handle installs the token on the calling thread, and
    // null clears that thread's impersonation token.
    succeeded(unsafe { SetThreadToken(null(), token) })
}

fn as_restricted<T>(token: &OwnedHandle, check: impl FnOnce() -> T) -> io::Result<T> {
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            if set_current_thread_token(None).is_err() {
                std::process::abort();
            }
        }
    }
    set_current_thread_token(Some(token))?;
    let _revert = Revert;
    Ok(check())
}

fn denied<T>(result: io::Result<T>) -> io::Result<()> {
    match result {
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED.cast_signed()) => Ok(()),
        _ => Err(refused()),
    }
}

fn protect_parent(token: &OwnedHandle, authority: &OwnedHandle) -> io::Result<()> {
    let security = Descriptor::from_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RC;;;OW)")?;
    for target in [None, Some(authority)] {
        // SAFETY: the descriptor is live, and both the process pseudo handle
        // and the retained authority handle permit writes to their DACLs.
        let updated = unsafe {
            let target = target.map_or_else(|| GetCurrentProcess(), OwnedHandle::as_raw_handle);
            SetKernelObjectSecurity(target, DACL_SECURITY_INFORMATION, security.0)
        };
        succeeded(updated)?;
    }
    let pid = std::process::id();
    as_restricted(token, || {
        // Probe one right at a time: denial of a union would hide an allowed right.
        for access in [
            PROCESS_CREATE_PROCESS,
            PROCESS_CREATE_THREAD,
            PROCESS_VM_WRITE,
            PROCESS_VM_OPERATION,
            PROCESS_DUP_HANDLE,
            WRITE_DAC,
            WRITE_OWNER,
        ] {
            // SAFETY: the current process keeps this PID live. Success
            // returns a new non-inheritable handle for the probe to own.
            denied(unsafe { handle(OpenProcess(access, 0, pid)) })?;
        }
        denied(open_token(TokenSource::CurrentProcess, TOKEN_DUPLICATE))?;
        denied(open_token(
            TokenSource::CurrentProcess,
            TOKEN_ADJUST_PRIVILEGES,
        ))
    })?
}

fn file_mapping() -> GENERIC_MAPPING {
    GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    }
}

const FILE_MUTATION: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER;

fn checked_file(path: &Path, directory: bool) -> io::Result<OwnedHandle> {
    let path = wide_path(path)?;
    // Open the reparse point itself without requesting delete sharing.
    let file = open_existing(
        &path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        HandleInheritance::Disabled,
    )?;
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: initialized output of the exact documented class and size.
    succeeded(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            u32::try_from(size_of_val(&info)).expect("size fits in u32"),
        )
    })?;
    must(
        info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory,
    )?;
    Ok(file)
}

fn protected_file(path: &Path, token: &OwnedHandle, directory: bool) -> io::Result<OwnedHandle> {
    let file = checked_file(path, directory)?;
    let security = Descriptor::object(
        file.as_raw_handle(),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION
            | GROUP_SECURITY_INFORMATION
            | DACL_SECURITY_INFORMATION
            | LABEL_SECURITY_INFORMATION,
    )?;
    security.admin_owner()?;
    // FILE_MUTATION includes FILE_ADD_FILE and FILE_ADD_SUBDIRECTORY.
    must(security.allowed(token, file_mapping())? & FILE_MUTATION == 0)?;
    Ok(file)
}

/// One private, Low-labelled directory per request. Scripts can create
/// children but cannot delete, rename or re-ACL the directory itself, and the
/// work root above it is not writable by them. Size is not bounded (ADR 0059).
struct Workspace(PathBuf);

const MAX_WORKSPACE_ENTRIES: usize = 4096;
const MAX_WORKSPACE_DEPTH: usize = 32;
const WORKSPACE_UNKNOWN: &str = "script workspace cleanup failed";
// List, add file, add subdirectory, read EA, traverse, delete child, read
// attributes, READ_CONTROL and SYNCHRONIZE on the directory itself only.
const WORKSPACE_DIRECTORY_RIGHTS: u32 = 0x0012_00ef;

fn workspace_sddl(child_user: &str) -> String {
    format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;{WORKSPACE_DIRECTORY_RIGHTS:#x};;;{child_user})\
         (A;OICIIO;FA;;;{child_user})(A;;RC;;;OW)S:(ML;OICI;NW;;;LW)"
    )
}

/// Why a request directory is not available.
#[derive(Debug, PartialEq, Eq)]
enum CreateError {
    /// Nothing is left on disk.
    Failed,
    /// The directory was created, failed verification and could not be removed.
    Leaked,
}

impl Workspace {
    fn create(launcher: &Launcher) -> Result<Self, CreateError> {
        static SERIAL: AtomicU32 = AtomicU32::new(0);
        let path = launcher.work.join(format!(
            "r{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let descriptor = Descriptor::from_sddl(&workspace_sddl(&launcher.child_user))
            .map_err(|_| CreateError::Failed)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let name = wide_path(&path).map_err(|_| CreateError::Failed)?;
        // SAFETY: fixed absolute path below the verified root and a valid descriptor.
        succeeded(unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) })
            .map_err(|_| CreateError::Failed)?;
        let verified = checked_file(&path, true).and_then(|directory| {
            Descriptor::object(
                directory.as_raw_handle(),
                SE_FILE_OBJECT,
                LABEL_SECURITY_INFORMATION,
            )?
            .low_label()
        });
        match verified {
            Ok(()) => Ok(Self(path)),
            // Nothing has run inside it yet, so an empty-directory removal suffices.
            Err(_) if std::fs::remove_dir(&path).is_ok() => Err(CreateError::Failed),
            Err(_) => Err(CreateError::Leaked),
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }

    /// Bounded removal that never follows a reparse point. Only call this
    /// after Job cleanup is verified, so no script can race the walk.
    fn remove(self) -> io::Result<()> {
        let mut budget = MAX_WORKSPACE_ENTRIES;
        remove_tree(&self.0, 0, &mut budget)
    }
}

fn remove_tree(path: &Path, depth: usize, budget: &mut usize) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    must(depth <= MAX_WORKSPACE_DEPTH)?;
    for entry in std::fs::read_dir(path)? {
        *budget = budget.checked_sub(1).ok_or_else(refused)?;
        let entry = entry?.path();
        // symlink_metadata opens the reparse point itself, never its target.
        let attributes = std::fs::symlink_metadata(&entry)?.file_attributes();
        if attributes & FILE_ATTRIBUTE_READONLY != 0 {
            let name = wide_path(&entry)?;
            // SAFETY: fixed absolute path of an entry inside this workspace.
            succeeded(unsafe { SetFileAttributesW(name.as_ptr(), FILE_ATTRIBUTE_NORMAL) })?;
        }
        if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            std::fs::remove_file(&entry)?;
        } else if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            // Removes the junction or link itself, whatever its target holds.
            std::fs::remove_dir(&entry)?;
        } else {
            remove_tree(&entry, depth + 1, budget)?;
        }
    }
    std::fs::remove_dir(path)
}

struct CommandLine {
    application: Vec<u16>,
    command: Vec<u16>,
    env: Vec<u16>,
    cwd: Vec<u16>,
}

impl CommandLine {
    fn powershell(windows: &Path, system: &Path, work: &Path) -> io::Result<Self> {
        let shell = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
        let command = wide(&format!(
            "\"{}\" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{WRAPPER}\"",
            shell.display()
        ));
        must(!command[..command.len() - 1].contains(&0))?;
        // Fixed values only, sorted case-insensitively. Every per-user location
        // (profile, application data and the module analysis cache) points into
        // the private Low-labelled request directory, so a fresh or unwritable
        // account profile is never touched and everything is removed afterwards.
        let mut env = Vec::new();
        for entry in [
            format!(r"APPDATA={}\AppData\Roaming", work.display()),
            format!(r"LOCALAPPDATA={}\AppData\Local", work.display()),
            format!("PATH={}", system.display()),
            format!(
                r"PSModuleAnalysisCachePath={}\ModuleAnalysisCache",
                work.display()
            ),
            format!(
                r"PSModulePath={}\WindowsPowerShell\v1.0\Modules",
                system.display()
            ),
            format!("SystemRoot={}", windows.display()),
            format!("TEMP={}", work.display()),
            format!("TMP={}", work.display()),
            format!("USERPROFILE={}", work.display()),
            format!("windir={}", windows.display()),
        ] {
            env.extend(wide(&entry));
        }
        env.push(0);
        Ok(Self {
            application: wide_path(&shell)?,
            command,
            env,
            cwd: wide_path(work)?,
        })
    }
}

/// How a suspended child's effective token is verified before resume.
enum ChildCheck {
    Service([u32; 17]),
    #[cfg(test)]
    Restrictions,
}

/// Fixed launch inputs. Each request gets its own directory under `work`.
struct Launcher {
    windows: PathBuf,
    system: PathBuf,
    work: PathBuf,
    /// SID string of the script token's user, granted inside request directories.
    child_user: String,
    /// The only SID that may open the client end of a stdin pipe.
    pipe_client: [u32; 17],
}

struct Profile {
    token: OwnedHandle,
    probe: OwnedHandle,
    check: ChildCheck,
    launcher: Launcher,
    _held_paths: Vec<OwnedHandle>,
}

impl Profile {
    fn verify_child(&self, child: &Child) -> io::Result<()> {
        no_thread_token(Some(child.thread.as_handle()))?;
        let effective = open_token(TokenSource::Process(child.process.as_handle()), TOKEN_QUERY)?;
        match &self.check {
            ChildCheck::Service(service_sid) => verify_service_child_token(&effective, service_sid),
            #[cfg(test)]
            ChildCheck::Restrictions => verify_restrictions(&effective),
        }
    }

    fn for_service() -> io::Result<Self> {
        // Admit the process authority only after ruling out thread impersonation.
        no_thread_token(None)?;
        let authority = open_token(TokenSource::CurrentProcess, TOKEN_SOURCE_ACCESS | WRITE_DAC)?;
        let service_sid = service_sid()?;
        let mut admins = sid(WinBuiltinAdministratorsSid)?;
        must(
            token_user_is(&authority, WinLocalServiceSid)?
                && token_dword(&authority, TokenDwordClass::SessionId)? == 0
                && token_dword(&authority, TokenDwordClass::Elevation)? == 0
                && no_restricting_sids(&authority)
                && group_attributes(&authority, admins.as_mut_ptr().cast())?
                    .is_none_or(|flags| flags & GROUP_ENABLED == 0)
                && group_attributes(&authority, service_sid.as_ptr().cast_mut().cast())?
                    .is_some_and(|flags| flags & GROUP_ENABLED != 0),
        )?;
        must(authority_integrity_ok(integrity_rid(&authority)?))?;
        no_linked_token(&authority)?;
        only_privileges(
            &authority,
            &["SeChangeNotifyPrivilege", "SeIncreaseQuotaPrivilege"],
        )?;

        let token = restrict_token(&authority, &[service_sid.as_ptr().cast_mut().cast()])?;
        verify_service_child_token(&token, &service_sid)?;
        let probe = impersonation_token(&token)?;
        protect_parent(&probe, &authority)?;

        let (windows, system) = system_paths()?;
        let installed = fixed_path(SystemPath::Executable)?;
        let dir = installed.parent().ok_or_else(refused)?;
        let work = dir.join("work");
        let shell = system.join(r"WindowsPowerShell\v1.0\powershell.exe");

        // Walk from the volume root so an intermediate reparse point cannot
        // redirect the path. Retain every opened component without delete sharing.
        let mut held = Vec::new();
        for path in [&installed, &shell, &work] {
            let parents: Vec<_> = path.ancestors().skip(1).collect();
            for ancestor in parents.into_iter().rev() {
                held.push(checked_file(ancestor, true)?);
            }
        }
        held.push(protected_file(dir, &probe, true)?);
        held.push(protected_file(&installed, &probe, false)?);
        // The work root is not writable by scripts. The service creates one
        // Low-labelled directory per request inside it (see Workspace).
        held.push(protected_file(&work, &probe, true)?);
        held.push(checked_file(&shell, false)?);
        check_scm(&probe, &installed)?;
        let child_user = token_user_string(&token)?;
        Ok(Self {
            token,
            probe,
            check: ChildCheck::Service(service_sid),
            launcher: Launcher {
                windows,
                system,
                work,
                child_user,
                pipe_client: service_sid,
            },
            _held_paths: held,
        })
    }

    fn check_port(&self, port: &OwnedHandle) -> io::Result<()> {
        let descriptor = Descriptor::object(
            port.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )?;
        must(
            descriptor.allowed(&self.probe, file_mapping())? & (FILE_MUTATION | FILE_READ_DATA)
                == 0,
        )
    }
}

struct Job(OwnedHandle);

enum JobQuery<'a> {
    Limits(&'a mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION),
    Accounting(&'a mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION),
}

impl Job {
    fn new() -> io::Result<Self> {
        let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_FLAGS,
                ActiveProcessLimit: JOB_PROCESSES,
                ..Default::default()
            },
            ProcessMemoryLimit: JOB_PROCESS_MEMORY,
            JobMemoryLimit: JOB_MEMORY,
            ..Default::default()
        };
        // SAFETY: create an unnamed, non-inheritable Job and own its handle
        // before setting limits. The input matches the information class.
        let job = unsafe {
            let job = Self(handle(CreateJobObjectW(null(), null()))?);
            succeeded(SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                u32::try_from(size_of_val(&limits)).expect("size fits in u32"),
            ))?;
            job
        };
        job.verify_limits()?;
        Ok(job)
    }

    fn verify_limits(&self) -> io::Result<()> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        self.query(JobQuery::Limits(&mut limits))?;
        must(
            limits.BasicLimitInformation.LimitFlags == JOB_FLAGS
                && limits.BasicLimitInformation.ActiveProcessLimit == JOB_PROCESSES
                && limits.ProcessMemoryLimit == JOB_PROCESS_MEMORY
                && limits.JobMemoryLimit == JOB_MEMORY,
        )
    }

    fn contains(&self, process: &OwnedHandle) -> io::Result<bool> {
        let mut member = 0;
        // SAFETY: both identities are held by live handles, with BOOL output storage.
        succeeded(unsafe {
            IsProcessInJob(
                process.as_raw_handle(),
                self.0.as_raw_handle(),
                &raw mut member,
            )
        })?;
        Ok(member != 0)
    }

    fn active(&self) -> io::Result<u32> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        self.query(JobQuery::Accounting(&mut accounting))?;
        Ok(accounting.ActiveProcesses)
    }

    fn query(&self, query: JobQuery<'_>) -> io::Result<()> {
        let (class, out, size) = match query {
            JobQuery::Limits(out) => (
                JobObjectExtendedLimitInformation,
                std::ptr::from_mut(out).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            ),
            JobQuery::Accounting(out) => (
                JobObjectBasicAccountingInformation,
                std::ptr::from_mut(out).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(),
            ),
        };
        // SAFETY: the live Job handle and initialized output remain valid
        // throughout the query. The variant selects the matching class and size.
        succeeded(unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                class,
                out,
                u32::try_from(size).expect("size fits in u32"),
                null_mut(),
            )
        })
    }
}

struct Attributes<'a> {
    _buffer: Vec<usize>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    _inherited: &'a [HANDLE; 2],
    _jobs: &'a [HANDLE; 1],
}

impl<'a> Attributes<'a> {
    fn new(inherited: &'a [HANDLE; 2], jobs: &'a [HANDLE; 1]) -> Result<Self, SpawnError> {
        let mut size = 0;
        // SAFETY: the size query is followed by initialization in aligned
        // storage. Both correctly sized handle arrays outlive the list. From
        // successful initialization onward Drop deletes the list even if an
        // update fails.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 2, 0, &raw mut size);
            must(size > 0 && size <= 65536).map_err(SpawnError::Setup)?;
            let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
            let list = buffer.as_mut_ptr().cast();
            succeeded(InitializeProcThreadAttributeList(list, 2, 0, &raw mut size))
                .map_err(SpawnError::Setup)?;
            let attributes = Self {
                _buffer: buffer,
                list,
                _inherited: inherited,
                _jobs: jobs,
            };
            succeeded(UpdateProcThreadAttribute(
                attributes.list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                inherited.as_ptr().cast(),
                size_of_val(inherited),
                null_mut(),
                null_mut(),
            ))
            .map_err(SpawnError::Setup)?;
            succeeded(UpdateProcThreadAttribute(
                attributes.list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                jobs.as_ptr().cast(),
                size_of_val(jobs),
                null_mut(),
                null_mut(),
            ))
            .map_err(SpawnError::JobAttribute)?;
            Ok(attributes)
        }
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: one successful initialization and storage remains live here.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

struct Child {
    process: OwnedHandle,
    thread: OwnedHandle,
}

#[derive(Debug)]
#[allow(dead_code)] // The raw errors are carried for Debug diagnostics only.
enum SpawnError {
    JobAttribute(io::Error),
    Setup(io::Error),
    Creation(io::Error),
}

impl SpawnError {
    /// Only a refused privilege or access check means the execution
    /// prerequisite is closed. Every other failure, including invalid
    /// parameters, is an adapter or launch fault and must not be hidden as
    /// `Unavailable`. No child survives any of these errors.
    fn outcome(&self) -> ScriptOutcome {
        match self {
            Self::JobAttribute(error) | Self::Creation(error)
                if matches!(
                    error.raw_os_error().map(i32::cast_unsigned),
                    Some(ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD)
                ) =>
            {
                ScriptOutcome::Unavailable
            }
            Self::JobAttribute(_) | Self::Setup(_) | Self::Creation(_) => {
                ScriptOutcome::LaunchFailed
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Identity<'a> {
    Restricted(&'a OwnedHandle),
    #[cfg(test)]
    TestCurrent,
}

fn create_suspended(
    job: &Job,
    input: &OwnedHandle,
    output: &OwnedHandle,
    command: &CommandLine,
    identity: Identity<'_>,
) -> Result<Child, SpawnError> {
    let inherited = [input.as_raw_handle(), output.as_raw_handle()];
    let jobs = [job.0.as_raw_handle()];
    let attributes = Attributes::new(&inherited, &jobs)?;
    let start = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: u32::try_from(size_of::<STARTUPINFOEXW>()).expect("size fits in u32"),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: inherited[0],
            hStdOutput: inherited[1],
            hStdError: inherited[1],
            ..Default::default()
        },
        lpAttributeList: attributes.list,
    };
    let mut command_line = command.command.clone();
    let flags = CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT
        | EXTENDED_STARTUPINFO_PRESENT;
    let mut out = PROCESS_INFORMATION::default();
    // SAFETY: explicit executable, mutable terminated command line, terminated fixed
    // environment and working directory. Both attribute arrays and all handles
    // survive the call. Inheritance is restricted by the HANDLE_LIST attribute.
    // Success transfers two valid CloseHandle-owned handles from this same call.
    unsafe {
        let ok = match identity {
            Identity::Restricted(token) => CreateProcessAsUserW(
                token.as_raw_handle(),
                command.application.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                command.env.as_ptr().cast(),
                command.cwd.as_ptr(),
                &raw const start.StartupInfo,
                &raw mut out,
            ),
            #[cfg(test)]
            Identity::TestCurrent => windows_sys::Win32::System::Threading::CreateProcessW(
                command.application.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                command.env.as_ptr().cast(),
                command.cwd.as_ptr(),
                &raw const start.StartupInfo,
                &raw mut out,
            ),
        };
        succeeded(ok).map_err(SpawnError::Creation)?;
        Ok(Child {
            process: OwnedHandle::from_raw_handle(out.hProcess),
            thread: OwnedHandle::from_raw_handle(out.hThread),
        })
    }
}

fn null_output() -> io::Result<OwnedHandle> {
    // Inheritance is explicitly scoped at process creation.
    open_existing(
        &wide(r"\\.\NUL"),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        0,
        HandleInheritance::Enabled,
    )
}

enum Prepared {
    NoChild(ScriptOutcome),
    Child {
        job: Job,
        child: Child,
        input: Result<(), TransferError>,
        qualified: bool,
    },
}

fn prepare(
    command: &CommandLine,
    identity: Identity<'_>,
    pipe_client: &[u32; 17],
    script: Vec<u8>,
    stop: &OwnedHandle,
    deadline: Instant,
    verify: impl FnOnce(&Child) -> io::Result<()>,
) -> Prepared {
    let interrupted = || {
        if signaled(stop.as_handle(), 0).unwrap_or(true) {
            Some(ScriptOutcome::Terminated)
        } else if Instant::now() >= deadline {
            Some(ScriptOutcome::TimedOut)
        } else {
            None
        }
    };
    if let Some(outcome) = interrupted() {
        return Prepared::NoChild(outcome);
    }
    let Ok(job) = Job::new() else {
        return Prepared::NoChild(ScriptOutcome::Unavailable);
    };
    let Ok((reader, writer)) = stdin_pipe(
        u32::try_from(MAX_SCRIPT).expect("script limit fits in u32"),
        pipe_client,
    ) else {
        return Prepared::NoChild(ScriptOutcome::LaunchFailed);
    };
    let Ok(output) = null_output() else {
        return Prepared::NoChild(ScriptOutcome::LaunchFailed);
    };
    if let Some(outcome) = interrupted() {
        return Prepared::NoChild(outcome);
    }
    let child = match create_suspended(&job, &reader, &output, command, identity) {
        Ok(child) => child,
        Err(error) => return Prepared::NoChild(interrupted().unwrap_or_else(|| error.outcome())),
    };
    drop((reader, output));
    let qualified = job.contains(&child.process).unwrap_or(false) && verify(&child).is_ok();
    let size = script.len();
    let input = if qualified {
        overlapped::write(&writer, stop, deadline, script).and_then(|count| {
            if count == size {
                Ok(())
            } else {
                Err(TransferError::Os(io::ErrorKind::WriteZero.into()))
            }
        })
    } else {
        Ok(())
    };
    // Closing the writer before handoff gives the bounded wrapper EOF. This
    // producer is joined before the supervisor can resume the child.
    drop(writer);
    Prepared::Child {
        job,
        child,
        input,
        qualified,
    }
}

trait Cleanup {
    fn kill(&self) -> io::Result<()>;
    fn signaled(&self, wait_ms: u32) -> io::Result<bool>;
    fn active(&self) -> io::Result<u32>;
}

struct Contained<'a> {
    job: &'a Job,
    process: &'a OwnedHandle,
}

impl Cleanup for Contained<'_> {
    fn kill(&self) -> io::Result<()> {
        // SAFETY: retain the exact Job handle through termination and accounting.
        succeeded(unsafe { TerminateJobObject(self.job.0.as_raw_handle(), 1) })
    }

    fn signaled(&self, wait_ms: u32) -> io::Result<bool> {
        signaled(self.process.as_handle(), wait_ms)
    }

    fn active(&self) -> io::Result<u32> {
        self.job.active()
    }
}

fn finish(
    containment: &impl Cleanup,
    deadline: Instant,
    outcome: Result<ScriptOutcome, &'static str>,
) -> Result<ScriptOutcome, &'static str> {
    containment.kill().map_err(|_| CLEANUP_UNKNOWN)?;
    if !containment
        .signaled(millis_left(deadline))
        .map_err(|_| CLEANUP_UNKNOWN)?
    {
        return Err(CLEANUP_UNKNOWN);
    }
    loop {
        if containment.active().map_err(|_| CLEANUP_UNKNOWN)? == 0 {
            return outcome;
        }
        if Instant::now() >= deadline {
            return Err(CLEANUP_UNKNOWN);
        }
        thread::sleep(
            Duration::from_millis(2).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn exit_code(process: &OwnedHandle) -> io::Result<u32> {
    let mut code = 0;
    // SAFETY: caller observed signal on this exact process handle before requesting the code.
    succeeded(unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) })?;
    Ok(code)
}

fn finish_prepared(
    prepared: Prepared,
    stop: &OwnedHandle,
    deadline: Instant,
    interrupted: Option<(ScriptOutcome, Instant)>,
) -> Result<ScriptOutcome, &'static str> {
    let Prepared::Child {
        job,
        child,
        input,
        qualified,
    } = prepared
    else {
        let Prepared::NoChild(outcome) = prepared else {
            unreachable!()
        };
        return Ok(interrupted.map_or(outcome, |(outcome, _)| outcome));
    };
    let outcome = if matches!(input, Err(TransferError::Undrained)) {
        Err(CLEANUP_UNKNOWN)
    } else if let Some((outcome, _)) = interrupted {
        Ok(outcome)
    } else if !qualified {
        Ok(ScriptOutcome::Unavailable)
    } else if let Err(error) = input {
        Ok(match error {
            TransferError::Cancelled => ScriptOutcome::Terminated,
            TransferError::Deadline => ScriptOutcome::TimedOut,
            _ => ScriptOutcome::LaunchFailed,
        })
    } else {
        execute_ready(&child, stop, deadline)
    };
    let cleanup_by = interrupted.map_or_else(|| Instant::now() + CLEANUP_BUDGET, |(_, when)| when);
    finish(
        &Contained {
            job: &job,
            process: &child.process,
        },
        cleanup_by,
        outcome,
    )
}

fn execute_ready(
    child: &Child,
    stop: &OwnedHandle,
    deadline: Instant,
) -> Result<ScriptOutcome, &'static str> {
    if signaled(stop.as_handle(), 0).map_err(|_| CLEANUP_UNKNOWN)? {
        return Ok(ScriptOutcome::Terminated);
    }
    if Instant::now() >= deadline {
        return Ok(ScriptOutcome::TimedOut);
    }
    // SAFETY: caller verified the suspended child and Job before this handoff.
    match unsafe { ResumeThread(child.thread.as_raw_handle()) } {
        1 => {}
        u32::MAX => return Ok(ScriptOutcome::LaunchFailed),
        _ => return Err(CLEANUP_UNKNOWN),
    }
    match wait_for(child.process.as_handle(), stop.as_handle(), Some(deadline))
        .map_err(|_| CLEANUP_UNKNOWN)?
    {
        Wait::Ready => Ok(ScriptOutcome::Exited {
            exit_code: exit_code(&child.process).map_err(|_| CLEANUP_UNKNOWN)?,
        }),
        Wait::Cancelled => Ok(ScriptOutcome::Terminated),
        Wait::Deadline => Ok(ScriptOutcome::TimedOut),
    }
}

fn supervise(
    stop: &OwnedHandle,
    deadline: Instant,
    cleanup_budget: Duration,
    launch: impl FnOnce() -> Prepared + Send + 'static,
) -> Result<ScriptOutcome, &'static str> {
    let Ok(worker) = thread::Builder::new().spawn(launch) else {
        return Ok(ScriptOutcome::LaunchFailed);
    };
    let wait = wait_for(worker.as_handle(), stop.as_handle(), Some(deadline))
        .map_err(|_| CLEANUP_UNKNOWN)?;
    let interrupted = match wait {
        Wait::Ready => None,
        Wait::Cancelled => Some((ScriptOutcome::Terminated, Instant::now() + cleanup_budget)),
        Wait::Deadline => Some((ScriptOutcome::TimedOut, deadline + cleanup_budget)),
    };
    if let Some((_, cleanup_by)) = interrupted
        && !signaled(worker.as_handle(), millis_left(cleanup_by)).map_err(|_| CLEANUP_UNKNOWN)?
    {
        // A blocked Win32 creation call has no cancellable handle yet. It can
        // create only a suspended, already contained child. Drop the channel
        // and fail the service; no worker can resume it or inherit the port.
        return Err(CLEANUP_UNKNOWN);
    }
    finish_prepared(join_ready(worker)?, stop, deadline, interrupted)
}

struct Executor<'a> {
    profile: Option<Arc<Profile>>,
    stop: &'a Arc<OwnedHandle>,
    retire: &'a Cell<Option<&'static str>>,
    /// Read before every request: a policy changed after admission (for
    /// example script block logging turned on) closes that request.
    policy: fn() -> [PolicyValue; POLICY_VALUES.len()],
}

fn record_outcome(
    result: Result<ScriptOutcome, &'static str>,
    retire: &Cell<Option<&'static str>>,
) -> ScriptOutcome {
    match result {
        Ok(outcome) => outcome,
        Err(category) => {
            retire.set(Some(category));
            ScriptOutcome::Terminated
        }
    }
}

impl ScriptExecutor for Executor<'_> {
    fn script_execution(&self) -> ScriptExecution {
        if self.profile.is_some() {
            ScriptExecution::Available
        } else {
            ScriptExecution::Unavailable
        }
    }

    fn run_script(&mut self, script: &str, timeout_s: u32) -> ScriptOutcome {
        let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_s));
        let Some(profile) = self.profile.as_ref() else {
            return ScriptOutcome::Unavailable;
        };
        // Each request starts a new interpreter, which reads the policy afresh.
        // Re-check before caller text reaches it; unreadable counts as conflict.
        if policy_conflict(&(self.policy)()) {
            return ScriptOutcome::Unavailable;
        }
        let result = run_profile(profile, self.stop, script.as_bytes().to_vec(), deadline);
        record_outcome(result, self.retire)
    }
}

/// Runs one script under the profile identity in a fresh request directory.
/// The directory is removed only after verified Job cleanup; if cleanup is
/// unverified it is left in place and the session retires.
fn run_profile(
    profile: &Arc<Profile>,
    stop: &Arc<OwnedHandle>,
    script: Vec<u8>,
    deadline: Instant,
) -> Result<ScriptOutcome, &'static str> {
    let Some((workspace, command)) = prepare_workspace(profile, stop, deadline, Workspace::create)?
    else {
        return Ok(ScriptOutcome::LaunchFailed);
    };
    let worker_profile = Arc::clone(profile);
    let worker_stop = Arc::clone(stop);
    let outcome = supervise(stop, deadline, CLEANUP_BUDGET, move || {
        let profile = worker_profile;
        prepare(
            &command,
            Identity::Restricted(&profile.token),
            &profile.launcher.pipe_client,
            script,
            &worker_stop,
            deadline,
            |child| profile.verify_child(child),
        )
    })?;
    // Removal gets its own cleanup allowance, never beyond the request's
    // overall cleanup bound. The host allows the budget plus 5 s.
    let removal_by = (Instant::now() + CLEANUP_BUDGET).min(deadline + 2 * CLEANUP_BUDGET);
    remove_workspace(stop, workspace, removal_by, Workspace::remove)?;
    Ok(outcome)
}

enum Setup {
    Ready(Workspace, CommandLine),
    Failed,
    /// Created, then could not be removed after a later setup step failed.
    Leaked,
}

/// Creates the request directory and command inside the request budget. A
/// stalled setup, or a directory that cannot be rolled back, retires the
/// session; no child can exist yet.
fn prepare_workspace(
    profile: &Arc<Profile>,
    stop: &OwnedHandle,
    by: Instant,
    create: impl FnOnce(&Launcher) -> Result<Workspace, CreateError> + Send + 'static,
) -> Result<Option<(Workspace, CommandLine)>, &'static str> {
    let worker_profile = Arc::clone(profile);
    let task = move || {
        let launcher = &worker_profile.launcher;
        let workspace = match create(launcher) {
            Ok(workspace) => workspace,
            Err(CreateError::Failed) => return Setup::Failed,
            Err(CreateError::Leaked) => return Setup::Leaked,
        };
        let Ok(command) =
            CommandLine::powershell(&launcher.windows, &launcher.system, workspace.path())
        else {
            return if workspace.remove().is_ok() {
                Setup::Failed
            } else {
                Setup::Leaked
            };
        };
        Setup::Ready(workspace, command)
    };
    match bounded(stop, by, CLEANUP_BUDGET, by + CLEANUP_BUDGET, task) {
        Bounded::Done(Setup::Ready(workspace, command)) => Ok(Some((workspace, command))),
        Bounded::Done(Setup::Failed) | Bounded::Unstarted => Ok(None),
        Bounded::Done(Setup::Leaked) | Bounded::Missed => Err(WORKSPACE_UNKNOWN),
    }
}

/// Removes the request directory by the absolute instant `by`, whatever the
/// cancellation timing, or retires the session.
fn remove_workspace(
    stop: &OwnedHandle,
    workspace: Workspace,
    by: Instant,
    remove: impl FnOnce(Workspace) -> io::Result<()> + Send + 'static,
) -> Result<(), &'static str> {
    match bounded(stop, by, CLEANUP_BUDGET, by, move || remove(workspace)) {
        Bounded::Done(Ok(())) => Ok(()),
        _ => Err(WORKSPACE_UNKNOWN),
    }
}

/// Fixed start-up probe. It proves the production identity can start the CLR
/// in full language mode with system-only module discovery, and can write its
/// request directory, which the cleanup must then remove. It uses no cmdlets,
/// so it needs no module discovery. Machine and user execution policies are
/// the registry values `read_policy` already requires to be absent.
const SELF_TEST: &str = "if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 3 }\n\
    if ($env:PSModulePath -ne [IO.Path]::Combine($PSHOME, 'Modules')) { exit 4 }\n\
    [IO.File]::WriteAllText([IO.Path]::Combine($env:TEMP, 'self-test'), 'arx')\n\
    exit 23131";
const SELF_TEST_SENTINEL: u32 = 23131;

/// Advertises script execution only when no policy conflicts and the
/// self-test returned the exact sentinel. A start-up failure under the
/// production identity (0xC0000142, CLR 0xFFFF0000) therefore yields
/// `Unavailable`, never a misleading `Exited`. An unverified self-test
/// cleanup fails the service.
fn admit(
    profile: Profile,
    policy: &[PolicyValue; POLICY_VALUES.len()],
    self_test: impl FnOnce(&Arc<Profile>) -> Result<ScriptOutcome, &'static str>,
) -> Result<Option<Arc<Profile>>, &'static str> {
    if policy_conflict(policy) {
        return Ok(None);
    }
    let profile = Arc::new(profile);
    let passed = self_test(&profile)?
        == ScriptOutcome::Exited {
            exit_code: SELF_TEST_SENTINEL,
        };
    Ok(passed.then_some(profile))
}
