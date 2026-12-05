//! Windows guest service. Only the dispatcher owns the protocol endpoint.
//! Launch workers can create a suspended child but cannot run it or hold the port.

use std::cell::Cell;
use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use arx_guest::{MAX_SCRIPT, ScriptExecution, ScriptExecutor, ScriptOutcome};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_NO_TOKEN, ERROR_PIPE_CONNECTED, ERROR_PRIVILEGE_NOT_HELD,
        ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, GetLastError, HANDLE, LUID, LocalFree,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, AccessCheck,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_SERVICE,
        },
        CreateRestrictedToken, CreateWellKnownSid, DACL_SECURITY_INFORMATION, DuplicateTokenEx,
        EqualSid, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl,
        GetSecurityDescriptorOwner, GetSecurityDescriptorSacl, GetSidSubAuthority,
        GetSidSubAuthorityCount, GetTokenInformation, IsTokenRestricted, IsValidSid,
        IsWellKnownSid, LABEL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, LookupAccountNameW,
        LookupPrivilegeValueW, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
        SYSTEM_MANDATORY_LABEL_ACE, SecurityImpersonation, SetKernelObjectSecurity,
        SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_IMPERSONATE,
        TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_PRIVILEGES, TOKEN_QUERY,
        TOKEN_USER, TokenDefaultDacl, TokenElevation, TokenElevationType,
        TokenElevationTypeDefault, TokenGroups, TokenImpersonation, TokenIntegrityLevel,
        TokenLinkedToken, TokenOwner, TokenPrimary, TokenPrivileges, TokenSessionId, TokenType,
        TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinBuiltinBackupOperatorsSid,
        WinBuiltinPowerUsersSid, WinLocalAccountAndAdministratorSid, WinLocalServiceSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_OVERLAPPED, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileAttributeTagInfo,
        GetFileInformationByHandleEx, OPEN_EXISTING, PIPE_ACCESS_INBOUND, READ_CONTROL,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE, SetFileAttributesW, WRITE_DAC,
        WRITE_OWNER, WriteFile,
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
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            PIPE_REJECT_REMOTE_CLIENTS,
        },
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
            QueryServiceConfig2W, QueryServiceConfigW, SC_HANDLE, SC_MANAGER_CONNECT,
            SC_MANAGER_CREATE_SERVICE, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
            SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_PAUSE_CONTINUE, SERVICE_QUERY_CONFIG,
            SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START, SERVICE_STOP,
            SERVICE_USER_DEFINED_CONTROL, SERVICE_WIN32_OWN_PROCESS,
        },
        SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW},
        SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, MAXIMUM_ALLOWED, SECURITY_MANDATORY_LOW_RID,
            SECURITY_MANDATORY_SYSTEM_RID,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
            GetCurrentProcessId, GetCurrentThread, GetExitCodeProcess,
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess,
            OpenProcessToken, OpenThreadToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_CREATE_PROCESS, PROCESS_CREATE_THREAD,
            PROCESS_DUP_HANDLE, PROCESS_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_WRITE,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, SetThreadToken,
            UpdateProcThreadAttribute,
        },
    },
};

mod dispatcher;
mod native;
mod overlapped;
mod policy;
#[cfg(test)]
mod tests;

pub(crate) use dispatcher::serve_service;
#[cfg(test)]
use native::cancel_deadline;
use native::{
    Bounded, Wait, bounded, handle, join_ready, millis_left, signaled, succeeded, wait_for, wide,
};
use overlapped::{TransferError, transfer};
use policy::{POLICY_VALUES, PolicyValue, policy_conflict};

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

fn fixed_path(read: impl FnOnce(*mut u16, u32) -> u32) -> io::Result<PathBuf> {
    let mut buf = [0; MAX_PATH_UNITS];
    let count = read(
        buf.as_mut_ptr(),
        u32::try_from(buf.len()).expect("path buffer fits in u32"),
    ) as usize;
    must((1..buf.len()).contains(&count) && !buf[..count].contains(&0))?;
    let path = PathBuf::from(String::from_utf16(&buf[..count]).map_err(|_| refused())?);
    must(path.is_absolute())?;
    Ok(path)
}

fn system_paths() -> io::Result<(PathBuf, PathBuf)> {
    // SAFETY: fixed_path provides bounded, writable output buffers.
    let windows = fixed_path(|buf, count| unsafe { GetWindowsDirectoryW(buf, count) })?;
    let system = fixed_path(|buf, count| unsafe { GetSystemDirectoryW(buf, count) })?;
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

fn open_token(process: HANDLE, access: u32) -> io::Result<OwnedHandle> {
    let mut raw = null_mut();
    // SAFETY: initialized output for the token of a live process.
    succeeded(unsafe { OpenProcessToken(process, access, &raw mut raw) })?;
    handle(raw)
}

fn token_buffer(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<usize>> {
    let mut bytes = 0;
    // SAFETY: size query followed by an aligned bounded token information buffer.
    unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &raw mut bytes) };
    must(bytes != 0 && bytes <= 65536)?;
    let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    succeeded(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buffer.as_mut_ptr().cast(),
            bytes,
            &raw mut bytes,
        )
    })?;
    Ok(buffer)
}

fn token_dword(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
    let mut value = 0;
    let mut bytes = 0;
    // SAFETY: each caller selects a token information class with a DWORD payload.
    succeeded(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            (&raw mut value).cast(),
            u32::try_from(size_of::<u32>()).expect("size fits in u32"),
            &raw mut bytes,
        )
    })?;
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

fn token_user_is(token: &OwnedHandle, kind: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let buffer = token_buffer(token, TokenUser)?;
    // SAFETY: TokenUser embeds a SID pointer into the live aligned buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    Ok(unsafe { IsWellKnownSid(user.User.Sid, kind) } != 0)
}

fn token_groups(buffer: &[usize]) -> &[SID_AND_ATTRIBUTES] {
    // SAFETY: callers request TokenGroups or TokenRestrictedSids, both of which
    // are OS-initialized TOKEN_GROUPS buffers. Check the variable array extent.
    let count = unsafe { *buffer.as_ptr().cast::<u32>() } as usize;
    if count == 0 {
        return &[];
    }
    let offset = offset_of!(TOKEN_GROUPS, Groups);
    assert!(offset + count * size_of::<SID_AND_ATTRIBUTES>() <= size_of_val(buffer));
    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>().add(offset).cast(), count) }
}

fn group_attributes(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
    sid: PSID,
) -> io::Result<Option<u32>> {
    let buffer = token_buffer(token, class)?;
    Ok(token_groups(&buffer).iter().find_map(|group| {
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
    let buffer = token_buffer(token, TokenIntegrityLevel)?;
    // SAFETY: TokenIntegrityLevel embeds one mandatory-label SID in the live buffer.
    let label = unsafe { &*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    must(unsafe { IsValidSid(sid) } != 0 && unsafe { *GetSidSubAuthorityCount(sid) } == 1)?;
    Ok(unsafe { *GetSidSubAuthority(sid, 0) })
}

/// SCM starts `LocalService` processes at System integrity. Medium or High would
/// mean the binary is not running as the provisioned built-in service.
fn authority_integrity_ok(rid: u32) -> bool {
    rid == SECURITY_MANDATORY_SYSTEM_RID as u32
}

fn privilege_entries(buffer: &[usize]) -> io::Result<&[LUID_AND_ATTRIBUTES]> {
    // SAFETY: TokenPrivileges starts with a count and a flexible array. Check its extent.
    let count = unsafe { *buffer.as_ptr().cast::<u32>() } as usize;
    let offset = offset_of!(TOKEN_PRIVILEGES, Privileges);
    const {
        assert!(offset_of!(TOKEN_PRIVILEGES, Privileges).is_multiple_of(size_of::<u32>()));
        assert!(align_of::<LUID_AND_ATTRIBUTES>() <= align_of::<u32>());
    }
    must(offset + count * size_of::<LUID_AND_ATTRIBUTES>() <= size_of_val(buffer))?;
    Ok(unsafe {
        std::slice::from_raw_parts(
            buffer
                .as_ptr()
                .cast::<u32>()
                .add(offset / size_of::<u32>())
                .cast::<LUID_AND_ATTRIBUTES>(),
            count,
        )
    })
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
    let buffer = token_buffer(token, TokenPrivileges)?;
    must(privilege_entries(&buffer)?.iter().all(|entry| {
        allowed
            .iter()
            .any(|luid| entry.Luid.HighPart == luid.HighPart && entry.Luid.LowPart == luid.LowPart)
    }))
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut raw = null_mut();
    // SAFETY: valid SID from a live token or SID buffer; Windows allocates the string.
    succeeded(unsafe { ConvertSidToStringSidW(sid, &raw mut raw) })?;
    // SAFETY: Windows returned a NUL-terminated LocalAlloc string.
    let text = unsafe {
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
    let buffer = token_buffer(token, TokenUser)?;
    // SAFETY: TokenUser embeds a SID pointer into the live aligned buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_string(user.User.Sid)
}

fn token_owner_is_user(token: &OwnedHandle) -> io::Result<bool> {
    let owner = token_buffer(token, TokenOwner)?;
    let user = token_buffer(token, TokenUser)?;
    // SAFETY: both classes embed one SID pointer into their live aligned buffers.
    Ok(unsafe {
        EqualSid(
            (*owner.as_ptr().cast::<TOKEN_OWNER>()).Owner,
            (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
        ) != 0
    })
}

/// The script token's default DACL: SYSTEM and the token user only. Without it
/// a child can fail console start-up (0xC0000142) on objects it creates itself.
fn default_dacl_sddl(user: &str) -> String {
    format!("D:(A;;GA;;;SY)(A;;GA;;;{user})")
}

fn verify_default_dacl(token: &OwnedHandle) -> io::Result<()> {
    let buffer = token_buffer(token, TokenDefaultDacl)?;
    let user = token_user_string(token)?;
    // SAFETY: TokenDefaultDacl is one ACL pointer into the live aligned buffer.
    let acl = unsafe { (*buffer.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    must(!acl.is_null() && unsafe { (*acl).AceCount } == 2)?;
    let mut seen = [false; 2];
    for index in 0..2 {
        let mut ace = null_mut();
        // SAFETY: index is below the checked ACE count of this retained ACL.
        succeeded(unsafe { GetAce(acl, index, &raw mut ace) })?;
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        must(
            u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                && header.AceFlags == 0
                && usize::from(header.AceSize) >= offset_of!(ACCESS_ALLOWED_ACE, SidStart) + 12,
        )?;
        let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = (&raw const ace.SidStart).cast_mut().cast();
        must(ace.Mask == GENERIC_ALL && unsafe { IsValidSid(sid) } != 0)?;
        let text = sid_string(sid)?;
        let slot = if text == "S-1-5-18" {
            0
        } else if text == user {
            1
        } else {
            return Err(refused());
        };
        must(!std::mem::replace(&mut seen[slot], true))?;
    }
    Ok(())
}

fn no_thread_token(thread: HANDLE) -> io::Result<()> {
    let mut raw = null_mut();
    // SAFETY: initialized output for a live thread, including a pseudo handle.
    let result = unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &raw mut raw) };
    if result != 0 {
        drop(handle(raw)?);
        return Err(refused());
    }
    must(unsafe { GetLastError() } == ERROR_NO_TOKEN)
}

fn elevation_type_ok(kind: u32) -> bool {
    kind == TokenElevationTypeDefault as u32
}

fn no_linked_token(token: &OwnedHandle) -> io::Result<()> {
    // Primary check: only a default-type token has no UAC split partner.
    must(elevation_type_ok(token_dword(token, TokenElevationType)?))?;
    // Secondary check: a returned linked handle always refuses. Its failure
    // codes vary by token origin, so they are deliberately not interpreted.
    let mut raw: HANDLE = null_mut();
    let mut bytes = 0;
    // SAFETY: TOKEN_LINKED_TOKEN consists of one handle.
    let result = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenLinkedToken,
            (&raw mut raw).cast(),
            u32::try_from(size_of::<HANDLE>()).expect("size fits in u32"),
            &raw mut bytes,
        )
    };
    if result != 0 {
        drop(handle(raw)?);
        return Err(refused());
    }
    Ok(())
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
    let privileges = token_buffer(source, TokenPrivileges)?;
    let delete = privilege_entries(&privileges)?;
    let mut raw = null_mut();
    let disabled_len = u32::try_from(disabled.len()).map_err(io::Error::other)?;
    let delete_len = u32::try_from(delete.len()).map_err(io::Error::other)?;
    // SAFETY: all SID buffers and arrays live until CreateRestrictedToken copies them.
    succeeded(unsafe {
        CreateRestrictedToken(
            source.as_raw_handle(),
            0,
            disabled_len,
            disabled.as_ptr(),
            delete_len,
            delete.as_ptr(),
            0,
            null(),
            &raw mut raw,
        )
    })?;
    let token = handle(raw)?;
    let mut low = [0u32; 3];
    // S-1-16-4096, with one subauthority in a SID of known size.
    low[0] = u32::from_le_bytes([1, 1, 0, 0]);
    low[1] = u32::from_le_bytes([0, 0, 0, 16]);
    low[2] = SECURITY_MANDATORY_LOW_RID as u32;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low.as_mut_ptr().cast(),
            Attributes: GROUP_INTEGRITY,
        },
    };
    // SAFETY: label and its SID both remain live for the call.
    succeeded(unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            u32::try_from(size_of_val(&label) + size_of_val(&low)).expect("size fits in u32"),
        )
    })?;
    // An elevated administrator token defaults object ownership to
    // BUILTIN\Administrators, which is deny-only here. The script would then
    // create objects owned by a SID that grants it nothing. Own as the user.
    let user = token_buffer(&token, TokenUser)?;
    let owner = TOKEN_OWNER {
        // SAFETY: TokenUser embeds a SID pointer into the live aligned buffer.
        Owner: unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid },
    };
    // SAFETY: the owner SID lives in `user`, which outlives this copying call.
    succeeded(unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            (&raw const owner).cast(),
            u32::try_from(size_of_val(&owner)).expect("size fits in u32"),
        )
    })?;
    let dacl = Descriptor::from_sddl(&default_dacl_sddl(&token_user_string(&token)?))?;
    let default = TOKEN_DEFAULT_DACL {
        DefaultDacl: dacl.dacl()?,
    };
    // SAFETY: the ACL is owned by `dacl`, which outlives this copying call.
    succeeded(unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const default).cast(),
            u32::try_from(size_of_val(&default)).expect("size fits in u32"),
        )
    })?;
    verify_restrictions(&token)?;
    Ok(token)
}

fn verify_restrictions(token: &OwnedHandle) -> io::Result<()> {
    // ADR 0059: no restricting SIDs, so the write check is MIC, not a second pass.
    must(unsafe { IsTokenRestricted(token.as_raw_handle()) } == 0)?;
    must(token_dword(token, TokenType)? == TokenPrimary as u32)?;
    must(integrity_rid(token)? == SECURITY_MANDATORY_LOW_RID as u32)?;
    only_privileges(token, &[])?;
    must(token_owner_is_user(token)?)?;
    for kind in DENY_ONLY_GROUPS {
        let mut group = sid(kind)?;
        must(
            group_attributes(token, TokenGroups, group.as_mut_ptr().cast())?
                .is_none_or(|flags| flags & GROUP_DENY_ONLY != 0 && flags & GROUP_ENABLED == 0),
        )?;
    }
    verify_default_dacl(token)
}

fn verify_service_child_token(token: &OwnedHandle, service_sid: &[u32; 17]) -> io::Result<()> {
    verify_restrictions(token)?;
    must(
        token_user_is(token, WinLocalServiceSid)?
            && token_dword(token, TokenSessionId)? == 0
            && token_dword(token, TokenElevation)? == 0,
    )?;
    let flags = group_attributes(token, TokenGroups, service_sid.as_ptr().cast_mut().cast())?;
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
        // SAFETY: owner SID references the retained descriptor.
        succeeded(unsafe {
            GetSecurityDescriptorOwner(self.0, &raw mut owner, &raw mut defaulted)
        })?;
        must(
            !owner.is_null()
                && (unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) } != 0
                    || unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0),
        )
    }

    fn low_label(&self) -> io::Result<()> {
        let mut acl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        // SAFETY: retained descriptor contains the file's requested label information.
        succeeded(unsafe {
            GetSecurityDescriptorSacl(self.0, &raw mut present, &raw mut acl, &raw mut defaulted)
        })?;
        must(present != 0 && !acl.is_null() && unsafe { (*acl).AceCount } == 1)?;
        let mut ace = null_mut();
        succeeded(unsafe { GetAce(acl, 0, &raw mut ace) })?;
        // SAFETY: ACE has at least the common header. Check type and size before reading its SID.
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        must(
            header.AceType == 0x11
                && usize::from(header.AceSize)
                    >= offset_of!(SYSTEM_MANDATORY_LABEL_ACE, SidStart) + 12,
        )?;
        let ace = unsafe { &*ace.cast::<SYSTEM_MANDATORY_LABEL_ACE>() };
        let sid = (&raw const ace.SidStart).cast_mut().cast();
        must(
            unsafe { IsValidSid(sid) } != 0
                && unsafe {
                    *GetSidSubAuthorityCount(sid) == 1
                        && *GetSidSubAuthority(sid, 0) == SECURITY_MANDATORY_LOW_RID as u32
                }
                && ace.Mask & LABEL_NO_WRITE_UP != 0,
        )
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
    let mut raw = null_mut();
    // SAFETY: copy for authorization checks only, with a bounded impersonation level.
    succeeded(unsafe {
        DuplicateTokenEx(
            token.as_raw_handle(),
            TOKEN_QUERY | TOKEN_IMPERSONATE,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &raw mut raw,
        )
    })?;
    handle(raw)
}

fn as_restricted<T>(token: &OwnedHandle, check: impl FnOnce() -> T) -> io::Result<T> {
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            // Continuing under an unexpected identity is unsafe.
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }
    // SAFETY: this dedicated worker owns its impersonation scope.
    succeeded(unsafe { SetThreadToken(null(), token.as_raw_handle()) })?;
    let _revert = Revert;
    Ok(check())
}

fn denied(raw: io::Result<OwnedHandle>) -> io::Result<()> {
    match raw {
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED.cast_signed()) => Ok(()),
        _ => Err(refused()),
    }
}

fn protect_parent(token: &OwnedHandle, authority: &OwnedHandle) -> io::Result<()> {
    let security = Descriptor::from_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RC;;;OW)")?;
    // SAFETY: pseudo process handle and retained token handle with WRITE_DAC.
    let parent = unsafe { GetCurrentProcess() };
    for target in [parent, authority.as_raw_handle()] {
        succeeded(unsafe {
            SetKernelObjectSecurity(target, DACL_SECURITY_INFORMATION, security.0)
        })?;
    }
    let pid = unsafe { GetCurrentProcessId() };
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
            // SAFETY: fixed self PID and no inheritable handle. The live parent owns this identity.
            denied(handle(unsafe { OpenProcess(access, 0, pid) }))?;
        }
        denied(open_token(parent, TOKEN_DUPLICATE))?;
        denied(open_token(parent, TOKEN_ADJUST_PRIVILEGES))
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
    // SAFETY: fixed absolute file name, open the reparse point itself and deny delete sharing.
    let file = handle(unsafe {
        CreateFileW(
            path.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    })?;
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
            unsafe { GetCurrentProcessId() },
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

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: this SCM handle is owned by the wrapper.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn scm(handle: SC_HANDLE) -> io::Result<ScHandle> {
    if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(ScHandle(handle))
    }
}

fn check_scm(token: &OwnedHandle, installed: &Path) -> io::Result<()> {
    // SAFETY: fixed local SCM database and service name.
    let manager = scm(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    let service = scm(unsafe {
        OpenServiceW(
            manager.0,
            SERVICE_NAME.as_ptr(),
            SERVICE_QUERY_CONFIG | READ_CONTROL,
        )
    })?;
    let security = Descriptor::object(service.0, SE_SERVICE, OWNER_SECURITY_INFORMATION)?;
    security.admin_owner()?;

    let mut config = [0usize; 8192 / size_of::<usize>()];
    let mut needed = 0;
    // SAFETY: aligned fixed buffer and live service handle.
    succeeded(unsafe {
        QueryServiceConfigW(
            service.0,
            config.as_mut_ptr().cast(),
            u32::try_from(size_of_val(&config)).expect("size fits in u32"),
            &raw mut needed,
        )
    })?;
    let config_data = unsafe { &*config.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    let quoted = wide(&format!("\"{}\" serve-service", installed.display()));
    let expected_user = wide(r"NT AUTHORITY\LocalService");
    must(
        config_data.dwServiceType == SERVICE_WIN32_OWN_PROCESS
            && config_data.dwStartType == SERVICE_AUTO_START
            && config_field(&config, config_data.lpBinaryPathName) == Some(quoted.as_slice())
            && config_field(&config, config_data.lpServiceStartName)
                == Some(expected_user.as_slice()),
    )?;
    let mut sid_type = SERVICE_SID_INFO::default();
    // SAFETY: exact service SID info output size and initialized storage.
    succeeded(unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            (&raw mut sid_type).cast(),
            u32::try_from(size_of_val(&sid_type)).expect("size fits in u32"),
            &raw mut needed,
        )
    })?;
    must(sid_type.dwServiceSidType == SERVICE_SID_TYPE_UNRESTRICTED)?;

    as_restricted(token, || {
        if let Ok(_manager) =
            scm(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE) })
        {
            return Err(refused());
        }
        must(unsafe { GetLastError() } == ERROR_ACCESS_DENIED)?;
        let restricted = scm(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
        for access in [
            SERVICE_CHANGE_CONFIG,
            SERVICE_START,
            SERVICE_STOP,
            SERVICE_PAUSE_CONTINUE,
            SERVICE_USER_DEFINED_CONTROL,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
        ] {
            if let Ok(_service) =
                scm(unsafe { OpenServiceW(restricted.0, SERVICE_NAME.as_ptr(), access) })
            {
                return Err(refused());
            }
            must(unsafe { GetLastError() } == ERROR_ACCESS_DENIED)?;
        }
        Ok(())
    })?
}

fn config_field(buffer: &[usize], ptr: *const u16) -> Option<&[u16]> {
    let remaining = (buffer.as_ptr() as usize + size_of_val(buffer)).checked_sub(ptr as usize)?;
    if (ptr as usize) < buffer.as_ptr() as usize || !ptr.is_aligned() {
        return None;
    }
    // SAFETY: bounds and alignment are checked against the initialized output buffer.
    let units = unsafe { std::slice::from_raw_parts(ptr, remaining / 2) };
    let end = units.iter().position(|&c| c == 0)?;
    units.get(..=end)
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
        no_thread_token(child.thread.as_raw_handle())?;
        let effective = open_token(child.process.as_raw_handle(), TOKEN_QUERY)?;
        match &self.check {
            ChildCheck::Service(service_sid) => verify_service_child_token(&effective, service_sid),
            #[cfg(test)]
            ChildCheck::Restrictions => verify_restrictions(&effective),
        }
    }

    fn for_service() -> io::Result<Self> {
        // SAFETY: pseudo handles describe the current process and current thread.
        no_thread_token(unsafe { GetCurrentThread() })?;
        let authority = open_token(
            unsafe { GetCurrentProcess() },
            TOKEN_SOURCE_ACCESS | WRITE_DAC,
        )?;
        let service_sid = service_sid()?;
        let mut admins = sid(WinBuiltinAdministratorsSid)?;
        must(
            token_user_is(&authority, WinLocalServiceSid)?
                && token_dword(&authority, TokenSessionId)? == 0
                && token_dword(&authority, TokenElevation)? == 0
                && unsafe { IsTokenRestricted(authority.as_raw_handle()) } == 0
                && group_attributes(&authority, TokenGroups, admins.as_mut_ptr().cast())?
                    .is_none_or(|flags| flags & GROUP_ENABLED == 0)
                && group_attributes(
                    &authority,
                    TokenGroups,
                    service_sid.as_ptr().cast_mut().cast(),
                )?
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
        let installed = fixed_path(|out, cap| unsafe { GetModuleFileNameW(null_mut(), out, cap) })?;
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

impl Job {
    fn new() -> io::Result<Self> {
        // SAFETY: unnamed, non-inheritable Job and a fully initialized limits structure.
        let job = Self(handle(unsafe { CreateJobObjectW(null(), null()) })?);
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
        succeeded(unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                u32::try_from(size_of_val(&limits)).expect("size fits in u32"),
            )
        })?;
        job.verify_limits()?;
        Ok(job)
    }

    fn verify_limits(&self) -> io::Result<()> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: output size matches the documented information class.
        succeeded(unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw mut limits).cast(),
                u32::try_from(size_of_val(&limits)).expect("size fits in u32"),
                null_mut(),
            )
        })?;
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
        // SAFETY: output size matches the documented information class.
        succeeded(unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut accounting).cast(),
                u32::try_from(size_of_val(&accounting)).expect("size fits in u32"),
                null_mut(),
            )
        })?;
        Ok(accounting.ActiveProcesses)
    }
}

struct Attributes {
    _buffer: Vec<usize>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: initial size query with null output by API contract.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &raw mut size) };
        must(size > 0 && size <= 65536)?;
        let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = buffer.as_mut_ptr().cast();
        // SAFETY: aligned storage meeting the exact size query.
        succeeded(unsafe { InitializeProcThreadAttributeList(list, 2, 0, &raw mut size) })?;
        Ok(Self {
            _buffer: buffer,
            list,
        })
    }

    fn insert(&mut self, kind: u32, handles: &[HANDLE]) -> io::Result<()> {
        // SAFETY: caller keeps each handle array live and unmoved through process creation.
        succeeded(unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                kind as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null_mut(),
            )
        })
    }
}

impl Drop for Attributes {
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
    let mut attributes = Attributes::new().map_err(SpawnError::Setup)?;
    attributes
        .insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited)
        .map_err(SpawnError::Setup)?;
    attributes
        .insert(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
        .map_err(SpawnError::JobAttribute)?;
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
    let ok = unsafe {
        match identity {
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
        }
    };
    succeeded(ok).map_err(SpawnError::Creation)?;
    // SAFETY: a successful creation transfers two valid CloseHandle-owned handles.
    Ok(unsafe {
        Child {
            process: OwnedHandle::from_raw_handle(out.hProcess),
            thread: OwnedHandle::from_raw_handle(out.hThread),
        }
    })
}

fn inheritable() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    }
}

fn null_output() -> io::Result<OwnedHandle> {
    // SAFETY: fixed DOS device. Inheritance is explicitly scoped at process creation.
    handle(unsafe {
        CreateFileW(
            wide(r"\\.\NUL").as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inheritable(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    })
}

/// Private stdin pipe. Only `client` (the service SID in production, never the
/// `LocalService` owner shared by other services) may open the client end, and
/// the connected client must be this process.
fn stdin_pipe(capacity: u32, client: &[u32; 17]) -> io::Result<(OwnedHandle, OwnedHandle)> {
    static SERIAL: AtomicU32 = AtomicU32::new(0);
    let name = wide(&format!(
        r"\\.\pipe\arx-guest-stdin-{}-{}",
        unsafe { GetCurrentProcessId() },
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let client = sid_string(client.as_ptr().cast_mut().cast())?;
    let descriptor = Descriptor::from_sddl(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{client})"))?;
    let reader_security = SECURITY_ATTRIBUTES {
        lpSecurityDescriptor: descriptor.0,
        ..inheritable()
    };
    // SAFETY: first private local byte-mode instance. Only its read handle is inherited.
    let reader = handle(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            capacity,
            0,
            &raw const reader_security,
        )
    })?;
    let writer = handle(unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_WRITE_DATA | SYNCHRONIZE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    })?;
    // SAFETY: client already connected; confirm the single expected connection.
    let connected = unsafe { ConnectNamedPipe(reader.as_raw_handle(), null_mut()) } != 0;
    if !connected && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
        return Err(io::Error::last_os_error());
    }
    let mut pid = 0;
    // SAFETY: connected server handle and initialized output.
    succeeded(unsafe { GetNamedPipeClientProcessId(reader.as_raw_handle(), &raw mut pid) })?;
    must(pid == unsafe { GetCurrentProcessId() })?;
    Ok((reader, writer))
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
        if signaled(stop.as_raw_handle(), 0).unwrap_or(true) {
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
        pipe_write(&writer, stop, deadline, script).and_then(|count| {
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

fn pipe_write(
    writer: &OwnedHandle,
    stop: &OwnedHandle,
    deadline: Instant,
    bytes: Vec<u8>,
) -> Result<usize, TransferError> {
    transfer(
        writer,
        stop,
        Some(deadline),
        bytes,
        |device, bytes, size, pending| {
            // SAFETY: transfer holds the write buffer until completion.
            unsafe { WriteFile(device, bytes, size, null_mut(), pending) }
        },
    )
    .map(|bytes| bytes.len())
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
        signaled(self.process.as_raw_handle(), wait_ms)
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
    if signaled(stop.as_raw_handle(), 0).map_err(|_| CLEANUP_UNKNOWN)? {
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
    match wait_for(child.process.as_raw_handle(), stop, deadline).map_err(|_| CLEANUP_UNKNOWN)? {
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
    let wait = wait_for(worker.as_raw_handle(), stop, deadline).map_err(|_| CLEANUP_UNKNOWN)?;
    let interrupted = match wait {
        Wait::Ready => None,
        Wait::Cancelled => Some((ScriptOutcome::Terminated, Instant::now() + cleanup_budget)),
        Wait::Deadline => Some((ScriptOutcome::TimedOut, deadline + cleanup_budget)),
    };
    if let Some((_, cleanup_by)) = interrupted
        && !signaled(worker.as_raw_handle(), millis_left(cleanup_by))
            .map_err(|_| CLEANUP_UNKNOWN)?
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
