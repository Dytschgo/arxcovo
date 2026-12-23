#[cfg(test)]
macro_rules! drain_at {
    ($role:ident,$out:expr,$err:expr,$pass:expr,$call:expr) => {{
        diag::role(diag::Role::$role);
        diag::totals($out, $err, $pass);
        $call
    }};
}
#[cfg(not(test))]
macro_rules! drain_at {
    ($role:ident,$out:expr,$err:expr,$pass:expr,$call:expr) => {{ $call }};
}

#[cfg(test)]
macro_rules! diagnostic { ($($body:tt)*) => {{ $($body)* }}; }
#[cfg(not(test))]
macro_rules! diagnostic {
    ($($body:tt)*) => {{}};
}
#[cfg(test)]
macro_rules! stage {
    ($stage:expr) => {{
        let stage = $stage;
        if let Some(error) = diag::stage(stage) {
            if diag::capture_injected(stage, error) {
                diagnostic_snapshot();
                return Err(Reason::ExecutionFailed);
            }
        }
    }};
}
#[cfg(not(test))]
macro_rules! stage {
    ($($body:tt)*) => {{}};
}
#[cfg(test)]
fn diagnostic_failure(valid: bool, wait: Option<u32>) {
    diag::failure(last_error, valid, wait, diagnostic_snapshot);
}
#[cfg(test)]
fn process_handle_count() -> Option<u32> {
    let mut count = 0;
    // SAFETY: the pseudo-handle is valid, and count is writable for the call.
    (unsafe { GetProcessHandleCount(current_process(), &raw mut count) } != 0).then_some(count)
}
#[cfg(test)]
fn diagnostic_snapshot() {
    let (process, job) = diag::borrowed();
    diag::enrich(|r| unsafe {
        // Entry elapsed time remains missing: no added success-path clock API call.
        if let Some(count) = process_handle_count() {
            r.handles = Some(count);
        }
        if process != 0 {
            let wait = WaitForSingleObject(process as HANDLE, 0);
            if wait != WAIT_FAILED {
                r.child_wait = Some(wait);
            }
            let mut code = 0;
            if GetExitCodeProcess(process as HANDLE, &raw mut code) != 0 {
                r.child_code = Some(code);
            }
        }
        if job != 0 {
            let mut a = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            if QueryInformationJobObject(
                job as HANDLE,
                JobObjectBasicAccountingInformation,
                (&raw mut a).cast(),
                u32::try_from(size_of_val(&a)).expect("value fits the integer cast"),
                null_mut(),
            ) != 0
            {
                r.active = Some(a.ActiveProcesses);
                r.total = Some(a.TotalProcesses);
                r.terminated = Some(a.TotalTerminatedProcesses);
            }
            let mut v = JOBOBJECT_LIMIT_VIOLATION_INFORMATION::default();
            if QueryInformationJobObject(
                job as HANDLE,
                JobObjectLimitViolationInformation,
                (&raw mut v).cast(),
                u32::try_from(size_of_val(&v)).expect("value fits the integer cast"),
                null_mut(),
            ) != 0
            {
                r.violation = Some(v.ViolationLimitFlags);
            }
        }
    });
}
#[cfg(test)]
fn run_ok(
    context: diag::Context,
    index: u32,
    execution: &Execution,
    r: &Request,
    cancel: &Cancellation,
) -> ResultData {
    let _scope = diag::Scope::enter();
    run_inner(execution, r, cancel, true)
        .unwrap_or_else(|reason| panic!("{}", diag::line(context, index, reason, diag::record())))
}

include!("windows/diag.rs");
#[cfg(test)]
use super::{Acknowledge, BTreeMap, Mode, Outcome, outcome};
use super::{
    Cancellation, Execution, Limits, Ordering, Path, PathBuf, Reason, Request, ResultData,
    Settings, StopReason, bounded_text, environment, quote, redact,
};
#[cfg(test)]
use crate::win32::last_error;
use crate::win32::{
    Attributes, SidRef, create_file, current_process, current_process_token, is_well_known_sid,
    owned, process_token, sid_bytes, terminate_job,
};
#[cfg(test)]
use std::mem::zeroed;
use std::{
    ffi::c_void,
    fs::File,
    io::Read,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, GENERIC_READ, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
        SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        GetTokenInformation, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES,
        TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
        TOKEN_USER, TokenElevation, TokenGroups, TokenIntegrityLevel, TokenSessionId, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
        WinServiceSid,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_BASIC_LIMIT_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
            JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject,
        },
        Pipes::{CreatePipe, PeekNamedPipe},
        SystemServices::SE_GROUP_USE_FOR_DENY_ONLY,
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            TerminateProcess, WaitForSingleObject,
        },
    },
};
#[cfg(test)]
use windows_sys::Win32::{
    Foundation::{
        CompareObjectHandles, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED,
        ERROR_INVALID_HANDLE, ERROR_NOT_SUPPORTED, GetHandleInformation, INVALID_HANDLE_VALUE,
        LocalFree, WAIT_FAILED,
    },
    Storage::FileSystem::{FILE_TYPE_CHAR, FILE_TYPE_PIPE, GetFileType, SYNCHRONIZE, WriteFile},
    System::{
        JobObjects::{JOBOBJECT_LIMIT_VIOLATION_INFORMATION, JobObjectLimitViolationInformation},
        Threading::{GetCurrentProcess, GetProcessHandleCount, OpenEventW},
    },
};
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn ok(n: i32) -> std::result::Result<(), Reason> {
    if n == 0 {
        diagnostic!(diagnostic_failure(true, None));
        Err(Reason::ExecutionFailed)
    } else {
        Ok(())
    }
}
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}
struct TokenPrivileges {
    elevated: bool,
    admin: bool,
}
struct Facts {
    user: Vec<u8>,
    service: bool,
    service_logon: bool,
    session: u32,
    integrity: u32,
    privileges: TokenPrivileges,
}
fn policy(f: &Facts) -> std::result::Result<(), &'static str> {
    if f.service || f.service_logon || f.session == 0 {
        Err("service_identity")
    } else if f.privileges.elevated {
        Err("elevated_identity")
    } else if f.integrity != 8192 {
        Err("integrity_not_medium")
    } else if f.privileges.admin {
        Err("admin_group_enabled")
    } else {
        Ok(())
    }
}
struct TokenInfo {
    words: Vec<usize>,
    bytes: usize,
}

fn info(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
    min_bytes: usize,
) -> std::result::Result<TokenInfo, Reason> {
    // SAFETY: the token stays open through both calls. The first call sizes
    // the aligned output allocation and the second receives its byte capacity.
    unsafe {
        let mut len = 0;
        let token = token.as_raw_handle();
        GetTokenInformation(token, class, null_mut(), 0, &raw mut len);
        if len == 0 || len > 65_536 {
            return Err(Reason::PreflightFailed);
        }
        let capacity = len;
        let mut words = vec![0usize; (capacity as usize).div_ceil(size_of::<usize>())];
        stage!(diag::operation(diag::Op::TokenInfo));
        ok(GetTokenInformation(
            token,
            class,
            words.as_mut_ptr().cast(),
            capacity,
            &raw mut len,
        ))?;
        if (len as usize) < min_bytes || len > capacity {
            return Err(Reason::PreflightFailed);
        }
        Ok(TokenInfo {
            words,
            bytes: len as usize,
        })
    }
}

const TOKEN_GROUPS_OFFSET: usize = offset_of!(TOKEN_GROUPS, Groups);
const SID_WORDS: usize = SECURITY_MAX_SID_SIZE as usize / size_of::<u32>();

fn token_group_count(bytes: usize, count: u32) -> std::result::Result<usize, Reason> {
    let available = bytes
        .checked_sub(TOKEN_GROUPS_OFFSET)
        .ok_or(Reason::PreflightFailed)?;
    let count = count as usize;
    if count > 1024 || count > available / size_of::<SID_AND_ATTRIBUTES>() {
        return Err(Reason::PreflightFailed);
    }
    Ok(count)
}
impl TokenInfo {
    fn dword(&self, offset: usize) -> Option<u32> {
        if !offset.is_multiple_of(size_of::<u32>())
            || offset.checked_add(size_of::<u32>())? > self.bytes
        {
            return None;
        }
        let word = self.words.get(offset / size_of::<usize>())?.to_ne_bytes();
        let start = offset % size_of::<usize>();
        let bytes = word.get(start..start + 4)?.try_into().ok()?;
        Some(u32::from_ne_bytes(bytes))
    }

    fn sid<'a>(&self, field: usize, out: &'a mut [u32; SID_WORDS]) -> Option<SidRef<'a>> {
        if !field.is_multiple_of(size_of::<usize>())
            || field.checked_add(size_of::<usize>())? > self.bytes
        {
            return None;
        }
        let address = *self.words.get(field / size_of::<usize>())?;
        let offset = address.checked_sub(self.words.as_ptr().addr())?;
        if offset >= self.bytes || !offset.is_multiple_of(size_of::<u32>()) {
            return None;
        }
        // Win32 stores absolute SID addresses in the token buffer. Copy only
        // whole DWORDs inside the reported extent (at most 68 bytes per SID).
        let count = ((self.bytes - offset) / size_of::<u32>()).min(out.len());
        for (index, word) in out[..count].iter_mut().enumerate() {
            *word = self.dword(offset + index * size_of::<u32>())?;
        }
        SidRef::from_words(&out[..count])
    }
}

fn execution_failed(error: &std::io::Error) -> Reason {
    diagnostic!(diag::failure(
        || error
            .raw_os_error()
            .map_or_else(last_error, i32::cast_unsigned),
        true,
        None,
        diagnostic_snapshot,
    ));
    #[cfg(not(test))]
    let _ = error;
    Reason::ExecutionFailed
}

fn facts(process: HANDLE) -> std::result::Result<Facts, Reason> {
    use Reason::PreflightFailed;
    stage!(diag::operation(diag::Op::TokenOpen));
    let token = process_token(process, TOKEN_QUERY).map_err(|error| execution_failed(&error))?;
    let u = info(&token, TokenUser, size_of::<TOKEN_USER>())?;
    let mut user_words = [0; SID_WORDS];
    let user_sid = u
        .sid(offset_of!(TOKEN_USER, User.Sid), &mut user_words)
        .ok_or(PreflightFailed)?;
    let user = sid_bytes(user_sid).ok_or(PreflightFailed)?.to_vec();
    let e = info(&token, TokenElevation, size_of::<TOKEN_ELEVATION>())?;
    let elevated = e
        .dword(offset_of!(TOKEN_ELEVATION, TokenIsElevated))
        .ok_or(PreflightFailed)?
        != 0;
    let session = info(&token, TokenSessionId, size_of::<u32>())?
        .dword(0)
        .ok_or(PreflightFailed)?;
    let i = info(
        &token,
        TokenIntegrityLevel,
        size_of::<TOKEN_MANDATORY_LABEL>(),
    )?;
    let mut integrity_words = [0; SID_WORDS];
    let integrity_sid = i
        .sid(
            offset_of!(TOKEN_MANDATORY_LABEL, Label.Sid),
            &mut integrity_words,
        )
        .ok_or(PreflightFailed)?;
    let integrity_bytes = sid_bytes(integrity_sid).ok_or(PreflightFailed)?;
    // An eight-byte SID header alone contains no integrity RID.
    let integrity = integrity_bytes
        .get(8..)
        .and_then(|authorities| authorities.last_chunk::<4>())
        .copied()
        .map(u32::from_le_bytes)
        .ok_or(PreflightFailed)?;
    let g = info(&token, TokenGroups, TOKEN_GROUPS_OFFSET)?;
    let count = g
        .dword(offset_of!(TOKEN_GROUPS, GroupCount))
        .ok_or(PreflightFailed)?;
    let count = token_group_count(g.bytes, count)?;
    let mut admin = false;
    let mut service_logon = false;
    for entry in 0..count {
        let offset = TOKEN_GROUPS_OFFSET + entry * size_of::<SID_AND_ATTRIBUTES>();
        let mut words = [0; SID_WORDS];
        let group = g
            .sid(offset + offset_of!(SID_AND_ATTRIBUTES, Sid), &mut words)
            .ok_or(PreflightFailed)?;
        if is_well_known_sid(group, WinServiceSid) {
            service_logon = true;
        }
        let attributes = g
            .dword(offset + offset_of!(SID_AND_ATTRIBUTES, Attributes))
            .ok_or(PreflightFailed)?;
        if is_well_known_sid(group, WinBuiltinAdministratorsSid)
            && attributes & SE_GROUP_USE_FOR_DENY_ONLY.cast_unsigned() == 0
        {
            admin = true;
        }
    }
    let service = [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid]
        .into_iter()
        .any(|kind| is_well_known_sid(user_sid, kind));
    Ok(Facts {
        user,
        service,
        service_logon,
        session,
        integrity,
        privileges: TokenPrivileges { elevated, admin },
    })
}
pub(super) fn preflight() -> std::result::Result<(), Reason> {
    diagnostic!(diag::role(diag::Role::Daemon));
    let f = facts(current_process())?;
    policy(&f).map_err(|_| Reason::PreflightFailed)
}
/// The current token's profile directory, for best-effort output redaction only.
pub(super) fn profile() -> Option<String> {
    let token = current_process_token(TOKEN_QUERY).ok()?;
    // SAFETY: token stays open and buf has n writable UTF-16 units.
    unsafe {
        let mut buf = [0u16; 1024];
        let mut n = u32::try_from(buf.len()).expect("value fits the integer cast");
        if windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW(
            token.as_raw_handle(),
            buf.as_mut_ptr(),
            &raw mut n,
        ) == 0
        {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0)?;
        String::from_utf16(&buf[..len]).ok()
    }
}
// Opening each component without delete/write sharing keeps checked directories
// stable until the suspended child has been assigned and resumed.
fn pin(path: &Path) -> std::result::Result<Vec<std::fs::File>, Reason> {
    crate::config::checked_path(path).map_err(|_| Reason::InvalidArguments)?;
    let mut prefix = PathBuf::new();
    let mut pins = Vec::new();
    for part in path.components() {
        prefix.push(part);
        if matches!(part, std::path::Component::Prefix(_)) {
            continue;
        }
        pins.push(open_pinned(&prefix)?);
    }
    Ok(pins)
}
/// The handle-based check is the backstop for a component replaced by a
/// reparse point after `checked_path` inspected it by name.
fn open_pinned(path: &Path) -> std::result::Result<std::fs::File, Reason> {
    use std::os::windows::fs::MetadataExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|_| Reason::InvalidArguments)?;
    if f.metadata()
        .map_err(|_| Reason::InvalidArguments)?
        .file_attributes()
        & FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        return Err(Reason::InvalidArguments);
    }
    Ok(f)
}
fn resolve(
    settings: &Settings,
    tool: &str,
) -> std::result::Result<(PathBuf, Vec<std::fs::File>), Reason> {
    for dir in settings.environment["PATH"].split(';') {
        let p = Path::new(dir).join(format!("{tool}.exe"));
        if p.is_file() {
            let pins = pin(&p)?;
            return Ok((p, pins));
        }
    }
    Err(Reason::Unavailable)
}
// Native replay reads the raw value by field; the OwnedHandle owns it.
struct Job((HANDLE, OwnedHandle));
impl Drop for Job {
    fn drop(&mut self) {
        let _ = terminate_job(self.0.1.as_handle(), 1);
    }
}
impl Job {
    fn new(l: &Limits) -> std::result::Result<Self, Reason> {
        unsafe {
            stage!(diag::Stage::JobCreate);
            let h = CreateJobObjectW(null(), null());
            if h.is_null() {
                diagnostic!(diagnostic_failure(true, None));
                return Err(Reason::ExecutionFailed);
            }
            let job = Self((h, owned(h).map_err(|_| Reason::ExecutionFailed)?));
            diagnostic!(diag::handles(0, h as usize));
            let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
                BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                    LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                        | JOB_OBJECT_LIMIT_JOB_MEMORY
                        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
                    ActiveProcessLimit: l.pids,
                    ..JOBOBJECT_BASIC_LIMIT_INFORMATION::default()
                },
                JobMemoryLimit: l.memory_bytes,
                ..JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default()
            };
            stage!(diag::Stage::JobLimits);
            ok(SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                u32::try_from(size_of_val(&limits)).expect("value fits the integer cast"),
            ))?;
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: 0xff, /* all eight UI limits */
            };
            stage!(diag::Stage::JobUi);
            ok(SetInformationJobObject(
                h,
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast(),
                u32::try_from(size_of_val(&ui)).expect("value fits the integer cast"),
            ))?;
            Ok(job)
        }
    }
    fn stop(&self) -> bool {
        unsafe {
            if terminate_job(self.0.1.as_handle(), 1).is_err() {
                return false;
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let mut a = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                if QueryInformationJobObject(
                    self.0.0,
                    JobObjectBasicAccountingInformation,
                    (&raw mut a).cast(),
                    u32::try_from(size_of_val(&a)).expect("value fits the integer cast"),
                    null_mut(),
                ) == 0
                {
                    return false;
                }
                if a.ActiveProcesses == 0 {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}
fn inheritable_attributes() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .expect("value fits the integer cast"),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    }
}
fn pipe() -> std::result::Result<(File, Handle), Reason> {
    unsafe {
        let sa = inheritable_attributes();
        let (mut r, mut w) = (null_mut(), null_mut());
        stage!(diag::operation(diag::Op::PipeCreate));
        ok(CreatePipe(&raw mut r, &raw mut w, &raw const sa, 0))?;
        let w = Handle(w);
        let r = File::from(owned(r).map_err(|_| Reason::ExecutionFailed)?);
        stage!(diag::operation(diag::Op::PipeNoinherit));
        ok(SetHandleInformation(
            r.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            0,
        ))?;
        Ok((r, w))
    }
}
/// Raw bytes kept past the requested limit so a path crossing the cut is still
/// whole when redacted; the returned text is then cut to `output_bytes`.
const REDACTION_MARGIN: usize = 4096;
#[derive(Default)]
struct Captured {
    bytes: Vec<u8>,
    total: u64,
}
impl Captured {
    fn dropped(&self, limit: usize) -> u64 {
        self.total.saturating_sub(limit as u64)
    }
}
/// Returns true once the stream has produced more than `limit` bytes.
fn drain_stream(
    mut pipe: &File,
    c: &mut Captured,
    limit: usize,
) -> std::result::Result<bool, Reason> {
    drain_with_peek(pipe.as_raw_handle(), c, limit, |b, available| {
        pipe.read(&mut b[..available as usize])
            .map(|n| u32::try_from(n).expect("pipe reads at most 4096 bytes"))
            .map_err(|error| {
                error
                    .raw_os_error()
                    .expect("Windows File::read returns an OS error")
                    .cast_unsigned()
            })
    })
}

// The kernel-peek replay passes a null handle to exercise the real OS error.
#[cfg(test)]
fn drain(h: HANDLE, c: &mut Captured, limit: usize) -> std::result::Result<bool, Reason> {
    drain_with_peek(h, c, limit, |_, _| {
        unreachable!("null handle fails at peek")
    })
}

fn drain_with_peek(
    h: HANDLE,
    c: &mut Captured,
    limit: usize,
    read: impl FnOnce(&mut [u8], u32) -> Result<u32, u32>,
) -> std::result::Result<bool, Reason> {
    drain_io(
        c,
        limit,
        || unsafe {
            let mut available = 0;
            #[cfg(test)]
            if let Some(error) = diag::stage(diag::operation(diag::Op::Peek)) {
                return Err(error);
            }
            if PeekNamedPipe(h, null_mut(), 0, null_mut(), &raw mut available, null_mut()) == 0 {
                Err(GetLastError())
            } else {
                Ok(available)
            }
        },
        |b, available| {
            #[cfg(test)]
            if let Some(error) = diag::stage(diag::operation(diag::Op::Read)) {
                return Err(error);
            }
            read(b, available)
        },
        |error| {
            diagnostic!(diag::failure(|| error, true, None, diagnostic_snapshot));
            #[cfg(not(test))]
            let _ = error;
        },
    )
}

// The production drain algorithm; callers supply I/O and failure capture so pure
// regressions can exercise closure between peek and read without native handles.
fn drain_io(
    c: &mut Captured,
    limit: usize,
    peek: impl FnOnce() -> Result<u32, u32>,
    read: impl FnOnce(&mut [u8], u32) -> Result<u32, u32>,
    failure: impl FnOnce(u32),
) -> std::result::Result<bool, Reason> {
    let available = match peek() {
        Ok(available) => available,
        Err(ERROR_BROKEN_PIPE) => return Ok(c.total > limit as u64),
        Err(error) => {
            failure(error);
            return Err(Reason::ExecutionFailed);
        }
    };
    if available > 0 {
        let mut b = [0u8; 4096];
        let n = match read(&mut b, available.min(4096)) {
            Ok(n) => n,
            // The writer may close after peek. Like peek's broken pipe, this
            // is EOF; preserve prior bytes and the existing overflow verdict.
            Err(ERROR_BROKEN_PIPE) => return Ok(c.total > limit as u64),
            Err(error) => {
                failure(error);
                return Err(Reason::ExecutionFailed);
            }
        };
        let keep = (limit + REDACTION_MARGIN).saturating_sub(c.bytes.len());
        c.bytes.extend_from_slice(&b[..(n as usize).min(keep)]);
        c.total += u64::from(n);
    }
    Ok(c.total > limit as u64)
}
#[cfg(test)]
thread_local! {
    static BEFORE_CREATE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static BEFORE_RESUME: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

pub(super) fn run(
    execution: &Execution,
    r: &Request,
    cancel: &Cancellation,
) -> std::result::Result<ResultData, Reason> {
    run_inner(execution, r, cancel, {
        #[cfg(test)]
        {
            execution.policy_fixture
        }
        #[cfg(not(test))]
        {
            false
        }
    })
}
#[cfg(test)]
fn before_attribute_init() -> std::io::Result<()> {
    let stage = diag::Stage::AttrInit;
    if let Some(error) = diag::stage(stage)
        && diag::capture_injected(stage, error)
    {
        return Err(std::io::Error::from_raw_os_error(error.cast_signed()));
    }
    Ok(())
}

fn launch_attributes(handles: &[HANDLE]) -> Result<Attributes, Reason> {
    stage!(diag::Stage::AttrSize);
    #[cfg(test)]
    let result = Attributes::new_with_init_hook(1, |_| before_attribute_init());
    #[cfg(not(test))]
    let result = Attributes::new(1);
    // The size check returns a Rust error. Initialization and injected failures
    // carry a Win32 status.
    let mut attributes = result.map_err(|error| {
        if error.raw_os_error().is_none() {
            diagnostic!(diagnostic_failure(false, None));
            Reason::ExecutionFailed
        } else {
            execution_failed(&error)
        }
    })?;
    stage!(diag::Stage::AttrUpdate);
    attributes
        .insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, handles)
        .map_err(|error| execution_failed(&error))?;
    Ok(attributes)
}
#[expect(
    clippy::too_many_lines,
    reason = "The suspended process lifecycle keeps its native operations in one unsafe scope"
)]
fn run_inner(
    execution: &Execution,
    r: &Request,
    cancel: &Cancellation,
    fixture: bool,
) -> std::result::Result<ResultData, Reason> {
    #[cfg(test)]
    let _invocation = diag::Invocation::enter();
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut daemon = {
        diagnostic!(diag::role(diag::Role::Daemon));
        facts(current_process())?
    };
    // The only bypass is a unit-test call; no binary/config/CLI can select it.
    if !(cfg!(test) && fixture) {
        policy(&daemon).map_err(|_| Reason::PreflightFailed)?;
    }
    #[cfg(test)]
    if execution.tamper_identity.load(Ordering::Acquire) {
        // Flip one byte of the in-memory copy only; nothing is logged or stored.
        if let Some(last) = daemon.user.last_mut() {
            *last ^= 1;
        }
    }
    let settings = &execution.settings;
    let (exe, _exe_pins) = resolve(settings, &r.tool)?;
    let cwd = settings.workspace.join(&r.cwd);
    let _cwd_pins = pin(&cwd)?;
    if !cwd.is_dir() {
        return Err(Reason::InvalidArguments);
    }
    let mut command = std::iter::once(quote(exe.to_str().ok_or(Reason::InvalidArguments)?))
        .chain(r.args.iter().map(|s| quote(s)))
        .collect::<Vec<_>>()
        .join(" ")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    if command.len() > 32767 {
        return Err(Reason::InvalidArguments);
    }
    diagnostic!(diag::role(diag::Role::Out));
    let (out_r, out_w) = pipe()?;
    diagnostic!(diag::role(diag::Role::Err));
    let (err_r, err_w) = pipe()?;
    let job = Job::new(&settings.limits)?;
    stage!(diag::Stage::NulOpen);
    let nul = create_file(
        &wide(std::ffi::OsStr::new("NUL")),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        true,
        OPEN_EXISTING,
        0,
    )
    .map_err(|error| execution_failed(&error))?;
    let handles = [nul.as_raw_handle(), out_w.0, err_w.0];
    let mut attributes = launch_attributes(&handles)?;
    unsafe {
        // The list is sealed; fixture duplicates cannot enter child inheritance.
        #[cfg(test)]
        let mut replay_writers = native_replay::retain_if_active(&out_w, &err_w)?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = u32::try_from(size_of_val(&startup)).expect("startup size fits");
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = nul.as_raw_handle();
        startup.StartupInfo.hStdOutput = out_w.0;
        startup.StartupInfo.hStdError = err_w.0;
        startup.lpAttributeList = attributes.pointer();
        let mut pi = PROCESS_INFORMATION::default();
        let env = environment(settings);
        stage!(diag::Stage::CreateProcess);
        #[cfg(test)]
        if let Some(hook) = BEFORE_CREATE.with(std::cell::RefCell::take) {
            hook();
        }
        if cancel.is_cancelled() {
            // Nothing was created, so there is nothing to clean up. Keep the
            // shared cancelled-with-cleanup-facts classification.
            return Ok(ResultData {
                execution_mode: execution.identity_mode.as_str(),
                claim: execution.claim(),
                dedicated: false,
                stop_reason: StopReason::Cancelled,
                exit_code: None,
                cleanup_confirmed: true,
                matches_current_user: true,
                stdout: String::new(),
                stderr: String::new(),
                stdout_dropped_bytes: 0,
                stderr_dropped_bytes: 0,
            });
        }
        diagnostic!(diag::create_call());
        ok(CreateProcessW(
            wide(exe.as_os_str()).as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            env.as_ptr().cast::<c_void>(),
            wide(cwd.as_os_str()).as_ptr(),
            &raw const startup.StartupInfo,
            &raw mut pi,
        ))?;
        let process = Handle(pi.hProcess);
        let thread = Handle(pi.hThread);
        diagnostic!(diag::handles(process.0 as usize, job.0.0 as usize));
        drop(out_w);
        drop(err_w);
        drop(nul);
        let result = (|| {
            stage!(diag::Stage::AssignJob);
            if AssignProcessToJobObject(job.0.0, process.0) == 0 {
                diagnostic!(diag::capture(|| GetLastError(), true, None));
                TerminateProcess(process.0, 1);
                diagnostic!(diagnostic_snapshot());
                return Err(Reason::ExecutionFailed);
            }
            diagnostic!(diag::role(diag::Role::Child));
            let child = facts(process.0)?;
            if child.user != daemon.user || (!(cfg!(test) && fixture) && policy(&child).is_err()) {
                return Err(Reason::IdentityMismatch);
            }
            stage!(diag::Stage::Resume);
            #[cfg(test)]
            if let Some(release) = BEFORE_RESUME.with(std::cell::RefCell::take) {
                release();
            }
            let mut reason = if cancel.is_cancelled() {
                StopReason::Cancelled
            } else {
                diagnostic!(diag::resume_call());
                if ResumeThread(thread.0) == u32::MAX {
                    diagnostic!(diagnostic_failure(true, None));
                    return Err(Reason::ExecutionFailed);
                }
                StopReason::Exited
            };
            let start = Instant::now();
            let mut stdout = Captured::default();
            let mut stderr = Captured::default();
            while reason == StopReason::Exited {
                diagnostic!(native_replay::prefill(
                    &mut replay_writers,
                    native_replay::Fill::Loop
                )?);
                if drain_at!(
                    LoopOut,
                    stdout.total,
                    stderr.total,
                    None,
                    drain_stream(&out_r, &mut stdout, r.output_bytes)
                )? || drain_at!(
                    LoopErr,
                    stdout.total,
                    stderr.total,
                    None,
                    drain_stream(&err_r, &mut stderr, r.output_bytes)
                )? {
                    reason = StopReason::OutputLimit;
                    break;
                }
                if execution.shutdown.is_cancelled() {
                    reason = StopReason::Shutdown;
                    break;
                }
                if cancel.is_cancelled() {
                    reason = StopReason::Cancelled;
                    break;
                }
                if start.elapsed() >= Duration::from_secs(r.timeout_s) {
                    reason = StopReason::Timeout;
                    break;
                }
                stage!(diag::Stage::Wait);
                let wait = WaitForSingleObject(process.0, 10);
                if wait == WAIT_OBJECT_0 {
                    break;
                }
                if wait != WAIT_TIMEOUT {
                    diagnostic!(diagnostic_failure(wait == WAIT_FAILED, Some(wait)));
                    return Err(Reason::ExecutionFailed);
                }
            }
            let mut code = 0;
            stage!(diag::Stage::ExitCode);
            ok(GetExitCodeProcess(process.0, &raw mut code))?;
            let cleanup = job.stop();
            diagnostic!(native_replay::stop_result(cleanup));
            if !cleanup {
                return Err(Reason::CleanupUnconfirmed);
            }
            diagnostic!(native_replay::prefill(
                &mut replay_writers,
                native_replay::Fill::Final
            )?);
            // Bounded final read: pipes cannot hold us open, even if a handle escaped.
            for pass in 0..32 {
                #[cfg(not(test))]
                let _ = pass;
                let overflow = drain_at!(
                    FinalOut,
                    stdout.total,
                    stderr.total,
                    Some(pass),
                    drain_stream(&out_r, &mut stdout, r.output_bytes)
                )? | drain_at!(
                    FinalErr,
                    stdout.total,
                    stderr.total,
                    Some(pass),
                    drain_stream(&err_r, &mut stderr, r.output_bytes)
                )?;
                if overflow && reason == StopReason::Exited {
                    reason = StopReason::OutputLimit;
                }
            }
            diagnostic!(native_replay::totals(stdout.total, stderr.total));
            Ok(ResultData {
                execution_mode: execution.identity_mode.as_str(),
                claim: execution.claim(),
                dedicated: false,
                stop_reason: reason,
                exit_code: if reason == StopReason::Exited {
                    Some(code.cast_signed())
                } else {
                    None
                },
                cleanup_confirmed: true,
                matches_current_user: true,
                stdout: bounded_text(
                    &redact(&String::from_utf8_lossy(&stdout.bytes), settings),
                    r.output_bytes,
                ),
                stderr: bounded_text(
                    &redact(&String::from_utf8_lossy(&stderr.bytes), settings),
                    r.output_bytes,
                ),
                stdout_dropped_bytes: stdout.dropped(r.output_bytes),
                stderr_dropped_bytes: stderr.dropped(r.output_bytes),
            })
        })();
        if result.is_err() {
            let replay_terminate = TerminateProcess(process.0, 1);
            diagnostic!(native_replay::terminate_result(replay_terminate != 0));
            #[cfg(not(test))]
            let _ = replay_terminate;
            let replay_stop = job.stop();
            diagnostic!(native_replay::stop_result(replay_stop));
            #[cfg(not(test))]
            let _ = replay_stop;
            execution.quarantined.store(true, Ordering::Release);
        }
        diagnostic!(native_replay::cleanup(&process, &job));
        result
    }
}

// Gate 2: deliberately no native #[test], ignored registration, CLI or dispatcher.
// These functions compile but have no discovery entry. All native helpers below
// require the explicit same-thread guard; ordinary tests acquire no extra handles.
include!("windows/native_replay.rs");

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    // Mock-only callgraph: drain_io -> these closures / Captured arithmetic.
    // Never calls drain, diagnostic_snapshot, run_inner or a native fixture.
    #[test]
    fn drain_read_broken_pipe_preserves_overflow() {
        let mut c = Captured {
            bytes: b"kept".to_vec(),
            total: 12288,
        };
        let mut read_calls = 0;
        let mut failures = Vec::new();
        let result = drain_io(
            &mut c,
            8192,
            || Ok(4096),
            |b, requested| {
                read_calls += 1;
                assert_eq!((b.len(), requested), (4096, 4096));
                // An unsuccessful read must not append buffer contents.
                b.fill(b'x');
                Err(ERROR_BROKEN_PIPE)
            },
            |error| failures.push(error),
        );
        assert_eq!(read_calls, 1);
        assert_eq!(result, Ok(true));
        assert!(failures.is_empty());
        assert_eq!(c.bytes, b"kept");
        assert_eq!(c.total, 12288);
        assert_eq!(c.dropped(8192), 4096);
    }
    #[test]
    fn drain_eof_and_errors_are_distinct() {
        for total in [0, 8192, 12288] {
            for at_read in [false, true] {
                for error in [
                    ERROR_BROKEN_PIPE,
                    ERROR_ACCESS_DENIED,
                    ERROR_INVALID_HANDLE,
                    55,
                ] {
                    let mut c = Captured {
                        bytes: b"kept".to_vec(),
                        total,
                    };
                    let mut failures = Vec::new();
                    let mut reads = 0;
                    let result = drain_io(
                        &mut c,
                        8192,
                        || if at_read { Ok(1) } else { Err(error) },
                        |_, requested| {
                            reads += 1;
                            assert_eq!(requested, 1);
                            Err(error)
                        },
                        |error| failures.push(error),
                    );
                    assert_eq!(reads, usize::from(at_read));
                    if error == ERROR_BROKEN_PIPE {
                        assert_eq!(result, Ok(total > 8192));
                        assert!(failures.is_empty());
                    } else {
                        assert_eq!(result, Err(Reason::ExecutionFailed));
                        assert_eq!(failures, [error]);
                    }
                    assert_eq!(c.total, total);
                    assert_eq!(c.bytes, b"kept");
                }
            }
        }
    }
    #[test]
    fn drain_success_retains_bounds_and_counts() {
        let mut c = Captured::default();
        for _ in 0..4 {
            let result = drain_io(
                &mut c,
                8192,
                || Ok(32768),
                |b, requested| {
                    assert_eq!(requested, 4096);
                    b.fill(b'x');
                    Ok(requested)
                },
                |_| panic!("successful read reported as failure"),
            );
            assert_eq!(result, Ok(c.total > 8192));
        }
        assert_eq!(c.total, 16384);
        assert_eq!(c.bytes, vec![b'x'; 12288]);
        assert_eq!(c.dropped(8192), 8192);
        for available in [0, 17] {
            assert_eq!(
                drain_io(
                    &mut c,
                    8192,
                    || Ok(available),
                    |_, requested| {
                        assert_eq!(requested, 17);
                        Ok(0)
                    },
                    |_| panic!("empty read reported as failure"),
                ),
                Ok(true)
            );
            assert_eq!((c.total, c.bytes.len()), (16384, 12288));
        }
    }
    #[test]
    fn token_group_count_uses_reported_bytes_and_caps_entries() {
        let entry = size_of::<SID_AND_ATTRIBUTES>();
        assert_eq!(
            token_group_count(TOKEN_GROUPS_OFFSET - 1, 0).unwrap_err(),
            Reason::PreflightFailed
        );
        assert_eq!(token_group_count(TOKEN_GROUPS_OFFSET, 0).unwrap(), 0);
        assert_eq!(
            token_group_count(TOKEN_GROUPS_OFFSET + 2 * entry, 2).unwrap(),
            2
        );
        assert_eq!(
            token_group_count(TOKEN_GROUPS_OFFSET + 2 * entry - 1, 2).unwrap_err(),
            Reason::PreflightFailed
        );
        assert_eq!(
            token_group_count(TOKEN_GROUPS_OFFSET + 1024 * entry, 1024).unwrap(),
            1024
        );
        assert_eq!(
            token_group_count(TOKEN_GROUPS_OFFSET + 1025 * entry, 1025).unwrap_err(),
            Reason::PreflightFailed
        );
    }
    #[test]
    fn injected_attr_init_skips_native_initialization_after_sizing() {
        let [sizing_before, initialization_before] = Attributes::native_init_counts();
        let (error, observed) = diag::observe(|| {
            diag::arm(diag::Stage::AttrInit, 55);
            let _invocation = diag::Invocation::enter();
            Attributes::new_with_init_hook(1, |storage| {
                assert!(!storage.is_empty());
                assert!(storage.iter().all(|&word| word == 0));
                before_attribute_init()
            })
            .err()
            .and_then(|error| error.raw_os_error())
        });
        let [sizing_after, initialization_after] = Attributes::native_init_counts();
        assert_eq!(sizing_after - sizing_before, 1, "native sizing calls");
        assert_eq!(
            initialization_after - initialization_before,
            0,
            "native initialization calls after the injected failure"
        );
        assert_eq!(error, Some(55));
        assert_eq!(observed.consumed, 1);
        assert_eq!(observed.record.unwrap().stage, Some(diag::Stage::AttrInit));

        let _attributes = Attributes::new(1).unwrap();
        let [sizing_success, initialization_success] = Attributes::native_init_counts();
        assert_eq!(sizing_success - sizing_after, 1, "native sizing calls");
        assert_eq!(
            initialization_success - initialization_after,
            1,
            "native initialization calls after a successful hook"
        );
    }
    #[test]
    fn token_dword_reads_only_aligned_reported_bytes() {
        let mut data = TokenInfo {
            words: vec![usize::MAX; 2],
            bytes: 7,
        };
        assert_eq!(data.dword(0), Some(u32::MAX));
        assert_eq!(data.dword(1), None);
        assert_eq!(data.dword(4), None);
        data.bytes += 1;
        assert_eq!(data.dword(4), Some(u32::MAX));
    }

    #[test]
    fn token_sid_decode_requires_a_complete_sid_in_the_reported_buffer() {
        let pointer_size = size_of::<usize>();
        let mut data = TokenInfo {
            words: vec![0; (pointer_size + 12).div_ceil(pointer_size)],
            bytes: pointer_size + 12,
        };
        let sid = [1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0];
        for (word, chunk) in data.words[1..].iter_mut().zip(sid.chunks(pointer_size)) {
            let mut bytes = [0; size_of::<usize>()];
            bytes[..chunk.len()].copy_from_slice(chunk);
            *word = usize::from_ne_bytes(bytes);
        }
        let base = data.words.as_ptr().addr();
        data.words[0] = base + pointer_size;
        let mut words = [0; SID_WORDS];
        assert_eq!(
            sid_bytes(data.sid(0, &mut words).unwrap()),
            Some(sid.as_slice())
        );

        // A padded allocation can still have too few reported bytes for the RID.
        data.bytes -= 1;
        assert!(data.sid(0, &mut words).is_none());
        data.words[0] = base + data.bytes;
        assert!(data.sid(0, &mut words).is_none());
        data.words[0] = base - 1;
        assert!(data.sid(0, &mut words).is_none());
    }

    #[test]
    fn token_policy_refuses_every_unsafe_fact() {
        let mut f = Facts {
            user: vec![],
            service: false,
            service_logon: false,
            session: 1,
            integrity: 8192,
            privileges: TokenPrivileges {
                elevated: false,
                admin: false,
            },
        };
        assert!(policy(&f).is_ok());
        f.service = true;
        assert_eq!(policy(&f), Err("service_identity"));
        f.service = false;
        f.service_logon = true;
        assert_eq!(policy(&f), Err("service_identity"));
        f.service_logon = false;
        f.session = 0;
        assert_eq!(policy(&f), Err("service_identity"));
        f.session = 1;
        f.privileges.elevated = true;
        assert_eq!(policy(&f), Err("elevated_identity"));
        f.privileges.elevated = false;
        for rid in [0, 4096, 8193, 12288, 16384] {
            f.integrity = rid;
            assert_eq!(policy(&f), Err("integrity_not_medium"));
        }
        f.integrity = 8192;
        f.privileges.admin = true;
        assert_eq!(policy(&f), Err("admin_group_enabled"));
    }
    #[test]
    fn quoter_roundtrips_windows_parser() {
        unsafe {
            use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
            let args = [
                "app.exe",
                "",
                "a b",
                "x\"y",
                "trailing\\",
                "\\\\\"quoted",
                "\u{e9}\u{4e2d}\u{1f600} \\\\",
            ];
            let line = args.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ");
            let mut count = 0;
            let ptr =
                CommandLineToArgvW(wide(std::ffi::OsStr::new(&line)).as_ptr(), &raw mut count);
            assert!(!ptr.is_null());
            assert_eq!(
                count,
                i32::try_from(args.len()).expect("value fits the integer cast")
            );
            for (i, a) in args.iter().enumerate() {
                let p = *ptr.add(i);
                let mut n = 0;
                while *p.add(n) != 0 {
                    n += 1;
                }
                assert_eq!(
                    String::from_utf16_lossy(std::slice::from_raw_parts(p, n)),
                    *a
                );
            }
            LocalFree(ptr.cast());
        }
    }
    #[test]
    fn fixture_child() {
        // The action comes from the fixture environment or, for SDK tests, from an
        // extra libtest filter argument `action=<name>` that matches no test.
        let action = std::env::var("ARX_UNIT_ACTION")
            .ok()
            .or_else(|| std::env::args().find_map(|a| a.strip_prefix("action=").map(String::from)));
        let Some(action) = action else {
            return;
        };
        match action.as_str() {
            "overflow" => {
                print!("{}", "x".repeat(32768));
            }
            // Synthetic markers only: the working directory must come back redacted.
            "echo" => {
                let cwd = std::env::current_dir().unwrap();
                println!("ARX-ECHO-MARKER {} S-1-5-21-7-8-9-1001", cwd.display());
                eprintln!("ARX-ERR-MARKER");
            }
            "touch" => {
                std::fs::write("touched", b"1").unwrap();
                println!("ARX-TOUCH-MARKER");
            }
            "fail" => std::process::exit(7),
            "tree" => {
                let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "development::windows::tests::fixture_child",
                        "--nocapture",
                    ])
                    .env("ARX_UNIT_ACTION", "sleep")
                    .spawn()
                    .unwrap();
                let _ = child.wait();
            }
            "sleep" => std::thread::sleep(Duration::from_secs(30)),
            "handles" => fixture_child_handles(),
            _ => panic!("invalid fixture"),
        }
    }
    fn fixture_child_handles() {
        // SAFETY: the raw slot probes pass numeric handle values to Win32
        // without dereferencing them. Output slots are writable, only fresh
        // handles are adopted, and the reference name is NUL-terminated.
        unsafe {
            use windows_sys::Win32::System::Console::*;
            let mut sentinel = std::env::var("ARX_UNIT_HANDLE")
                .unwrap()
                .parse::<usize>()
                .unwrap() as HANDLE;
            // Deterministic seam for the intermittent case: Windows' own ETW
            // registrations sit in valid slots yet refuse duplication, and the
            // parent's sentinel value sometimes lands on one of them.
            if std::env::var_os("ARX_UNIT_UNDUPLICABLE").is_some() {
                sentinel = (4..=0x4000usize)
                    .step_by(4)
                    .map(|v| v as HANDLE)
                    .find(|&h| {
                        let (mut flags, mut copy) = (0, null_mut());
                        GetHandleInformation(h, &raw mut flags) != 0
                            && if DuplicateHandle(
                                GetCurrentProcess(),
                                h,
                                GetCurrentProcess(),
                                &raw mut copy,
                                0,
                                0,
                                DUPLICATE_SAME_ACCESS,
                            ) != 0
                            {
                                drop(Handle(copy));
                                false
                            } else {
                                GetLastError() == ERROR_NOT_SUPPORTED
                            }
                    })
                    .expect("no valid unduplicable slot in child");
            }
            // Model loader/runtime reuse of the parent's numeric slot, using
            // real child-local kernel objects rather than mocking Win32.
            let mut held = Vec::new();
            if std::env::var_os("ARX_UNIT_REUSE").is_some() {
                let mut flags = 0;
                for _ in 0..4096 {
                    if GetHandleInformation(sentinel, &raw mut flags) != 0 {
                        break;
                    }
                    let event = crate::win32::create_event(true, false, false)
                        .unwrap_or_else(|_| panic!("assertion failed: !event.0.is_null()"));
                    held.push(event);
                }
                assert_ne!(
                    GetHandleInformation(sentinel, &raw mut flags),
                    0,
                    "reuse fixture did not occupy slot"
                );
            }
            // Snapshot BEFORE opening the reference: OpenEventW itself may
            // otherwise occupy an absent sentinel slot and fake a leak.
            let mut candidate = null_mut();
            let present = DuplicateHandle(
                GetCurrentProcess(),
                sentinel,
                GetCurrentProcess(),
                &raw mut candidate,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ) != 0;
            // A valid slot whose object refuses duplication (ERROR_NOT_SUPPORTED,
            // e.g. an EtwRegistration) is still occupied: compare it in place.
            // The sentinel is a duplicable event, so a leak takes the copy path.
            let in_place = !present
                && GetLastError() == ERROR_NOT_SUPPORTED
                && GetHandleInformation(sentinel, &mut 0) != 0;
            let candidate = present.then(|| Handle(candidate));
            let name = std::env::var("ARX_UNIT_EVENT").unwrap();
            let reference = Handle(OpenEventW(
                SYNCHRONIZE,
                0,
                wide(std::ffi::OsStr::new(&name)).as_ptr(),
            ));
            assert!(!reference.0.is_null(), "sentinel reference unavailable");
            if in_place {
                assert_ne!(reference.0, sentinel, "occupied slot vacated during check");
            }
            let slot = candidate.as_ref().map(|c| c.0);
            if let Some(slot) = slot.or(in_place.then_some(sentinel)) {
                assert_eq!(
                    CompareObjectHandles(slot, reference.0),
                    0,
                    "unintended inherited sentinel object"
                );
                println!("ARX-HANDLE-REUSED-DISTINCT");
            }
            assert_eq!(GetFileType(GetStdHandle(STD_INPUT_HANDLE)), FILE_TYPE_CHAR);
            assert_eq!(GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)), FILE_TYPE_PIPE);
            assert_eq!(GetFileType(GetStdHandle(STD_ERROR_HANDLE)), FILE_TYPE_PIPE);
        }
    }
    pub(crate) const CHILD: &str = "development::windows::tests::fixture_child";
    /// Workspace = PATH = a private temp copy of this unit-test binary named
    /// `cargo.exe`. An empty `action` lets callers choose it per request.
    pub(crate) fn fixture_settings(action: &str) -> (tempfile::TempDir, Settings) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), root.join("cargo.exe")).unwrap();
        assert!(
            crate::config::checked_path(&root).is_ok(),
            "fixture root path check"
        );
        assert!(pin(&root).is_ok(), "fixture root pin");
        assert!(pin(&root.join("cargo.exe")).is_ok(), "fixture exe pin");
        let mut environment = BTreeMap::from([("PATH".into(), root.to_str().unwrap().into())]);
        if !action.is_empty() {
            environment.insert("ARX_UNIT_ACTION".into(), action.into());
        }
        let settings = Settings {
            mode: Mode::CurrentUser,
            acknowledge: Acknowledge::Shared,
            workspace: root,
            environment,
            limits: Limits {
                memory_bytes: 512 * 1024 * 1024,
                pids: 16,
            },
        };
        (dir, settings)
    }
    fn fixture_execution(settings: Settings) -> Execution {
        Execution::policy_fixture(settings)
    }
    fn fixture(action: &str) -> (tempfile::TempDir, Execution, Request) {
        let (dir, settings) = fixture_settings(action);
        let r = Request {
            tool: "cargo".into(),
            args: vec!["--exact".into(), CHILD.into(), "--nocapture".into()],
            cwd: String::new(),
            timeout_s: 1,
            output_bytes: 8192,
        };
        (dir, fixture_execution(settings), r)
    }

    #[test]
    fn dashboard_cancellation_before_create_never_starts_a_process() {
        let (_dir, execution, request) = fixture("handles");
        let cancel = Cancellation::default();
        cancel.cancel();
        let (result, native) = diag::observe(|| run_inner(&execution, &request, &cancel, true));
        let output = result.expect("pre-create cancellation keeps cleanup facts");
        assert_eq!(output.stop_reason, StopReason::Cancelled);
        assert!(output.cleanup_confirmed && output.matches_current_user);
        assert_eq!(output.exit_code, None);
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        assert_eq!(native.create_calls, 0);
        assert_eq!(native.resume_calls, 0);
        assert!(!execution.quarantined.load(Ordering::Acquire));
    }

    /// A cancellation that lands after the shared worker's own check but
    /// before `CreateProcessW` keeps the MCP audit classification: a failed
    /// row with cancelled stop reason and cleanup facts, never a refusal.
    #[test]
    fn mcp_cancellation_racing_create_records_cancelled_with_cleanup_facts() {
        let (_dir, execution, request) = fixture("handles");
        let cancel = Cancellation::default();
        let copy = cancel.clone();
        BEFORE_CREATE.with(|hook| hook.replace(Some(Box::new(move || copy.cancel()))));
        let (work, native) = diag::observe(|| execution.work(Some(&request), &cancel));
        let (_, outcome, metadata) = work.expect("cancelled work is not a refusal");
        assert_eq!(native.create_calls, 0);
        assert_eq!(native.resume_calls, 0);
        assert_eq!(outcome, Outcome::Failed);
        assert_eq!(metadata.reason, None);
        assert_eq!(metadata.stop_reason, Some(StopReason::Cancelled));
        assert_eq!(metadata.cleanup_confirmed, Some(true));
        assert_eq!(metadata.exit_code, None);
        // The public MCP audit row reads exactly as the shared dispatch commits it.
        let state = crate::service::application::tests::private_temp();
        let activity = crate::store::Activity::open(state.path()).unwrap();
        let id = activity
            .start_development("fixture-agent", "run_command")
            .unwrap();
        activity.finish_typed(id, outcome, &metadata).unwrap();
        let read = activity.start("fixture-agent", "list_activity").unwrap();
        let page = activity
            .list(
                "fixture-agent",
                read,
                &crate::store::ListActivity {
                    limit: 50,
                    before_id: None,
                    include_reads: false,
                },
            )
            .unwrap();
        let row = page.activities.iter().find(|row| row.id == id).unwrap();
        assert_eq!(row.outcome, Outcome::Failed);
        assert_eq!(row.metadata.reason, None);
        assert_eq!(row.metadata.stop_reason, Some(StopReason::Cancelled));
        assert_eq!(row.metadata.cleanup_confirmed, Some(true));
        assert!(!execution.quarantined.load(Ordering::Acquire));
    }

    #[test]
    fn dashboard_cancellation_after_create_never_resumes_and_drains_the_job() {
        let (_dir, execution, request) = fixture("handles");
        let cancel = Cancellation::default();
        std::thread::scope(|scope| {
            let (reached, suspended) = std::sync::mpsc::channel();
            let (release, proceed) = std::sync::mpsc::channel();
            let copy = cancel.clone();
            let runner = scope.spawn(move || {
                BEFORE_RESUME.with(|hook| {
                    hook.replace(Some(Box::new(move || {
                        reached.send(()).unwrap();
                        proceed.recv_timeout(Duration::from_secs(5)).unwrap();
                    })))
                });
                diag::observe(|| run_inner(&execution, &request, &copy, true))
            });
            suspended.recv_timeout(Duration::from_secs(5)).unwrap();
            cancel.cancel();
            release.send(()).unwrap();
            let (result, native) = runner.join().unwrap();
            let output = result.expect("interrupted command has cleanup facts");
            assert_eq!(native.create_calls, 1);
            assert_eq!(native.resume_calls, 0);
            assert_eq!(output.stop_reason, StopReason::Cancelled);
            assert!(output.cleanup_confirmed);
            assert!(output.stdout.is_empty() && output.stderr.is_empty());
        });
    }
    #[test]
    fn handle_slot_reuse_is_not_inheritance() {
        let (_dir, mut e, r) = fixture("handles");
        let _sentinel = sentinel_event(&mut e);
        e.settings
            .environment
            .insert("ARX_UNIT_REUSE".into(), "1".into());
        let result = run_ok(
            diag::Context::SlotReuse,
            0,
            &e,
            &r,
            &Cancellation::default(),
        );
        assert!(result.cleanup_confirmed && result.matches_current_user);
        assert_eq!(result.stop_reason, StopReason::Exited);
        assert_eq!(result.exit_code, Some(0), "stderr={}", result.stderr);
        assert!(
            result.stdout.contains("ARX-HANDLE-REUSED-DISTINCT"),
            "stdout={} stderr={}",
            result.stdout,
            result.stderr
        );
    }
    #[test]
    fn unduplicable_occupied_slot_is_compared_not_skipped() {
        let (_dir, mut e, r) = fixture("handles");
        let _sentinel = sentinel_event(&mut e);
        e.settings
            .environment
            .insert("ARX_UNIT_UNDUPLICABLE".into(), "1".into());
        let result = run_ok(
            diag::Context::Unduplicable,
            0,
            &e,
            &r,
            &Cancellation::default(),
        );
        assert!(result.cleanup_confirmed && result.matches_current_user);
        assert_eq!(result.stop_reason, StopReason::Exited);
        assert_eq!(result.exit_code, Some(0), "stderr={}", result.stderr);
        assert!(
            result.stdout.contains("ARX-HANDLE-REUSED-DISTINCT"),
            "stdout={} stderr={}",
            result.stdout,
            result.stderr
        );
    }
    fn sentinel_event(e: &mut Execution) -> OwnedHandle {
        let name = format!("Local\\Arxcovo-test-{:032x}", rand::random::<u128>());
        let sentinel = crate::win32::event::create_named_event(name.as_ref(), true, false, true)
            .unwrap_or_else(|_| panic!("assertion failed: !sentinel.0.is_null()"));
        e.settings.environment.insert("ARX_UNIT_EVENT".into(), name);
        e.settings.environment.insert(
            "ARX_UNIT_HANDLE".into(),
            (sentinel.as_raw_handle() as usize).to_string(),
        );
        sentinel
    }
    #[test]
    fn actual_job_tree_timeout_cancel_shutdown_overflow_and_handles() {
        for action in ["tree", "overflow", "handles", "cancel", "shutdown"] {
            let (_dir, mut e, r) = fixture(if action == "cancel" || action == "shutdown" {
                "tree"
            } else {
                action
            });
            let cancel = Cancellation::default();
            let _sentinel = (action == "handles").then(|| sentinel_event(&mut e));
            if action == "cancel" {
                cancel.cancel();
            }
            if action == "shutdown" {
                e.shutdown.cancel();
            }
            let result = run_ok(
                match action {
                    "tree" => diag::Context::Tree,
                    "overflow" => diag::Context::Overflow,
                    "handles" => diag::Context::Handles,
                    "cancel" => diag::Context::Cancel,
                    "shutdown" => diag::Context::Shutdown,
                    _ => unreachable!(),
                },
                0,
                &e,
                &r,
                &cancel,
            );
            assert!(result.cleanup_confirmed);
            assert!(result.matches_current_user);
            let expected = match action {
                "overflow" => StopReason::OutputLimit,
                "cancel" => StopReason::Cancelled,
                "shutdown" => StopReason::Shutdown,
                "handles" => StopReason::Exited,
                _ => StopReason::Timeout,
            };
            assert_eq!(result.stop_reason, expected, "{action}");
            if action == "handles" {
                assert_eq!(
                    result.exit_code,
                    Some(0),
                    "stdout={} stderr={}",
                    result.stdout,
                    result.stderr
                );
            }
        }
    }
    #[test]
    fn production_preflight_matches_independent_elevation_query() {
        let token = current_process_token(TOKEN_QUERY).unwrap();
        let elevation = crate::win32::token_data(&token, TokenElevation).unwrap();
        let word = elevation[0].to_ne_bytes();
        let elevated = u32::from_ne_bytes(*word.first_chunk().unwrap()) != 0;
        let _scope = diag::Scope::enter();
        diag::role(diag::Role::Daemon);
        assert_eq!(
            facts(current_process()).unwrap().privileges.elevated,
            elevated
        );
        if elevated {
            assert!(preflight().is_err());
        }
    }
    #[test]
    fn child_token_mismatch_never_resumes_and_quarantines() {
        let (_dir, e, r) = fixture("touch");
        let touched = e.settings.workspace.join("touched");
        e.tamper_identity(true);
        assert!(matches!(
            run_inner(&e, &r, &Cancellation::default(), true),
            Err(Reason::IdentityMismatch)
        ));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!touched.exists(), "suspended child must never run");
        assert!(e.quarantined.load(Ordering::Acquire));
        e.tamper_identity(false);
        assert!(matches!(
            e.work(Some(&r), &Cancellation::default()),
            Err(Reason::Quarantined)
        ));
        assert_eq!(e.capability()["reason"], "quarantined");
        // Control: the same settings without the fault run the child to completion.
        let fresh = fixture_execution(e.settings.clone());
        let done = run_ok(
            diag::Context::Fresh,
            0,
            &fresh,
            &r,
            &Cancellation::default(),
        );
        assert_eq!(done.exit_code, Some(0));
        assert!(touched.exists());
        assert!(!fresh.quarantined.load(Ordering::Acquire));
    }
    #[test]
    fn results_count_dropped_output_and_report_nonzero_exit() {
        let (_dir, e, mut r) = fixture("overflow");
        r.output_bytes = 100;
        let o = run_ok(diag::Context::Overflow, 0, &e, &r, &Cancellation::default());
        assert_eq!(o.stop_reason, StopReason::OutputLimit);
        assert_eq!(o.exit_code, None);
        assert!(o.stdout.len() <= 100 && o.stdout_dropped_bytes > 0);
        assert_eq!(o.stderr_dropped_bytes, 0);
        let (_dir, e, r) = fixture("fail");
        let o = run_ok(diag::Context::Fail, 0, &e, &r, &Cancellation::default());
        assert_eq!((o.stop_reason, o.exit_code), (StopReason::Exited, Some(7)));
        assert_eq!(outcome(&o), Outcome::Failed);
        let (_dir, e, r) = fixture("echo");
        let o = run_ok(diag::Context::Echo, 0, &e, &r, &Cancellation::default());
        assert!(o.stdout.contains("ARX-ECHO-MARKER <workspace>"));
        assert!(o.stdout.contains("<sid>") && !o.stdout.contains("S-1-5-21"));
        let root = e.settings.workspace.to_string_lossy().to_ascii_lowercase();
        assert!(!o.stdout.to_ascii_lowercase().contains(&root));
        assert!(o.stderr.contains("ARX-ERR-MARKER"));
        assert_eq!(outcome(&o), Outcome::Succeeded);
    }
    /// Ordinary unprivileged directory junction. cmd.exe is a fixed test tool
    /// addressed with backslashes only: cmd scans its whole command line for
    /// switches, so `System32/cmd.exe` was parsed as `/c md.exe ...`.
    fn junction(parent: &Path, name: &str, target: &str) {
        use std::os::windows::{fs::MetadataExt, process::CommandExt};
        assert!(
            name.bytes()
                .chain(target.bytes())
                .all(|b| b.is_ascii_alphanumeric())
        );
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let made = std::process::Command::new(cmd)
            .current_dir(parent)
            .raw_arg(format!("/d /c mklink /J {name} {target}"))
            .output()
            .unwrap()
            .status
            .success();
        assert!(made, "junction fixture creation failed");
        let attributes = std::fs::symlink_metadata(parent.join(name))
            .unwrap()
            .file_attributes();
        assert_ne!(attributes & FILE_ATTRIBUTE_REPARSE_POINT, 0);
    }
    #[test]
    fn junction_cwd_and_tool_refused_and_handles_do_not_leak() {
        let (dir, e, r) = fixture("echo");
        let root = e.settings.workspace.clone();
        std::fs::create_dir_all(root.join("outside").join("sub")).unwrap();
        // Control: the identical request in an ordinary directory runs and exits 0,
        // so each refusal below is caused by the reparse component alone.
        let mut good = r.clone();
        good.cwd = "outside\\sub".into();
        let ok = run_ok(diag::Context::Cwd, 0, &e, &good, &Cancellation::default());
        assert_eq!(
            (ok.stop_reason, ok.exit_code),
            (StopReason::Exited, Some(0))
        );
        junction(&root, "junction", "outside");
        junction(&root.join("outside"), "nested", "sub");
        for cwd in [
            "junction",
            "junction\\sub",
            "outside\\nested",
            "outside/nested",
        ] {
            let mut bad = r.clone();
            bad.cwd = cwd.into();
            assert!(bad.validate());
            assert!(matches!(
                run_inner(&e, &bad, &Cancellation::default(), true),
                Err(Reason::InvalidArguments)
            ));
        }
        assert!(pin(&root.join("junction")).is_err());
        // The handle backstop alone (no name-based pre-check) refuses the junction.
        assert!(open_pinned(&root.join("junction")).is_err());
        assert!(
            open_pinned(&root.join("outside")).is_ok(),
            "positive control"
        );
        // Executable reparse: the configured PATH directory is reached via a junction.
        let tools = root.join("tools");
        std::fs::create_dir(&tools).unwrap();
        std::fs::copy(root.join("cargo.exe"), tools.join("cargo.exe")).unwrap();
        junction(&root, "toollink", "tools");
        let mut via = fixture_execution(e.settings.clone());
        via.settings.environment.insert(
            "PATH".into(),
            root.join("toollink").to_str().unwrap().into(),
        );
        assert!(matches!(
            run_inner(&via, &r, &Cancellation::default(), true),
            Err(Reason::InvalidArguments)
        ));
        via.settings
            .environment
            .insert("PATH".into(), tools.to_str().unwrap().into());
        let direct = run_ok(diag::Context::Direct, 0, &via, &r, &Cancellation::default());
        assert_eq!(direct.exit_code, Some(0));
        // Pre-spawn refusals never quarantine: nothing was started.
        assert!(!e.quarantined.load(Ordering::Acquire));
        assert!(!via.quarantined.load(Ordering::Acquire));
        for name in ["junction", "toollink"] {
            std::fs::remove_dir(root.join(name)).unwrap();
        }
        std::fs::remove_dir(root.join("outside").join("nested")).unwrap();
        drop(dir);
        let before = process_handle_count().expect("query process handle count");
        for index in 0..8 {
            let (_dir, e, r) = fixture("overflow");
            assert!(
                run_ok(diag::Context::Leak, index, &e, &r, &Cancellation::default())
                    .cleanup_confirmed
            );
        }
        let after = process_handle_count().expect("query process handle count");
        assert!(
            after <= before + 4,
            "native handles leaked: {before} -> {after}"
        );
    }
}
