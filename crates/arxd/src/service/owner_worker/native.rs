//! Win32 half of the ADR 0086 owner worker launcher (PR 3). Each handle is an
//! `OwnedHandle` from the moment it exists, and every unsafe block states the
//! invariant it relies on.
use super::{
    Child, Elevation, Nonce, PeerProbe, PipeName, Platform, Refusal, Session, TokenFacts,
    TokenLevel, worker_args, worker_session,
};
use std::{
    ffi::c_void,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    pin::Pin,
    ptr::{null, null_mut},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, LUID, LocalFree, WAIT_OBJECT_0},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSidSubAuthority,
        GetSidSubAuthorityCount, GetTokenInformation, IsTokenRestricted, IsWellKnownSid,
        RevertToSelf, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, SecurityAnonymous,
        SecurityDelegation, SecurityIdentification, SecurityImpersonation, TOKEN_GROUPS,
        TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER,
        TokenElevation, TokenElevationType, TokenElevationTypeDefault, TokenElevationTypeLimited,
        TokenGroups, TokenIntegrityLevel, TokenIsAppContainer, TokenLogonSid, TokenPrimary,
        TokenSessionId, TokenStatistics, TokenUser, WinBuiltinAdministratorsSid,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        Pipes::{
            GetNamedPipeClientProcessId, GetNamedPipeClientSessionId, ImpersonateNamedPipeClient,
        },
        Registry::{HKEY_USERS, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW},
        RemoteDesktop::{
            WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW,
            WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
        },
        Services::SERVICE_RUNNING,
        SystemServices::SE_GROUP_ENABLED,
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
            GetCurrentThread, OpenThreadToken, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW,
            TerminateProcess, WaitForSingleObject,
        },
    },
};

/// Exactly the rights the worker may hold on its pipe: read, write and
/// inspect, but not `FILE_CREATE_PIPE_INSTANCE` (`FILE_APPEND_DATA`, 0x4).
const CLIENT_RIGHTS: u32 = 0x0012_019b;
/// The worker exits when the service is silent this long (heartbeat is 5 s).
const WORKER_IDLE: Duration = Duration::from_secs(30);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn last() -> io::Error {
    io::Error::last_os_error()
}
fn luid(value: LUID) -> u64 {
    (u64::from(value.HighPart.cast_unsigned()) << 32) | u64::from(value.LowPart)
}
fn dword(size: usize) -> io::Result<u32> {
    u32::try_from(size).map_err(io::Error::other)
}
fn sid_shape(s: &str) -> bool {
    s.len() <= 184
        && s.starts_with("S-1-")
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
}

/// One token information class in a `usize`-aligned buffer.
fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<usize>> {
    let mut size = 0;
    let mut buffer = Vec::new();
    // SAFETY: the size query passes no buffer and the kernel writes only
    // `size`; the second call gets a `usize`-aligned buffer of at least
    // `size` writable bytes.
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &raw mut size);
        if size == 0 || size > 65_536 {
            return Err(io::Error::other("token information unavailable"));
        }
        buffer.resize((size as usize).div_ceil(size_of::<usize>()), 0usize);
        if GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast(),
            size,
            &raw mut size,
        ) == 0
        {
            return Err(last());
        }
    }
    Ok(buffer)
}

/// Read the facts the policy decides on from a primary or impersonation token
/// opened with `TOKEN_QUERY`.
pub(crate) fn token_facts(token: HANDLE) -> io::Result<TokenFacts> {
    let user = token_info(token, TokenUser)?;
    let logon = token_info(token, TokenLogonSid)?;
    let label = token_info(token, TokenIntegrityLevel)?;
    let stats = token_info(token, TokenStatistics)?;
    let session = token_info(token, TokenSessionId)?;
    let elevated = token_info(token, TokenElevation)?;
    let elevation = token_info(token, TokenElevationType)?;
    let container = token_info(token, TokenIsAppContainer)?;
    let groups = token_info(token, TokenGroups)?;
    let layout = || io::Error::other("unexpected token layout");
    // SAFETY: each buffer holds the documented structure of its class as the
    // kernel wrote it, `usize`-aligned. Every SID pointer read here points into
    // its own live buffer, and the group count is bounded by the buffer length.
    unsafe {
        let logon = &*logon.as_ptr().cast::<TOKEN_GROUPS>();
        if logon.GroupCount != 1 {
            return Err(layout());
        }
        let label = (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let count = *GetSidSubAuthorityCount(label);
        if count == 0 {
            return Err(layout());
        }
        let integrity_rid = *GetSidSubAuthority(label, u32::from(count) - 1);
        let stats = &*stats.as_ptr().cast::<TOKEN_STATISTICS>();
        let header = groups.as_ptr().cast::<TOKEN_GROUPS>();
        let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
        let entries = (*header).GroupCount as usize;
        if entries > (groups.len() * size_of::<usize>() - offset) / size_of::<SID_AND_ATTRIBUTES>()
        {
            return Err(layout());
        }
        let entries = std::slice::from_raw_parts(
            std::ptr::addr_of!((*header).Groups).cast::<SID_AND_ATTRIBUTES>(),
            entries,
        );
        let admin_enabled = entries.iter().any(|group| {
            group.Attributes & SE_GROUP_ENABLED as u32 != 0
                && IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) != 0
        });
        let level = match (stats.TokenType, stats.ImpersonationLevel) {
            (kind, _) if kind == TokenPrimary => TokenLevel::Primary,
            (_, level) if level == SecurityAnonymous => TokenLevel::Anonymous,
            (_, level) if level == SecurityIdentification => TokenLevel::Identification,
            (_, level) if level == SecurityImpersonation => TokenLevel::Impersonation,
            (_, level) if level == SecurityDelegation => TokenLevel::Delegation,
            _ => return Err(layout()),
        };
        let user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        Ok(TokenFacts {
            user: crate::local::sid_text(user).map_err(|_| layout())?,
            logon: crate::local::sid_text(logon.Groups[0].Sid).map_err(|_| layout())?,
            authentication: luid(stats.AuthenticationId),
            session: *session.as_ptr().cast::<u32>(),
            integrity_rid,
            elevated: *elevated.as_ptr().cast::<u32>() != 0,
            elevation: match *elevation.as_ptr().cast::<i32>() {
                kind if kind == TokenElevationTypeDefault => Elevation::Default,
                kind if kind == TokenElevationTypeLimited => Elevation::Limited,
                // Full or an unknown value both refuse.
                _ => Elevation::Full,
            },
            admin_enabled,
            confined: IsTokenRestricted(token) != 0 || *container.as_ptr().cast::<u32>() != 0,
            level,
        })
    }
}

/// The pipe's security descriptor: owned by the service identity, a protected
/// DACL with full access for the service, read/write (never create-instance)
/// for the launch token's logon SID only, network denied, and a Medium label.
pub(crate) fn pipe_sddl(server: &str, logon: &str) -> io::Result<String> {
    if !sid_shape(server) || !sid_shape(logon) {
        return Err(io::Error::other("invalid pipe identity"));
    }
    Ok(format!(
        "O:{server}D:P(D;;GA;;;NU)(A;;GA;;;{server})(A;;{CLIENT_RIGHTS:#x};;;{logon})S:(ML;;NW;;;ME)"
    ))
}

/// The service end of one launch's pipe, with its kernel peer facts.
pub(crate) struct ServerPipe(NamedPipeServer);
impl AsyncRead for ServerPipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}
impl AsyncWrite for ServerPipe {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}
impl PeerProbe for ServerPipe {
    fn client(&self) -> io::Result<(u32, u32)> {
        let (mut pid, mut session) = (0, 0);
        // SAFETY: a live pipe handle and one writable DWORD per query.
        let known = unsafe {
            GetNamedPipeClientProcessId(self.0.as_raw_handle(), &raw mut pid) != 0
                && GetNamedPipeClientSessionId(self.0.as_raw_handle(), &raw mut session) != 0
        };
        if !known {
            return Err(last());
        }
        Ok((pid, session))
    }
    fn client_token(&self) -> Result<TokenFacts, Refusal> {
        let mut raw = null_mut();
        // SAFETY: this thread impersonates the client, opens its thread token
        // as itself (`OpenAsSelf`) and reverts inside this block, with no await
        // or other work in between. A failed revert aborts rather than run on
        // as the client. The opened handle is owned at once.
        let token = unsafe {
            if ImpersonateNamedPipeClient(self.0.as_raw_handle()) == 0 {
                return Err(Refusal::ImpersonationLevel);
            }
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut raw);
            if RevertToSelf() == 0 {
                std::process::abort();
            }
            if opened == 0 || raw.is_null() {
                return Err(Refusal::ImpersonationLevel);
            }
            OwnedHandle::from_raw_handle(raw)
        };
        token_facts(token.as_raw_handle()).map_err(|_| Refusal::ImpersonationLevel)
    }
}

/// A unicode environment block built for the worker's token.
struct Environment(*mut c_void);
impl Environment {
    fn for_token(token: &OwnedHandle) -> io::Result<Self> {
        let mut block = null_mut();
        // SAFETY: builds the token user's own block without inheriting the
        // service's environment; Drop frees it exactly once.
        if unsafe { CreateEnvironmentBlock(&raw mut block, token.as_raw_handle(), 0) } == 0 {
            return Err(last());
        }
        Ok(Self(block))
    }
}
impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: the block came from CreateEnvironmentBlock and is freed once.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

fn kill_on_close_job() -> io::Result<OwnedHandle> {
    let size = dword(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())?;
    // SAFETY: creates an unnamed, non-inheritable Job, owned at once; the
    // limit structure outlives the call that reads it.
    unsafe {
        let raw = CreateJobObjectW(null(), null());
        if raw.is_null() {
            return Err(last());
        }
        let job = OwnedHandle::from_raw_handle(raw);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size,
        ) == 0
        {
            return Err(last());
        }
        Ok(job)
    }
}

/// Quote one argument for `CommandLineToArgvW`; quotes and NULs refuse.
fn quote(out: &mut String, arg: &str) -> io::Result<()> {
    if arg.contains(['"', '\0']) {
        return Err(io::Error::other("unquotable argument"));
    }
    out.push('"');
    out.push_str(arg);
    // Backslashes before the closing quote are doubled.
    let trailing = arg.len() - arg.trim_end_matches('\\').len();
    out.extend(std::iter::repeat_n('\\', trailing));
    out.push_str("\" ");
    Ok(())
}
pub(crate) fn command_line(image: &Path, args: &[String]) -> io::Result<Vec<u16>> {
    let mut line = String::new();
    quote(
        &mut line,
        image
            .to_str()
            .ok_or_else(|| io::Error::other("image path"))?,
    )?;
    for arg in args {
        quote(&mut line, arg)?;
    }
    Ok(wide(line.trim_end()))
}

/// A worker process in its kill-on-close Job. The process handle is held for
/// the whole launch, so its PID cannot be reused while the service checks it.
pub(crate) struct NativeChild {
    pid: u32,
    process: OwnedHandle,
    job: OwnedHandle,
}
impl Child for NativeChild {
    fn pid(&self) -> u32 {
        self.pid
    }
}
impl NativeChild {
    /// Terminate the Job and wait up to `wait_ms` for the worker to be gone.
    pub(crate) fn terminate(&self, wait_ms: u32) -> bool {
        // SAFETY: both handles are live and owned by `self`.
        unsafe {
            TerminateJobObject(self.job.as_raw_handle(), 1);
            WaitForSingleObject(self.process.as_raw_handle(), wait_ms) == WAIT_OBJECT_0
        }
    }
}
impl Drop for NativeChild {
    fn drop(&mut self) {
        // Closing the Job alone kills too; waiting makes the exit observable.
        self.terminate(2_000);
    }
}

/// What the launcher starts.
pub(crate) enum Command {
    /// The pinned service binary with the fixed worker arguments.
    Service(PathBuf),
    /// The unit test binary, running its worker child test.
    #[cfg(test)]
    Harness(tests::Harness),
}
impl Command {
    fn line(&self, name: &PipeName, nonce: &Nonce) -> io::Result<Vec<u16>> {
        match self {
            Self::Service(binary) => command_line(binary, &worker_args(name, nonce)),
            #[cfg(test)]
            Self::Harness(harness) => harness.line(name, nonce),
        }
    }
    fn image(&self) -> &Path {
        match self {
            Self::Service(binary) => binary,
            #[cfg(test)]
            Self::Harness(harness) => &harness.exe,
        }
    }
}

pub(crate) struct NativePlatform {
    /// The service's own SID (SYSTEM in production): the pipe's owner.
    server: String,
    command: Command,
}
impl NativePlatform {
    pub(crate) fn new(server: String, command: Command) -> Self {
        Self { server, command }
    }
    pub(crate) fn service(binary: PathBuf) -> io::Result<Self> {
        let server = crate::local::current_identity().map_err(|_| last())?;
        Ok(Self::new(server, Command::Service(binary)))
    }
}

pub(crate) fn sessions() -> io::Result<(Vec<Session>, u32)> {
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0;
    // SAFETY: WTS allocates `count` records at `info`; at most 1024 are copied
    // out, and the allocation is freed before return.
    unsafe {
        if WTSEnumerateSessionsW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &raw mut info,
            &raw mut count,
        ) == 0
            || info.is_null()
        {
            return Err(last());
        }
        let list = std::slice::from_raw_parts(info, count.min(1024) as usize)
            .iter()
            .map(|s| Session {
                id: s.SessionId,
                active: s.State == WTSActive,
            })
            .collect();
        WTSFreeMemory(info.cast());
        Ok((list, WTSGetActiveConsoleSessionId()))
    }
}

impl Platform for NativePlatform {
    type Token = OwnedHandle;
    type Child = NativeChild;
    type Pipe = ServerPipe;

    fn sessions(&self) -> io::Result<(Vec<Session>, u32)> {
        sessions()
    }
    fn session_token(&self, session: u32) -> io::Result<(OwnedHandle, TokenFacts)> {
        let mut raw = null_mut();
        // SAFETY: on success WTSQueryUserToken returns a new primary token
        // handle (the filtered token for a UAC admin), owned at once.
        let token = unsafe {
            if WTSQueryUserToken(session, &raw mut raw) == 0 {
                return Err(last());
            }
            OwnedHandle::from_raw_handle(raw)
        };
        let facts = token_facts(token.as_raw_handle())?;
        Ok((token, facts))
    }
    fn profile_loaded(&self, owner: &str) -> bool {
        if !super::super::config::owner_sid_valid(owner) {
            return false;
        }
        let name = wide(owner);
        let mut key = null_mut();
        // SAFETY: opens the user's hive read-only under HKEY_USERS by a
        // validated SID and closes it at once.
        unsafe {
            if RegOpenKeyExW(HKEY_USERS, name.as_ptr(), 0, KEY_QUERY_VALUE, &raw mut key) != 0 {
                return false;
            }
            RegCloseKey(key);
        }
        true
    }
    fn create_pipe(&self, name: &PipeName, logon: &str) -> io::Result<Option<ServerPipe>> {
        let sddl = wide(&pipe_sddl(&self.server, logon)?);
        let length = dword(size_of::<SECURITY_ATTRIBUTES>())?;
        // SAFETY: the converted descriptor stays allocated through the pipe
        // creation and is freed after; the attributes are not inheritable.
        let created = unsafe {
            let mut descriptor = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &raw mut descriptor,
                null_mut(),
            ) == 0
            {
                return Err(last());
            }
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: length,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let created = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .max_instances(1)
                .in_buffer_size(4096)
                .out_buffer_size(4096)
                .create_with_security_attributes_raw(name.as_str(), (&raw mut attributes).cast());
            LocalFree(descriptor);
            created
        };
        match created {
            Ok(pipe) => Ok(Some(ServerPipe(pipe))),
            // ERROR_ACCESS_DENIED (an existing first instance) or ERROR_PIPE_BUSY.
            Err(error) if matches!(error.raw_os_error(), Some(5 | 231)) => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn launch(
        &self,
        token: OwnedHandle,
        name: &PipeName,
        nonce: &Nonce,
    ) -> io::Result<NativeChild> {
        let image: Vec<u16> = self
            .command
            .image()
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut command = self.command.line(name, nonce)?;
        let mut desktop = wide(r"winsta0\default");
        let job = kill_on_close_job()?;
        let environment = Environment::for_token(&token)?;
        let startup = STARTUPINFOW {
            cb: dword(size_of::<STARTUPINFOW>())?,
            lpDesktop: desktop.as_mut_ptr(),
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: every pointer refers to a live NUL-terminated buffer of this
        // frame. bInheritHandles is FALSE, so no handle reaches the child, and
        // CREATE_SUSPENDED keeps it from running before the Job holds it. On
        // success both handles are new and owned only here; the suspended
        // child is assigned to the Job (or terminated) before it is resumed.
        unsafe {
            if CreateProcessAsUserW(
                token.as_raw_handle(),
                image.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                environment.0,
                null(),
                &raw const startup,
                &raw mut info,
            ) == 0
            {
                return Err(last());
            }
            let process = OwnedHandle::from_raw_handle(info.hProcess);
            let thread = OwnedHandle::from_raw_handle(info.hThread);
            if AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) == 0 {
                let error = last();
                TerminateProcess(process.as_raw_handle(), 1);
                return Err(error);
            }
            let child = NativeChild {
                pid: info.dwProcessId,
                process,
                job,
            };
            if ResumeThread(thread.as_raw_handle()) == u32::MAX {
                return Err(last());
            }
            Ok(child)
        }
    }
    fn connect(
        &self,
        pipe: &mut ServerPipe,
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        pipe.0.connect()
    }
}

/// Open the pipe with explicit data rights (no create-instance) and
/// identification-level SQOS: the server can query this token, never act
/// with it.
pub(crate) fn open_client(path: &str) -> io::Result<NamedPipeClient> {
    let path = wide(path);
    // SAFETY: a NUL-terminated path; the fresh overlapped handle passes
    // straight to Tokio, which owns it from then on.
    unsafe {
        let raw = CreateFileW(
            path.as_ptr(),
            CLIENT_RIGHTS,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        );
        if raw == INVALID_HANDLE_VALUE {
            return Err(last());
        }
        NamedPipeClient::from_raw_handle(raw)
    }
}

/// The SCM-reported PID of the `arxd` service, only while it is RUNNING.
pub(crate) fn service_pid() -> Option<u32> {
    use super::super::owner_scm::{Access, ScmCalls};
    let mut scm = super::super::owner_scm_windows::NativeScm::new();
    if !scm.open(Access::Status).ok()? {
        return None;
    }
    let status = scm.state().ok()?;
    (status.state == SERVICE_RUNNING && status.pid != 0).then_some(status.pid)
}

/// The worker: open the pipe, require the server PID to be `expected()`, then
/// hello and answer ping and shutdown. Exit codes: 0 clean, 3 the server is
/// unverified, 4 the pipe or handshake failed.
pub(crate) fn run_worker(
    name: &PipeName,
    nonce: &Nonce,
    expected: impl FnOnce() -> Option<u32>,
) -> i32 {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return 4;
    };
    runtime.block_on(async {
        let Ok(mut pipe) = open_client(name.as_str()) else {
            return 4;
        };
        // Defense in depth: the random name and FIRST_PIPE_INSTANCE already
        // stop squatting. Nothing is sent before the server is attributed.
        match (crate::local::kernel_server_pid(&pipe), expected()) {
            (Some(server), Some(expected)) if server == expected => {}
            _ => return 3,
        }
        match worker_session(&mut pipe, nonce, WORKER_IDLE).await {
            Ok(()) => 0,
            Err(_) => 4,
        }
    })
}

#[cfg(test)]
pub(crate) mod tests;
