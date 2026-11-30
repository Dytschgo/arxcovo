//! ADR 0086: the owner worker launcher and its verified IPC.
//!
//! The service (`LocalSystem`) supervises at most one `arxd owner-worker`
//! process in the owner's active interactive session, launched with that
//! session's own non-elevated token. The two talk over one per-launch named
//! pipe. This module holds the portable half: the startup arguments, the
//! bounded strict frames, the token policy,
//! the server-side handshake and the supervisor loop. The Win32 half is
//! `owner_worker/native.rs`. Production execution is fenced pending the
//! installed service's cross-session launch proof.
// The supervisor runs only in the Windows owner profile; the portable half
// is still built and unit tested on every platform.
#![cfg_attr(not(windows), allow(dead_code))]

use super::Shutdown;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    ffi::OsString,
    future::Future,
    io,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
};

mod dispatch;
mod protocol;
mod surface;
pub(crate) mod vm;
mod vm_host;
pub(crate) use dispatch::{Client, Lease};
pub(crate) use protocol::{Operation, Settings, metadata};
pub(crate) use surface::{Failure, OwnerExecution};
pub(crate) use vm::VmOperation;

#[cfg(windows)]
pub(crate) mod native;

/// Every per-launch pipe name: this prefix and 128 random bits in lowercase hex.
pub(crate) const PIPE_PREFIX: &str = r"\\.\pipe\arxcovo-owner-";
/// The largest frame either side accepts. Hello is the largest valid frame.
const MAX_FRAME: usize = 1024;
/// Medium mandatory level RID (`SECURITY_MANDATORY_MEDIUM_RID`).
pub(crate) const MEDIUM_RID: u32 = 0x2000;

/// A typed reason the worker is unavailable or a connection was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No active session of the configured owner exists.
    OwnerSessionAbsent,
    /// The token's `TokenUser` is not exactly the configured owner SID.
    OwnerMismatch,
    /// The token is not at the Medium mandatory level.
    IntegrityNotMedium,
    /// The token is elevated, a full UAC token, or has Administrators enabled.
    Elevated,
    /// The token is restricted or an `AppContainer` token.
    Restricted,
    /// The owner's profile hive is not loaded.
    ProfileUnavailable,
    /// A token or pipe client is in another session than the launch.
    SessionMismatch,
    /// The logon SID or `AuthenticationId` differs from the launch token's.
    StaleGeneration,
    /// The pipe client is not the process this launch created.
    WrongPeer,
    /// The client token was not presented at exactly identification level.
    ImpersonationLevel,
    /// The hello carried a nonce other than this launch's.
    NonceMismatch,
    /// This launch's nonce was already consumed.
    NonceReplayed,
    /// A missing, malformed, oversized, unexpected or late frame.
    Protocol,
    /// No unused random pipe name could be created.
    PipeExists,
    /// The pipe, environment, process or Job could not be created.
    LaunchFailed,
    /// The verified worker stopped answering or its pipe closed.
    WorkerExited,
    /// A launched worker's exit is still unconfirmed: no other worker starts.
    CustodyUnconfirmed,
    DispatchUnverified,
    DashboardIsolation,
    Busy,
    Cancelled,
}
impl Refusal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::OwnerSessionAbsent => "owner_session_absent",
            Self::OwnerMismatch => "owner_mismatch",
            Self::IntegrityNotMedium => "integrity_not_medium",
            Self::Elevated => "elevated",
            Self::Restricted => "restricted",
            Self::ProfileUnavailable => "profile_unavailable",
            Self::SessionMismatch => "session_mismatch",
            Self::StaleGeneration => "stale_generation",
            Self::WrongPeer => "wrong_peer",
            Self::ImpersonationLevel => "impersonation_level",
            Self::NonceMismatch => "nonce_mismatch",
            Self::NonceReplayed => "nonce_replayed",
            Self::Protocol => "protocol",
            Self::PipeExists => "pipe_exists",
            Self::LaunchFailed => "launch_failed",
            Self::WorkerExited => "worker_exited",
            Self::CustodyUnconfirmed => "custody_unconfirmed",
            Self::DispatchUnverified => "owner_dispatch_unverified",
            Self::DashboardIsolation => "owner_dashboard_isolation_unverified",
            Self::Busy => "owner_worker_busy",
            Self::Cancelled => "owner_request_cancelled",
        }
    }
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("randomness unavailable"))?;
    Ok(bytes)
}
fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `\\.\pipe\arxcovo-owner-<32 lowercase hex>`; nothing else parses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PipeName(String);
impl PipeName {
    pub(crate) fn random() -> io::Result<Self> {
        Ok(Self(format!(
            "{PIPE_PREFIX}{}",
            hex::encode(random::<16>()?)
        )))
    }
    pub(crate) fn parse(s: &str) -> Option<Self> {
        s.strip_prefix(PIPE_PREFIX)
            .filter(|rest| lower_hex(rest, 32))
            .map(|_| Self(s.to_owned()))
    }
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The 256-bit one-use launch nonce. It binds a connection to one launch and
/// prevents replay; it is never the identity proof (same-user code can read
/// the worker's startup arguments). Not `Clone`, so one launch owns one copy.
pub(crate) struct Nonce([u8; 32]);
impl Nonce {
    pub(crate) fn random() -> io::Result<Self> {
        random().map(Self)
    }
    pub(crate) fn parse(s: &str) -> Option<Self> {
        if !lower_hex(s, 64) {
            return None;
        }
        let mut bytes = [0; 32];
        hex::decode_to_slice(s, &mut bytes).ok()?;
        Some(Self(bytes))
    }
    pub(crate) fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
    /// Constant-time comparison against an offered hex string.
    fn matches(&self, offered: &str) -> bool {
        use subtle::ConstantTimeEq;
        Self::parse(offered).is_some_and(|other| bool::from(self.0.ct_eq(&other.0)))
    }
}
impl std::fmt::Debug for Nonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Nonce(..)")
    }
}

/// The worker's fixed startup arguments after the executable.
pub(crate) fn worker_args(name: &PipeName, nonce: &Nonce) -> [String; 5] {
    [
        "owner-worker".into(),
        "--pipe".into(),
        name.as_str().into(),
        "--nonce".into(),
        nonce.to_hex(),
    ]
}
/// Exactly `owner-worker --pipe NAME --nonce HEX`; anything else refuses.
pub(crate) fn parse_worker_args(args: &[OsString]) -> Option<(PipeName, Nonce)> {
    let args: Vec<&str> = args.iter().map(|a| a.to_str()).collect::<Option<_>>()?;
    match args.as_slice() {
        ["owner-worker", "--pipe", name, "--nonce", nonce] => {
            Some((PipeName::parse(name)?, Nonce::parse(nonce)?))
        }
        _ => None,
    }
}

/// Frames the worker sends to the service.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ToService {
    Hello {
        nonce: String,
    },
    Pong {
        seq: u64,
    },
    /// The worker's answer to shutdown, after its VM teardown: never an
    /// unconditional acknowledgement while it may host VMs (ADR 0086 PR 5).
    ShutdownOk {
        vm: vm::Teardown,
    },
    Executed {
        seq: u64,
        result: Result<protocol::Output, crate::store::Reason>,
    },
}
/// Frames the service sends to the worker.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ToWorker {
    HelloOk,
    Ping {
        seq: u64,
    },
    Shutdown,
    Execute {
        seq: u64,
        settings: Settings,
        operation: Operation,
    },
}

/// A little-endian `u32` length, then that many bytes of strict JSON.
pub(crate) async fn write_frame<T: Serialize>(
    io: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    write_bounded(io, value, MAX_FRAME).await
}
async fn write_bounded<T: Serialize>(
    io: &mut (impl AsyncWrite + Unpin),
    value: &T,
    max: usize,
) -> io::Result<()> {
    io.write_all(&encode_frame(value, max)?).await?;
    io.flush().await
}

fn encode_frame<T: Serialize>(value: &T, max: usize) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(value)?;
    if body.is_empty() || body.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame bounds"));
    }
    let length = u32::try_from(body.len()).map_err(io::Error::other)?;
    let mut frame = length.to_le_bytes().to_vec();
    frame.extend_from_slice(&body);
    Ok(frame)
}
pub(crate) async fn read_frame<T: DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
) -> io::Result<T> {
    read_bounded(io, MAX_FRAME).await
}
async fn read_bounded<T: DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
    max: usize,
) -> io::Result<T> {
    let mut length = [0; 4];
    io.read_exact(&mut length).await?;
    read_body(io, length, max).await
}
/// [`read_bounded`] once the frame's first byte was already read.
async fn read_after<T: DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
    first: u8,
    max: usize,
) -> io::Result<T> {
    let mut length = [first, 0, 0, 0];
    io.read_exact(&mut length[1..]).await?;
    read_body(io, length, max).await
}
async fn read_body<T: DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
    length: [u8; 4],
    max: usize,
) -> io::Result<T> {
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame bounds"));
    }
    let mut body = vec![0; length];
    io.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Elevation {
    Default,
    Limited,
    Full,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenLevel {
    Primary,
    Anonymous,
    Identification,
    Impersonation,
    Delegation,
}
/// What the native layer read from one token. Policy decides on these only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TokenFacts {
    /// `TokenUser` as a canonical SID string.
    pub(crate) user: String,
    /// The single `TokenLogonSid` as a SID string.
    pub(crate) logon: String,
    /// `TokenStatistics.AuthenticationId`, the logon generation.
    pub(crate) authentication: u64,
    pub(crate) session: u32,
    pub(crate) integrity_rid: u32,
    pub(crate) elevated: bool,
    pub(crate) elevation: Elevation,
    /// BUILTIN\Administrators is present and enabled (not deny-only).
    pub(crate) admin_enabled: bool,
    /// A restricted token or an `AppContainer` token.
    pub(crate) confined: bool,
    pub(crate) level: TokenLevel,
}

/// One verified owner logon: the session, logon SID and `AuthenticationId`
/// of the token a worker was launched with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Generation {
    pub(crate) session: u32,
    pub(crate) logon: String,
    pub(crate) authentication: u64,
}

fn medium_unelevated_unrestricted(facts: &TokenFacts) -> Result<(), Refusal> {
    if facts.integrity_rid != MEDIUM_RID {
        return Err(Refusal::IntegrityNotMedium);
    }
    // WTSQueryUserToken yields the filtered (Limited) token for a UAC admin;
    // its linked full token is never used. A Default token is accepted only
    // without an enabled Administrators group (UAC off refuses).
    if facts.elevated || facts.elevation == Elevation::Full || facts.admin_enabled {
        return Err(Refusal::Elevated);
    }
    if facts.confined {
        return Err(Refusal::Restricted);
    }
    Ok(())
}

/// The session token the service would launch with: exactly the configured
/// owner as `TokenUser` (a group SID never is), a primary token of that
/// non-zero session, Medium, not elevated, not restricted.
pub(crate) fn check_session_token(
    facts: &TokenFacts,
    owner: &str,
    session: u32,
) -> Result<Generation, Refusal> {
    if !super::config::owner_sid_valid(owner) || facts.user != owner {
        return Err(Refusal::OwnerMismatch);
    }
    if facts.level != TokenLevel::Primary {
        return Err(Refusal::ImpersonationLevel);
    }
    if session == 0 || facts.session != session {
        return Err(Refusal::SessionMismatch);
    }
    medium_unelevated_unrestricted(facts)?;
    Ok(Generation {
        session,
        logon: facts.logon.clone(),
        authentication: facts.authentication,
    })
}

/// The connecting client's token, opened at identification level after the
/// hello: the owner, the launch's session and logon generation, Medium, not
/// elevated, not restricted.
pub(crate) fn check_client_token(
    facts: &TokenFacts,
    owner: &str,
    launch: &Generation,
) -> Result<(), Refusal> {
    if facts.level != TokenLevel::Identification {
        return Err(Refusal::ImpersonationLevel);
    }
    if facts.user != owner {
        return Err(Refusal::OwnerMismatch);
    }
    if facts.session != launch.session {
        return Err(Refusal::SessionMismatch);
    }
    if facts.logon != launch.logon || facts.authentication != launch.authentication {
        return Err(Refusal::StaleGeneration);
    }
    medium_unelevated_unrestricted(facts)
}

/// Kernel facts about the connected pipe client.
pub(crate) trait PeerProbe {
    /// `GetNamedPipeClientProcessId` and `GetNamedPipeClientSessionId`.
    fn client(&self) -> io::Result<(u32, u32)>;
    /// Impersonate the client for the last message read, open the thread
    /// token as self, and revert, all on this thread with no await between.
    fn client_token(&self) -> Result<TokenFacts, Refusal>;
}

/// What the service retained from one launch.
#[derive(Clone, Debug)]
pub(crate) struct LaunchRecord {
    /// The PID of the process handle the service holds for the whole launch.
    pub(crate) pid: u32,
    pub(crate) generation: Generation,
}

/// The authoritative server-side check, before any request is read. The nonce
/// is consumed first, so any hello attempt burns it.
pub(crate) async fn accept_hello<S>(
    pipe: &mut S,
    owner: &str,
    launch: &LaunchRecord,
    nonce: &mut Option<Nonce>,
) -> Result<(), Refusal>
where
    S: AsyncRead + AsyncWrite + PeerProbe + Unpin,
{
    let expected = nonce.take().ok_or(Refusal::NonceReplayed)?;
    let (pid, session) = pipe.client().map_err(|_| Refusal::WrongPeer)?;
    if pid != launch.pid {
        return Err(Refusal::WrongPeer);
    }
    if session != launch.generation.session {
        return Err(Refusal::SessionMismatch);
    }
    let ToService::Hello { nonce: offered } =
        read_frame(pipe).await.map_err(|_| Refusal::Protocol)?
    else {
        return Err(Refusal::Protocol);
    };
    // Pipe impersonation applies to the last message read: this hello.
    check_client_token(&pipe.client_token()?, owner, &launch.generation)?;
    if !expected.matches(&offered) {
        return Err(Refusal::NonceMismatch);
    }
    write_frame(pipe, &ToWorker::HelloOk)
        .await
        .map_err(|_| Refusal::Protocol)
}

/// The worker's whole VM teardown budget when the service asks it to stop:
/// retire ingress, request the checked stop of every live run, join the runs
/// and confirm release and recovery. The budget nests inside the service's
/// stop: the Host bounds the whole drain at 10 s; the application gives the
/// owner worker [`OWNER_WORKER_DRAIN`] plus at most [`RELEASE_AFTER_ABORT`]
/// (8 s); the broker waits [`Timing::shutdown`] (5 s) for the shutdown reply;
/// the worker spends at most this on VMs and replies within the rest. A
/// checked stop itself allows a guest 30 s to power down, so a guest that
/// outlasts this budget is reported `forced` or `unconfirmed`, never clean:
/// the service then fails the drain and the stop audit, terminates the Job
/// and leaves retained media to the next launch's startup sweep.
const VM_TEARDOWN: Duration = Duration::from_secs(4);

/// The application's cooperative bound for the owner worker supervisor's
/// drain (ADR 0086 PR 5). See [`VM_TEARDOWN`] for the nesting.
pub(crate) const OWNER_WORKER_DRAIN: Duration = Duration::from_secs(6);

/// After an abort, how long a drain waits for the dropped supervisor task
/// to release its worker's Job.
const RELEASE_AFTER_ABORT: Duration = Duration::from_secs(2);

/// The worker's side after it verified the server PID.
pub(crate) async fn worker_session(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    nonce: &Nonce,
    idle: Duration,
) -> Result<(), Refusal> {
    worker_session_with(io, nonce, idle, protocol::Runner::default()).await
}

/// [`worker_session`] with an injected runner. The VM host, if one opened,
/// drains before the worker answers shutdown or returns.
async fn worker_session_with(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    nonce: &Nonce,
    idle: Duration,
    mut runner: protocol::Runner,
) -> Result<(), Refusal> {
    let result = serve_worker(io, nonce, idle, &mut runner).await;
    // A lost pipe or a refused frame ends the launch with no service left to
    // report to; the service's Job termination bounds whatever remains.
    let _ = runner.drain(VM_TEARDOWN).await;
    result
}

async fn serve_worker(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    nonce: &Nonce,
    idle: Duration,
    runner: &mut protocol::Runner,
) -> Result<(), Refusal> {
    write_frame(
        io,
        &ToService::Hello {
            nonce: nonce.to_hex(),
        },
    )
    .await
    .map_err(|_| Refusal::Protocol)?;
    match tokio::time::timeout(idle, read_frame(io)).await {
        Ok(Ok(ToWorker::HelloOk)) => {}
        _ => return Err(Refusal::Protocol),
    }
    let mut last_seq = 0;
    loop {
        let reply =
            match tokio::time::timeout(idle, read_bounded(io, protocol::REQUEST_FRAME)).await {
                // A closed pipe is the service going away: exit.
                Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(_) | Ok(Err(_) | Ok(ToWorker::HelloOk)) => return Err(Refusal::Protocol),
                Ok(Ok(ToWorker::Ping { seq })) if seq > last_seq => {
                    last_seq = seq;
                    ToService::Pong { seq }
                }
                Ok(Ok(ToWorker::Shutdown)) => ToService::ShutdownOk {
                    vm: runner.drain(VM_TEARDOWN).await,
                },
                Ok(Ok(ToWorker::Execute {
                    seq,
                    settings,
                    operation,
                })) if seq > last_seq => {
                    last_seq = seq;
                    let cancel = crate::development::Cancellation::default();
                    let mut unexpected = [0];
                    let result = tokio::select! {
                        biased;
                        read = io.read(&mut unexpected) => {
                            cancel.cancel();
                            return match read {
                                Ok(0) => Ok(()),
                                _ => Err(Refusal::Protocol),
                            };
                        }
                        result = runner.execute(settings, operation, cancel.clone()) => result,
                    };
                    ToService::Executed { seq, result }
                }
                Ok(Ok(ToWorker::Ping { .. } | ToWorker::Execute { .. })) => {
                    return Err(Refusal::Protocol);
                }
            };
        let done = matches!(reply, ToService::ShutdownOk { .. });
        let bound = match &reply {
            ToService::Executed {
                result: Ok(protocol::Output::Vm(_)),
                ..
            } => vm::VM_REPLY_FRAME,
            _ => protocol::REPLY_FRAME,
        };
        write_bounded(io, &reply, bound)
            .await
            .map_err(|_| Refusal::Protocol)?;
        if done {
            return Ok(());
        }
    }
}

/// One WTS session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Session {
    pub(crate) id: u32,
    pub(crate) active: bool,
}

/// A created worker process: suspended, inside its kill-on-close Job from
/// creation. The broker counts it in custody before any further fallible
/// step, then checks containment and resumes it. Dropping it closes the Job.
pub(crate) trait Child: Send + 'static {
    fn pid(&self) -> u32;
    fn alive(&self) -> bool;
    /// Whether the process was a member of its Job when observed, suspended,
    /// right after creation.
    fn contained(&self) -> bool;
    /// Resume the suspended initial thread.
    fn resume(&mut self) -> io::Result<()>;
    /// Terminate the Job and the process and wait, bounded, for the process
    /// to be gone; `true` only when its exit is confirmed.
    fn release(&mut self) -> bool;
}

/// Every created worker the service still holds without a confirmed exit:
/// the ones in use, and lost ones whose release did not confirm the exit and
/// whose handles are retained for another attempt. Stop reports a clean drain
/// only at zero, and no worker is created while any is held (ADR 0086: one
/// worker at most).
#[derive(Default)]
pub(crate) struct Custody {
    live: AtomicUsize,
    lost: Mutex<Vec<Box<dyn Child>>>,
}
impl Custody {
    fn lost(&self) -> std::sync::MutexGuard<'_, Vec<Box<dyn Child>>> {
        self.lost.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub(crate) fn held(&self) -> usize {
        self.live.load(Ordering::SeqCst) + self.lost().len()
    }
    /// Release every lost child again, keeping those whose exit is still
    /// unconfirmed. Returns the remaining custody.
    fn retry(&self) -> usize {
        self.lost().retain_mut(|child| !child.release());
        self.held()
    }
}

/// A child in custody from the moment its creation succeeded. Dropping it on
/// any path, including a failed launch step or an aborted task, releases it;
/// an unconfirmed exit keeps it in custody with its handles retained.
struct Held<C: Child> {
    pid: u32,
    child: Option<C>,
    custody: Arc<Custody>,
}
impl<C: Child> Held<C> {
    fn new(child: C, custody: Arc<Custody>) -> Self {
        custody.live.fetch_add(1, Ordering::SeqCst);
        Self {
            pid: child.pid(),
            child: Some(child),
            custody,
        }
    }
    /// Check containment, then resume. Either failure leaves the child held
    /// for the drop to release.
    fn start(&mut self) -> Result<(), Refusal> {
        let child = self.child.as_mut().ok_or(Refusal::LaunchFailed)?;
        if !child.contained() {
            return Err(Refusal::LaunchFailed);
        }
        child.resume().map_err(|_| Refusal::LaunchFailed)
    }
}
impl<C: Child> Drop for Held<C> {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Lost before counted out, so custody never reads zero between.
            if !child.release() {
                self.custody.lost().push(Box::new(child));
            }
            self.custody.live.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// The native seams the supervisor uses; tests inject each refusal.
pub(crate) trait Platform: Send + Sync + 'static {
    type Token: Send + 'static;
    type Child: Child;
    type Pipe: AsyncRead + AsyncWrite + PeerProbe + Unpin + Send + 'static;
    /// Every WTS session and the active console session ID.
    fn sessions(&self) -> io::Result<(Vec<Session>, u32)>;
    /// That session's user token (`WTSQueryUserToken`) and its facts.
    fn session_token(&self, session: u32) -> io::Result<(Self::Token, TokenFacts)>;
    /// Whether the owner's profile hive is loaded.
    fn profile_loaded(&self, owner: &str) -> bool;
    /// A new first-and-only instance; `Ok(None)` when the name already exists.
    fn create_pipe(&self, name: &PipeName, logon: &str) -> io::Result<Option<Self::Pipe>>;
    /// Create the worker suspended inside its kill-on-close Job (a creation
    /// attribute, never assigned afterwards) with no inherited handles, and
    /// return as soon as creation succeeded, with nothing fallible after it.
    fn create(&self, token: Self::Token, name: &PipeName, nonce: &Nonce)
    -> io::Result<Self::Child>;
    fn connect(&self, pipe: &mut Self::Pipe) -> impl Future<Output = io::Result<()>> + Send;
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    pub(crate) connect: Duration,
    pub(crate) hello: Duration,
    pub(crate) heartbeat: Duration,
    pub(crate) reply: Duration,
    pub(crate) shutdown: Duration,
    pub(crate) backoff_min: Duration,
    pub(crate) backoff_max: Duration,
    /// How long the supervisor retries an unconfirmed release before it
    /// stops launching.
    pub(crate) release: Duration,
}
impl Default for Timing {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            hello: Duration::from_secs(5),
            heartbeat: Duration::from_secs(5),
            reply: Duration::from_secs(5),
            shutdown: Duration::from_secs(5),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_mins(1),
            release: Duration::from_secs(10),
        }
    }
}

/// The supervisor's published state. A lease is unique to this verified
/// logon, process and nonce-bound pipe, even across supervisor restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WorkerState {
    Absent(Refusal),
    Ready {
        session: u32,
        pid: u32,
        launch: u64,
        lease: Lease,
    },
}

/// A worker that passed every check. Dropping it kills the launch's Job.
pub(crate) struct Verified<P: Platform> {
    pipe: P::Pipe,
    child: Held<P::Child>,
    generation: Generation,
    launch: u64,
}
impl<P: Platform> Verified<P> {
    pub(crate) fn pid(&self) -> u32 {
        self.child.pid
    }
}

pub(crate) struct Broker<P: Platform> {
    platform: Arc<P>,
    owner: String,
    timing: Timing,
    launches: u64,
    state: watch::Sender<WorkerState>,
    custody: Arc<Custody>,
    vm: Arc<VmEvidence>,
    // No production input can arm dispatch. PR 7 must prove the actual
    // LocalSystem launch before a reviewed change can arm it.
    armed: bool,
}
impl<P: Platform> Broker<P> {
    pub(crate) fn new(
        platform: Arc<P>,
        owner: String,
        timing: Timing,
    ) -> (Self, watch::Receiver<WorkerState>) {
        let (state, receiver) = watch::channel(WorkerState::Absent(Refusal::OwnerSessionAbsent));
        (
            Self {
                platform,
                owner,
                timing,
                launches: 0,
                state,
                custody: Arc::default(),
                vm: Arc::default(),
                armed: false,
            },
            receiver,
        )
    }

    #[cfg(test)]
    pub(crate) fn arm_for_test(&mut self) {
        self.armed = true;
    }

    /// The owner's active session: the console session first, then the lowest
    /// ID. Another user's session is skipped and never gets a worker. An owner
    /// session that fails the token policy reports that policy's refusal.
    fn select(&self) -> Result<(P::Token, Generation), Refusal> {
        let (sessions, console) = self
            .platform
            .sessions()
            .map_err(|_| Refusal::OwnerSessionAbsent)?;
        let mut ids: Vec<u32> = sessions
            .iter()
            .filter(|s| s.active && s.id != 0)
            .map(|s| s.id)
            .collect();
        ids.sort_unstable_by_key(|&id| (id != console, id));
        ids.dedup();
        let mut refusal = Refusal::OwnerSessionAbsent;
        for id in ids {
            let Ok((token, facts)) = self.platform.session_token(id) else {
                continue;
            };
            if facts.user != self.owner {
                continue;
            }
            match check_session_token(&facts, &self.owner, id) {
                Ok(generation) => return Ok((token, generation)),
                Err(reason) => refusal = reason,
            }
        }
        Err(refusal)
    }

    /// One complete launch: select, pipe, a live recheck, the suspended
    /// creation inside its Job, custody, containment, resume, the
    /// authoritative handshake and a final live recheck. Any refusal drops the
    /// child, releasing it. The caller publishes readiness with no await after
    /// the final recheck. Nothing launches while custody holds another child.
    pub(crate) async fn launch(&mut self) -> Result<Verified<P>, Refusal> {
        if self.custody.held() > 0 {
            return Err(Refusal::CustodyUnconfirmed);
        }
        let (token, generation) = self.select()?;
        if !self.platform.profile_loaded(&self.owner) {
            return Err(Refusal::ProfileUnavailable);
        }
        let nonce = Nonce::random().map_err(|_| Refusal::LaunchFailed)?;
        let mut created = None;
        for _ in 0..4 {
            let name = PipeName::random().map_err(|_| Refusal::LaunchFailed)?;
            if let Some(pipe) = self
                .platform
                .create_pipe(&name, &generation.logon)
                .map_err(|_| Refusal::LaunchFailed)?
            {
                created = Some((name, pipe));
                break;
            }
        }
        let (name, mut pipe) = created.ok_or(Refusal::PipeExists)?;
        // The selected logon may have ended while the profile and pipe were
        // prepared: never start a worker for a logon that is no longer live.
        self.check_live(&generation)?;
        // Custody starts the moment creation succeeds, before containment or
        // resume can fail, so no created process escapes the drain.
        let mut child = Held::new(
            self.platform
                .create(token, &name, &nonce)
                .map_err(|_| Refusal::LaunchFailed)?,
            self.custody.clone(),
        );
        self.launches += 1;
        child.start()?;
        let record = LaunchRecord {
            pid: child.pid,
            generation,
        };
        match tokio::time::timeout(self.timing.connect, self.platform.connect(&mut pipe)).await {
            Ok(Ok(())) => {}
            _ => return Err(Refusal::Protocol),
        }
        let mut nonce = Some(nonce);
        match tokio::time::timeout(
            self.timing.hello,
            accept_hello(&mut pipe, &self.owner, &record, &mut nonce),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => return Err(reason),
            Err(_) => return Err(Refusal::Protocol),
        }
        // The handshake proves the worker holds the launch generation, not
        // that this generation is still the live one: recheck before Ready.
        self.check_live(&record.generation)?;
        if !child.child.as_ref().is_some_and(Child::alive) {
            return Err(Refusal::WorkerExited);
        }
        Ok(Verified {
            pipe,
            child,
            generation: record.generation,
            launch: self.launches,
        })
    }

    /// The launch's session must still be active and hold the same owner
    /// logon. A logoff, a new logon in the same session ID or a policy change
    /// refuses the launch or ends its worker.
    fn check_live(&self, generation: &Generation) -> Result<(), Refusal> {
        let (_, live) = self.select()?;
        if live.session != generation.session {
            return Err(Refusal::SessionMismatch);
        }
        if live != *generation {
            return Err(Refusal::StaleGeneration);
        }
        if !self.platform.profile_loaded(&self.owner) {
            return Err(Refusal::ProfileUnavailable);
        }
        Ok(())
    }

    fn check_worker(&self, worker: &Verified<P>) -> Result<(), Refusal> {
        if !worker.child.child.as_ref().is_some_and(Child::alive) {
            return Err(Refusal::WorkerExited);
        }
        self.check_live(&worker.generation)
    }

    /// One heartbeat within [`Timing::reply`]. A stop is observed at once
    /// while the reply is awaited, without corrupting the pipe the shutdown
    /// exchange then uses: the `Ping` write is never cut (a partial frame
    /// would run into the `Shutdown` frame), and the stop races only a
    /// one-byte read, which consumes nothing when the stop wins. The `Pong`
    /// then stays whole on the pipe, and the shutdown exchange settles it by
    /// its sequence ([`Heartbeat::Stopped`]).
    pub(crate) async fn ping(
        &self,
        worker: &mut Verified<P>,
        seq: u64,
        stop: &Shutdown,
    ) -> Result<Heartbeat, Refusal> {
        if stop.is_cancelled() {
            return Ok(Heartbeat::Stopped { outstanding: None });
        }
        let deadline = tokio::time::Instant::now() + self.timing.reply;
        let frame = ToWorker::Ping { seq };
        let ping = write_frame(&mut worker.pipe, &frame);
        if !matches!(tokio::time::timeout_at(deadline, ping).await, Ok(Ok(()))) {
            return Err(Refusal::WorkerExited);
        }
        let mut first = [0];
        let read = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(Heartbeat::Stopped { outstanding: Some(seq) }),
            read = tokio::time::timeout_at(deadline, worker.pipe.read(&mut first)) => read,
        };
        if !matches!(read, Ok(Ok(1))) {
            return Err(Refusal::WorkerExited);
        }
        let answer = read_after::<ToService>(&mut worker.pipe, first[0], MAX_FRAME);
        match tokio::time::timeout_at(deadline, answer).await {
            Ok(Ok(ToService::Pong { seq: echoed })) if echoed == seq => Ok(Heartbeat::Answered),
            _ => Err(Refusal::WorkerExited),
        }
    }

    /// Ask the worker to tear down and exit within the bound; the Job closes
    /// either way. `Some` is the worker's reported VM teardown; `None` means
    /// no shutdown reply arrived in time.
    ///
    /// `outstanding` is the sequence of a heartbeat the stop cut after its
    /// `Ping` was written. The worker answers frames in order, so that `Pong`
    /// precedes the shutdown reply: it is consumed once, by kind and exact
    /// sequence, within the same shutdown bound, and is never the shutdown
    /// reply nor its end. Any other frame before `ShutdownOk` (a second or
    /// mismatched `Pong`, or an execution reply) is no acknowledgement.
    pub(crate) async fn shutdown(
        &self,
        mut worker: Verified<P>,
        outstanding: Option<u64>,
    ) -> Option<vm::Teardown> {
        let exchange = async {
            write_frame(&mut worker.pipe, &ToWorker::Shutdown).await?;
            read_shutdown_ack(&mut worker.pipe, outstanding).await
        };
        let teardown = tokio::time::timeout(self.timing.shutdown, exchange)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
        // Native release waits for the process. Keep that wait off the
        // async runtime so the supervisor and Host deadlines can still fire.
        tokio::task::spawn_blocking(move || drop(worker))
            .await
            .ok()?;
        teardown
    }

    fn publish(&self, state: WorkerState) {
        self.state.send_replace(state);
    }

    /// Heartbeat and session tracking for one verified worker until the
    /// service stops it or the launch is lost.
    async fn recheck(tick: &mut tokio::time::Interval, session_changes: &tokio::sync::Notify) {
        tokio::select! {
            _ = tick.tick() => {}
            () = session_changes.notified() => {}
        }
    }

    async fn watch(
        &self,
        worker: &mut Verified<P>,
        stop: &Shutdown,
        session_changes: &tokio::sync::Notify,
        authority: &dispatch::Authority,
    ) -> Watched {
        let mut seq = 0;
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + self.timing.heartbeat,
            self.timing.heartbeat,
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let mut offer = authority.offer();
            if seq == 0 {
                self.publish(WorkerState::Ready {
                    session: worker.generation.session,
                    pid: worker.pid(),
                    launch: worker.launch,
                    lease: authority.lease.clone(),
                });
            }
            let mut unexpected = [0];
            let call = tokio::select! {
                biased;
                () = stop.cancelled() => {
                    authority.revoke(Refusal::OwnerSessionAbsent);
                    return Watched::Stopped { outstanding: None };
                }
                read = worker.pipe.read(&mut unexpected) => {
                    let reason = if matches!(read, Ok(1)) { Refusal::Protocol } else { Refusal::WorkerExited };
                    authority.revoke(reason);
                    return Watched::Lost(reason);
                }
                () = Self::recheck(&mut tick, session_changes) => {
                    authority.withdraw();
                    offer.try_recv().ok()
                }
                call = &mut offer, if self.armed => call.ok(),
            };
            authority.withdraw();
            seq += 1;
            if let Err(reason) = self.check_worker(worker) {
                authority.revoke(reason);
                return Watched::Lost(reason);
            }
            if let Some(call) = call {
                if let Err(reason) = self
                    .execute(
                        worker,
                        seq,
                        call,
                        stop,
                        (&mut tick, session_changes),
                        authority,
                    )
                    .await
                {
                    return Watched::Lost(reason);
                }
                continue;
            }
            // A stop during an in-flight ping is observed at once; a `Pong`
            // still on the wire is settled by the shutdown exchange.
            match self.ping(worker, seq, stop).await {
                Ok(Heartbeat::Answered) => {}
                Ok(Heartbeat::Stopped { outstanding }) => {
                    return Watched::Stopped { outstanding };
                }
                Err(reason) => return Watched::Lost(reason),
            }
        }
    }

    async fn execute(
        &self,
        worker: &mut Verified<P>,
        seq: u64,
        call: dispatch::Call,
        stop: &Shutdown,
        (tick, session_changes): (&mut tokio::time::Interval, &tokio::sync::Notify),
        authority: &dispatch::Authority,
    ) -> Result<(), Refusal> {
        let dispatch::Call {
            settings,
            operation,
            mut reply,
            cancel,
            dispatched,
        } = call;
        let is_vm = matches!(operation, protocol::Operation::Vm(_));
        let result = {
            let exchange = dispatch::exchange(&mut worker.pipe, seq, settings, operation, || {
                authority.lease.commit_to_send(&cancel, stop, &dispatched)?;
                if is_vm {
                    self.vm.hosted();
                }
                Ok(())
            });
            tokio::pin!(exchange);
            // Sample the session during a long request, not only once the
            // worker replies. Never ping into an execution exchange.
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break Err(Refusal::OwnerSessionAbsent),
                    () = cancel.cancelled() => break Err(Refusal::Cancelled),
                    () = reply.closed() => break Err(Refusal::Cancelled),
                    () = Self::recheck(tick, session_changes) => {
                        if let Err(reason) = self.check_live(&worker.generation) {
                            break Err(reason);
                        }
                        if !worker.child.child.as_ref().is_some_and(Child::alive) {
                            break Err(Refusal::WorkerExited);
                        }
                    }
                    result = &mut exchange => break result,
                }
            }
        };
        let result = result.and_then(|reply| {
            self.check_worker(worker)?;
            if cancel.is_cancelled() {
                return Err(Refusal::Cancelled);
            }
            if stop.is_cancelled() {
                return Err(Refusal::OwnerSessionAbsent);
            }
            Ok(reply)
        });
        // Before commit the pipe is still aligned. The request can be
        // refused without losing this launch, and a service stop can still
        // run the ordered shutdown exchange.
        let untouched = !dispatched.load(Ordering::SeqCst)
            && matches!(
                result,
                Err(Refusal::Cancelled | Refusal::OwnerSessionAbsent)
            );
        let status = result.as_ref().map(|_| ()).map_err(|reason| *reason);
        if let Err(reason) = status
            && !untouched
        {
            authority.revoke(reason);
        }
        let _ = reply.send(result);
        if untouched { Ok(()) } else { status }
    }

    /// Retry every unconfirmed release until custody is empty (`Some(true)`),
    /// the bound passes (`Some(false)`) or the service stops (`None`).
    async fn await_release(&self, stop: &Shutdown) -> Option<bool> {
        let deadline = tokio::time::Instant::now() + self.timing.release;
        loop {
            let custody = self.custody.clone();
            // A native release waits on the process: keep it off the runtime.
            let held = tokio::task::spawn_blocking(move || custody.retry())
                .await
                .unwrap_or_else(|_| self.custody.held());
            if held == 0 {
                return Some(true);
            }
            if tokio::time::Instant::now() >= deadline {
                return Some(false);
            }
            tokio::select! {
                biased;
                () = stop.cancelled() => return None,
                () = tokio::time::sleep(self.timing.backoff_min) => {}
            }
        }
    }

    /// Run at most one worker until `stop`, then drain it. Session tracking
    /// polls at the heartbeat interval; other failures back off exponentially.
    /// No worker starts while a previous one's exit is unconfirmed; if the
    /// release stays unconfirmed past its bound, the supervisor stops
    /// launching and reports `custody_unconfirmed` until the service stops.
    async fn supervise(mut self, stop: Shutdown, session_changes: Arc<tokio::sync::Notify>) {
        let mut backoff = self.timing.backoff_min;
        while !stop.is_cancelled() {
            if self.custody.held() > 0 {
                match self.await_release(&stop).await {
                    Some(true) => {}
                    Some(false) => {
                        self.publish(WorkerState::Absent(Refusal::CustodyUnconfirmed));
                        stop.cancelled().await;
                        break;
                    }
                    None => break,
                }
            }
            let attempt = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                attempt = self.launch() => attempt,
            };
            let absent = matches!(attempt, Err(Refusal::OwnerSessionAbsent));
            let delay = match attempt {
                Ok(mut worker) => {
                    backoff = self.timing.backoff_min;
                    self.vm.reset();
                    let authority = dispatch::Authority::new(self.armed);
                    let reason = match self
                        .watch(&mut worker, &stop, &session_changes, &authority)
                        .await
                    {
                        Watched::Lost(reason) => reason,
                        Watched::Stopped { outstanding } => {
                            authority.revoke(Refusal::OwnerSessionAbsent);
                            self.publish(WorkerState::Absent(Refusal::OwnerSessionAbsent));
                            let teardown = self.shutdown(worker, outstanding).await;
                            self.vm.reported(teardown);
                            break;
                        }
                    };
                    authority.revoke(reason);
                    self.publish(WorkerState::Absent(reason));
                    drop(worker);
                    if !stop.is_cancelled() {
                        // An abrupt loss while running: Job termination ended
                        // this launch's VMs and the next launch's startup
                        // sweep recovers them; it is not this stop's drain.
                        // A stop that cut in-flight VM work keeps its
                        // evidence and is never a clean drain.
                        self.vm.reset();
                    }
                    self.timing.backoff_min
                }
                Err(Refusal::OwnerSessionAbsent) => {
                    self.publish(WorkerState::Absent(Refusal::OwnerSessionAbsent));
                    self.timing.heartbeat
                }
                Err(reason) => {
                    self.publish(WorkerState::Absent(reason));
                    let delay = backoff;
                    backoff = (backoff * 2).min(self.timing.backoff_max);
                    delay
                }
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                () = tokio::time::sleep(delay) => {},
                () = session_changes.notified(), if absent => {},
            }
        }
        self.publish(WorkerState::Absent(Refusal::OwnerSessionAbsent));
    }
}

/// If a heartbeat is outstanding, only its matching Pong advances the
/// reader to the acknowledgement state. Each state consumes one whole frame.
async fn read_shutdown_ack(
    pipe: &mut (impl AsyncRead + Unpin),
    outstanding: Option<u64>,
) -> io::Result<Option<vm::Teardown>> {
    if let Some(seq) = outstanding
        && !matches!(read_frame(pipe).await?, ToService::Pong { seq: echo } if echo == seq)
    {
        return Ok(None);
    }
    match read_frame(pipe).await? {
        ToService::ShutdownOk { vm } => Ok(Some(vm)),
        _ => Ok(None),
    }
}

/// How one heartbeat ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Heartbeat {
    /// The worker echoed this sequence.
    Answered,
    /// The service is stopping. `outstanding` is the sequence of a `Ping`
    /// already written whose `Pong` was not read: it is still on the wire
    /// and arrives before the shutdown reply.
    Stopped { outstanding: Option<u64> },
}

/// How [`Broker::watch`] ended for one verified worker.
enum Watched {
    /// The service is stopping; see [`Heartbeat::Stopped`].
    Stopped { outstanding: Option<u64> },
    /// The launch was lost or refused.
    Lost(Refusal),
}

/// The VM teardown evidence of the current launch, shared by the broker and
/// the supervisor handle so that an aborted supervisor still reports it.
#[derive(Default)]
pub(crate) struct VmEvidence(std::sync::atomic::AtomicU8);
impl VmEvidence {
    /// No VM work reached the worker, or it reported a clean teardown.
    const CONFIRMED: u8 = 0;
    /// VM work may have reached the worker; no clean teardown reported yet.
    const HOSTED: u8 = 1;
    /// The worker reported a forced or unconfirmed teardown, or never
    /// answered shutdown after hosting VM work.
    const UNCONFIRMED: u8 = 2;

    /// A new launch, or a launch that ended by an abrupt loss before any stop.
    fn reset(&self) {
        self.0.store(Self::CONFIRMED, Ordering::SeqCst);
    }
    fn hosted(&self) {
        let _ = self.0.compare_exchange(
            Self::CONFIRMED,
            Self::HOSTED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }
    fn reported(&self, teardown: Option<vm::Teardown>) {
        match teardown {
            Some(vm::Teardown::Clean) => self.0.store(Self::CONFIRMED, Ordering::SeqCst),
            Some(vm::Teardown::Forced | vm::Teardown::Unconfirmed) => {
                self.0.store(Self::UNCONFIRMED, Ordering::SeqCst);
            }
            // No reply: an execution-only launch keeps PR 3's semantics; a
            // launch that hosted VMs cannot confirm their teardown.
            None => {
                let _ = self.0.compare_exchange(
                    Self::HOSTED,
                    Self::UNCONFIRMED,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
        }
    }
    fn confirmed(&self) -> bool {
        self.0.load(Ordering::SeqCst) == Self::CONFIRMED
    }
}

/// How a supervisor drain ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Drain {
    /// The supervisor stopped within the bound, every worker's exit is
    /// confirmed and no hosted VM teardown is unconfirmed.
    Clean,
    /// The supervisor was aborted after the bound; dropping it released every
    /// worker and each exit is confirmed. No VM work reached the worker.
    Forced,
    /// Every worker's exit is confirmed, but the worker's VM teardown is not:
    /// it reported a forced or unconfirmed teardown, or it hosted VM work and
    /// the stop ended it without a clean report (no shutdown reply, an
    /// in-flight VM request cut by the stop, or an abort). Job termination
    /// ended any remaining VM process; the drain and the stop audit fail
    /// (ADR 0086 PR 5).
    VmUnconfirmed,
    /// A worker's exit could not be confirmed: custody is not released.
    Unconfirmed,
}

/// The running supervisor task the service drains on stop.
pub(crate) struct Supervisor {
    stop: Shutdown,
    task: tokio::task::JoinHandle<()>,
    custody: Arc<Custody>,
    vm: Arc<VmEvidence>,
    // PR 4 binds owner capabilities to this verified worker state.
    #[cfg_attr(not(test), allow(dead_code))]
    state: watch::Receiver<WorkerState>,
}
impl Supervisor {
    #[cfg(test)]
    pub(crate) fn spawn<P: Platform>(
        broker: Broker<P>,
        state: watch::Receiver<WorkerState>,
    ) -> Self {
        Self::spawn_with_session_changes(broker, state, Arc::default())
    }

    #[cfg(any(test, windows))]
    pub(crate) fn spawn_with_session_changes<P: Platform>(
        broker: Broker<P>,
        state: watch::Receiver<WorkerState>,
        session_changes: Arc<tokio::sync::Notify>,
    ) -> Self {
        let stop = Shutdown::default();
        let custody = broker.custody.clone();
        let vm = broker.vm.clone();
        let task = tokio::spawn(broker.supervise(stop.clone(), session_changes));
        Self {
            stop,
            task,
            custody,
            vm,
            state,
        }
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn state(&self) -> WorkerState {
        self.state.borrow().clone()
    }
    pub(crate) fn client(&self) -> Client {
        Client {
            state: self.state.clone(),
        }
    }
    pub(crate) fn stop(&self) {
        self.stop.cancel();
        self.revoke(Refusal::OwnerSessionAbsent);
    }
    fn revoke(&self, reason: Refusal) {
        if let WorkerState::Ready { lease, .. } = &*self.state.borrow() {
            lease.revoke(reason);
        }
    }
    /// Send shutdown and wait within `bound`. Past it, abort the task and
    /// wait up to `bound` (at most [`RELEASE_AFTER_ABORT`]) again for the drop
    /// to release every worker. Clean or forced only once every launched
    /// worker's exit and any hosted VM teardown are confirmed.
    pub(crate) async fn drain(mut self, bound: Duration) -> Drain {
        self.stop();
        let cooperative = tokio::time::timeout(bound, &mut self.task).await.is_ok();
        if !cooperative {
            // Aborting drops the task's worker, which releases its Job. The
            // drop runs on the runtime; await it rather than assume it.
            self.task.abort();
            if tokio::time::timeout(bound.min(RELEASE_AFTER_ABORT), &mut self.task)
                .await
                .is_err()
            {
                return Drain::Unconfirmed;
            }
        }
        match (self.custody.held(), cooperative, self.vm.confirmed()) {
            (0, true, true) => Drain::Clean,
            (0, false, true) => Drain::Forced,
            (0, _, false) => Drain::VmUnconfirmed,
            _ => Drain::Unconfirmed,
        }
    }
    pub(crate) fn abort(&self) {
        self.revoke(Refusal::WorkerExited);
        self.task.abort();
    }
}

/// `arxd owner-worker --pipe NAME --nonce HEX`.
pub(crate) fn worker_main(args: &[OsString]) -> i32 {
    let Some((name, nonce)) = parse_worker_args(args) else {
        eprintln!("arxd: usage: arxd owner-worker --pipe NAME --nonce HEX");
        return 2;
    };
    #[cfg(windows)]
    {
        native::run_worker(&name, &nonce, native::service_pid)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, nonce);
        eprintln!("arxd: owner-worker is Windows only");
        2
    }
}

#[cfg(test)]
pub(crate) mod tests;
