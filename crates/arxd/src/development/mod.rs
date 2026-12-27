//! Foreground Windows current-user execution, including legacy development mode.
mod admission;
mod types;
pub use admission::Admission;
#[cfg(test)]
pub(crate) use admission::{Checkpoint, Hold};
pub use types::{Cancellation, CapturedOutput, RunSpec};
#[cfg(windows)]
mod windows;

/// All foreground execution profiles use the same medium-integrity,
/// non-service and non-administrator login checks.
#[cfg(windows)]
pub(crate) fn foreground_login_allowed() -> bool {
    windows::preflight().is_ok()
}
use crate::store::{IdentityMode, Metadata, Outcome, Reason, StopReason};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
#[cfg(all(test, windows))]
pub(crate) use windows::tests::{CHILD, fixture_settings};
pub const MODE: &str = "development_current_user";
pub const CLAIM: &str = "development_only_not_dedicated_account";
pub const CURRENT_USER_CLAIM: &str = "shares_signed_in_user_files_and_credentials";
pub const TOOLS: &[&str] = &[
    "cargo",
    "rustc",
    "rustup",
    "git",
    "python3",
    "python",
    "node",
    "qemu-system-x86_64",
    "qemu-img",
];
const ENVIRONMENT: &[&str] = &[
    "PATH",
    "SystemRoot",
    "TEMP",
    "TMP",
    "CARGO_HOME",
    "CARGO_TARGET_DIR",
    "RUSTUP_HOME",
];
#[derive(Clone, Deserialize)]
pub enum Mode {
    #[serde(rename = "development_current_user")]
    CurrentUser,
}
#[derive(Clone, Deserialize)]
pub enum Acknowledge {
    #[serde(rename = "shares_owner_user_files_and_credentials")]
    Shared,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub memory_bytes: usize,
    pub pids: u32,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub mode: Mode,
    pub acknowledge: Acknowledge,
    pub workspace: PathBuf,
    pub environment: BTreeMap<String, String>,
    pub limits: Limits,
}
/// Normal foreground execution choice. The installed service has separate,
/// protected configuration and never obtains authority from these settings.
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WindowsMode {
    #[default]
    CurrentUser,
    DedicatedAccount,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsSettings {
    #[serde(default)]
    pub mode: WindowsMode,
    pub account: Option<String>,
    pub workspace: PathBuf,
    pub environment: BTreeMap<String, String>,
    pub limits: Limits,
}
impl WindowsSettings {
    fn backend_settings(&self) -> Settings {
        Settings {
            mode: Mode::CurrentUser,
            acknowledge: Acknowledge::Shared,
            workspace: self.workspace.clone(),
            environment: self.environment.clone(),
            limits: self.limits.clone(),
        }
    }
    /// # Errors
    ///
    /// The account selection is not an explicit current-user or dedicated
    /// account, or the derived settings fail `Settings::validate`.
    pub fn validate(&self) -> anyhow::Result<()> {
        match (self.mode, self.account.as_deref()) {
            (WindowsMode::CurrentUser, None) => {}
            (WindowsMode::DedicatedAccount, Some(account))
                if !account.is_empty()
                    && account.len() <= 20
                    && !["system", "localsystem", "localservice", "networkservice"]
                        .iter()
                        .any(|name| account.eq_ignore_ascii_case(name))
                    && account
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)) => {}
            _ => anyhow::bail!("invalid execution account selection"),
        }
        self.backend_settings().validate()
    }
    /// # Errors
    ///
    /// The workspace or `path` fails `checked_path`, or the canonical
    /// workspace overlaps the canonical path.
    pub fn disjoint(&self, path: &Path) -> anyhow::Result<()> {
        crate::config::checked_path(&self.workspace)?;
        crate::config::checked_path(path)?;
        let mut settings = self.backend_settings();
        settings.workspace = self.workspace.canonicalize()?;
        settings.disjoint(&path.canonicalize()?)
    }
}
impl Settings {
    /// # Errors
    ///
    /// The workspace is missing or not a bounded development directory, the
    /// environment is not the allowed set, or a `PATH` entry is not a directory.
    pub fn validate(&self) -> anyhow::Result<()> {
        crate::config::checked_path(&self.workspace)?;
        if !self.workspace.is_dir()
            || self.workspace.parent().is_none()
            || !(16_777_216..=68_719_476_736).contains(&self.limits.memory_bytes)
            || !(1..=1024).contains(&self.limits.pids)
        {
            anyhow::bail!("invalid development configuration");
        }
        if self.environment.len() > 16
            || !self.environment.contains_key("PATH")
            || self.environment.iter().any(|(k, v)| {
                !ENVIRONMENT.contains(&k.as_str()) || v.len() > 4096 || v.contains('\0')
            })
        {
            anyhow::bail!("invalid development environment");
        }
        for dir in self.environment["PATH"].split(';') {
            crate::config::checked_path(Path::new(dir))?;
            if !Path::new(dir).is_dir() {
                anyhow::bail!("invalid tool directory");
            }
        }
        Ok(())
    }
    /// # Errors
    ///
    /// The workspace and `path` are the same directory or one contains the other.
    pub fn disjoint(&self, path: &Path) -> anyhow::Result<()> {
        let a = self
            .workspace
            .to_string_lossy()
            .replace('/', "\\")
            .to_lowercase();
        let b = path.to_string_lossy().replace('/', "\\").to_lowercase();
        if a == b || a.starts_with(&(b.clone() + "\\")) || b.starts_with(&(a + "\\")) {
            anyhow::bail!("workspace overlaps private state");
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub tool: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default = "timeout")]
    pub timeout_s: u64,
    #[serde(default = "output")]
    pub output_bytes: usize,
}
fn timeout() -> u64 {
    60
}
fn output() -> usize {
    4096
}
impl Request {
    pub fn validate(&self) -> bool {
        TOOLS.contains(&self.tool.as_str())
            && self.args.len() <= 128
            && self
                .args
                .iter()
                .all(|s| s.len() <= 8192 && !s.contains('\0'))
            && self.args.iter().map(String::len).sum::<usize>() <= 65536
            && (1..=3600).contains(&self.timeout_s)
            && (2..=8192).contains(&self.output_bytes)
            && self.cwd.len() <= 4096
            && !self.cwd.contains([':', '\0', '<', '>', '"', '|', '?', '*'])
            && !self.cwd.starts_with(['/', '\\'])
            && self
                .cwd
                .split(['/', '\\'])
                .all(|c| c != ".." && c != "." && !c.ends_with([' ', '.']))
    }
}
#[derive(Serialize)]
pub struct ResultData {
    pub execution_mode: &'static str,
    pub claim: &'static str,
    pub dedicated: bool,
    pub stop_reason: StopReason,
    pub exit_code: Option<i32>,
    pub cleanup_confirmed: bool,
    pub matches_current_user: bool,
    pub stdout: String,
    pub stderr: String,
    /// Bytes read from the pipe but not retained (output past `output_bytes`).
    pub stdout_dropped_bytes: u64,
    pub stderr_dropped_bytes: u64,
}
pub struct Execution {
    identity_mode: IdentityMode,
    #[cfg(test)]
    probe: Option<Arc<Probe>>,
    #[cfg(test)]
    hold: Option<Arc<Hold>>,
    #[cfg(all(test, windows))]
    policy_fixture: bool,
    /// Test-only fault: perturbs the in-memory daemon `TokenUser` copy so the
    /// pre-resume child comparison must fail.
    #[cfg(all(test, windows))]
    tamper_identity: AtomicBool,
    settings: Settings,
    busy: AtomicBool,
    /// Admission closure bit and live admitted handlers; see `admission`.
    pending: AtomicUsize,
    completion_unconfirmed: AtomicBool,
    quarantined: AtomicBool,
    shutdown: Cancellation,
}
struct CancelOnDrop(Cancellation);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
struct Busy<'a>(&'a AtomicBool);
impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
type Work = (serde_json::Value, Outcome, Metadata);
#[cfg(test)]
type Probe = dyn Fn(&Request, &Cancellation) -> Result<ResultData, Reason> + Send + Sync;
impl Execution {
    /// # Errors
    ///
    /// The settings are invalid, or this process is not Windows.
    ///
    /// # Panics
    ///
    /// Panics if the freshly built execution is not uniquely owned.
    pub fn from_windows(settings: &WindowsSettings) -> anyhow::Result<Arc<Self>> {
        settings.validate()?;
        if !cfg!(windows) {
            anyhow::bail!("execution requires Windows");
        }
        if settings.mode == WindowsMode::DedicatedAccount {
            // Choosing an account grants no service authority. There is no
            // foreground dedicated-account backend; never fall back to self.
            let mut execution = Self::build(settings.backend_settings(), false);
            execution.identity_mode = IdentityMode::DedicatedAccount;
            return Ok(Arc::new(execution));
        }
        let mut execution = Self::new(settings.backend_settings())?;
        Arc::get_mut(&mut execution)
            .expect("new execution")
            .identity_mode = IdentityMode::CurrentUser;
        Ok(execution)
    }
    pub fn identity_mode(&self) -> IdentityMode {
        self.identity_mode
    }
    fn claim(&self) -> &'static str {
        match self.identity_mode {
            IdentityMode::CurrentUser => CURRENT_USER_CLAIM,
            IdentityMode::DevelopmentCurrentUser => CLAIM,
            IdentityMode::DedicatedAccount => "dedicated_account_setup_required",
            IdentityMode::InstalledLinuxOwner => {
                unreachable!("installed Linux owner is not a development executor")
            }
        }
    }
    pub fn metadata(
        &self,
        request: Option<&Request>,
        result: Option<&ResultData>,
        reason: Option<Reason>,
    ) -> Metadata {
        let mut m = metadata(request, result, reason);
        m.identity_mode = Some(self.identity_mode);
        m
    }
    /// # Errors
    ///
    /// The settings are invalid, the Windows preflight refuses the token, or
    /// this process is not Windows.
    pub fn new(settings: Settings) -> anyhow::Result<Arc<Self>> {
        settings.validate()?;
        #[cfg(windows)]
        windows::preflight().map_err(|_| anyhow::anyhow!("development preflight refused"))?;
        #[cfg(not(windows))]
        anyhow::bail!("development execution requires Windows");
        #[cfg(windows)]
        {
            Ok(Arc::new(Self::build(settings, false)))
        }
    }
    fn build(settings: Settings, fixture: bool) -> Self {
        #[cfg(not(all(test, windows)))]
        let _ = fixture;
        Self {
            identity_mode: IdentityMode::DevelopmentCurrentUser,
            #[cfg(test)]
            probe: None,
            #[cfg(test)]
            hold: None,
            #[cfg(all(test, windows))]
            policy_fixture: fixture,
            #[cfg(all(test, windows))]
            tamper_identity: AtomicBool::new(false),
            settings,
            busy: AtomicBool::new(false),
            pending: AtomicUsize::new(0),
            completion_unconfirmed: AtomicBool::new(false),
            quarantined: AtomicBool::new(false),
            shutdown: Cancellation::default(),
        }
    }
    /// Unit-test-only constructor: skips the token *policy* (hosted runners are
    /// elevated) but keeps the child `TokenUser` comparison, Job and all bounds.
    /// It does not exist in any non-test build, so no binary or config reaches it.
    #[cfg(test)]
    pub(crate) fn policy_fixture(settings: Settings) -> Self {
        Self::build(settings, true)
    }

    #[cfg(test)]
    pub(crate) fn owner_fixture(
        probe: impl Fn(&Request, &Cancellation) -> Result<ResultData, Reason> + Send + Sync + 'static,
    ) -> Arc<Self> {
        let mut executor = Self::policy_fixture(Settings {
            mode: Mode::CurrentUser,
            acknowledge: Acknowledge::Shared,
            workspace: PathBuf::new(),
            environment: BTreeMap::new(),
            limits: Limits {
                memory_bytes: 16 * 1024 * 1024,
                pids: 8,
            },
        });
        executor.identity_mode = IdentityMode::CurrentUser;
        executor.probe = Some(Arc::new(probe));
        Arc::new(executor)
    }
    #[cfg(all(test, windows))]
    pub(crate) fn is_busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }
    #[cfg(all(test, windows))]
    pub(crate) fn tamper_identity(&self, on: bool) {
        self.tamper_identity.store(on, Ordering::Release);
    }
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }
    /// Daemon shutdown has begun; owner surfaces report it as shutdown, not
    /// as a lost target.
    pub(crate) fn shutting_down(&self) -> bool {
        self.shutdown.is_cancelled()
    }
    pub fn capability(&self) -> serde_json::Value {
        if self.identity_mode == IdentityMode::DedicatedAccount {
            return serde_json::json!({"available":false,"reason":"dedicated_account_setup_required","mode":"dedicated_account","claim":self.claim(),"dedicated":false,"isolation":false,"rights":null,"matches_current_user":null,"integrity":null,"elevated":null});
        }
        let reason = if self.quarantined.load(Ordering::Acquire) {
            Some("quarantined")
        } else if self.shutdown.is_cancelled() {
            Some("shutdown")
        } else {
            None
        };
        let isolation = if self.identity_mode == IdentityMode::CurrentUser {
            serde_json::json!(false)
        } else {
            serde_json::json!("none_shares_owner_user")
        };
        serde_json::json!({"available":reason.is_none(),"reason":reason,"mode":self.identity_mode.as_str(),"claim":self.claim(),"dedicated":false,"isolation":isolation,"rights":null,"matches_current_user":true,"integrity":"medium","elevated":false})
    }

    pub(crate) fn owner_available(&self) -> bool {
        self.identity_mode == IdentityMode::CurrentUser
            && !self.quarantined.load(Ordering::Acquire)
            && !self.shutdown.is_cancelled()
    }

    pub(crate) fn run_owner_command(
        &self,
        request: &Request,
        cancel: &Cancellation,
        started: impl FnOnce(),
    ) -> Result<ResultData, Reason> {
        if !self.owner_available() {
            return Err(Reason::Unavailable);
        }
        if !request.validate() || !request.cwd.is_empty() {
            return Err(Reason::InvalidArguments);
        }
        let _busy = self.claim_busy()?;
        if cancel.is_cancelled() {
            return Err(Reason::Shutdown);
        }
        started();
        if cancel.is_cancelled() {
            return Err(Reason::Shutdown);
        }
        self.run(request, cancel)
    }

    fn claim_busy(&self) -> Result<Busy<'_>, Reason> {
        if self.busy.swap(true, Ordering::AcqRel) {
            Err(Reason::Busy)
        } else {
            Ok(Busy(&self.busy))
        }
    }

    /// Unit-test-only direct dispatch of an already started row.
    #[cfg(test)]
    pub(crate) fn dispatch(
        self: &Arc<Self>,
        request: Option<Request>,
        activity: Arc<crate::store::Activity>,
        id: i64,
    ) -> impl std::future::Future<Output = std::result::Result<serde_json::Value, Reason>> + Send + 'static
    {
        self.dispatch_admitted(self.register(), request, activity, id)
    }
    /// The blocking worker is spawned before this returns and takes over the
    /// handler's admission through the terminal commit of started row `id`, so
    /// dropping the returned future (SDK cancellation, even before its first
    /// poll) cancels the child but still completes the row exactly once.
    ///
    /// # Errors
    ///
    /// The future yields the admitted run's refusal. Dropping it still
    /// completes the activity row.
    pub fn dispatch_admitted(
        self: &Arc<Self>,
        mut admission: Admission,
        request: Option<Request>,
        activity: Arc<crate::store::Activity>,
        id: i64,
    ) -> impl std::future::Future<Output = std::result::Result<serde_json::Value, Reason>> + Send + 'static
    {
        let cancellation = Cancellation::default();
        let guard = CancelOnDrop(cancellation.clone());
        let this = self.clone();
        admission.started();
        let worker = tokio::task::spawn_blocking(move || {
            let mut admission = admission;
            let result = this.work(request.as_ref(), &cancellation);
            match result {
                Ok((value, outcome, meta)) => {
                    activity
                        .finish_typed(id, outcome, &meta)
                        .map_err(|_| Reason::StorageFailed)?;
                    admission.completed();
                    Ok(value)
                }
                Err(reason) => {
                    activity
                        .finish_typed(
                            id,
                            Outcome::Refused,
                            &this.metadata(request.as_ref(), None, Some(reason)),
                        )
                        .map_err(|_| Reason::StorageFailed)?;
                    admission.completed();
                    Err(reason)
                }
            }
        });
        async move {
            let _guard = guard;
            worker.await.map_err(|_| Reason::ExecutionFailed)?
        }
    }
    pub(crate) fn work(
        &self,
        request: Option<&Request>,
        cancellation: &Cancellation,
    ) -> std::result::Result<Work, Reason> {
        if self.identity_mode == IdentityMode::DedicatedAccount {
            return Err(Reason::Unavailable);
        }
        if self.quarantined.load(Ordering::Acquire) {
            return Err(Reason::Quarantined);
        }
        if self.shutdown.is_cancelled() {
            return Err(Reason::Shutdown);
        }
        let _busy = self.claim_busy()?;
        let cancelled = || {
            let mut m = self.metadata(request, None, None);
            m.stop_reason = Some(StopReason::Cancelled);
            Ok((serde_json::Value::Null, Outcome::Failed, m))
        };
        // A request cancelled before its worker ran starts no process.
        if cancellation.is_cancelled() {
            return cancelled();
        }
        if let Some(r) = request {
            let output = self.run(r, cancellation)?;
            let value = serde_json::to_value(&output).map_err(|_| Reason::ExecutionFailed)?;
            return Ok((
                value,
                outcome(&output),
                self.metadata(Some(r), Some(&output), None),
            ));
        }
        let mut tools = Vec::new();
        let mut complete = true;
        let mut discovery_metadata = self.metadata(None, None, None);
        for name in TOOLS {
            if cancellation.is_cancelled() {
                return cancelled();
            }
            let probe = Request {
                tool: (*name).into(),
                args: vec!["--version".into()],
                cwd: String::new(),
                timeout_s: 5,
                output_bytes: 4096,
            };
            let entry = match self.run(&probe, cancellation) {
                Ok(r)
                    if r.stop_reason == StopReason::Exited
                        && r.cleanup_confirmed
                        && r.matches_current_user =>
                {
                    if r.exit_code != Some(0) {
                        complete = false;
                        discovery_metadata = self.metadata(None, Some(&r), None);
                    }
                    serde_json::json!({"name":name,"found":true,"version":r.stdout.chars().take(256).collect::<String>()})
                }
                Ok(r) => {
                    complete = false;
                    discovery_metadata = self.metadata(None, Some(&r), None);
                    serde_json::json!({"name":name,"found":null,"version":null})
                }
                Err(Reason::Unavailable) => {
                    serde_json::json!({"name":name,"found":false,"version":null})
                }
                Err(reason) => return Err(reason),
            };
            tools.push(entry);
        }
        // Cancellation during the final probe must not release a completed table.
        if cancellation.is_cancelled() {
            return cancelled();
        }
        let outcome = if complete {
            Outcome::Succeeded
        } else {
            Outcome::Failed
        };
        Ok((
            // This signal is produced from terminal probe facts. dispatch only
            // releases it after the matching audit completion commits.
            serde_json::json!({"execution_mode":self.identity_mode.as_str(),"claim":self.claim(),"tools":tools,"outcome":outcome.as_str()}),
            outcome,
            discovery_metadata,
        ))
    }
    #[cfg_attr(not(windows), allow(unused_variables))]
    fn run(
        &self,
        r: &Request,
        cancellation: &Cancellation,
    ) -> std::result::Result<ResultData, Reason> {
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            let mut output = probe(r, cancellation)?;
            output.execution_mode = self.identity_mode.as_str();
            output.claim = self.claim();
            return Ok(output);
        }
        #[cfg(windows)]
        {
            windows::run(self, r, cancellation)
        }
        #[cfg(not(windows))]
        {
            let _ = &self.settings;
            Err(Reason::Unavailable)
        }
    }
}
#[must_use]
pub fn metadata(
    request: Option<&Request>,
    result: Option<&ResultData>,
    reason: Option<Reason>,
) -> Metadata {
    let mut m = Metadata {
        identity_mode: Some(IdentityMode::DevelopmentCurrentUser),
        reason,
        ..Default::default()
    };
    if let Some(r) = request {
        m.argc = Some(u16::try_from(r.args.len()).unwrap_or(128).min(128));
        m.program = serde_json::from_value(serde_json::json!(r.tool)).ok();
    }
    if let Some(r) = result {
        m.stop_reason = Some(r.stop_reason);
        m.exit_code = r.exit_code;
        m.cleanup_confirmed = Some(r.cleanup_confirmed);
        m.identity_matches_pin = Some(r.matches_current_user);
        m.integrity_rid = Some(8192);
        m.elevation = Some(false);
        m.observation_point = Some(crate::store::ObservationPoint::PreExec);
        m.tree_boundary = Some(crate::store::TreeBoundary::WindowsJob);
    }
    m
}
#[must_use]
pub fn outcome(r: &ResultData) -> Outcome {
    if r.stop_reason == StopReason::Exited && r.exit_code == Some(0) {
        Outcome::Succeeded
    } else {
        Outcome::Failed
    }
}
#[must_use]
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in s.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        if c == '"' {
            out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n('\\', slashes));
        }
        out.push(c);
        slashes = 0;
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}
/// `CreateProcessW` requires the block sorted case-insensitively by name.
#[must_use]
pub fn environment(settings: &Settings) -> Vec<u16> {
    let mut pairs = settings.environment.iter().collect::<Vec<_>>();
    pairs.sort_by_key(|(k, _)| k.to_uppercase());
    let mut v = Vec::new();
    for (k, x) in pairs {
        v.extend(format!("{k}={x}").encode_utf16());
        v.push(0);
    }
    v.push(0);
    v
}
#[cfg(windows)]
fn redact(text: &str, settings: &Settings) -> String {
    let mut pairs = vec![(
        settings.workspace.to_string_lossy().into_owned(),
        "<workspace>",
    )];
    for (k, label) in [
        ("CARGO_HOME", "<cargo_home>"),
        ("CARGO_TARGET_DIR", "<cargo_target>"),
        ("RUSTUP_HOME", "<rustup_home>"),
        ("TEMP", "<temp>"),
        ("TMP", "<temp>"),
    ] {
        if let Some(v) = settings.environment.get(k) {
            pairs.push((v.clone(), label));
        }
    }
    // Best effort only: these values are never inserted into the child environment.
    #[cfg(windows)]
    if let Some(profile) = windows::profile() {
        pairs.push((profile, "<profile>"));
    }
    for (k, label) in [("USERPROFILE", "<profile>"), ("USERNAME", "<user>")] {
        if let Ok(v) = std::env::var(k) {
            pairs.push((v, label));
        }
    }
    redact_with(text, pairs)
}
/// Longest needle first; ASCII case-insensitive with either slash. A single
/// forward scan per needle, so a label that contains its needle (a user named
/// `user`) can never be matched again or loop.
#[cfg(any(windows, test))]
fn redact_with(text: &str, mut pairs: Vec<(String, &str)>) -> String {
    let normal = |s: &str| s.replace('/', "\\").to_ascii_lowercase();
    pairs.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
    let mut text = text.to_owned();
    for (needle, label) in pairs {
        let needle = normal(&needle);
        if needle.is_empty() {
            continue;
        }
        // Normalization only maps ASCII bytes to ASCII bytes, so offsets in the
        // normalized haystack are char boundaries of the original text.
        let hay = normal(&text);
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for (i, _) in hay.match_indices(&needle) {
            out.push_str(&text[last..i]);
            out.push_str(label);
            last = i + needle.len();
        }
        out.push_str(&text[last..]);
        text = out;
    }
    redact_sids(&text)
}
/// Replace every SID-shaped run (`S-1-` followed by digits and dashes),
/// anywhere in the text, keeping the surrounding characters.
#[cfg(any(windows, test))]
fn redact_sids(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let b = lower.as_bytes();
    let (mut out, mut last, mut i) = (String::with_capacity(text.len()), 0, 0);
    while i + 4 < b.len() {
        if &b[i..i + 4] == b"s-1-" && b[i + 4].is_ascii_digit() {
            let mut j = i + 4;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'-') {
                j += 1;
            }
            out.push_str(&text[last..i]);
            out.push_str("<sid>");
            last = j;
            i = j;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last..]);
    out
}
#[cfg(test)]
mod account_choice_tests;
#[cfg(test)]
mod tests;

// Budget the inner JSON string, so the SDK's outer text JSON still fits 64 KiB.
#[cfg(any(windows, test))]
fn bounded_text(text: &str, budget: usize) -> String {
    let mut used = 0;
    text.chars()
        .take_while(|c| {
            let n = match c {
                '"' | '\\' | '\n' | '\r' | '\t' => 2,
                c if (*c as u32) < 32 => 6,
                c => c.len_utf8(),
            };
            used += n;
            used <= budget
        })
        .collect()
}
