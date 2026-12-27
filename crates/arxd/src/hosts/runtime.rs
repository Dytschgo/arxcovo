//! Builds and services that the operator pinned in this host's configuration,
//! run as this login. An agent names one and supplies nothing else.
//!
//! Processes are contained so that none is left behind. This is no sandbox:
//! every program has all the rights of the login, and one that sets out to
//! escape its group or Job can.
//!
//! Each process belongs to a thread of its own from launch until nothing of it
//! is left. Callers only watch that thread, so a cancelled call strands nothing.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::watch;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as os;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

#[cfg(test)]
mod tests;

/// Of builds, and again of services.
const MAX_RECIPES: usize = 64;
/// Of arguments, and again of variables.
const MAX_ITEMS: usize = 256;
/// Of all arguments and variables together, below the Windows limit.
const MAX_TEXT_BYTES: usize = 24 * 1024;
const MAX_BUILD_SECONDS: u32 = 24 * 60 * 60;

/// How often a process is looked at.
const POLL_MILLIS: u32 = 50;
/// How long killed processes may take before their end counts as unconfirmed.
const CLEANUP: Duration = Duration::from_secs(5);
/// Past the cleanup, for a launch that the system itself holds up.
const SETTLE: Duration = Duration::from_secs(30);

/// One program exactly as the operator pinned it.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recipe {
    pub(super) program: PathBuf,
    pub(super) cwd: PathBuf,
    #[serde(default)]
    args: Vec<String>,
    /// All of the environment: nothing is inherited or added.
    #[serde(default)]
    env: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BuildResult {
    /// It ended by itself, and nothing of it is left. A Unix signal counts as
    /// 128 plus its number.
    Exited(i32),
    /// It was killed at its limit, and nothing of it is left.
    TimedOut,
    /// Another build is not finished yet.
    Busy,
    /// It did not run.
    Refused,
    /// It ran, but its result or its cleanup is not confirmed.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ServiceState {
    Running,
    /// Stopped, never started, or ended by itself with exit code 0.
    Stopped,
    /// Ended by itself in any other way, or could not be launched.
    Failed,
    /// The call was not carried out.
    Refused,
    /// A process of it may still be there.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    NotStarted,
    Exited(i32),
    TimedOut,
    Stopped,
    /// It is gone, but how it ended could not be read.
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Starting,
    Running,
    /// Ended or told to, with the rest of its processes being killed.
    Ending,
    /// As `Ending`, but not confirmed within `CLEANUP`.
    Lingering,
    /// Nothing of it is left. Only this frees its slot.
    Done(End),
}

/// Refuses any login whose rights would reach beyond an ordinary user's.
pub(super) fn check_login() -> Result<()> {
    ensure!(
        cfg!(any(windows, target_os = "linux", target_os = "macos")),
        "this system is not supported"
    );
    let elevated = crate::client_config::elevated()
        .map_err(|_| anyhow::anyhow!("cannot inspect this login"))?;
    ensure!(
        !elevated,
        "refusing to run as root, as a system account or as an elevated administrator"
    );
    #[cfg(windows)]
    ensure!(
        os::ordinary_account(&crate::local::current_identity()?)
            && crate::development::foreground_login_allowed(),
        "ordinary foreground login required"
    );
    Ok(())
}

fn check(recipe: &Recipe) -> Result<()> {
    let texts = || {
        let variables = recipe.env.keys().chain(recipe.env.values());
        recipe.args.iter().chain(variables)
    };
    ensure!(
        recipe.args.len() <= MAX_ITEMS
            && recipe.env.len() <= MAX_ITEMS
            && texts().map(String::len).sum::<usize>() <= MAX_TEXT_BYTES,
        "too many or too long arguments or variables"
    );
    ensure!(
        texts().all(|text| !text.contains('\0'))
            && recipe
                .env
                .keys()
                .all(|name| !name.is_empty() && !name.contains('=')),
        "malformed argument or variable"
    );
    crate::config::checked_path(&recipe.program).context("unusable program path")?;
    crate::config::checked_path(&recipe.cwd).context("unusable cwd path")?;
    ensure!(recipe.program.is_file(), "program must be a file");
    ensure!(recipe.cwd.is_dir(), "cwd must be a directory");
    os::check(recipe)
}

/// One process and all it starts, as seen by callers.
#[derive(Clone)]
struct Run {
    stop: Arc<AtomicBool>,
    phase: watch::Receiver<Phase>,
}

impl Run {
    fn start(recipe: Recipe, limit: Option<Duration>) -> io::Result<Self> {
        let (sender, phase) = watch::channel(Phase::Starting);
        let stop = Arc::new(AtomicBool::new(false));
        let run = Self {
            stop: stop.clone(),
            phase,
        };
        thread::Builder::new()
            .name("host-app".into())
            .spawn(move || {
                let work = AssertUnwindSafe(|| supervise(&recipe, limit, &stop, &sender));
                // Nothing confirms the cleanup then, so the slot stays occupied.
                if catch_unwind(work).is_err() {
                    sender.send_replace(Phase::Lingering);
                }
            })?;
        Ok(run)
    }

    fn done(&self) -> bool {
        matches!(*self.phase.borrow(), Phase::Done(_))
    }

    fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Whether this run is about to end, so that a start must wait for the next.
    fn leaving(&self) -> bool {
        self.stop.load(Ordering::Acquire) || *self.phase.borrow() == Phase::Ending
    }

    /// The first phase that is `reached`, or `Lingering` if none is in time.
    async fn reach(&self, within: Duration, reached: impl Fn(Phase) -> bool) -> Phase {
        let mut phase = self.phase.clone();
        match tokio::time::timeout(within, phase.wait_for(|now| reached(*now))).await {
            Ok(Ok(now)) => *now,
            _ => Phase::Lingering,
        }
    }

    async fn settled(&self, within: Duration) -> Phase {
        self.reach(within, |now| {
            matches!(now, Phase::Lingering | Phase::Done(_))
        })
        .await
    }

    /// Whether nothing of it is left after all.
    async fn end(&self) -> bool {
        self.request_stop();
        matches!(self.settled(SETTLE + CLEANUP).await, Phase::Done(_))
    }

    async fn state(&self) -> ServiceState {
        let steady = |now| !matches!(now, Phase::Starting | Phase::Ending);
        match self.reach(SETTLE + CLEANUP, steady).await {
            Phase::Running => ServiceState::Running,
            Phase::Done(End::Stopped | End::Exited(0)) => ServiceState::Stopped,
            Phase::Done(_) => ServiceState::Failed,
            _ => ServiceState::Unknown,
        }
    }
}

/// Owns one process from its launch until nothing of it is left.
fn supervise(
    recipe: &Recipe,
    limit: Option<Duration>,
    stop: &AtomicBool,
    phase: &watch::Sender<Phase>,
) {
    // The files may have changed since the configuration was read.
    let Ok(mut app) = check(recipe).and_then(|()| os::App::launch(recipe)) else {
        phase.send_replace(Phase::Done(End::NotStarted));
        return;
    };
    phase.send_replace(Phase::Running);
    let started = Instant::now();
    let forced = loop {
        if stop.load(Ordering::Acquire) {
            break Some(End::Stopped);
        }
        match app.ended() {
            Ok(true) => break None,
            Ok(false) if limit.is_some_and(|limit| started.elapsed() >= limit) => {
                break Some(End::TimedOut);
            }
            Ok(false) => {}
            Err(_) => break Some(End::Lost),
        }
    };
    phase.send_replace(Phase::Ending);
    let deadline = Instant::now() + CLEANUP;
    while !app.clean() {
        if Instant::now() >= deadline {
            phase.send_if_modified(|now| {
                std::mem::replace(now, Phase::Lingering) != Phase::Lingering
            });
        }
        thread::sleep(Duration::from_millis(10));
    }
    let end = forced
        .or_else(|| app.code().map(End::Exited))
        .unwrap_or(End::Lost);
    drop(app);
    phase.send_replace(Phase::Done(end));
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Build,
    Service(String),
}

#[derive(Default)]
struct State {
    /// Set once, by a shutdown: nothing starts afterwards.
    closed: bool,
    /// The latest run of each slot, which is free once that is done.
    runs: BTreeMap<Slot, Run>,
}

pub(super) struct Runtime {
    builds: BTreeMap<String, Recipe>,
    services: BTreeMap<String, Recipe>,
    state: Mutex<State>,
}

impl Runtime {
    pub(super) fn new(
        builds: BTreeMap<String, Recipe>,
        services: BTreeMap<String, Recipe>,
    ) -> Result<Self> {
        check_login()?;
        Self::checked(builds, services)
    }

    fn checked(
        builds: BTreeMap<String, Recipe>,
        services: BTreeMap<String, Recipe>,
    ) -> Result<Self> {
        ensure!(
            builds.len() <= MAX_RECIPES && services.len() <= MAX_RECIPES,
            "too many builds or services"
        );
        for (name, recipe) in builds.iter().chain(&services) {
            ensure!(super::valid_name(name), "invalid build or service name");
            check(recipe).with_context(|| format!("cannot use {name}"))?;
        }
        Ok(Self {
            builds,
            services,
            state: Mutex::default(),
        })
    }

    /// Runs one build to its end. If this call is dropped, the build goes on
    /// within its limit and keeps the only slot until then.
    pub(super) async fn build(&self, name: &str, timeout_s: u32) -> BuildResult {
        let Some(recipe) = self.builds.get(name) else {
            return BuildResult::Refused;
        };
        if !(1..=MAX_BUILD_SECONDS).contains(&timeout_s) {
            return BuildResult::Refused;
        }
        let limit = Duration::from_secs(timeout_s.into());
        let run = match self.begin(Slot::Build, recipe, Some(limit)) {
            Ok(run) => run,
            Err(Some(_)) => return BuildResult::Busy,
            Err(None) => return BuildResult::Refused,
        };
        match run.settled(limit + SETTLE + CLEANUP).await {
            Phase::Done(End::Exited(code)) => BuildResult::Exited(code),
            Phase::Done(End::TimedOut) => BuildResult::TimedOut,
            Phase::Done(End::NotStarted) => BuildResult::Refused,
            _ => BuildResult::Unknown,
        }
    }

    /// `status`, `start`, `stop` or `restart`. Starting what runs already
    /// changes nothing, and stopping what failed clears the failure.
    pub(super) async fn service(&self, name: &str, action: &str) -> ServiceState {
        let Some(recipe) = self.services.get(name) else {
            return ServiceState::Refused;
        };
        let slot = Slot::Service(name.to_owned());
        let current = self.lock().runs.get(&slot).cloned();
        match (action, current) {
            ("status" | "stop", None) => ServiceState::Stopped,
            ("status", Some(run)) => run.state().await,
            ("stop", Some(run)) => {
                if !run.end().await {
                    return ServiceState::Unknown;
                }
                self.forget(&slot, &run);
                ServiceState::Stopped
            }
            ("start" | "restart", current) => {
                if let Some(run) = current
                    && (action == "restart" || run.leaving())
                    && !run.end().await
                {
                    return ServiceState::Unknown;
                }
                match self.begin(slot, recipe, None) {
                    Ok(run) | Err(Some(run)) => run.state().await,
                    Err(None) => ServiceState::Refused,
                }
            }
            _ => ServiceState::Refused,
        }
    }

    /// Stops everything for good. `false` means that something may be left.
    pub(super) async fn shutdown(&self) -> bool {
        let mut gone = true;
        for run in self.close() {
            gone &= run.end().await;
        }
        gone
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts `recipe` in `slot`. The error is the run that still occupies it,
    /// or `None` if nothing can start any more.
    fn begin(
        &self,
        slot: Slot,
        recipe: &Recipe,
        limit: Option<Duration>,
    ) -> Result<Run, Option<Run>> {
        let mut state = self.lock();
        if state.closed {
            return Err(None);
        }
        if let Some(run) = state.runs.get(&slot).filter(|run| !run.done()) {
            return Err(Some(run.clone()));
        }
        let Ok(run) = Run::start(recipe.clone(), limit) else {
            return Err(None);
        };
        state.runs.insert(slot, run.clone());
        Ok(run)
    }

    fn forget(&self, slot: &Slot, run: &Run) {
        let mut state = self.lock();
        // Another call may have started the service again.
        if state
            .runs
            .get(slot)
            .is_some_and(|latest| latest.phase.same_channel(&run.phase))
        {
            state.runs.remove(slot);
        }
    }

    fn close(&self) -> Vec<Run> {
        let mut state = self.lock();
        state.closed = true;
        let runs: Vec<_> = state.runs.values().cloned().collect();
        runs.iter().for_each(Run::request_stop);
        runs
    }
}

/// After a `shutdown` there is nothing to wait for. Without one, this blocks
/// for the cleanup, because the process may be about to exit.
impl Drop for Runtime {
    fn drop(&mut self) {
        let runs = self.close();
        let deadline = Instant::now() + CLEANUP + Duration::from_secs(1);
        while runs.iter().any(|run| !run.done()) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }
}
