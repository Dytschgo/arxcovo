//! Startup, admission and shutdown share the pinned owner and containment domain.
use super::{Operation, Terminal, Unavailable, assess, uncertain};
use crate::development::Cancellation;
use crate::exec::hierarchy::{
    parse::{self, Entry, Hardening, Location},
    setup::{self, CGROUP_MAGIC, CgroupFs, Clock, FsError, FsResult, PROC_MAGIC},
};
use crate::{
    exec::{self, NotStarted, RunError, RunSpec},
    owner_exec::{
        LinuxOwnerInvocation, LinuxOwnerObservation, LinuxOwnerPhase, LinuxOwnerRunFailure,
    },
    service::{
        config::{LinuxOwnerCredential, Profile, Resolver, Rights, ServiceConfig},
        executor::Request,
        layout::{Layout, Platform, Policy, Protection, check_protection},
    },
};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, TryLockError},
    time::Duration,
};

const MECHANISM: Unavailable = Unavailable::MechanismUnavailable;
const PREFLIGHT: Unavailable = Unavailable::PreflightFailed;
type Stamp = (u64, u64, u32, u32, u32);

pub(in crate::service) struct Held<Handle, Facts> {
    handle: Handle,
    facts: Facts,
}

pub(in crate::service) struct Target<'a, Workspace, Dir> {
    workspace: &'a Workspace,
    runs: &'a Dir,
}

pub(in crate::service) trait Host {
    type Fs: CgroupFs;
    type Resolver: Resolver;
    type Clock: Clock;
    type Layout;
    type Workspace;
    type Runner;

    fn fs(&self) -> &Self::Fs;
    fn resolver(&self) -> &Self::Resolver;
    fn clock(&self) -> &Self::Clock;
    fn effective_gid(&self) -> u32;
    fn read_only(&self, dir: &<Self::Fs as CgroupFs>::Dir) -> FsResult<bool>;
    fn layout(&self, layout: &Layout) -> Result<Held<Self::Layout, Vec<Stamp>>, Unavailable>;
    fn workspace(&self, path: &Path, uid: u32)
    -> Result<Held<Self::Workspace, Stamp>, Unavailable>;
    fn cgroup_stamp(&self, dir: &<Self::Fs as CgroupFs>::Dir) -> FsResult<(u64, u64)>;
    fn runner(&self, config: exec::OwnerConfig) -> Result<Self::Runner, Unavailable>;
    fn residue(&self, runner: &Self::Runner) -> bool;
    fn invoke(
        &self,
        runner: &Self::Runner,
        target: Target<'_, Self::Workspace, <Self::Fs as CgroupFs>::Dir>,
        invocation: LinuxOwnerInvocation<'_>,
        spec: &RunSpec,
        cancel: &Cancellation,
        shutdown: &Cancellation,
    ) -> Result<exec::RunResult, LinuxOwnerRunFailure>;
}

pub(in crate::service) enum Reply {
    Refused(Unavailable),
    NotInvoked,
    CancelledBeforeSpawn,
    Finished(Terminal),
}

#[derive(PartialEq, Eq)]
struct CgroupFacts {
    inode: (u64, u64),
    mode: u32,
}
type CgroupPin<Dir> = Held<Dir, CgroupFacts>;

struct Topology<Dir> {
    ancestry: Vec<CgroupPin<Dir>>,
    supervisor: CgroupPin<Dir>,
}
impl<Dir> Topology<Dir> {
    fn same(&self, other: &Self) -> bool {
        self.supervisor.facts == other.supervisor.facts
            && self
                .ancestry
                .iter()
                .map(|x| &x.facts)
                .eq(other.ancestry.iter().map(|x| &x.facts))
    }
}

pub(in crate::service) struct Backend<H: Host> {
    host: H,
    config: ServiceConfig,
    layout: Layout,
    owner: LinuxOwnerCredential,
    layout_pin: Held<H::Layout, Vec<Stamp>>,
    workspace: Held<H::Workspace, Stamp>,
    location: Location,
    topology: Topology<<H::Fs as CgroupFs>::Dir>,
    runs: CgroupPin<<H::Fs as CgroupFs>::Dir>,
    runner: H::Runner,
    // One invocation at a time. A fault is installed before another admission
    // or a capability read can observe the completed invocation.
    gate: Mutex<Option<Unavailable>>,
}

fn location(host: &impl Host) -> Result<Location, Unavailable> {
    let fs = host.fs();
    if fs.identity().ok() != Some((0, 0)) || host.effective_gid() != 0 {
        return Err(MECHANISM);
    }
    let status = fs.proc_status().map_err(|_| MECHANISM)?;
    if status.magic != PROC_MAGIC
        || parse::hardening(&status.bytes, parse::R4Profile::InstalledService)
            != Hardening::Standard
    {
        return Err(MECHANISM);
    }
    let membership = fs.proc_cgroup().map_err(|_| MECHANISM)?;
    parse::locate(&membership.bytes)
        .filter(|_| membership.magic == PROC_MAGIC)
        .ok_or(MECHANISM)
}

fn pin_group<H: Host>(
    host: &H,
    dir: <H::Fs as CgroupFs>::Dir,
) -> Result<CgroupPin<<H::Fs as CgroupFs>::Dir>, Unavailable> {
    let stat = host.fs().stat(&dir).map_err(|_| MECHANISM)?;
    if stat.magic != CGROUP_MAGIC || stat.uid != 0 || stat.mode & 0o170_022 != 0o040_000 {
        return Err(MECHANISM);
    }
    Ok(Held {
        facts: CgroupFacts {
            inode: host.cgroup_stamp(&dir).map_err(|_| MECHANISM)?,
            mode: stat.mode,
        },
        handle: dir,
    })
}

fn topology<H: Host>(
    host: &H,
    location: &Location,
) -> Result<Topology<<H::Fs as CgroupFs>::Dir>, Unavailable> {
    let fs = host.fs();
    let mut dir = pin_group(host, fs.open_root().map_err(|_| MECHANISM)?)?;
    if host.read_only(&dir.handle) != Ok(true) {
        return Err(MECHANISM);
    }
    let mut ancestry = Vec::new();
    for part in location.unit_components() {
        let child = fs
            .open_child(&dir.handle, part.as_bytes())
            .map_err(|_| MECHANISM)?;
        ancestry.push(dir);
        dir = pin_group(host, child)?;
    }
    if host.read_only(&dir.handle) != Ok(false) {
        return Err(MECHANISM);
    }
    if fs
        .xattr_delegate(&dir.handle)
        .map_err(|_| MECHANISM)?
        .as_deref()
        != Some(b"1")
    {
        return Err(MECHANISM);
    }
    let supervisor = fs
        .open_child(&dir.handle, b"supervisor")
        .map_err(|_| MECHANISM)?;
    let supervisor = pin_group(host, supervisor)?;
    let procs = fs
        .read(&supervisor.handle, "cgroup.procs", 4096)
        .map_err(|_| MECHANISM)?;
    let pid = fs.pid().map_err(|_| MECHANISM)?;
    if std::str::from_utf8(&procs).ok().and_then(parse::pids) != Some(vec![pid]) {
        return Err(MECHANISM);
    }
    ancestry.push(dir);
    Ok(Topology {
        ancestry,
        supervisor,
    })
}

fn get_runs<H: Host>(
    host: &H,
    topology: &Topology<<H::Fs as CgroupFs>::Dir>,
) -> FsResult<<H::Fs as CgroupFs>::Dir> {
    let unit = topology.ancestry.last().ok_or(FsError::Invalid)?;
    host.fs().open_child(&unit.handle, b"runs")
}

fn setup_reason(failure: setup::SetupFailure) -> Unavailable {
    match failure.cause() {
        setup::SetupCause::Janitor => Unavailable::Quarantined,
        setup::SetupCause::Stopped => Unavailable::Stopping,
        setup::SetupCause::Setup | setup::SetupCause::Hardening => MECHANISM,
    }
}

fn running(shutdown: &Cancellation) -> Result<(), Unavailable> {
    if shutdown.is_cancelled() {
        Err(Unavailable::Stopping)
    } else {
        Ok(())
    }
}

fn start_with<H: Host>(
    host: H,
    layout: Layout,
    config: ServiceConfig,
    shutdown: &Cancellation,
) -> Result<Backend<H>, Unavailable> {
    running(shutdown)?;
    if layout.platform() != Platform::Linux || config.profile() != Profile::OwnerSession {
        return Err(MECHANISM);
    }
    if config.rights() != Rights::Standard {
        return Err(Unavailable::RightsMismatch);
    }
    let owner = config.linux_owner_preflight(&layout, host.resolver())?;
    let layout_pin = host.layout(&layout)?;
    let private_count = layout.private_dirs().len();
    let private = layout_pin.facts.get(..private_count).ok_or(PREFLIGHT)?;
    for &(_, _, uid, gid, mode) in private {
        if mode & 0o170_000 != 0o040_000 {
            return Err(PREFLIGHT);
        }
        check_protection(
            Platform::Linux,
            Policy::PrivateDirectory,
            true,
            &Protection::Unix {
                uid,
                gid,
                mode: mode & 0o7777,
            },
        )
        .map_err(|_| PREFLIGHT)?;
    }
    let workspace = host.workspace(Path::new(config.workspace()), owner.uid())?;
    let (_, _, uid, _, mode) = workspace.facts;
    if uid != owner.uid() || mode & 0o170_022 != 0o040_000 {
        return Err(PREFLIGHT);
    }
    let location = location(&host)?;
    let path = location.runs();
    let topology = topology(&host, &location)?;
    if !matches!(get_runs(&host, &topology), Err(FsError::Missing)) {
        return Err(MECHANISM);
    }
    let (_, memory_bytes, pids) = config.limits();
    let runner = host.runner(exec::OwnerConfig {
        account: owner.uid().to_string(),
        uid: owner.uid(),
        gid: owner.primary_gid(),
        workspace: config.workspace().into(),
        protected_directories: layout.private_dirs().to_vec(),
        environment: config.environment().clone(),
        admin: false,
        cgroup_parent: Some(path.clone()),
        memory_bytes,
        pids,
    })?;

    running(shutdown)?;
    if host.effective_gid() != 0 {
        return Err(MECHANISM);
    }
    let unit = topology.ancestry.last().ok_or(MECHANISM)?;
    let runs = setup::setup_fresh(
        host.fs(),
        &location,
        &unit.handle,
        &topology.supervisor.handle,
        host.clock(),
        shutdown,
    )
    .map_err(setup_reason)?;
    let runs = pin_group(&host, runs)?;
    let backend = Backend {
        host,
        config,
        layout,
        owner,
        layout_pin,
        workspace,
        location,
        topology,
        runs,
        runner,
        gate: Mutex::new(None),
    };
    backend.verify()?;
    running(shutdown)?;
    let cancel = Cancellation::default();
    let terminal = backend
        .invoke(Operation::Qualification, None, &cancel, shutdown)
        .map_err(|error| match error.phase {
            _ if backend.host.residue(&backend.runner) => Unavailable::Quarantined,
            RunError::NotStarted(NotStarted::Shutdown) => Unavailable::Stopping,
            RunError::SpawnFailed | RunError::AfterSpawn => Unavailable::Quarantined,
            RunError::NotStarted(_) => MECHANISM,
        })?;
    if let Some(fault) = terminal.fault {
        return Err(fault);
    }
    running(shutdown)?;
    let tools = terminal.into_tools().ok_or(MECHANISM)?;
    if tools.iter().any(|tool| tool.found) {
        return Err(Unavailable::RightsMismatch);
    }
    Ok(backend)
}

impl<H: Host> Backend<H> {
    pub(in crate::service) fn owner(&self) -> LinuxOwnerCredential {
        self.owner
    }

    pub(in crate::service) fn matches_service(
        &self,
        layout: &Layout,
        config: &ServiceConfig,
    ) -> bool {
        self.layout == *layout
            && self.config.serialized(false).is_ok_and(|expected| {
                config
                    .serialized(false)
                    .is_ok_and(|actual| actual == expected)
            })
    }

    fn gate(&self) -> Result<MutexGuard<'_, Option<Unavailable>>, Unavailable> {
        match self.gate.try_lock() {
            Ok(gate) => Ok(gate),
            Err(TryLockError::WouldBlock) => Err(Unavailable::Busy),
            Err(TryLockError::Poisoned(_)) => Err(Unavailable::Quarantined),
        }
    }

    fn verify_hierarchy(&self) -> Result<(), Unavailable> {
        self.open_verified_runs()
            .map(drop)
            .map_err(|_| Unavailable::Quarantined)
    }

    fn open_verified_runs(&self) -> Result<<H::Fs as CgroupFs>::Dir, Unavailable> {
        let location = location(&self.host)?;
        if location.unit_components() != self.location.unit_components() {
            return Err(MECHANISM);
        }
        let topology = topology(&self.host, &location)?;
        if !topology.same(&self.topology) {
            return Err(MECHANISM);
        }
        let runs = pin_group(
            &self.host,
            get_runs(&self.host, &topology).map_err(|_| MECHANISM)?,
        )?;
        if runs.facts != self.runs.facts || self.host.read_only(&runs.handle) != Ok(false) {
            return Err(MECHANISM);
        }
        Ok(runs.handle)
    }

    fn verify(&self) -> Result<(), Unavailable> {
        let current = self
            .config
            .linux_owner_preflight(&self.layout, self.host.resolver())?;
        if (current.uid(), current.primary_gid()) != (self.owner.uid(), self.owner.primary_gid()) {
            return Err(Unavailable::AccountIdentityChanged);
        }
        let layout = self.host.layout(&self.layout)?;
        let workspace = self
            .host
            .workspace(Path::new(self.config.workspace()), current.uid())?;
        if layout.facts != self.layout_pin.facts || workspace.facts != self.workspace.facts {
            return Err(PREFLIGHT);
        }
        self.verify_hierarchy()
    }

    fn admit(&self, gate: &mut Option<Unavailable>) -> Result<(), Unavailable> {
        if let Some(reason) = *gate {
            return Err(reason);
        }
        let result = if self.host.residue(&self.runner) {
            Err(Unavailable::Quarantined)
        } else {
            self.verify()
        };
        if let Err(reason) = result {
            *gate = Some(reason);
        }
        result
    }

    pub(in crate::service) fn preflight(&self) -> Result<(), Unavailable> {
        self.admit(&mut *self.gate()?)
    }

    pub(in crate::service) fn readiness(&self) -> Result<(), Unavailable> {
        (*self.gate()?).map_or(Ok(()), Err)
    }

    pub(in crate::service) fn confirm_cleanup(&self) -> bool {
        let Ok(gate) = self.gate() else {
            return false;
        };
        if *gate == Some(Unavailable::Quarantined)
            || self.host.residue(&self.runner)
            || self.verify_hierarchy().is_err()
        {
            return false;
        }
        let fs = self.host.fs();
        let runs = &self.runs.handle;
        fs.read(runs, "cgroup.events", 4096)
            .ok()
            .and_then(|bytes| parse::events(std::str::from_utf8(&bytes).ok()?))
            == Some(false)
            && fs.list(runs, 512).is_ok_and(|entries| {
                entries.len() <= 512
                    && entries.iter().all(|entry| {
                        matches!(
                            parse::classify_entry(&entry.name, entry.d_type, entry.fstatat_mode),
                            Entry::Dot | Entry::Control
                        )
                    })
            })
    }

    pub(in crate::service) fn run(
        &self,
        request: Option<&Request>,
        cancel: &Cancellation,
        shutdown: &Cancellation,
    ) -> Reply {
        let mut gate = match self.gate() {
            Ok(gate) => gate,
            Err(reason) => return Reply::Refused(reason),
        };
        if let Some(reason) = *gate {
            return Reply::Refused(reason);
        }
        if shutdown.is_cancelled() {
            *gate = Some(Unavailable::Stopping);
            return Reply::Refused(Unavailable::Stopping);
        }
        if cancel.is_cancelled() {
            return Reply::CancelledBeforeSpawn;
        }
        if request.is_some_and(|request| !request.validate()) {
            return Reply::NotInvoked;
        }
        if let Err(reason) = self.admit(&mut gate) {
            return Reply::Refused(reason);
        }
        let operation = if request.is_some() {
            Operation::Command
        } else {
            Operation::Discovery
        };
        match self.invoke(operation, request, cancel, shutdown) {
            Ok(terminal) => {
                *gate = terminal.fault;
                Reply::Finished(terminal)
            }
            Err(error) => {
                let phase = error.phase;
                let residue = self.host.residue(&self.runner);
                if residue || matches!(phase, RunError::SpawnFailed | RunError::AfterSpawn) {
                    *gate = Some(Unavailable::Quarantined);
                    return Reply::Finished(uncertain(self.owner, error.observed, residue));
                }
                match phase {
                    RunError::NotStarted(NotStarted::Cancelled) => Reply::CancelledBeforeSpawn,
                    RunError::NotStarted(NotStarted::Invalid) => Reply::NotInvoked,
                    _ => {
                        let reason = match phase {
                            RunError::NotStarted(NotStarted::Shutdown) => Unavailable::Stopping,
                            RunError::NotStarted(
                                NotStarted::PrivateRoots | NotStarted::AccountPolicy,
                            ) => PREFLIGHT,
                            _ => Unavailable::Quarantined,
                        };
                        *gate = Some(reason);
                        Reply::Refused(reason)
                    }
                }
            }
        }
    }

    fn invoke(
        &self,
        operation: Operation,
        request: Option<&Request>,
        cancel: &Cancellation,
        shutdown: &Cancellation,
    ) -> Result<Terminal, LinuxOwnerRunFailure> {
        let no_environment = BTreeMap::new();
        let invocation = if operation == Operation::Qualification {
            LinuxOwnerInvocation {
                phase: LinuxOwnerPhase::Qualification,
                environment: &no_environment,
            }
        } else {
            LinuxOwnerInvocation {
                phase: LinuxOwnerPhase::Workload,
                environment: self.config.environment(),
            }
        };
        let (arguments, cwd, timeout, output_bytes) = match request {
            Some(request) => {
                let (mode, target) = match (&request.tool, &request.executable) {
                    (Some(tool), None) => ("tool", tool),
                    (None, Some(path)) => ("path", path),
                    _ => {
                        return Err(LinuxOwnerRunFailure {
                            phase: RunError::NotStarted(NotStarted::Invalid),
                            observed: LinuxOwnerObservation::default(),
                        });
                    }
                };
                // The runner enters cwd using the owner descriptor. The
                // unchanged shim protocol receives its empty-cwd placeholder.
                let mut arguments = vec![
                    "exec-child".into(),
                    mode.into(),
                    target.clone(),
                    String::new(),
                ];
                arguments.extend(request.args.iter().cloned());
                (
                    arguments,
                    PathBuf::from(&request.cwd),
                    request.timeout_s,
                    request.output_bytes,
                )
            }
            None => (vec!["tool-probe".into()], PathBuf::new(), 60, 4096),
        };
        let spec = RunSpec {
            executable: self.layout.binary().into(),
            arguments,
            cwd,
            timeout: Duration::from_secs(timeout),
            output_bytes,
        };
        // Bind the final observation to the object the runner will actually
        // use. A later rename cannot redirect descriptor-relative leaf operations.
        let runs = self
            .open_verified_runs()
            .map_err(|_| LinuxOwnerRunFailure {
                phase: RunError::NotStarted(NotStarted::Containment),
                observed: LinuxOwnerObservation::default(),
            })?;
        let target = Target {
            workspace: &self.workspace.handle,
            runs: &runs,
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.host
                .invoke(&self.runner, target, invocation, &spec, cancel, shutdown)
        }))
        .map_err(|_| LinuxOwnerRunFailure {
            phase: RunError::AfterSpawn,
            observed: LinuxOwnerObservation::default(),
        })??;
        Ok(assess(
            operation,
            self.owner,
            result,
            self.host.residue(&self.runner),
        ))
    }
}

#[cfg(target_os = "linux")]
pub(in crate::service) mod native;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(in crate::service) use tests::{Installed, Scenario};
