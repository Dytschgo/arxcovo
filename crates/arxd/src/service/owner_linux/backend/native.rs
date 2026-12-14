use super::{
    Backend, Cancellation, Clock, Duration, FsResult, Held, Host, Layout, LinuxOwnerInvocation,
    LinuxOwnerRunFailure, PREFLIGHT, Path, RunSpec, ServiceConfig, Stamp, Target, Unavailable,
    start_with,
};
use crate::exec::hierarchy::linux::{Dir, LinuxFs};
use crate::{
    exec::{self, Runner},
    owner_exec::workspace::Workspace,
    service::{
        native::{self, Observed},
        owner_agreement::{ServiceResolver, installed_service_resolver},
    },
};
use std::time::Instant;

pub(in crate::service) struct Monotonic(Instant);
impl Clock for Monotonic {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

pub(in crate::service) struct Native {
    fs: LinuxFs,
    clock: Monotonic,
    /// `arxd.service`'s own live-agreement resolver (ADR 0101 D2-2), for the
    /// start preflight and every admit's revalidation.
    resolver: &'static ServiceResolver,
}

pub(in crate::service) fn start(
    config: ServiceConfig,
    shutdown: &Cancellation,
) -> Result<Backend<Native>, Unavailable> {
    let layout = Layout::system().map_err(|_| PREFLIGHT)?;
    // Only a service process whose release verified holds a resolver.
    let resolver = installed_service_resolver().ok_or(PREFLIGHT)?;
    start_with(
        Native {
            fs: LinuxFs::system(),
            clock: Monotonic(Instant::now()),
            resolver,
        },
        layout,
        config,
        shutdown,
    )
}

impl Host for Native {
    type Fs = LinuxFs;
    type Resolver = ServiceResolver;
    type Clock = Monotonic;
    type Layout = Vec<Observed>;
    type Workspace = Workspace;
    type Runner = Runner;

    fn fs(&self) -> &LinuxFs {
        &self.fs
    }
    fn resolver(&self) -> &ServiceResolver {
        self.resolver
    }
    fn clock(&self) -> &Monotonic {
        &self.clock
    }
    fn effective_gid(&self) -> u32 {
        crate::unix_ffi::effective_gid()
    }
    fn read_only(&self, dir: &Dir) -> FsResult<bool> {
        dir.read_only()
    }

    fn layout(&self, layout: &Layout) -> Result<Held<Self::Layout, Vec<Stamp>>, Unavailable> {
        let handle = native::observe_layout(layout).map_err(|_| PREFLIGHT)?;
        let facts = handle
            .iter()
            .map(Observed::linux_stamp)
            .collect::<Result<_, _>>()
            .map_err(|_| PREFLIGHT)?;
        Ok(Held { handle, facts })
    }

    fn workspace(
        &self,
        path: &Path,
        uid: u32,
    ) -> Result<Held<Self::Workspace, Stamp>, Unavailable> {
        let handle = Workspace::pin(path, uid).map_err(|_| PREFLIGHT)?;
        Ok(Held {
            facts: handle.stamp(),
            handle,
        })
    }

    fn cgroup_stamp(&self, dir: &Dir) -> FsResult<(u64, u64)> {
        dir.inode()
    }

    fn runner(&self, config: exec::OwnerConfig) -> Result<Runner, Unavailable> {
        Runner::new(config).map_err(|_| PREFLIGHT)
    }
    fn residue(&self, runner: &Runner) -> bool {
        runner.cleanup_residue()
    }

    fn invoke(
        &self,
        runner: &Runner,
        target: Target<'_, Workspace, Dir>,
        invocation: LinuxOwnerInvocation<'_>,
        spec: &RunSpec,
        cancel: &Cancellation,
        shutdown: &Cancellation,
    ) -> Result<exec::RunResult, LinuxOwnerRunFailure> {
        runner.run_linux_owner(
            (target.workspace, target.runs.as_fd()),
            spec,
            cancel,
            shutdown,
            invocation,
        )
    }
}
