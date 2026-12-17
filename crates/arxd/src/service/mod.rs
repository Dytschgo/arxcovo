//! ADR0009 service lifecycle and fixed protected inventory application.
//! Dedicated-account execution remains unavailable until its backend is integrated.
#[cfg(feature = "full")]
pub(crate) mod application;
#[cfg(feature = "full")]
pub mod cluster_install;
#[cfg(feature = "full")]
pub mod config;
/// Role-gated paths of the static image (ADR 0101, Proof 3). Only the static
/// musl `arxd` has the `_arx_entry` entry that writes the gate.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "musl",
    not(test)
))]
#[cfg(feature = "full")]
mod entry_gate;
/// ADR 0101 M1 launch packaging: closure, typed stage tuple and actor cgroup custody.
/// Dormant through D2-2 PR C1; the C2 launch controller is its first production caller.
#[cfg_attr(not(test), allow(dead_code))]
#[cfg(feature = "full")]
pub(crate) mod launch;
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub mod layout;
#[cfg(target_os = "linux")]
mod linux_nss;
#[cfg(any(target_os = "linux", test))]
#[cfg(feature = "full")]
pub(crate) mod linux_test_installed;
#[cfg(feature = "full")]
pub(crate) mod linux_test_vm_enrollment;
mod lookup_site;
#[cfg(any(
    feature = "full",
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub mod native;
/// ADR 0101 account agreement. Live at `d2-2`: `arxd.service` agrees every
/// Linux owner lookup with `arx-lookup` before READY, and `account_lookup`
/// seals, verifies its release and enrolls before it binds a socket. The CLI
/// install/configure binding and the start preflight keep the native lookup
/// (decisions 3A and S1).
#[cfg(target_os = "linux")]
#[cfg_attr(not(test), allow(dead_code))]
mod owner_agreement;
#[cfg(target_os = "linux")]
pub use owner_agreement::account_lookup;
#[cfg(all(
    feature = "full",
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use owner_agreement::{guest_bus, system_bus};
#[cfg(all(feature = "full", target_os = "linux"))]
pub(crate) mod guest_config;
mod owner_artifacts;
#[cfg(feature = "full")]
pub mod owner_cli;
#[cfg(feature = "full")]
pub mod owner_plan;
#[cfg(feature = "full")]
pub mod owner_query;
#[cfg(feature = "full")]
pub mod owner_unix;
/// ADR 0101 activation-bound post-stop completion receipts (live since `d2-1`).
#[cfg(any(target_os = "linux", test))]
#[cfg(feature = "full")]
pub(crate) mod post_stop_receipt;
/// ADR 0101 Decision 4 compiled release digests and `release.sha256`
/// verifier. Live at `d2-2`: Linux install and start, `arxd.service` startup
/// and `arx-lookup` all verify the installed release.
pub mod release_manifest;

#[cfg(feature = "full")]
pub mod executor;
#[cfg(feature = "full")]
pub mod owner_transactions;
#[cfg(feature = "full")]
pub mod preflight;

#[cfg(windows)]
#[cfg(feature = "full")]
pub mod owner_windows;
#[cfg(feature = "full")]
use std::{
    future::Future,
    sync::{Arc, OnceLock},
    time::Duration,
};
#[cfg(feature = "full")]
use tokio::{sync::watch, time::Instant};

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64"
    )
))]
#[cfg_attr(not(feature = "full"), allow(dead_code))]
mod supervisor_seccomp;
/// Inert success-edge PCs for the outside-guest shipping trace (ADR 0101, X11A). Only the
/// Linux x86-64 installed path reaches all four.
#[cfg(feature = "full")]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) mod trace_marker;

/// The production supervisor filter installer, exposed only for the
/// single-threaded `supervisor_seccomp_hosted` kernel test binary. The
/// service itself calls the crate-private installer from its bootstrap.
///
/// # Errors
///
/// Exactly those of the production installer: NNP clear, a securebit set,
/// a pin mismatch, or a kernel refusal or unsynchronized installation.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
#[doc(hidden)]
#[cfg(feature = "full")]
pub fn install_supervisor_filter_for_hosted_test() -> std::io::Result<[u8; 32]> {
    supervisor_seccomp::install_supervisor_filter()
}

/// ADR 0101 `arx-lookup` no-exec seal (owner 2026-12-14, Option 1A): sets
/// NNP and installs the pinned filter under which any `execve` or `execveat`
/// kills the whole process. Permanent; only the disposable lookup process
/// calls it, before it binds its endpoint or signals readiness. The D2-2
/// lookup startup (`serve_host`) already calls it; this entry exists for the
/// lookup binary and its real-kernel proofs.
///
/// # Errors
///
/// NNP cannot be set, the pin differs, or the kernel refuses the filter,
/// cannot confirm process-wide kill or does not synchronize every thread.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub fn install_lookup_no_exec_seccomp() -> std::io::Result<[u8; 32]> {
    supervisor_seccomp::install_lookup_no_exec_filter()
}

/// ADR 0101 per-task `remove_on_exec` exec monitor. Dormant through D2-2:
/// nothing in the service arms or checks one yet.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
#[cfg(feature = "full")]
mod exec_monitor;

/// The sealed `MADV_DONTFORK` memfd cell behind the launch slot's eligibility snapshot
/// and the registration generation object (ADR 0101 S1, D2-2 C2).
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[cfg_attr(not(test), allow(dead_code))]
#[cfg(feature = "full")]
mod launch_uapi;

/// The production exec monitor, exposed only for the single-threaded
/// `exec_monitor_hosted` kernel test binary.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[doc(hidden)]
#[cfg(feature = "full")]
pub mod exec_monitor_for_hosted_test {
    pub use super::exec_monitor::{
        ExecMonitor, ExecMonitorError, GenerationMonitor, ImmediateCheckFailure,
        InvalidationReason, MonitorBackend, MonitorState, check_invalidated_immediately,
    };
}
#[cfg(unix)]
#[cfg(feature = "full")]
pub mod unix;
#[cfg(windows)]
#[cfg(feature = "full")]
pub mod windows;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
#[cfg(feature = "full")]
pub enum ExitCode {
    Clean = 0,
    Usage = 2,
    Config = 3,
    Permissions = 4,
    Store = 5,
    Endpoint = 6,
    Layout = 7,
    NotServiceManager = 10,
}
#[cfg(feature = "full")]
impl ExitCode {
    #[must_use]
    pub fn category(self) -> &'static str {
        match self {
            Self::Clean => "service-stopped",
            Self::Usage => "usage: arxd service run",
            Self::Config => "service-config",
            Self::Permissions => "service-permissions",
            Self::Store => "service-store-or-drain",
            Self::Endpoint => "service-endpoint",
            Self::Layout => "service-layout-or-integration-unavailable",
            Self::NotServiceManager => "service-manager-required",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(feature = "full")]
pub enum State {
    Starting,
    Running,
    Stopping,
    Stopped,
}

/// Level-triggered, cloneable cancellation, including subscribers created late.
#[derive(Clone, Debug)]
#[cfg(feature = "full")]
pub struct Shutdown(watch::Sender<bool>, Arc<OnceLock<Instant>>);
#[cfg(feature = "full")]
impl Default for Shutdown {
    fn default() -> Self {
        Self(watch::channel(false).0, Arc::default())
    }
}
#[cfg(feature = "full")]
impl Shutdown {
    pub fn cancel(&self) {
        self.1.get_or_init(Instant::now);
        self.0.send_replace(true);
    }
    fn cancelled_at(&self) -> Option<Instant> {
        self.1.get().copied()
    }
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.cancel_state()
    }
    /// Cancellation without taking any lock: one atomic read of the cancellation instant,
    /// which [`Self::cancel`] (the only path to `true`) sets before it publishes. For checks
    /// that must never block, such as inside a shared generation section.
    #[must_use]
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code, reason = "only the Linux admission gates check it")
    )]
    pub(crate) fn cancelled_now(&self) -> bool {
        self.cancelled_at().is_some()
    }
    /// Keep cancellation stable through a synchronous dispatch decision.
    pub(crate) fn cancel_state(&self) -> watch::Ref<'_, bool> {
        self.0.borrow()
    }
    /// A receiver for listeners that take a `watch` stop signal.
    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
    pub async fn cancelled(&self) {
        let mut rx = self.0.subscribe();
        let _ = rx.wait_for(|value| *value).await;
    }
}

/// Hooks must be cancellation safe. Cleanup hooks must tolerate partial startup.
/// `open_store` includes restart reconciliation. Audit hooks must durably commit
/// daemon rows. `start_discovery` spawns tracked background work after readiness;
/// `drain` joins all runs/discovery and persists terminal outcomes with a separate
/// shutdown stop reason before return. This contract defines no storage enum.
/// Preflight failure records an unavailable execution reason inside the app; it
/// must not fail inventory startup. No implementation here grants execution.
/// `verify_layout` must enforce ADR0009's root/SYSTEM owner and private config
/// policy, including a protected Windows DACL. The foreground config permission
/// helper alone is insufficient: its DACL check is not a service owner check.
/// Blocking work must run off the host task so control/checkpoint timers can run.
#[allow(async_fn_in_trait)]
#[cfg(feature = "full")]
pub trait Application {
    async fn load_config(&mut self) -> Result<(), ExitCode>;
    async fn verify_layout(&mut self) -> Result<(), ExitCode>;
    async fn open_store(&mut self) -> Result<(), ExitCode>;
    async fn service_start(&mut self) -> Result<(), ExitCode>;
    async fn bind(&mut self, cancellation: Shutdown) -> Result<(), ExitCode>;
    async fn preflight(&mut self);
    fn start_discovery(&mut self);
    /// Level-triggered signal published before a failed listener joins its connections.
    fn endpoint_failure(&self) -> Option<Shutdown> {
        None
    }
    async fn serve(&mut self) -> Result<(), ExitCode>;
    /// # Errors
    ///
    /// Returns [`ExitCode`] when the listener cannot stop accepting connections.
    fn stop_accepting(&mut self) -> Result<(), ExitCode>;
    async fn drain(&mut self) -> Result<(), ExitCode>;
    /// Join service work under the host's absolute shutdown cutoff.
    async fn drain_within(&mut self, _by: Instant) -> Result<(), ExitCode> {
        self.drain().await
    }
    async fn finish_after_drain(&mut self, _drained: bool) -> Result<(), ExitCode> {
        Ok(())
    }
    async fn service_stop(&mut self) -> Result<(), ExitCode>;
    /// # Errors
    ///
    /// Returns [`ExitCode`] when service resources cannot be released.
    fn release(&mut self) -> Result<(), ExitCode>;
}
/// Repeated pending reports are heartbeats; adapters increment checkpoints.
#[cfg(feature = "full")]
pub trait Reporter {
    /// # Errors
    ///
    /// Returns [`ExitCode`] when the control manager rejects the status report.
    fn report(&mut self, state: State, code: ExitCode) -> Result<(), ExitCode>;
}

#[cfg(feature = "full")]
pub struct Host;
#[cfg(feature = "full")]
impl Host {
    pub async fn run<A: Application, R: Reporter>(
        app: &mut A,
        request: Shutdown,
        reporter: &mut R,
    ) -> ExitCode {
        let cancellation = Shutdown::default();
        let endpoint_failure = app.endpoint_failure().unwrap_or_default();
        let mut audit_started = false;
        let mut result = reporter.report(State::Starting, ExitCode::Clean);
        if result.is_ok() {
            result = tokio::time::timeout(
                Duration::from_secs(30),
                pending(
                    async {
                        app.load_config().await?;
                        app.verify_layout().await?;
                        app.open_store().await?;
                        app.service_start().await?;
                        audit_started = true;
                        app.bind(cancellation.clone()).await?;
                        app.preflight().await;
                        Ok(())
                    },
                    &request,
                    reporter,
                    State::Starting,
                ),
            )
            .await
            .unwrap_or(Err(ExitCode::Layout));
        }
        if result.is_ok() && !request.is_cancelled() {
            result = reporter.report(State::Running, ExitCode::Clean);
            if result.is_ok() && !request.is_cancelled() {
                app.start_discovery();
                result = tokio::select! {
                    biased;
                    () = endpoint_failure.cancelled() => Err(ExitCode::Endpoint),
                    () = request.cancelled() => Ok(()),
                    returned = app.serve() => match returned {
                        Ok(()) if !request.is_cancelled() => Err(ExitCode::Endpoint),
                        returned => returned,
                    },
                };
            }
        }
        let terminal_at = [request.cancelled_at(), endpoint_failure.cancelled_at()]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or_else(Instant::now);
        let by = terminal_at + Duration::from_secs(10);
        // Preserve the first failure; cleanup failures must never turn it clean.
        if endpoint_failure.is_cancelled() {
            retain(&mut result, Err(ExitCode::Endpoint));
        }
        retain(
            &mut result,
            reporter.report(State::Stopping, ExitCode::Clean),
        );
        retain(&mut result, app.stop_accepting());
        cancellation.cancel();
        let cleanup = Shutdown::default(); // a second stop never interrupts cleanup
        let drained = tokio::time::timeout_at(
            by,
            pending(app.drain_within(by), &cleanup, reporter, State::Stopping),
        )
        .await;
        let drain_returned = drained.is_ok();
        let drain_succeeded = matches!(drained, Ok(Ok(())));
        if endpoint_failure.is_cancelled() {
            retain(&mut result, Err(ExitCode::Endpoint));
        }
        retain(&mut result, drained.unwrap_or(Err(ExitCode::Store)));
        retain(
            &mut result,
            pending(
                app.finish_after_drain(drain_succeeded),
                &cleanup,
                reporter,
                State::Stopping,
            )
            .await,
        );
        // A successful late drain must not consume the stop row's budget.
        // If drain never returned, preserve the existing no-stop-row behavior.
        if audit_started && drain_returned {
            let audited = tokio::time::timeout(
                Duration::from_secs(5),
                pending(app.service_stop(), &cleanup, reporter, State::Stopping),
            )
            .await;
            retain(&mut result, audited.unwrap_or(Err(ExitCode::Store)));
        }
        retain(&mut result, app.release());
        let code = result.err().unwrap_or(ExitCode::Clean);
        retain(&mut result, reporter.report(State::Stopped, code));
        result.err().unwrap_or(ExitCode::Clean)
    }
}
#[cfg(feature = "full")]
fn retain(result: &mut Result<(), ExitCode>, next: Result<(), ExitCode>) {
    if result.is_ok() {
        *result = next;
    }
}
#[cfg(feature = "full")]
async fn pending<F: Future<Output = Result<(), ExitCode>>, R: Reporter>(
    future: F,
    request: &Shutdown,
    reporter: &mut R,
    state: State,
) -> Result<(), ExitCode> {
    tokio::pin!(future);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.tick().await;
    let mut reporting = Ok(());
    loop {
        tokio::select! {
            biased;
            () = request.cancelled() => return reporting,
            result = &mut future => { retain(&mut reporting, result); return reporting; },
            // A reporting error must not discard drain/audit futures. Finish
            // cleanup within its deadline, then return the reporting failure.
            _ = tick.tick() => retain(&mut reporting, reporter.report(state, ExitCode::Clean)),
        }
    }
}

/// Enter the OS manager adapter with the concrete fixed-layout application.
/// No foreground configuration or test hook is selectable from this entry.
#[must_use]
#[cfg(feature = "full")]
pub fn run() -> ExitCode {
    #[cfg(windows)]
    {
        windows::run()
    }
    #[cfg(unix)]
    {
        unix::run()
    }
}

/// `arxd b1-actor --unit-abi=<tag>`: Proof 3 Role 4 (ADR 0101), re-entered by
/// the static B1 attestor with an empty environment.
///
/// In the static musl image the ELF entry has already validated the exact
/// vector, and the role gate admits only that entry's token 4. Every other
/// build has no Role 4 and returns 3, the entry refusal status.
#[must_use]
#[cfg(feature = "full")]
pub fn b1_actor_entry(args: &[std::ffi::OsString]) -> i32 {
    let _ = args;
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "musl",
        not(test)
    ))]
    {
        entry_gate::b1_actor()
    }
    #[cfg(not(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "musl",
        not(test)
    )))]
    {
        3
    }
}

#[cfg(test)]
#[cfg(feature = "full")]
mod tests;

#[cfg(feature = "full")]
pub(crate) mod owner_scm;
#[cfg(windows)]
#[cfg(feature = "full")]
mod owner_scm_windows;
#[cfg(feature = "full")]
pub(crate) mod owner_worker;

#[cfg(windows)]
#[cfg(feature = "full")]
pub mod owner_install_windows;

#[cfg(any(test, target_os = "linux"))]
#[path = "executor/linux_owner.rs"]
#[cfg(feature = "full")]
pub(crate) mod linux_owner_execution;
#[cfg(any(test, target_os = "linux"))]
#[cfg(feature = "full")]
mod owner_linux;
#[cfg(feature = "full")]
mod unix_bridge;

#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
pub(crate) mod cluster_owner;

#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
pub(crate) mod cluster_runtime;

#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
mod cluster_build_executor;

#[cfg(target_os = "linux")]
#[cfg(feature = "full")]
pub(crate) mod cluster_build;

/// Private installed Linux TEST entries selected before any runtime starts. Any argv whose
/// first argument is `linux-test-actor` is claimed and stays reserved: exactly
/// `["linux-test-actor"]` refuses with `Some(6)` since M1 retired the separate actor unit
/// (ADR 0101; the actor is now Role 4's fixed child), and any other such argv (for example
/// `["linux-test-actor", "--x"]`) returns `Some(2)`, the usage exit. The stage installer
/// requires the exact private argv and root custody. The root-only Path A recovery verbs
/// `service sign-activation`, `service sign-revocation`, `service sign-readback` and
/// `service withdraw-stage` (ADR 0101 addendum, R2-07A/R2-08A/R3-05A) take no arguments.
/// The manager-confined writer helper and quota observer each require their exact private
/// argv and a protected activation channel.
/// The exact `["--linux-test-bootstrap"]` argv selects the
/// bootstrap child. Every other argv returns `None`, leaving ordinary dispatch (including
/// `service status`) unchanged.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[must_use]
#[doc(hidden)]
#[cfg(feature = "full")]
pub fn linux_test_private_entry(args: &[std::ffi::OsString]) -> Option<i32> {
    use crate::vm::linux_storage::native::installed::{
        manager_entry, observer_entry, p0_entry, writer_entry,
    };
    if let Some(status) = native::linux_test_selection::install_entry(args)
        .or_else(|| native::linux_test_selection::recovery_entry(args))
        .or_else(|| p0_entry(args))
        .or_else(|| manager_entry(args))
        .or_else(|| writer_entry(args))
        .or_else(|| observer_entry(args))
    {
        return Some(status);
    }
    if args
        .first()
        .is_some_and(|arg| arg == linux_test_installed::actor::ACTOR_ARG)
    {
        return Some(linux_test_installed::actor::native::entry(args));
    }
    linux_test_installed::bootstrap::native::entry(args)
}

#[cfg(target_os = "linux")]
#[must_use]
#[doc(hidden)]
#[cfg(feature = "full")]
pub fn cluster_broker_entry(args: &[std::ffi::OsString]) -> Option<i32> {
    cluster_build_executor::entry(args)
}

/// ADR 0086 PR 3: `arxd owner-worker --pipe NAME --nonce HEX`, started only by
/// the service in the owner's session. It answers hello, ping and shutdown.
#[must_use]
#[cfg(feature = "full")]
pub fn owner_worker_entry(args: &[std::ffi::OsString]) -> i32 {
    owner_worker::worker_main(args)
}

#[must_use]
#[cfg(feature = "full")]
pub fn cluster_entry(args: &[std::ffi::OsString]) -> Option<i32> {
    crate::cluster::consensus::activation::entry(args)
}
