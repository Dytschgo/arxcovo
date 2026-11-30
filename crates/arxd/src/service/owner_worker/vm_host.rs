//! ADR 0086 PR 5: the worker's VM host. It runs only inside the verified
//! owner worker, under the owner's own non-elevated token and loaded profile.
//! It opens the owner's foreground VM configuration (the same file and the same
//! checks as `arxd --config`), the pinned VM state, the VM supervisor with its
//! reaper, and a read-only catalog connection. Current-user DPAPI (Compose
//! secrets and publication credentials) happens only below this supervisor,
//! so only in the worker. The service never reaches this module.
use super::vm::{CatalogVm, Teardown, VmBackend, catalog_page};
use crate::{
    config::{ForegroundConfig, VmForeground},
    mcp::vm::{Connection, Supervisor},
    service::Shutdown,
    vm::{DashboardCatalog, runtime::publication::Drained},
};
use serde_json::{Map, Value};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

/// Distinct principals one worker keeps VM connections for. The service
/// config lists at most this many agents in practice; more refuses.
const PRINCIPALS: usize = 32;

pub(crate) struct VmHost {
    supervisor: Arc<Supervisor>,
    catalog: DashboardCatalog,
    /// One VM connection per principal for the worker's life, as one MCP
    /// connection holds in the foreground: TEST work it owns stays owned.
    connections: Mutex<HashMap<String, Connection>>,
    reaper: Mutex<Option<Reaper>>,
}

type Reaper = (Shutdown, tokio::task::JoinHandle<anyhow::Result<()>>);

impl VmHost {
    /// The same open sequence as the foreground VM profile: load and pin,
    /// open the supervisor, one startup sweep, the vault, then the catalog.
    /// Blocking; the caller runs it off the async runtime.
    pub(crate) fn open(config: &Path) -> anyhow::Result<Self> {
        let ForegroundConfig::TestVms(VmForeground {
            config,
            profile,
            custody,
        }) = ForegroundConfig::load(config)?
        else {
            anyhow::bail!("owner VM configuration required");
        };
        let state = custody.state_path(&config.state_dir);
        let supervisor = state.access(|path| Supervisor::open(path, profile, custody))?;
        supervisor.verify_roots()?;
        supervisor.startup_sweep()?;
        supervisor.verify_roots()?;
        state.access(|path| supervisor.open_vault(path))?;
        supervisor.verify_roots()?;
        let catalog = DashboardCatalog::open(&config.state_dir)?;
        Ok(Self {
            supervisor,
            catalog,
            connections: Mutex::default(),
            reaper: Mutex::default(),
        })
    }

    pub(crate) fn opener() -> super::vm::Opener {
        Arc::new(|config| {
            let host = Arc::new(Self::open(config)?);
            Ok(host as Arc<dyn VmBackend>)
        })
    }

    fn connection(&self, principal: &str) -> Option<crate::mcp::vm::VmInventory> {
        let mut connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !connections.contains_key(principal) && connections.len() >= PRINCIPALS {
            return None;
        }
        Some(
            connections
                .entry(principal.to_owned())
                .or_insert_with(|| self.supervisor.connection(principal.to_owned()))
                .inventory(),
        )
    }
}

impl VmBackend for VmHost {
    fn tool(
        &self,
        principal: &str,
        name: &str,
        arguments: Map<String, Value>,
        cancelled: &dyn Fn() -> bool,
    ) -> (bool, Map<String, Value>) {
        let Some(inventory) = self.connection(principal) else {
            return crate::mcp::vm::refusal_map("busy");
        };
        crate::mcp::vm::call_forwarded(&inventory, name, arguments, cancelled)
    }

    /// Start the reaper on the worker runtime. Its end or the loss of the
    /// pinned root fences VM admission: later calls refuse as `shutdown`.
    fn start(self: Arc<Self>) {
        let stop = Shutdown::default();
        let supervisor = self.supervisor.clone();
        let reaper_stop = stop.clone();
        let task = tokio::spawn(async move {
            let result = tokio::select! {
                result = supervisor.run_reaper(&reaper_stop) => result,
                () = supervisor.wait_for_root_loss() => Err(anyhow::anyhow!("VM root custody lost")),
            };
            supervisor.fence();
            result
        });
        *self.reaper.lock().unwrap_or_else(PoisonError::into_inner) = Some((stop, task));
    }

    fn catalog(&self, vm: Option<[u8; 16]>) -> anyhow::Result<(Vec<CatalogVm>, bool)> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
            .unwrap_or(0);
        catalog_page(self.catalog.list(vm, now)?)
    }

    fn drain(
        self: Arc<Self>,
        budget: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Teardown> + Send>> {
        Box::pin(async move {
            let reaper = self
                .reaper
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let host = self.clone();
            teardown(self.supervisor.clone(), reaper, budget, move || {
                host.connections
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear();
            })
            .await
        })
    }
}

/// The supervisor stages of the worker's VM teardown. [`Supervisor`] is the
/// production implementation; tests model live runs behind the same stages.
pub(crate) trait Stages: Send + Sync + 'static {
    /// Fence admission, seal publication and signal shutdown. Every live
    /// static (and TEST) run observes it, retires its local ingress and runs
    /// its own checked stop: QMP powerdown, a bounded wait for the process,
    /// then Job termination only if the guest did not stop.
    fn fence_runs(&self);
    /// The close barrier, within `bound`.
    fn close_admission(
        self: Arc<Self>,
        bound: Duration,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    /// Join every worker, including each live run's checked stop and its
    /// release evidence, within `bound`.
    fn join_runs(
        self: Arc<Self>,
        bound: Duration,
    ) -> impl Future<Output = anyhow::Result<Drained>> + Send;
    /// Final recovery: custody of every released pair confirmed.
    fn recover_custody(
        self: Arc<Self>,
        bound: Duration,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    /// Whether a live run's checked stop needed force.
    fn forced_release(&self) -> bool;
}

impl Stages for Supervisor {
    fn fence_runs(&self) {
        self.fence();
    }
    async fn close_admission(self: Arc<Self>, bound: Duration) -> anyhow::Result<()> {
        self.close_within(bound).await
    }
    async fn join_runs(self: Arc<Self>, bound: Duration) -> anyhow::Result<Drained> {
        self.drain_workers(bound).await
    }
    async fn recover_custody(self: Arc<Self>, bound: Duration) -> anyhow::Result<()> {
        self.recover(bound).await
    }
    fn forced_release(&self) -> bool {
        Supervisor::forced_release(self)
    }
}

/// The worker's coordinated VM teardown under one `budget`: the foreground
/// teardown order (fence, stop and join the reaper, the close barrier, the
/// workers, then recovery), every stage bounded by what remains.
///
/// Only a fully confirmed teardown is `Clean`. A reaper that does not join
/// (timeout, panic or abort), a close barrier, worker, stop or publication
/// that does not settle, or a failed recovery is `Unconfirmed`; as in the
/// foreground, recovery runs only after quiescence, so an unresolved stage
/// leaves it to the next launch's startup sweep. A forced checked stop with
/// every stage settled is `Forced`. The caller never reads either as joined.
pub(crate) async fn teardown<S: Stages>(
    stages: Arc<S>,
    reaper: Option<Reaper>,
    budget: Duration,
    after_reaper: impl FnOnce() + Send,
) -> Teardown {
    let deadline = tokio::time::Instant::now() + budget;
    let left = || deadline.saturating_duration_since(tokio::time::Instant::now());
    stages.fence_runs();
    let joined = match reaper {
        Some((stop, task)) => {
            stop.cancel();
            matches!(
                tokio::time::timeout_at(deadline, task).await,
                Ok(Ok(Ok(())))
            )
        }
        None => true,
    };
    after_reaper();
    if !joined || stages.clone().close_admission(left()).await.is_err() {
        return Teardown::Unconfirmed;
    }
    let Ok(settlement) = stages.clone().join_runs(left()).await else {
        return Teardown::Unconfirmed;
    };
    let recovered = stages.clone().recover_custody(left()).await.is_ok();
    if !recovered || settlement != Drained::Clean {
        return Teardown::Unconfirmed;
    }
    if stages.forced_release() {
        Teardown::Forced
    } else {
        Teardown::Clean
    }
}

#[cfg(test)]
mod tests;
