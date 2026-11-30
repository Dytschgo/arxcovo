//! ADR 0086 PR 5: the worker's VM host. It runs only inside the verified
//! owner worker, under the owner's own non-elevated token and loaded profile.
//! It opens the owner's foreground VM configuration (the same file and the same
//! checks as `arxd --config`), the pinned VM state, the VM supervisor with its
//! reaper, and a read-only catalog connection. Current-user DPAPI (Compose
//! secrets and publication credentials) happens only below this supervisor,
//! so only in the worker. The service never reaches this module.
use super::vm::{CatalogVm, VmBackend, catalog_page};
use crate::{
    config::{ForegroundConfig, VmForeground},
    mcp::vm::{Connection, Supervisor},
    service::Shutdown,
    vm::DashboardCatalog,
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
    reaper: Mutex<Option<(Shutdown, tokio::task::JoinHandle<()>)>>,
}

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
            tokio::select! {
                _ = supervisor.run_reaper(&reaper_stop) => {}
                () = supervisor.wait_for_root_loss() => {}
            }
            supervisor.fence();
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
        bound: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            // The foreground teardown order: fence, stop and join the reaper,
            // the close barrier, the workers, then recovery, each bounded.
            // As in the foreground, recovery runs only after quiescence: an
            // unjoined reaper or an unresolved stage leaves recovery to the
            // next launch's startup sweep.
            self.supervisor.fence();
            let reaper = self
                .reaper
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let joined = match reaper {
                Some((stop, task)) => {
                    stop.cancel();
                    tokio::time::timeout(bound, task).await.is_ok()
                }
                None => true,
            };
            self.connections
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            if joined
                && self.supervisor.close_within(bound).await.is_ok()
                && self.supervisor.drain_workers(bound).await.is_ok()
            {
                let _ = self.supervisor.recover(bound).await;
            }
        })
    }
}

#[cfg(test)]
mod tests;
