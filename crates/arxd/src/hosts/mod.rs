//! A per-login host with an owner-defined catalog. This mode is independent of
//! the installed service, VM executors and privileged cluster. Local clients
//! still authenticate on the normal OS endpoint. A paired peer never sees MCP.
mod cli;
mod link;
mod policy;
mod runtime;
mod storage;
#[cfg(test)]
mod tests;
mod tools;

use crate::service::Shutdown;
use anyhow::{Result, ensure};
pub use cli::main;
use policy::{Grant, Inventory, Settings, StaticService};
use runtime::{BuildResult, Runtime, ServiceState};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use storage::{read_private, remove_private, write_new};
pub(crate) use tools::Tools;

pub(crate) fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_".contains(&c))
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Action {
    Start,
    Stop,
    Restart,
    Status,
    Health,
}

impl Action {
    fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Status => "status",
            Self::Health => "health",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Inventory,
    Build { name: String, timeout_s: u32 },
    Service { name: String, action: Action },
}

impl Request {
    fn valid(&self) -> bool {
        match self {
            Self::Inventory => true,
            Self::Build { name, timeout_s } => valid_name(name) && (1..=3600).contains(timeout_s),
            Self::Service { name, .. } => valid_name(name),
        }
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(match self {
            Self::Build { timeout_s, .. } => u64::from(*timeout_s) + 40,
            Self::Service { .. } => 120,
            Self::Inventory => 10,
        })
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    Healthy,
    Unhealthy,
}

/// No exception text, machine identity, addresses, command arguments, files,
/// credentials or output are part of the remote protocol.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Reply {
    Inventory(Inventory),
    Finished { exit_code: i32 },
    TimedOut,
    Service { state: State },
    Busy,
    Refused,
    Unknown,
}

impl Reply {
    fn verified(self, request: &Request) -> Self {
        match (&self, request) {
            (Self::Inventory(catalog), Request::Inventory) if catalog.valid() => self,
            (Self::Finished { .. } | Self::TimedOut | Self::Busy, Request::Build { .. }) => self,
            (Self::Service { state }, Request::Service { action, .. })
                if (*action == Action::Health)
                    == matches!(state, State::Healthy | State::Unhealthy) =>
            {
                self
            }
            (Self::Refused, _) => self,
            _ => Self::Unknown,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Inventory(_) => "available",
            Self::Finished { exit_code: 0 } => "succeeded",
            Self::Finished { .. } => "failed",
            Self::TimedOut => "timed_out",
            Self::Service { state } => match state {
                State::Starting => "starting",
                State::Running => "running",
                State::Stopping => "stopping",
                State::Stopped => "stopped",
                State::Failed => "failed",
                State::Healthy => "healthy",
                State::Unhealthy => "unhealthy",
            },
            Self::Busy => "busy",
            Self::Refused => "refused",
            Self::Unknown => "unknown",
        }
    }
}

struct Host {
    root: PathBuf,
    local: Grant,
    share: BTreeMap<String, Grant>,
    vm: Option<StaticService>,
    runtime: Runtime,
    recent: Mutex<VecDeque<Value>>,
    stop: Shutdown,
}

impl Host {
    fn new(root: &Path, settings: Settings, stop: Shutdown) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            root: root.into(),
            local: settings.catalog(),
            share: settings.share,
            vm: settings.static_vm,
            runtime: Runtime::new(settings.builds, settings.services)?,
            recent: Mutex::default(),
            stop,
        }))
    }

    fn record(&self, role: &str, alias: &str, request: &Request, reply: &Reply, start: Instant) {
        let (operation, name) = match request {
            Request::Inventory => return,
            Request::Build { name, .. } => ("build", name),
            Request::Service { name, action } => (action.verb(), name),
        };
        let entry = json!({"role":role,"peer":alias,"operation":operation,"name":name,
            "result":reply.label(),"duration_ms":start.elapsed().as_millis()});
        let mut recent = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if recent.len() >= 100 {
            recent.pop_back();
        }
        recent.push_front(entry);
    }

    /// Only calls arriving over authenticated local IPC may select a peer.
    async fn route(&self, target: &str, request: Request) -> Reply {
        if !valid_name(target) || !request.valid() || self.stop.is_cancelled() {
            return Reply::Refused;
        }
        if target == "local" {
            return self.execute(None, request).await;
        }
        let start = Instant::now();
        let reply = link::call(&self.root, target, &request, request.budget())
            .await
            .unwrap_or(Reply::Unknown)
            .verified(&request);
        self.record("sent", target, &request, &reply, start);
        reply
    }

    /// The authenticated alias, never an argument on the wire, selects the
    /// grant. The remote envelope cannot specify another destination.
    async fn execute(&self, source: Option<&str>, request: Request) -> Reply {
        if !request.valid() || self.stop.is_cancelled() {
            return Reply::Refused;
        }
        let (grant, role, peer) = match source {
            None => (&self.local, "local", "local"),
            Some(alias) => match self.share.get(alias) {
                Some(grant) => (grant, "received", alias),
                None => return Reply::Refused,
            },
        };
        let start = Instant::now();
        let reply = if grant.permits(&request) {
            self.perform(grant, &request).await
        } else {
            Reply::Refused
        };
        self.record(role, peer, &request, &reply, start);
        reply
    }

    async fn perform(&self, grant: &Grant, request: &Request) -> Reply {
        match request {
            Request::Inventory => Reply::Inventory(Inventory {
                os: std::env::consts::OS.into(),
                arch: std::env::consts::ARCH.into(),
                logical_cpus: std::thread::available_parallelism().map_or(1, usize::from),
                builds: grant.builds.iter().cloned().collect(),
                services: grant.services.iter().cloned().collect(),
                static_vm: self
                    .vm
                    .as_ref()
                    .filter(|vm| grant.services.contains(&vm.name))
                    .map(|vm| vm.name.clone()),
            }),
            Request::Build { name, timeout_s } => {
                match self.runtime.build(name, *timeout_s).await {
                    BuildResult::Exited(exit_code) => Reply::Finished { exit_code },
                    BuildResult::TimedOut => Reply::TimedOut,
                    BuildResult::Busy => Reply::Busy,
                    BuildResult::Refused => Reply::Refused,
                    BuildResult::Unknown => Reply::Unknown,
                }
            }
            Request::Service { name, action } => {
                if let Some(vm) = &self.vm
                    && vm.name == *name
                {
                    return vm.call(*action).await;
                }
                if *action == Action::Health {
                    return Reply::Refused;
                }
                let state = match self.runtime.service(name, action.verb()).await {
                    ServiceState::Running => State::Running,
                    ServiceState::Stopped => State::Stopped,
                    ServiceState::Failed => State::Failed,
                    ServiceState::Refused => return Reply::Refused,
                    ServiceState::Unknown => return Reply::Unknown,
                };
                Reply::Service { state }
            }
        }
    }

    fn targets(&self) -> Result<Vec<String>> {
        let mut targets = vec!["local".to_owned()];
        for (index, entry) in std::fs::read_dir(&self.root)?.enumerate() {
            ensure!(index < 256, "host directory too large");
            let name = entry?.file_name();
            if let Some(alias) = name
                .to_str()
                .and_then(|s| s.strip_prefix("peer-"))
                .and_then(|s| s.strip_suffix(".json"))
                && valid_name(alias)
                && alias != "local"
            {
                targets.push(alias.to_owned());
            }
        }
        targets[1..].sort();
        Ok(targets)
    }
}

impl StaticService {
    /// Agent input cannot select a client, supply a guest command or reach
    /// the VM deletion, configuration, transfer or publishing tools.
    async fn call(&self, action: Action) -> Reply {
        let tool = match action {
            Action::Status => "simple_vm_static_status",
            Action::Start => "simple_vm_static_start",
            Action::Stop => "simple_vm_static_stop",
            Action::Health => "simple_vm_static_health",
            Action::Restart => return Reply::Refused,
        };
        match crate::ci::local_tool(
            &self.client_config,
            tool,
            &json!({}),
            Duration::from_secs(90),
        )
        .await
        {
            Some(value) => Self::status(action, &value),
            None => Reply::Unknown,
        }
    }

    fn status(action: Action, value: &Value) -> Reply {
        let state = if action == Action::Health {
            match value["status"].as_str() {
                Some("healthy")
                    if value["http_status"]
                        .as_u64()
                        .is_some_and(|n| (200..300).contains(&n)) =>
                {
                    State::Healthy
                }
                Some("unhealthy") => State::Unhealthy,
                _ => return Reply::Unknown,
            }
        } else if value["configured"] == true && value["persistent"] == true {
            match value["state"].as_str() {
                Some("starting") => State::Starting,
                Some("running") => State::Running,
                Some("stopping") => State::Stopping,
                Some("stopped") => State::Stopped,
                _ => return Reply::Unknown,
            }
        } else {
            return Reply::Unknown;
        };
        Reply::Service { state }
    }
}
