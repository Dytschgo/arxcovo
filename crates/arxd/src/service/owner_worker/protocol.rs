//! Execution messages are data. The only paths in the protocol travel from
//! the trusted service configuration to the worker.
use super::{
    Refusal,
    vm::{Opener, VmBackend, VmOperation, VmOutput},
};
use crate::{
    development::{self, Cancellation, Execution, Limits, Request, ResultData, WindowsSettings},
    store::{IdentityMode, Metadata, Outcome, Reason, StopReason},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

// Includes worst-case JSON escaping of accepted arguments and environment.
pub(super) const REQUEST_FRAME: usize = 1024 * 1024;
pub(super) const REPLY_FRAME: usize = 128 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub(crate) workspace: PathBuf,
    pub(crate) environment: BTreeMap<String, String>,
    pub(crate) limits: Limits,
    /// ADR 0086 PR 5: the owner's foreground VM configuration, from the
    /// protected service config. Only the worker opens it, as the owner.
    pub(crate) vm_config: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Run(Request),
    Discover,
    /// ADR 0086 PR 5: a forwarded VM tool or the dashboard VM catalog.
    Vm(VmOperation),
}
impl Operation {
    pub(super) fn request(&self) -> Option<&Request> {
        match self {
            Self::Run(request) => Some(request),
            Self::Discover | Self::Vm(_) => None,
        }
    }
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::Vm(operation) => operation.valid(),
            _ => self.request().is_none_or(Request::validate),
        }
    }
    pub(super) fn deadline(&self) -> Duration {
        if let Self::Vm(operation) = self {
            return operation.deadline();
        }
        // Discovery probes each fixed tool for at most five seconds. Allow
        // time for capture, process cleanup and pipe transfer.
        Duration::from_secs(self.request().map_or(60, |run| run.timeout_s) + 30)
    }
    /// The reply bound for this operation, checked before allocation.
    pub(super) fn reply_bound(&self) -> usize {
        match self {
            Self::Vm(_) => super::vm::VM_REPLY_FRAME,
            _ => REPLY_FRAME,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Output {
    Command(Command),
    Discovery(Discovery),
    Vm(VmOutput),
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    execution_mode: String,
    claim: String,
    dedicated: bool,
    stop_reason: StopReason,
    exit_code: Option<i32>,
    cleanup_confirmed: bool,
    matches_current_user: bool,
    stdout: String,
    stderr: String,
    stdout_dropped_bytes: u64,
    stderr_dropped_bytes: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Discovery {
    execution_mode: String,
    claim: String,
    tools: Vec<Tool>,
    outcome: DiscoveryOutcome,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    name: String,
    found: Option<bool>,
    version: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DiscoveryOutcome {
    Succeeded,
    Failed,
}

impl Output {
    pub(super) fn validate(&self, operation: &Operation) -> Result<(), Refusal> {
        let owner = |mode: &str, claim: &str| {
            mode == IdentityMode::CurrentUser.as_str() && claim == development::CURRENT_USER_CLAIM
        };
        let valid = match (self, operation) {
            (Self::Command(r), Operation::Run(request)) => {
                owner(&r.execution_mode, &r.claim)
                    && !r.dedicated
                    && r.stdout.len() <= request.output_bytes
                    && r.stderr.len() <= request.output_bytes
                    && (r.stop_reason != StopReason::Exited
                        || (r.exit_code.is_some() && r.cleanup_confirmed && r.matches_current_user))
            }
            (Self::Discovery(r), Operation::Discover) => {
                owner(&r.execution_mode, &r.claim)
                    && r.tools.len() == development::TOOLS.len()
                    && r.tools.iter().zip(development::TOOLS).all(|(tool, name)| {
                        tool.name == *name
                            && match (tool.found, &tool.version) {
                                (Some(true), Some(version)) => version.chars().count() <= 256,
                                (Some(false) | None, None) => true,
                                _ => false,
                            }
                    })
                    && (r.outcome == DiscoveryOutcome::Failed
                        || r.tools.iter().all(|tool| tool.found.is_some()))
            }
            (Self::Vm(output), Operation::Vm(operation)) => output.validate(operation).is_ok(),
            _ => false,
        };
        valid.then_some(()).ok_or(Refusal::Protocol)
    }

    /// A validated VM reply; `None` for an execution reply.
    pub(crate) fn into_vm(self) -> Option<VmOutput> {
        match self {
            Self::Vm(output) => Some(output),
            _ => None,
        }
    }

    pub(crate) fn into_result(self, request: Option<&Request>) -> (Value, Outcome, Metadata) {
        match self {
            Self::Command(r) => {
                let result = ResultData {
                    execution_mode: IdentityMode::CurrentUser.as_str(),
                    claim: development::CURRENT_USER_CLAIM,
                    dedicated: false,
                    stop_reason: r.stop_reason,
                    exit_code: r.exit_code,
                    cleanup_confirmed: r.cleanup_confirmed,
                    matches_current_user: r.matches_current_user,
                    stdout: r.stdout,
                    stderr: r.stderr,
                    stdout_dropped_bytes: r.stdout_dropped_bytes,
                    stderr_dropped_bytes: r.stderr_dropped_bytes,
                };
                (
                    json!(result),
                    development::outcome(&result),
                    metadata(request, Some(&result), None),
                )
            }
            Self::Discovery(r) => {
                let outcome = match r.outcome {
                    DiscoveryOutcome::Succeeded => Outcome::Succeeded,
                    DiscoveryOutcome::Failed => Outcome::Failed,
                };
                (json!(r), outcome, metadata(None, None, None))
            }
            // VM replies never become execution rows: the VM controller keeps
            // their audit in the owner's VM state.
            Self::Vm(_) => (
                Value::Null,
                Outcome::Failed,
                metadata(None, None, Some(Reason::InvalidArguments)),
            ),
        }
    }
}

pub(crate) fn metadata(
    request: Option<&Request>,
    result: Option<&ResultData>,
    reason: Option<Reason>,
) -> Metadata {
    let mut metadata = development::metadata(request, result, reason);
    metadata.identity_mode = Some(IdentityMode::CurrentUser);
    metadata
}

/// The worker's executor and VM host for one launch. Both bind to the first
/// settings the launch receives; different settings later refuse.
pub(super) struct Runner {
    execution: Option<(Settings, Arc<Execution>)>,
    vm: Option<(PathBuf, Arc<dyn VmBackend>)>,
    opener: Opener,
}
impl Default for Runner {
    fn default() -> Self {
        Self::with_opener(super::vm_host::VmHost::opener())
    }
}
impl Runner {
    pub(super) fn with_opener(opener: Opener) -> Self {
        Self {
            execution: None,
            vm: None,
            opener,
        }
    }

    pub(super) async fn execute(
        &mut self,
        settings: Settings,
        operation: Operation,
        cancel: Cancellation,
    ) -> Result<Output, Reason> {
        if !operation.valid() {
            return Err(Reason::InvalidArguments);
        }
        if let Operation::Vm(operation) = operation {
            return self.vm(settings, operation, cancel).await;
        }
        let (bound, execution) = if let Some(bound) = &self.execution {
            bound
        } else {
            let execution = Execution::from_windows(&WindowsSettings {
                mode: development::WindowsMode::CurrentUser,
                account: None,
                workspace: settings.workspace.clone(),
                environment: settings.environment.clone(),
                limits: settings.limits.clone(),
            })
            .map_err(|_| Reason::PreflightFailed)?;
            self.execution.insert((settings.clone(), execution))
        };
        if *bound != settings {
            return Err(Reason::InvalidArguments);
        }
        let execution = execution.clone();
        tokio::task::spawn_blocking(move || {
            let (value, _, _) = execution.work(operation.request(), &cancel)?;
            if cancel.is_cancelled() {
                return Err(Reason::Shutdown);
            }
            match operation {
                Operation::Run(_) => serde_json::from_value(value).map(Output::Command),
                Operation::Discover => serde_json::from_value(value).map(Output::Discovery),
                Operation::Vm(_) => return Err(Reason::InvalidArguments),
            }
            .map_err(|_| Reason::ExecutionFailed)
        })
        .await
        .map_err(|_| Reason::ExecutionFailed)?
    }

    /// One VM request under the owner token. The VM host opens lazily from
    /// the configured owner VM config of this launch and stays bound to it.
    /// Every reply is bounded here, so an oversized one is a typed failure
    /// rather than a frame the service refuses.
    async fn vm(
        &mut self,
        settings: Settings,
        operation: VmOperation,
        cancel: Cancellation,
    ) -> Result<Output, Reason> {
        let config = settings.vm_config.ok_or(Reason::PreflightFailed)?;
        let backend = match &self.vm {
            Some((bound, backend)) if *bound == config => backend.clone(),
            Some(_) => return Err(Reason::InvalidArguments),
            None => {
                let opener = self.opener.clone();
                let path = config.clone();
                let backend = tokio::task::spawn_blocking(move || opener(&path))
                    .await
                    .map_err(|_| Reason::PreflightFailed)?
                    .map_err(|_| Reason::PreflightFailed)?;
                backend.clone().start();
                self.vm = Some((config, backend.clone()));
                backend
            }
        };
        let output = tokio::task::spawn_blocking(move || match operation {
            VmOperation::Tool {
                principal,
                name,
                arguments,
            } => {
                let (ok, value) =
                    backend.tool(&principal, &name, arguments, &|| cancel.is_cancelled());
                Ok(VmOutput::Tool { ok, value })
            }
            VmOperation::Catalog { vm } => {
                let vm = vm
                    .map(|id| {
                        let mut bytes = [0; 16];
                        hex::decode_to_slice(id, &mut bytes).map(|()| bytes)
                    })
                    .transpose()
                    .map_err(|_| Reason::InvalidArguments)?;
                let (vms, truncated) = backend.catalog(vm).map_err(|_| Reason::Unavailable)?;
                Ok(VmOutput::Catalog { vms, truncated })
            }
        })
        .await
        .map_err(|_| Reason::ExecutionFailed)??;
        // Frame overhead (sequence, envelope) stays far below 1 KiB.
        let fits = serde_json::to_vec(&output)
            .is_ok_and(|body| body.len() + 1024 <= super::vm::VM_REPLY_FRAME);
        fits.then_some(Output::Vm(output))
            .ok_or(Reason::ExecutionFailed)
    }

    /// Drain the VM host, if one opened, within `budget`. A launch that
    /// never opened one hosts no VM and tears down clean.
    pub(super) async fn drain(&mut self, budget: Duration) -> super::vm::Teardown {
        match self.vm.take() {
            Some((_, backend)) => backend.drain(budget).await,
            None => super::vm::Teardown::Clean,
        }
    }
}
