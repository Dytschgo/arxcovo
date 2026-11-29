//! Execution messages are data. The only paths in the protocol travel from
//! the trusted service configuration to the worker.
use super::Refusal;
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
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Run(Request),
    Discover,
}
impl Operation {
    pub(super) fn request(&self) -> Option<&Request> {
        match self {
            Self::Run(request) => Some(request),
            Self::Discover => None,
        }
    }
    pub(super) fn valid(&self) -> bool {
        self.request().is_none_or(Request::validate)
    }
    pub(super) fn deadline(&self) -> Duration {
        // Discovery probes each fixed tool for at most five seconds. Allow
        // time for capture, process cleanup and pipe transfer.
        Duration::from_secs(self.request().map_or(60, |run| run.timeout_s) + 30)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Output {
    Command(Command),
    Discovery(Discovery),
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
            _ => false,
        };
        valid.then_some(()).ok_or(Refusal::Protocol)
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

#[derive(Default)]
pub(super) struct Runner(Option<(Settings, Arc<Execution>)>);
impl Runner {
    pub(super) async fn execute(
        &mut self,
        settings: Settings,
        operation: Operation,
        cancel: Cancellation,
    ) -> Result<Output, Reason> {
        if !operation.valid() {
            return Err(Reason::InvalidArguments);
        }
        let (bound, execution) = if let Some(bound) = &self.0 {
            bound
        } else {
            let execution = Execution::from_windows(WindowsSettings {
                mode: development::WindowsMode::CurrentUser,
                account: None,
                workspace: settings.workspace.clone(),
                environment: settings.environment.clone(),
                limits: settings.limits.clone(),
            })
            .map_err(|_| Reason::PreflightFailed)?;
            self.0.insert((settings.clone(), execution))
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
            }
            .map_err(|_| Reason::ExecutionFailed)
        })
        .await
        .map_err(|_| Reason::ExecutionFailed)?
    }
}
