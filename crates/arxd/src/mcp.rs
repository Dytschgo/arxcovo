use crate::store::{Activity, ListActivity};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde_json::json;
use std::sync::Arc;
#[cfg(test)]
mod activity_tests;
#[cfg(test)]
mod discovery_tests;
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod linux_owner;
pub(crate) mod vm;
#[derive(Clone)]
pub struct Inventory {
    pub execution: Option<Arc<crate::development::Execution>>,
    pub activity: Arc<Activity>,
    pub principal: Option<Principal>,
}
#[derive(Clone)]
pub struct Principal(pub String);
#[cfg(target_os = "linux")]
pub(crate) struct DelegatedInventory {
    pub(crate) local: Inventory,
    pub(crate) build: Arc<crate::service::cluster_build::BuildService>,
    pub(crate) closed: crate::service::Shutdown,
}

#[cfg(target_os = "linux")]
impl ServerHandler for DelegatedInventory {
    fn get_info(&self) -> ServerConfig {
        self.local.get_info()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut result = self.local.list_tools(request, context).await?;
        if let Some(run) = result.tools.iter_mut().find(|t| t.name == "run_command") {
            let schema = Arc::make_mut(&mut run.input_schema);
            schema.get_mut("properties").unwrap()["target"] = json!({"type":"integer","minimum":1});
            schema.get_mut("properties").unwrap()["workspace"] =
                json!({"type":"string","maxLength":48});
        }
        for (name, description, schema) in [
            (
                "discover_build_targets",
                "Show enrolled delegated Standard build targets",
                json!({"type":"object","additionalProperties":false}),
            ),
            (
                "delegated_build_status",
                "Find your forwarded operations or resolve one by ID",
                json!({"type":"object","required":["target"],"additionalProperties":false,
                    "properties":{"target":{"type":"integer","minimum":1},
                                  "operation_id":{"type":"string","pattern":"^[a-f0-9]{64}$"}}}),
            ),
        ] {
            result.tools.push(Tool::new(
                name,
                description,
                Arc::new(schema.as_object().unwrap().clone()),
            ));
        }
        Ok(result)
    }

    async fn call_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        use crate::cluster::{delegated_build::wire::Descriptor, enrollment::NodeId};
        let invalid = || ErrorData::invalid_params("invalid delegated build arguments", None);
        let principal = &self.local.principal.as_ref().ok_or_else(invalid)?.0;
        let args = request.arguments.get_or_insert_with(Default::default);
        let value = match request.name.as_ref() {
            "run_command" if args.contains_key("target") => {
                let target = args
                    .remove("target")
                    .and_then(|t| NodeId::new(t.as_u64()?))
                    .ok_or_else(invalid)?;
                let workspace = args
                    .remove("workspace")
                    .and_then(|w| w.as_str().map(str::to_owned))
                    .ok_or_else(invalid)?;
                let command: crate::service::executor::Request =
                    serde_json::from_value(serde_json::Value::Object(std::mem::take(args)))
                        .map_err(|_| invalid())?;
                let tool = command
                    .tool
                    .filter(|_| command.executable.is_none() && command.cwd.is_empty())
                    .ok_or_else(invalid)?;
                self.build
                    .forward(
                        principal,
                        target,
                        Descriptor {
                            workspace,
                            tool,
                            args: command.args,
                            timeout_s: command.timeout_s,
                            output_bytes: command.output_bytes,
                        },
                        &self.closed,
                    )
                    .await
            }
            "discover_build_targets" if args.is_empty() => {
                json!({"targets": self.build.targets(principal)})
            }
            "delegated_build_status" => {
                let target = args
                    .remove("target")
                    .and_then(|t| NodeId::new(t.as_u64()?))
                    .ok_or_else(invalid)?;
                let operation = args
                    .remove("operation_id")
                    .map(|id| {
                        let mut bytes = [0; 32];
                        let id = id.as_str().ok_or_else(invalid)?;
                        hex::decode_to_slice(id, &mut bytes).map_err(|_| invalid())?;
                        Ok::<_, ErrorData>(bytes)
                    })
                    .transpose()?;
                if !args.is_empty() {
                    return Err(invalid());
                }
                self.build
                    .forwarded_status(principal, target, operation)
                    .await
            }
            _ => return self.local.call_tool(request, context).await,
        };
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]).into())
    }
}

/// The MCP error of a failed owner execution. The caller sees the terminal
/// outcome of the request's durable audit row: `failed` once the request may
/// have reached the worker, `refused` only when it never did (ADR 0086 PR 5).
pub(crate) fn owner_execution_error(
    id: i64,
    outcome: crate::store::Outcome,
    failure: &crate::service::owner_worker::Failure,
) -> ErrorData {
    use crate::service::owner_worker::Failure;
    let reason = match *failure {
        // The service's own argument rejection; once the request may have
        // reached the worker the reply reports the `failed` row instead.
        Failure::Executor(crate::store::Reason::InvalidArguments)
            if outcome != crate::store::Outcome::Failed =>
        {
            return ErrorData::invalid_params("invalid execution arguments", None);
        }
        Failure::Executor(reason) => reason.as_str(),
        Failure::Worker(reason) => reason.as_str(),
    };
    ErrorData::internal_error(
        reason,
        Some(json!({"activity_id":id,"outcome":outcome.as_str(),
            "execution_mode":"current_user","execution_reason":reason})),
    )
}

fn unavailable() -> ErrorData {
    ErrorData::internal_error("activity unavailable", None)
}
/// Records that this handler's terminal activity row committed.
fn completed(admission: &mut Option<crate::development::Admission>) {
    if let Some(admission) = admission {
        admission.completed();
    }
}
/// ADR 0086 PR 5: one forwarded VM tool through the verified worker. The
/// service authenticates the caller and relays the worker's VM result as data;
/// it never opens VM state. Refusals carry the worker's specific reason.
async fn owner_vm(
    owner: &crate::service::owner_worker::OwnerExecution,
    principal: Option<&Principal>,
    request: CallToolRequestParams,
    context: RequestContext<RoleServer>,
) -> Result<CallToolResponse, ErrorData> {
    use crate::service::owner_worker::{Failure, VmOperation, vm::VmOutput};
    // Service authority requires an immutable local connection principal.
    let Some(principal) = principal else {
        return Err(ErrorData::invalid_params("invalid VM arguments", None));
    };
    let operation = VmOperation::Tool {
        principal: principal.0.clone(),
        name: request.name.to_string(),
        arguments: request.arguments.unwrap_or_default(),
    };
    if !operation.valid() {
        return Err(ErrorData::invalid_params("invalid VM arguments", None));
    }
    let work = owner.vm(operation);
    let result = tokio::select! {
        result = work => result,
        () = context.ct.cancelled() => return Err(ErrorData::internal_error("cancelled", None)),
    };
    match result {
        Ok(VmOutput::Tool { ok, mut value }) => {
            value.insert("ok".into(), serde_json::Value::Bool(ok));
            let mut result = CallToolResult::structured(serde_json::Value::Object(value));
            result.content.clear();
            result.is_error = Some(!ok);
            Ok(result.into())
        }
        Ok(VmOutput::Catalog { .. }) => Err(ErrorData::internal_error("protocol", None)),
        Err(error) => {
            let reason = match error.failure {
                Failure::Executor(crate::store::Reason::InvalidArguments) => {
                    return Err(ErrorData::invalid_params("invalid VM arguments", None));
                }
                Failure::Worker(reason) => reason.as_str(),
                Failure::Executor(reason) => reason.as_str(),
            };
            Err(ErrorData::internal_error(
                reason,
                Some(json!({"outcome":"refused","execution_mode":"current_user",
                    "execution_reason":reason,"dispatched":error.dispatched})),
            ))
        }
    }
}

impl ServerHandler for Inventory {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut result = ListToolsResult {
            tools: vec![
                Tool::new(
                    "list_hosts",
                    "Observed local facts, current execution capability and prior released tool inventory; cached discovery does not imply execution availability",
                    Arc::new(
                        json!({"type":"object","properties":{},"additionalProperties":false})
                            .as_object()
                            .unwrap()
                            .clone(),
                    ),
                ),
                Tool::new(
                    "list_activity",
                    "Durable activity visible to the authenticated agent; activity_id selects zero or one row and is mutually exclusive with before_id. Read rows require include_reads",
                    Arc::new(
                        json!({
                            "type":"object",
                            "properties":{
                                "limit":{"type":"integer","minimum":1,"maximum":50,"default":20},
                                "before_id":{"type":"integer","minimum":1},
                                "activity_id":{"type":"integer","minimum":1,"maximum":9_223_372_036_854_775_807_i64},
                                "include_reads":{"type":"boolean","default":false}
                            },
                            "additionalProperties":false,
                            "not":{"required":["activity_id","before_id"]}
                        })
                        .as_object()
                        .unwrap()
                        .clone(),
                    ),
                ),
                Tool::new("run_command", if self.activity.dedicated.is_some() { "Run a bounded command as the configured dedicated account" } else { "Run a bounded tool using the configured Windows execution account" }, Arc::new(if self.activity.dedicated.is_some() { crate::service::executor::schema() } else { json!({"type":"object","required":["tool"],"properties":{"tool":{"type":"string","enum":crate::development::TOOLS},"args":{"type":"array","maxItems":128,"items":{"type":"string","maxLength":8192}},"cwd":{"type":"string","maxLength":4096},"timeout_s":{"type":"integer","minimum":1,"maximum":3600},"output_bytes":{"type":"integer","minimum":2,"maximum":8192}},"additionalProperties":false}) }.as_object().unwrap().clone())),
                Tool::new("discover_tools", "Probe fixed tool names using the configured executor", Arc::new(json!({"type":"object","properties":{},"additionalProperties":false}).as_object().unwrap().clone())),
            ],
            ..Default::default()
        };
        if self.principal.is_some() && crate::vault::for_activity(&self.activity).is_some() {
            crate::vault::mcp::extend_activity_schema(&mut result.tools[1]);
            result.tools.extend(crate::vault::mcp::tools());
        }
        // ADR 0086 PR 5: the owner profile forwards the VM tools to its worker.
        if self.principal.is_some()
            && self
                .activity
                .owner_execution
                .as_ref()
                .is_some_and(crate::service::owner_worker::OwnerExecution::vm_configured)
        {
            result.tools.extend(crate::mcp::vm::forwarded_tools());
        }
        Ok(result)
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        #[cfg(test)]
        let _entry = match &self.execution {
            Some(e) => e.checkpoint(crate::development::Checkpoint::Entry).await,
            None => None,
        };
        let principal = self.resolve_principal(&context)?;
        let label = match request.name.as_ref() {
            "run_command" => "run_command",
            "discover_tools" => "discover_tools",
            "list_hosts" => "list_hosts",
            "list_activity" => "list_activity",
            _ => "unknown_tool",
        };
        let mut admission = self.admit_execution()?;
        if self.principal.is_some()
            && let Some(vault) = crate::vault::for_activity(&self.activity)
            && crate::vault::mcp::handles(request.name.as_ref(), request.arguments.as_ref())
        {
            return Ok(crate::vault::mcp::call(
                &vault,
                &principal.0,
                request.name.as_ref(),
                request.arguments.unwrap_or_default(),
                None,
            )
            .into());
        }
        if let Some(owner) = &self.activity.owner_execution
            && owner.vm_configured()
            && crate::service::owner_worker::vm::forwarded(request.name.as_ref())
        {
            return owner_vm(owner, self.principal.as_ref(), request, context).await;
        }
        #[cfg(any(test, target_os = "linux"))]
        let linux_execution = self.linux_owner_capability(&request).await?;
        #[cfg(not(any(test, target_os = "linux")))]
        let linux_execution = None;
        let observation = self.discovery_observation_for(label)?;
        if let Some(owner) = &self.activity.owner_execution
            && matches!(label, "run_command" | "discover_tools")
        {
            return self
                .call_owner_execution(
                    owner,
                    principal,
                    label,
                    request.arguments.unwrap_or_default(),
                    &context,
                    observation,
                )
                .await;
        }
        let id = self.start_activity_row(principal, label, &mut admission)?;
        #[cfg(test)]
        let _started = match &self.execution {
            Some(e) => e.checkpoint(crate::development::Checkpoint::Started).await,
            None => None,
        };
        let args = request.arguments.unwrap_or_default();
        if let Some(executor) = &self.activity.dedicated
            && matches!(label, "run_command" | "discover_tools")
        {
            return self
                .call_dedicated_execution(executor, id, label, args, &context, observation)
                .await;
        }
        if matches!(label, "run_command" | "discover_tools") {
            return self
                .call_local_execution(id, label, args, &mut admission, &context, observation)
                .await;
        }
        if label == "list_activity" {
            return self.call_list_activity(principal, id, args, &mut admission);
        }
        if label != "list_hosts" || !args.is_empty() {
            self.activity
                .finish(id, "rejected")
                .map_err(|_| unavailable())?;
            completed(&mut admission);
            return Err(ErrorData::invalid_params("unknown tool or arguments", None));
        }
        self.call_list_hosts(id, &mut admission, linux_execution)
    }
}

impl Inventory {
    fn resolve_principal<'a>(
        &'a self,
        context: &'a RequestContext<RoleServer>,
    ) -> Result<&'a Principal, ErrorData> {
        self.principal
            .as_ref()
            .or_else(|| {
                context
                    .extensions
                    .get::<axum::http::request::Parts>()
                    .and_then(|p| p.extensions.get::<Principal>())
            })
            .ok_or_else(|| ErrorData::internal_error("authentication context unavailable", None))
    }

    fn admit_execution(&self) -> Result<Option<crate::development::Admission>, ErrorData> {
        match &self.execution {
            Some(execution) => Ok(Some(execution.admit().ok_or_else(|| {
                ErrorData::internal_error(
                    "execution unavailable",
                    Some(json!({"execution_reason":"shutdown"})),
                )
            })?)),
            None => Ok(None),
        }
    }

    #[cfg(any(test, target_os = "linux"))]
    async fn linux_owner_capability(
        &self,
        request: &CallToolRequestParams,
    ) -> Result<Option<serde_json::Value>, ErrorData> {
        let Some(owner) = &self.activity.linux_owner_execution else {
            return Ok(None);
        };
        match request.name.as_ref() {
            "run_command" | "discover_tools" => Err(ErrorData::internal_error(
                "local authentication context unavailable",
                None,
            )),
            "list_hosts"
                if request
                    .arguments
                    .as_ref()
                    .is_none_or(serde_json::Map::is_empty) =>
            {
                Ok(Some(owner.capability().await))
            }
            _ => Ok(None),
        }
    }

    fn discovery_observation_for(&self, label: &str) -> Result<Option<(u64, u64)>, ErrorData> {
        #[cfg(any(test, target_os = "linux"))]
        let linux_owner = self.activity.linux_owner_execution.is_some();
        #[cfg(not(any(test, target_os = "linux")))]
        let linux_owner = false;
        if label == "discover_tools"
            && (linux_owner
                || self.activity.dedicated.is_some()
                || self.activity.owner_execution.is_some()
                || self.execution.is_some())
        {
            Ok(Some(
                self.activity
                    .discovery_observation()
                    .map_err(|_| unavailable())?,
            ))
        } else {
            Ok(None)
        }
    }

    fn start_activity_row(
        &self,
        principal: &Principal,
        label: &str,
        admission: &mut Option<crate::development::Admission>,
    ) -> Result<i64, ErrorData> {
        let dedicated_row =
            self.activity.dedicated.is_some() && matches!(label, "run_command" | "discover_tools");
        let id = if dedicated_row {
            self.activity.start_dedicated(&principal.0, label)
        } else if let Some(execution) = &self.execution {
            self.activity
                .start_execution(&principal.0, label, execution.identity_mode())
        } else {
            self.activity.start(&principal.0, label)
        }
        .map_err(|_| unavailable())?;
        if !dedicated_row && let Some(admission) = admission {
            admission.started();
        }
        Ok(id)
    }

    async fn call_owner_execution(
        &self,
        owner: &crate::service::owner_worker::OwnerExecution,
        principal: &Principal,
        label: &str,
        args: serde_json::Map<String, serde_json::Value>,
        context: &RequestContext<RoleServer>,
        observation: Option<(u64, u64)>,
    ) -> Result<CallToolResponse, ErrorData> {
        use crate::service::owner_worker::Operation;
        let operation = if self.principal.is_none() {
            None
        } else if label == "discover_tools" {
            args.is_empty().then_some(Operation::Discover)
        } else if args.values().any(serde_json::Value::is_null) {
            None
        } else {
            serde_json::from_value::<crate::development::Request>(args.into())
                .ok()
                .filter(crate::development::Request::validate)
                .map(Operation::Run)
        };
        if context.ct.is_cancelled() {
            return Err(ErrorData::internal_error("cancelled", None));
        }
        let work = owner.call(
            self.activity.clone(),
            &principal.0,
            label,
            operation,
            context.ct.clone(),
        );
        let called = tokio::select! {
            biased;
            () = context.ct.cancelled() => return Err(ErrorData::internal_error("cancelled", None)),
            result = work => result,
        }
        .map_err(|reason| ErrorData::internal_error(reason.as_str(), None))?;
        let (id, outcome) = (called.id, called.outcome);
        let value = called
            .result
            .map_err(|failure| owner_execution_error(id, outcome, &failure))?;
        if let Some(observation) = observation {
            self.activity.cache_discovery(observation, &value);
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]).into())
    }

    async fn call_dedicated_execution(
        &self,
        executor: &Arc<crate::service::executor::Execution>,
        id: i64,
        label: &str,
        args: serde_json::Map<String, serde_json::Value>,
        context: &RequestContext<RoleServer>,
        observation: Option<(u64, u64)>,
    ) -> Result<CallToolResponse, ErrorData> {
        let parsed = if label == "run_command" && !args.values().any(serde_json::Value::is_null) {
            serde_json::from_value::<crate::service::executor::Request>(args.clone().into())
                .ok()
                .filter(super::service::executor::Request::validate)
        } else {
            None
        };
        if self.principal.is_none()
            || (label == "run_command" && parsed.is_none())
            || (label == "discover_tools" && !args.is_empty())
        {
            self.activity
                .finish_typed(
                    id,
                    crate::store::Outcome::Rejected,
                    &crate::store::Metadata {
                        reason: Some(crate::store::Reason::InvalidArguments),
                        ..Default::default()
                    },
                )
                .map_err(|_| unavailable())?;
            return Err(ErrorData::invalid_params(
                "invalid execution arguments",
                None,
            ));
        }
        let work = executor.dispatch(parsed, self.activity.clone(), id);
        let result = tokio::select! {
            result = work => result,
            () = context.ct.cancelled() => return Err(ErrorData::internal_error("cancelled", None)),
        }
        .map_err(|e| {
            ErrorData::internal_error(
                e.reason.as_str(),
                e.execution_reason.map(|r| {
                    json!({"activity_id":id,"outcome":"refused","reason":e.reason.as_str(),"execution_reason":r.as_str()})
                }),
            )
        })?;
        if let Some(observation) = observation {
            self.activity.cache_discovery(observation, &result);
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(result.to_string())]).into())
    }

    async fn call_local_execution(
        &self,
        id: i64,
        label: &str,
        args: serde_json::Map<String, serde_json::Value>,
        admission: &mut Option<crate::development::Admission>,
        context: &RequestContext<RoleServer>,
        observation: Option<(u64, u64)>,
    ) -> Result<CallToolResponse, ErrorData> {
        use crate::{
            development as dev,
            store::{Outcome, Reason},
        };
        let parsed = if label == "run_command" && !args.values().any(serde_json::Value::is_null) {
            serde_json::from_value::<dev::Request>(args.clone().into())
                .ok()
                .filter(super::development::Request::validate)
        } else {
            None
        };
        if (self.principal.is_none() && self.execution.is_some())
            || (label == "run_command" && parsed.is_none())
            || (label == "discover_tools" && !args.is_empty())
        {
            let m = if let Some(execution) = &self.execution {
                execution.metadata(None, None, Some(Reason::InvalidArguments))
            } else {
                crate::store::Metadata {
                    reason: Some(Reason::InvalidArguments),
                    ..Default::default()
                }
            };
            self.activity
                .finish_typed(id, Outcome::Rejected, &m)
                .map_err(|_| unavailable())?;
            completed(admission);
            return Err(ErrorData::invalid_params(
                "invalid execution arguments",
                None,
            ));
        }
        let (Some(executor), Some(admission)) = (&self.execution, admission.take()) else {
            self.activity
                .finish_typed(
                    id,
                    Outcome::Refused,
                    &crate::store::Metadata {
                        reason: Some(self.activity.service_reason().map_or(
                            Reason::Unavailable,
                            super::service::preflight::ExecutionUnavailable::stored_reason,
                        )),
                        ..Default::default()
                    },
                )
                .map_err(|_| unavailable())?;
            let reason = self
                .activity
                .service_reason()
                .unwrap_or(crate::service::preflight::ExecutionUnavailable::NotConfigured);
            return Err(ErrorData::internal_error(
                "execution unavailable",
                Some(json!({"execution_reason":reason.as_str()})),
            ));
        };
        let work = executor.dispatch_admitted(admission, parsed, self.activity.clone(), id);
        let result = tokio::select! {
            result = work => result,
            () = context.ct.cancelled() => return Err(ErrorData::internal_error("cancelled", None)),
        }
        .map_err(|r| {
            ErrorData::internal_error(
                r.as_str(),
                (executor.identity_mode() == crate::store::IdentityMode::DedicatedAccount).then(|| {
                    json!({"execution_mode":"dedicated_account","execution_reason":"dedicated_account_setup_required"})
                }),
            )
        })?;
        if let Some(observation) = observation {
            self.activity.cache_discovery(observation, &result);
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(result.to_string())]).into())
    }

    fn call_list_activity(
        &self,
        principal: &Principal,
        id: i64,
        mut args: serde_json::Map<String, serde_json::Value>,
        admission: &mut Option<crate::development::Admission>,
    ) -> Result<CallToolResponse, ErrorData> {
        let activity_id = args.remove("activity_id");
        let activity_id = activity_id.map(serde_json::from_value::<i64>).transpose();
        let parsed = if args.values().any(serde_json::Value::is_null) {
            None
        } else {
            serde_json::from_value::<ListActivity>(args.into()).ok()
        }
        .filter(|a| {
            a.validate().is_ok()
                && matches!(&activity_id, Ok(None | Some(1..)))
                && !(matches!(&activity_id, Ok(Some(_))) && a.before_id.is_some())
        });
        let Some(args) = parsed else {
            self.activity
                .finish(id, "rejected")
                .map_err(|_| unavailable())?;
            completed(admission);
            return Err(ErrorData::invalid_params(
                "invalid activity arguments",
                None,
            ));
        };
        let page = self
            .activity
            .list_filtered(&principal.0, id, &args, activity_id.unwrap())
            .map_err(|_| unavailable())?;
        self.activity
            .finish(id, "succeeded")
            .map_err(|_| unavailable())?;
        completed(admission);
        let value = serde_json::to_string(&page).map_err(|_| unavailable())?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value)]).into())
    }

    fn call_list_hosts(
        &self,
        id: i64,
        admission: &mut Option<crate::development::Admission>,
        linux_execution: Option<serde_json::Value>,
    ) -> Result<CallToolResponse, ErrorData> {
        let host_id = self.activity.host_id().map_err(|_| unavailable())?;
        let mut system = sysinfo::System::new();
        system.refresh_cpu_all();
        system.refresh_memory();
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let mut value = json!({"hosts":[{"host_id":host_id,"os":std::env::consts::OS,"arch":sysinfo::System::cpu_arch(),"logical_cpus":system.cpus().len(),"ram_bytes":system.total_memory(),"disk_total_bytes":disks.iter().fold(0u64, |sum,d| sum.saturating_add(d.total_space())),"disk_available_bytes":disks.iter().fold(0u64, |sum,d| sum.saturating_add(d.available_space())),"execution_available":false,"execution_unavailable_reason":"dedicated account backend not implemented","tool_discovery":"unavailable until dedicated account backend exists"}]});
        let execution = self
            .activity
            .owner_execution
            .as_ref()
            .map(crate::service::owner_worker::OwnerExecution::capability)
            .or_else(|| self.activity.dedicated.as_ref().map(|e| e.capability()))
            .or_else(|| self.execution.as_ref().map(|e| e.capability()))
            .unwrap_or_else(|| json!({"available":false,"reason":"not_configured"}));
        value["hosts"][0]["execution_available"] = execution["available"].clone();
        value["hosts"][0]["execution_unavailable_reason"] = execution["reason"].clone();
        value["hosts"][0]["execution"] = execution;
        if self.activity.dedicated.is_some() {
            value["hosts"][0]["last_observed_identity"] = serde_json::Value::Null;
            value["hosts"][0]["tools"] = json!([]);
            value["hosts"][0]["tools_observed_at"] = serde_json::Value::Null;
        }
        value["hosts"][0]["tool_discovery"] = json!(if self.activity.owner_execution.is_some() {
            if value["hosts"][0]["execution_available"] == true {
                "discover_tools"
            } else {
                "unavailable"
            }
        } else if self.activity.dedicated.is_some() {
            "unavailable"
        } else if self
            .execution
            .as_ref()
            .is_some_and(|e| e.capability()["available"] == true)
        {
            "discover_tools"
        } else {
            "not_configured"
        });
        if let Some(cache) = self.activity.tool_cache() {
            value["hosts"][0]["tool_discovery"] = json!("cached");
            value["hosts"][0]["tools"] = cache.tools;
            value["hosts"][0]["tools_observed_at"] = json!(cache.observed_at_ms);
            value["hosts"][0]["last_observed_identity"] = cache.observed_identity;
        }
        if let Some(execution) = linux_execution {
            let host = &mut value["hosts"][0];
            let available = execution["available"] == true;
            host["execution_available"] = json!(available);
            host["execution_unavailable_reason"] = json!(execution["reason"].as_str());
            if host["tool_discovery"] != "cached" {
                host["tool_discovery"] = json!(if available {
                    "discover_tools"
                } else {
                    "unavailable"
                });
            }
            host["execution"] = execution;
        }
        self.activity
            .finish(id, "succeeded")
            .map_err(|_| unavailable())?;
        completed(admission);
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]).into())
    }
}
