//! Local-only MCP route retaining transport authentication for v6 receipts.
use super::{Inventory, unavailable};
use crate::{
    config::AuthenticatedAgent,
    service::{
        executor::Request, linux_owner_execution::Operation, preflight::ExecutionUnavailable,
    },
    store::Tool as AuditTool,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerConfig,
    },
    service::RequestContext,
};
use serde_json::{Value, json};
use std::sync::Arc;

pub(crate) struct Local {
    pub(crate) inventory: Inventory,
    pub(crate) agent: Arc<AuthenticatedAgent>,
}

impl ServerHandler for Local {
    fn get_info(&self) -> ServerConfig {
        self.inventory.get_info()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut listed = self.inventory.list_tools(request, context).await?;
        if let Some(command) = listed
            .tools
            .iter_mut()
            .find(|tool| tool.name == "run_command")
        {
            command.description =
                Some("Run a bounded command as the configured Linux owner".into());
            command.input_schema = Arc::new(
                crate::service::executor::schema()
                    .as_object()
                    .unwrap()
                    .clone(),
            );
        }
        Ok(listed)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let tool = match request.name.as_ref() {
            "run_command" => AuditTool::RunCommand,
            "discover_tools" => AuditTool::DiscoverTools,
            _ => return self.inventory.call_tool(request, context).await,
        };
        let Some(execution) = &self.inventory.activity.linux_owner_execution else {
            return Err(unavailable());
        };
        let args = request.arguments.unwrap_or_default();
        let operation = if tool == AuditTool::DiscoverTools {
            if args.is_empty() {
                Operation::Discover
            } else {
                Operation::Invalid
            }
        } else if args.values().any(Value::is_null) {
            Operation::Invalid
        } else {
            serde_json::from_value::<Request>(args.into())
                .ok()
                .filter(Request::validate)
                .map_or(Operation::Invalid, Operation::Run)
        };
        let observation = self.inventory.discovery_observation_for(tool.as_str())?;
        let work = execution.start_call(
            self.inventory.activity.clone(),
            self.agent.clone(),
            tool,
            operation,
            &context.ct,
        );
        let response = tokio::select! {
            biased;
            () = context.ct.cancelled() => return Err(ErrorData::internal_error("cancelled", None)),
            result = work => result,
        }
        .map_err(|r| {
            if r.reason == crate::store::Reason::InvalidArguments {
                return ErrorData::invalid_params("invalid execution arguments", None);
            }
            if r.id.is_none() && r.unavailable.is_none() {
                return unavailable();
            }
            let reason = r
                .unavailable
                .map_or_else(|| r.reason.as_str(), ExecutionUnavailable::as_str);
            ErrorData::internal_error(
                reason,
                Some(json!({
                    "activity_id": r.id,
                    "outcome": r.outcome.as_str(),
                    "execution_mode": "installed_linux_owner",
                    "execution_reason": reason,
                })),
            )
        })?;
        if let Some(observation) = observation {
            self.inventory
                .activity
                .cache_discovery(observation, &response);
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(response.to_string())]).into())
    }
}
