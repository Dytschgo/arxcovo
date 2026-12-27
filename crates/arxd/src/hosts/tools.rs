use super::{Action, Host, Request, valid_name};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct Tools(pub(super) Arc<Host>);

#[derive(Deserialize)]
#[serde(tag = "tool", deny_unknown_fields)]
enum Call {
    #[serde(rename = "host_list")]
    List {},
    #[serde(rename = "host_status")]
    Status { target: String },
    #[serde(rename = "host_build")]
    Build {
        target: String,
        name: String,
        timeout_s: u32,
    },
    #[serde(rename = "host_service")]
    Service {
        target: String,
        name: String,
        action: Action,
    },
    #[serde(rename = "host_activity")]
    Activity {},
}

fn invalid() -> ErrorData {
    ErrorData::invalid_params("invalid host tool or arguments", None)
}

impl Tools {
    async fn dispatch(&self, call: Call) -> Result<Value, ErrorData> {
        let host = &self.0;
        let (target, request) = match call {
            Call::List {} => {
                return host
                    .targets()
                    .map(|targets| json!({"targets":targets}))
                    .map_err(|_| ErrorData::internal_error("target catalog unavailable", None));
            }
            Call::Activity {} => {
                let recent = host
                    .recent
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                return Ok(json!({"recent":*recent}));
            }
            Call::Status { target } => (target, Request::Inventory),
            Call::Build {
                target,
                name,
                timeout_s,
            } => (target, Request::Build { name, timeout_s }),
            Call::Service {
                target,
                name,
                action,
            } => (target, Request::Service { name, action }),
        };
        if !valid_name(&target) || !request.valid() {
            return Err(invalid());
        }
        Ok(json!(host.route(&target, request).await))
    }
}

fn schemas() -> Vec<Tool> {
    let name = json!({"type":"string","pattern":"^[a-z][a-z0-9_-]{0,31}$"});
    let tool = |name: &'static str,
                description: &'static str,
                properties: Value,
                readonly: bool| {
        let properties = properties.as_object().expect("schema");
        let schema = json!({"type":"object","properties":properties,"required":properties.keys().collect::<Vec<_>>(),"additionalProperties":false});
        Tool::new(
            name,
            description,
            Arc::new(schema.as_object().expect("schema").clone()),
        )
        .with_annotations(ToolAnnotations::new().read_only(readonly))
    };
    vec![
        tool(
            "host_list",
            "List local and paired aliases. This does not contact the machines. Check each with host_status.",
            json!({}),
            true,
        ),
        tool(
            "host_status",
            "Check a host and show its operating system, architecture and shared build and service names. An unknown result is not proof of a stopped host.",
            json!({"target":name}),
            true,
        ),
        tool(
            "host_build",
            "Run one owner-defined build under the host login. Success needs a finished reply with exit_code 0. Never retry an unknown result automatically.",
            json!({"target":name,"name":name,"timeout_s":{"type":"integer","minimum":1,"maximum":3600}}),
            false,
        ),
        tool(
            "host_service",
            "Manage only an owner-defined service. Native apps support status, start, stop and restart. The static VM supports status, start, stop and health. Stopping it keeps its disk. Never retry an unknown action automatically.",
            json!({"target":name,"name":name,"action":{"type":"string","enum":["status","start","stop","restart","health"]}}),
            false,
        ),
        tool(
            "host_activity",
            "Show up to 100 completed build and service requests in this host session, most recent first. A lost reply may not appear.",
            json!({}),
            true,
        ),
    ]
}

impl ServerHandler for Tools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: schemas(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let mut args = request.arguments.unwrap_or_default();
        if args
            .insert("tool".into(), Value::String(request.name.into_owned()))
            .is_some()
        {
            return Err(invalid());
        }
        let call = serde_json::from_value(Value::Object(args)).map_err(|_| invalid())?;
        let value = self.dispatch(call).await?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_catalog_operations_and_no_paths_or_commands() {
        assert_eq!(
            schemas()
                .iter()
                .map(|tool| tool.name.as_ref())
                .collect::<Vec<_>>(),
            [
                "host_list",
                "host_status",
                "host_build",
                "host_service",
                "host_activity"
            ]
        );
        for invalid in [
            json!({"tool":"host_list","include_credentials":true}),
            json!({"tool":"host_status","target":"local","path":"file"}),
            json!({"tool":"host_build","target":"local","name":"unit","timeout_s":30,"args":[]}),
            json!({"tool":"host_service","target":"local","name":"app","action":"delete"}),
            json!({"tool":"host_invite","target":"other"}),
        ] {
            assert!(serde_json::from_value::<Call>(invalid).is_err());
        }
    }
}
