//! Installed Linux seven-tool MCP compositor preserving generic local delegation.
#![forbid(unsafe_code)]

use super::{
    Args, Fault, INVALID, INVALID_CURSOR, Mutation, NOT_FOUND, Outcome, STATE_UNAVAILABLE,
    ToolName, Work,
    inventory_reads::{catalog_row, decode_cursor, encode_cursor, operation_row, vm_row_direct},
    receipt, refusal_from_wire, refusal_value,
};
use crate::{
    service::linux_test_installed::{
        InstalledControlEntry, InstalledTestRuntime, IntakeBinding, runtime::ReplyLifecycle,
    },
    vm::{Action, CatalogEntry, Guest, Id, READ_REFUSAL_ACTION},
};
use ring::hmac;
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ListToolsResult,
        PaginatedRequestParams, ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde_json::{Value, json};
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Exact four ordinary tools exposed on the installed Linux surface when closed.
const ORDINARY_TOOLS: [&str; 4] = [
    "list_hosts",
    "list_activity",
    "run_command",
    "discover_tools",
];

/// Exact seven VM tools appended on the installed Linux surface only while live release is open.
const INSTALLED_VM_TOOLS: [ToolName; 7] = [
    ToolName::Catalog,
    ToolName::List,
    ToolName::Get,
    ToolName::Operation,
    ToolName::Create,
    ToolName::Start,
    ToolName::Stop,
];

fn installed_vm_tool(name: &str) -> Option<ToolName> {
    INSTALLED_VM_TOOLS
        .into_iter()
        .find(|tool| tool.name() == name)
}

/// Wire error returned directly for any of the seven VM tools while closed (no data, no echoed name,
/// zero public activity rows or effects).
fn closed_tool_error() -> ErrorData {
    ErrorData::invalid_params("unknown tool or arguments", None)
}

/// Latches pre-reply cancellation if the outer handler future is dropped before finalizing.
struct CancelOnDrop(Arc<ReplyLifecycle>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Generic installed Linux compositor wrapping either `mcp::Inventory` or `mcp::linux_owner::Local`.
pub(crate) struct InstalledCompositor<L> {
    local: L,
    binding: Option<IntakeBinding>,
    control: Option<Arc<InstalledControlEntry>>,
}

impl<L> InstalledCompositor<L> {
    pub(crate) fn new(
        local: L,
        binding: Option<IntakeBinding>,
        control: Option<Arc<InstalledControlEntry>>,
    ) -> Self {
        Self {
            local,
            binding,
            control,
        }
    }

    fn live_release_open(&self) -> Option<(&IntakeBinding, Arc<InstalledTestRuntime>, [u8; 32])> {
        let binding = self.binding.as_ref()?;
        let runtime = self.control.as_ref()?.current_runtime()?;
        let proof = runtime.check_live_release(binding).ok()?;
        Some((binding, runtime, proof.activation_digest))
    }
}

impl<L: ServerHandler> ServerHandler for InstalledCompositor<L> {
    fn get_info(&self) -> ServerConfig {
        self.local.get_info()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let listed = self.local.list_tools(request, context).await?;
        // Select the exact four ordinary tools in order; prevent vault overloads or
        // forwarding to static/snapshot/compose/backup/script/extend/delegated/publishing.
        let mut tools: Vec<Tool> = ORDINARY_TOOLS
            .into_iter()
            .filter_map(|name| {
                listed
                    .tools
                    .iter()
                    .find(|tool| tool.name.as_ref() == name)
                    .cloned()
            })
            .collect();
        if self.live_release_open().is_some() {
            tools.extend(INSTALLED_VM_TOOLS.map(ToolName::schema));
        }
        Ok(ListToolsResult {
            tools,
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if let Some(tool) = installed_vm_tool(request.name.as_ref()) {
            // Re-evaluate the full live release predicate BEFORE parsing VM arguments,
            // reading cursors/objects/replays, emitting capabilities, recording refusals,
            // or entering mutations. Closed invocations return -32602 directly with ZERO
            // public activity rows or effects, including on ordinary connections.
            let Some((binding, runtime, admitted_digest)) = self.live_release_open() else {
                return Err(closed_tool_error());
            };
            let binding = binding.clone_for_dispatch();
            // The reply decision exists before any blocking work and outlives a dropped handler.
            let reply = ReplyLifecycle::new(context.ct.clone());
            let _cancel_on_drop = CancelOnDrop(reply.clone());
            let worker_reply = reply.clone();
            #[cfg(test)]
            let effects = runtime.effects.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                dispatch_installed(
                    &runtime,
                    &binding,
                    admitted_digest,
                    tool,
                    request,
                    &worker_reply,
                )
            })
            .await
            .unwrap_or(Ok(Err(STATE_UNAVAILABLE)));
            #[cfg(test)]
            effects.barrier("handler_after_dispatch");
            let response = outcome.map(|outcome| {
                let (value, is_error) = match outcome {
                    Ok(mut object) => {
                        object["ok"] = Value::Bool(true);
                        (object, false)
                    }
                    Err(reason) => (refusal_value(reason), true),
                };
                let mut result = CallToolResult::structured(value);
                result.content.clear();
                result.is_error = Some(is_error);
                CallToolResponse::from(result)
            });
            #[cfg(test)]
            effects.barrier("handler_reply_built");
            // No await between this transition and returning the complete response.
            if !reply.finalize() {
                return Err(ErrorData::internal_error("request cancelled", None));
            }
            return response;
        }

        // Prevent vault overloads on ordinary `list_activity` and prevent forwarding
        // to static/snapshot/compose/backup/script/lease-extension/delegated/publishing
        // families; unrelated unknown names keep normal sanitized `unknown_tool/rejected` auditing.
        let mut request = request;
        let name = request.name.as_ref();
        if !ORDINARY_TOOLS.contains(&name)
            || crate::vault::mcp::handles(name, request.arguments.as_ref())
        {
            request.name = "unknown_tool".into();
            request.arguments = Some(serde_json::Map::new());
        }
        self.local.call_tool(request, context).await
    }
}

/// Replay a request already queued by the compositor before a release was lost.
#[cfg(test)]
pub(crate) fn assert_dispatch_closed(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    digest: [u8; 32],
    calls: &[(&str, &str)],
) {
    for &(name, args) in calls {
        let request = CallToolRequestParams::new(name.to_owned())
            .with_arguments(serde_json::from_str(args).unwrap());
        let result = dispatch_installed(
            runtime,
            binding,
            digest,
            installed_vm_tool(name).unwrap(),
            request,
            &ReplyLifecycle::new(tokio_util::sync::CancellationToken::new()),
        );
        assert!(
            matches!(result, Err(error) if error == closed_tool_error()),
            "{name}"
        );
    }
}

/// Dispatch one of the seven installed VM tools. Returns `Err(ErrorData)` if the live
/// release gate closed before commit/return, or `Ok(Outcome<Value>)` for structured replies.
fn dispatch_installed(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    admitted_digest: [u8; 32],
    tool: ToolName,
    request: CallToolRequestParams,
    reply: &Arc<ReplyLifecycle>,
) -> Result<Outcome<Value>, ErrorData> {
    #[cfg(test)]
    runtime.effects.barrier("dispatch_entry");
    if reply.cancelled_before_reply() {
        return Ok(Err(super::SHUTDOWN));
    }
    let Ok(proof) = runtime.check_live_release_for(binding, Some(admitted_digest)) else {
        return Err(closed_tool_error());
    };
    let digest = proof.activation_digest;
    let args = Args::new(request.arguments.unwrap_or_default());
    if args.malformed() {
        let action = tool.action().unwrap_or(READ_REFUSAL_ACTION);
        return record_refusal(runtime, binding, digest, action, None, INVALID, reply);
    }
    match tool {
        ToolName::Catalog => match handle_catalog(runtime, binding, digest, args, reply) {
            Ok(Ok(val)) => Ok(Ok(val)),
            Ok(Err(fault)) => record_refusal(
                runtime,
                binding,
                digest,
                READ_REFUSAL_ACTION,
                None,
                fault,
                reply,
            ),
            Err(err) => Err(err),
        },
        ToolName::List => match handle_list(runtime, binding, digest, args, reply) {
            Ok(Ok(val)) => Ok(Ok(val)),
            Ok(Err(fault)) => record_refusal(
                runtime,
                binding,
                digest,
                READ_REFUSAL_ACTION,
                None,
                fault,
                reply,
            ),
            Err(err) => Err(err),
        },
        ToolName::Get => {
            let vm_hint = args
                .0
                .get("vm_id")
                .and_then(Value::as_str)
                .and_then(|s| super::parse_id(s).ok());
            match handle_get(runtime, binding, digest, args, reply) {
                Ok(Ok(val)) => Ok(Ok(val)),
                Ok(Err(fault)) => record_refusal(
                    runtime,
                    binding,
                    digest,
                    READ_REFUSAL_ACTION,
                    vm_hint,
                    fault,
                    reply,
                ),
                Err(err) => Err(err),
            }
        }
        ToolName::Operation => match handle_operation(runtime, binding, digest, args, reply) {
            Ok(Ok(val)) => Ok(Ok(val)),
            Ok(Err(fault)) => record_refusal(
                runtime,
                binding,
                digest,
                READ_REFUSAL_ACTION,
                None,
                fault,
                reply,
            ),
            Err(err) => Err(err),
        },
        ToolName::Create | ToolName::Start | ToolName::Stop => {
            handle_mutation(runtime, binding, digest, tool, args, reply)
        }
        _ => Err(closed_tool_error()),
    }
}

fn handle_mutation(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    digest: [u8; 32],
    tool: ToolName,
    mut args: Args,
    reply: &Arc<ReplyLifecycle>,
) -> Result<Outcome<Value>, ErrorData> {
    let action = tool.action().expect("mutation action");
    let vm_hint = args
        .0
        .get("vm_id")
        .and_then(Value::as_str)
        .and_then(|s| super::parse_id(s).ok());
    let parsed = match Mutation::parse(tool, &mut args) {
        Ok(parsed) => parsed,
        Err(fault) => {
            return record_refusal(runtime, binding, digest, action, vm_hint, fault, reply);
        }
    };
    if reply.cancelled_before_reply() {
        return Ok(Err(super::SHUTDOWN));
    }
    if runtime
        .check_live_release_for(binding, Some(digest))
        .is_err()
    {
        return Err(closed_tool_error());
    }
    let result = match parsed.work {
        Work::Create(ttl) => runtime
            .admit_create(binding, digest, (parsed.id, parsed.key, ttl), reply)
            .map(|inner| inner.map(|(op_id, expires)| receipt(op_id, expires))),
        Work::Start => runtime
            .admit_start_stop(
                binding,
                digest,
                (Action::Start, parsed.id, parsed.key),
                reply,
            )
            .map(|inner| inner.map(|op_id| receipt(op_id, None))),
        Work::Stop => runtime
            .admit_start_stop(
                binding,
                digest,
                (Action::Stop, parsed.id, parsed.key),
                reply,
            )
            .map(|inner| inner.map(|op_id| receipt(op_id, None))),
        _ => return Err(closed_tool_error()),
    };
    match result {
        Ok(Ok(val)) => Ok(Ok(val)),
        Ok(Err(crate::vm::Refusal::QualificationMissing)) => Err(closed_tool_error()),
        Ok(Err(reason)) => record_refusal(
            runtime,
            binding,
            digest,
            action,
            parsed.vm(),
            reason.into(),
            reply,
        ),
        Err(_) => Ok(Err(STATE_UNAVAILABLE)),
    }
}

fn record_refusal(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    admitted_digest: [u8; 32],
    action: i64,
    vm_id: Option<Id>,
    fault: Fault,
    reply: &Arc<ReplyLifecycle>,
) -> Result<Outcome<Value>, ErrorData> {
    if reply.cancelled_before_reply() {
        return Ok(Err(super::SHUTDOWN));
    }
    if let Some(code) = refusal_from_wire(fault.0) {
        match runtime
            .controller
            .installed_refusal(&runtime.scope, action, vm_id, code, |db| {
                runtime.hold_live_release_for(binding, admitted_digest, reply, Some(db))
            }) {
            Ok(Err(crate::vm::Refusal::QualificationMissing)) => return Err(closed_tool_error()),
            Ok(Err(crate::vm::Refusal::Shutdown)) => return Ok(Err(super::SHUTDOWN)),
            _ => {}
        }
    } else if runtime
        .check_live_release_for(binding, Some(admitted_digest))
        .is_err()
    {
        return Err(closed_tool_error());
    }
    Ok(Err(fault))
}

fn handle_catalog(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    admitted_digest: [u8; 32],
    mut args: Args,
    reply: &Arc<ReplyLifecycle>,
) -> Result<Outcome<Value>, ErrorData> {
    let limit: u32 = match args.optional("limit") {
        Ok(Some(v)) if (1..=20).contains(&v) => v,
        Ok(None) => 20,
        _ => return Ok(Err(INVALID)),
    };
    let cursor: Option<String> = match args.optional("cursor") {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = args.end() {
        return Ok(Err(e));
    }
    let after = match cursor
        .as_deref()
        .map(|value| decode_installed_cursor(runtime, ToolName::Catalog, value))
        .transpose()
    {
        Ok(after) => after,
        Err(e) => return Ok(Err(e)),
    };
    let Ok(Some(recipe)) = runtime
        .controller
        .installed_catalog_template(&runtime.scope)
    else {
        return Ok(Err(STATE_UNAVAILABLE));
    };
    if reply.cancelled_before_reply() {
        return Ok(Err(super::SHUTDOWN));
    }
    if runtime
        .check_live_release_for(binding, Some(admitted_digest))
        .is_err()
    {
        return Err(closed_tool_error());
    }
    let sealed = CatalogEntry {
        kind: 2,
        id: runtime.scope.template_id,
        recipe: Some(recipe),
        guest: Some(Guest::UbuntuX86_64),
    };
    let mut entries = Vec::new();
    if limit >= 1 && after.is_none_or(|c| c < (sealed.kind, sealed.id)) {
        match catalog_row(&sealed, false) {
            Ok(row) => entries.push(row),
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(json!({
        "arch": "x86_64",
        "capability": {"available": true},
        "entries": entries,
    })))
}

fn handle_list(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    admitted_digest: [u8; 32],
    mut args: Args,
    reply: &Arc<ReplyLifecycle>,
) -> Result<Outcome<Value>, ErrorData> {
    let limit: u32 = match args.optional("limit") {
        Ok(Some(v)) if (1..=20).contains(&v) => v,
        Ok(None) => 20,
        _ => return Ok(Err(INVALID)),
    };
    let cursor: Option<String> = match args.optional("cursor") {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = args.end() {
        return Ok(Err(e));
    }
    let after = match cursor
        .as_deref()
        .map(|value| decode_installed_cursor(runtime, ToolName::List, value))
        .transpose()
    {
        Ok(after) => after,
        Err(e) => return Ok(Err(e)),
    };
    let mut rows = match runtime.list_vms(after.map(|(_, id)| id), limit + 1) {
        Ok(Ok(rows)) => rows,
        Ok(Err(reason)) => return Ok(Err(reason.into())),
        Err(_) => return Ok(Err(STATE_UNAVAILABLE)),
    };
    if reply.cancelled_before_reply() {
        return Ok(Err(super::SHUTDOWN));
    }
    if runtime
        .check_live_release_for(binding, Some(admitted_digest))
        .is_err()
    {
        return Err(closed_tool_error());
    }
    let mut value = json!({
        "arch": "x86_64",
        "capability": {"available": true},
    });
    if rows.len() > limit as usize {
        rows.pop();
        let last = rows.last().expect("positive limit");
        value["next_cursor"] = json!(encode_installed_cursor(
            runtime,
            ToolName::List,
            (0, last.id)
        ));
    }
    value["entries"] = Value::Array(rows.iter().map(|row| vm_row_direct(row, false)).collect());
    Ok(Ok(value))
}

fn handle_get(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    admitted_digest: [u8; 32],
    mut args: Args,
    reply: &Arc<ReplyLifecycle>,
) -> Result<Outcome<Value>, ErrorData> {
    let id = match args.id("vm_id") {
        Ok(id) => id,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = args.end() {
        return Ok(Err(e));
    }
    let status = match runtime.get_vm(id) {
        Ok(Ok(status)) => status,
        Ok(Err(reason)) => return Ok(Err(reason.into())),
        Err(_) => return Ok(Err(STATE_UNAVAILABLE)),
    };
    if reply.cancelled_before_reply() {
        return Ok(Err(super::SHUTDOWN));
    }
    if runtime
        .check_live_release_for(binding, Some(admitted_digest))
        .is_err()
    {
        return Err(closed_tool_error());
    }
    Ok(Ok(vm_row_direct(&status, true)))
}

fn handle_operation(
    runtime: &Arc<InstalledTestRuntime>,
    binding: &IntakeBinding,
    admitted_digest: [u8; 32],
    mut args: Args,
    reply: &Arc<ReplyLifecycle>,
) -> Result<Outcome<Value>, ErrorData> {
    let id = match args.id("operation_id") {
        Ok(id) => id,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = args.end() {
        return Ok(Err(e));
    }
    let status = match runtime.get_operation(binding, admitted_digest, id, reply) {
        Ok(Ok(status)) => status,
        Ok(Err(crate::vm::Refusal::QualificationMissing)) => return Err(closed_tool_error()),
        Ok(Err(crate::vm::Refusal::Shutdown)) => return Ok(Err(super::SHUTDOWN)),
        Ok(Err(reason)) => return Ok(Err(reason.into())),
        Err(_) => return Ok(Err(STATE_UNAVAILABLE)),
    };
    if reply.cancelled_before_reply() {
        return Ok(Err(super::SHUTDOWN));
    }
    if runtime
        .check_live_release_for(binding, Some(admitted_digest))
        .is_err()
    {
        return Err(closed_tool_error());
    }
    if !matches!(status.action, "create" | "start" | "stop") {
        return Ok(Err(NOT_FOUND));
    }
    Ok(Ok(operation_row(status)))
}

/// MAC cursor bytes with tool, principal, owner, enrollment, host, and sort key.
/// Private scope IDs stay in the HMAC input and never appear on the wire.
fn cursor_mac(runtime: &InstalledTestRuntime, tool: ToolName, bytes: &[u8]) -> hmac::Tag {
    let mut mac = hmac::Context::with_key(&runtime.cursor_key);
    mac.update(b"arxcovo.vm.installed.cursor.v1\0");
    mac.update(tool.name().as_bytes());
    mac.update(&[0]);
    mac.update(runtime.scope.principal.as_bytes());
    mac.update(&[0]);
    mac.update(&runtime.scope.owner_id);
    mac.update(&runtime.scope.enrollment_id);
    mac.update(&runtime.host_id);
    mac.update(bytes);
    mac.sign()
}

fn encode_installed_cursor(
    runtime: &InstalledTestRuntime,
    tool: ToolName,
    (kind, id): (u8, Id),
) -> String {
    let mut bytes = [0u8; 51];
    bytes[0] = 1;
    bytes[1] = kind;
    bytes[2..18].copy_from_slice(&id);
    let tag = cursor_mac(runtime, tool, &bytes[..19]);
    bytes[19..].copy_from_slice(tag.as_ref());
    encode_cursor(bytes)
}

fn decode_installed_cursor(
    runtime: &InstalledTestRuntime,
    tool: ToolName,
    value: &str,
) -> Outcome<(u8, Id)> {
    let bytes = decode_cursor(value)?;
    let valid_kind = if tool == ToolName::Catalog {
        (1..=3).contains(&bytes[1])
    } else {
        bytes[1] == 0
    };
    let expected = cursor_mac(runtime, tool, &bytes[..19]);
    if bytes[0] != 1
        || !valid_kind
        || bytes[18] != 0
        || !bool::from(expected.as_ref().ct_eq(&bytes[19..]))
    {
        return Err(INVALID_CURSOR);
    }
    Ok((
        bytes[1],
        bytes[2..18].try_into().expect("fixed cursor key width"),
    ))
}
