//! ADR 0086 PR 5: the VM tools the owner-profile service forwards to its
//! verified worker, and the worker's entry into the same dispatch as
//! `call_tool`. The service uses only the names and schemas here; it never
//! opens VM state. `list_hosts` and `list_activity` stay the service's own.
use super::{ToolName, VmInventory, refusal_value};
use rmcp::model::{CallToolRequestParams, Tool};
use serde_json::{Map, Value};

fn tools() -> impl Iterator<Item = ToolName> {
    ToolName::ALL
        .into_iter()
        .filter(|tool| !matches!(tool, ToolName::Hosts | ToolName::Activity))
}

/// Whether `name` is a forwarded VM tool. Every other name, including any
/// static VM or backup delete, is unknown to the forwarding route.
pub(crate) fn forwarded_tool(name: &str) -> bool {
    tools().any(|tool| tool.name() == name)
}

/// The forwarded tools' MCP schemas, identical to the foreground's.
pub(crate) fn forwarded_tools() -> Vec<Tool> {
    tools().map(ToolName::schema).collect()
}

fn split(mut value: Value) -> (bool, Map<String, Value>) {
    let ok = value.get("ok") == Some(&Value::Bool(true));
    let mut map = value
        .as_object_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    map.remove("ok");
    (ok, map)
}

/// The VM inventory's refusal object for `reason`, without its `ok` key.
pub(crate) fn refusal_map(reason: &'static str) -> (bool, Map<String, Value>) {
    split(refusal_value(super::Fault::new(reason)))
}

/// Run one forwarded tool through the VM inventory's own dispatch, with its
/// strict argument parsing, replay ledger, audit and every VM fence. Blocking.
pub(crate) fn call_forwarded(
    inventory: &VmInventory,
    name: &str,
    arguments: Map<String, Value>,
    cancelled: &dyn Fn() -> bool,
) -> (bool, Map<String, Value>) {
    if !forwarded_tool(name) {
        return refusal_map("invalid");
    }
    let request = CallToolRequestParams::new(name.to_owned()).with_arguments(arguments);
    match inventory.dispatch(request, cancelled) {
        Ok(mut value) => {
            value["ok"] = Value::Bool(true);
            split(value)
        }
        Err(reason) => split(refusal_value(reason)),
    }
}
