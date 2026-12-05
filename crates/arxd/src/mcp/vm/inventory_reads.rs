use super::{
    Args, Gate, INVALID, INVALID_CURSOR, NOT_FOUND, Outcome, STATE_UNAVAILABLE, ToolName,
    VmInventory, WEB_RECIPE_ID, native_reason, receipt, refusal_code, refusal_wire,
};
use crate::{
    store::ListActivity,
    vm::{
        BUILD_ACTION, COMPOSE_BACKUP_ACTION, Guest, HOST_REFUSAL_ACTION, Id, OperationStatus,
        PUBLISH_ACTION, READ_REFUSAL_ACTION, SNAPSHOT_DELETE_ACTION, STATIC_CREATE_ACTION,
        ScriptResult, Status, UNPUBLISH_ACTION, VmStatus, snapshot, static_web::StaticState,
    },
};
use ring::hmac;
use serde_json::{Value, json};

impl VmInventory {
    pub(super) fn read(&self, gate: &Gate, tool: ToolName, mut args: Args) -> Outcome<Value> {
        let controller = &self.supervisor.controller;
        match tool {
            ToolName::Hosts => {
                args.end()?;
                let mut host = sysinfo::System::new();
                host.refresh_cpu_all();
                host.refresh_memory();
                Ok(
                    json!({"hosts":[{"host_id":hex::encode(self.supervisor.host_id),
                    "os":std::env::consts::OS,"arch":sysinfo::System::cpu_arch(),
                    "logical_cpus":host.cpus().len(),"ram_bytes":host.total_memory(),
                    "execution_available":false,"execution_unavailable_reason":"host_execution_disabled",
                    "execution":{"available":false,"reason":"host_execution_disabled"},
                    "tool_discovery":"not_configured"}]}),
                )
            }
            ToolName::Activity => self.activity(args),
            ToolName::SnapshotList => self.snapshot_page(args),
            ToolName::Catalog | ToolName::List | ToolName::StaticList => {
                self.page(gate, tool, args)
            }
            ToolName::PublishStatus => {
                let id = args.id("vm_id")?;
                args.end()?;
                let status = controller.publication_status(&self.principal, id)??;
                let hosts: Vec<Value> = status
                    .hosts
                    .iter()
                    .map(|host| {
                        let mut item = json!({
                            "position": host.position,
                            "state": host.state.wire(),
                            "ambiguous": host.ambiguous,
                        });
                        if let Some(slot) = host.route_slot {
                            item["route_slot"] = json!(slot);
                        }
                        if let Some(project_id) = &host.project_id {
                            item["project_id"] = json!(project_id);
                        }
                        if let Some(service) = &host.service {
                            item["service"] = json!(service);
                        }
                        if let Some(reason) = host.reason {
                            item["reason"] = json!(reason.wire());
                        }
                        item
                    })
                    .collect();
                let mut value = json!({
                    "vm_id":hex::encode(id),
                    "phase":status.phase.map_or("unpublished", |phase| phase.wire()),
                    "host_count": hosts.len(),
                    "hosts": hosts,
                });
                if let Some(reason) = status.reason {
                    value["reason"] = json!(reason.wire());
                }
                Ok(value)
            }
            ToolName::StaticGet => {
                let id = args.id("vm_id")?;
                args.end()?;
                let row = controller
                    .foreground_static_rows(&self.principal, Some(id), None, 1)?
                    .pop()
                    .ok_or(NOT_FOUND)?;
                Ok(static_row(&row, gate))
            }
            ToolName::Get => {
                let id = args.id("vm_id")?;
                args.end()?;
                #[cfg(test)]
                if let Some(installed) = &gate.installed {
                    return Ok(vm_row(&installed.status(self, id)?, gate, true));
                }
                let status = controller.get_status(&self.principal, id)??;
                let row = vm_row(&status, gate, true);
                #[cfg(all(windows, target_arch = "x86_64"))]
                let row = self.project_native_run(id, row);
                Ok(row)
            }
            ToolName::Operation => {
                let id = args.id("operation_id")?;
                args.end()?;
                #[cfg(test)]
                if let Some(installed) = &gate.installed {
                    return Ok(operation_row(installed.operation(self, id)?));
                }
                Ok(operation_row(
                    controller.operation_status(&self.principal, id)??,
                ))
            }
            _ => Err(INVALID),
        }
    }

    fn activity(&self, mut args: Args) -> Outcome<Value> {
        let exact: Option<i64> = args.optional("activity_id")?;
        if args.0.values().any(Value::is_null) {
            return Err(INVALID);
        }
        let query: ListActivity =
            serde_json::from_value(Value::Object(args.0)).map_err(|_| INVALID)?;
        if query.validate().is_err() || exact.is_some_and(|id| id <= 0 || query.before_id.is_some())
        {
            return Err(INVALID);
        }
        let mut rows = self.supervisor.controller.foreground_activity(
            &self.principal,
            query.before_id,
            exact,
            query.limit + 1,
        )?;
        let mut value = json!({"activities":[]});
        if rows.len() > usize::from(query.limit) {
            rows.pop();
            value["next_before_id"] = json!(rows.last().expect("positive limit").id);
        }
        value["activities"] = Value::Array(rows.iter().map(activity_row).collect::<Outcome<_>>()?);
        Ok(value)
    }

    #[cfg(test)]
    fn installed_catalog(
        &self,
        installed: &super::tests::InstalledAdmission,
        after: Option<(u8, Id)>,
        capability: &Value,
    ) -> Outcome<Value> {
        if self.supervisor.controller.vault_test_template(
            super::tests::RECIPE.0,
            super::tests::RECIPE.1,
            Guest::UbuntuX86_64,
        )? != Some(installed.template)
        {
            return Err(STATE_UNAVAILABLE);
        }
        let sealed = crate::vm::CatalogEntry {
            kind: 2,
            id: installed.template,
            recipe: Some(hex::encode(super::tests::RECIPE.0)),
            guest: Some(Guest::UbuntuX86_64),
        };
        let mut entries = Vec::new();
        if after.is_none_or(|cursor| cursor < (sealed.kind, sealed.id)) {
            entries.push(catalog_row(&sealed, false)?);
        }
        Ok(json!({"arch":"x86_64","capability":capability,"entries":entries}))
    }

    fn page(&self, gate: &Gate, tool: ToolName, mut args: Args) -> Outcome<Value> {
        let limit: u32 = args.optional("limit")?.unwrap_or(20);
        if !(1..=20).contains(&limit) {
            return Err(INVALID);
        }
        let cursor: Option<String> = args.optional("cursor")?;
        args.end()?;
        let after = cursor
            .as_deref()
            .map(|value| self.decode_cursor(tool, value))
            .transpose()?;
        let mut capability = self.supervisor.capability(gate);
        #[cfg(test)]
        if tool == ToolName::Catalog
            && let Some(installed) = &gate.installed
        {
            return self.installed_catalog(installed, after, &capability);
        }
        let mut recipes = self.supervisor.recipes.map(|entry| entry.map(|(id, _)| id));
        let mut static_available = false;
        let mut static_blocked = false;
        if tool == ToolName::Catalog {
            if let Some(reason) = self.supervisor.static_refusal() {
                static_blocked = true;
                capability["static_compose"] =
                    json!({"available":false,"reason":native_reason(reason)});
                recipes[3] = None;
            } else if let Some(selected) = self.supervisor.static_selection() {
                static_available = true;
                capability["static_compose"] = json!({"available":true});
                capability["selected_static_qualification"] = selected.catalog();
            }
        }
        let controller = &self.supervisor.controller;
        let available = capability["available"] == true;
        let mut rows: Vec<((u8, Id), Value)> = if tool == ToolName::Catalog {
            controller
                .foreground_catalog(
                    &self.principal,
                    recipes,
                    after.unwrap_or((0, [0; 16])),
                    limit + 1,
                )?
                .into_iter()
                .map(|entry| {
                    let buildable =
                        if self.supervisor.recipes[3].is_some_and(|(id, _)| id == entry.id) {
                            static_available
                        } else if entry.id == WEB_RECIPE_ID && static_available {
                            true
                        } else {
                            available
                                && (entry.id != WEB_RECIPE_ID || !static_blocked)
                                && self
                                    .supervisor
                                    .recipes
                                    .iter()
                                    .flatten()
                                    .any(|(id, digest)| *id == entry.id && digest.is_some())
                        };
                    Ok(((entry.kind, entry.id), catalog_row(&entry, buildable)?))
                })
                .collect::<Outcome<_>>()?
        } else if tool == ToolName::StaticList {
            controller
                .foreground_static_rows(&self.principal, None, after.map(|(_, id)| id), limit + 1)?
                .into_iter()
                .map(|row| ((0, row.id), static_row(&row, gate)))
                .collect()
        } else {
            #[cfg(test)]
            let template = gate.installed.as_ref().map(|installed| installed.template);
            #[cfg(not(test))]
            let template = None;
            controller
                .foreground_list(
                    &self.principal,
                    after.map(|(_, id)| id),
                    limit + 1,
                    template,
                )??
                .into_iter()
                .map(|item| ((0, item.id), vm_row(&item, gate, false)))
                .collect()
        };
        let mut value = json!({"arch":"x86_64","capability":capability});
        if rows.len() > limit as usize {
            rows.pop();
            value["next_cursor"] = json!(self.cursor(tool, rows.last().expect("positive limit").0));
        }
        value["entries"] = Value::Array(rows.into_iter().map(|(_, value)| value).collect());
        Ok(value)
    }

    fn snapshot_page(&self, mut args: Args) -> Outcome<Value> {
        let vm = args.id("vm_id")?;
        let limit: u32 = args.optional("limit")?.unwrap_or(snapshot::POINTS_PER_VM);
        if !(1..=snapshot::POINTS_PER_VM).contains(&limit) {
            return Err(INVALID);
        }
        let cursor: Option<String> = args.optional("cursor")?;
        args.end()?;
        let tool = ToolName::SnapshotList;
        let after = cursor
            .as_deref()
            .map(|cursor| {
                self.decode_scoped_cursor(tool, Some(vm), cursor)
                    .map(|(_, id)| id)
            })
            .transpose()?;
        let mut points = self.supervisor.controller.foreground_snapshot_list(
            &self.principal,
            vm,
            after,
            limit + 1,
        )??;
        let mut page = json!({"vm_id":hex::encode(vm)});
        if points.len() > limit as usize {
            points.pop();
            let last = points.last().expect("positive limit");
            page["next_cursor"] = json!(self.scoped_cursor(tool, Some(vm), (0, last.id)));
        }
        page["entries"] = Value::Array(
            points
                .into_iter()
                .map(|point| {
                    let mut row = json!({
                        "snapshot_id":hex::encode(point.id),
                        "captured_at_ms":point.captured_ms,
                        "charged_bytes":point.charge,
                        "protected":point.protected,
                        "restore_eligible":point.restore_eligible,
                    });
                    if let Some(name) = point.name {
                        row["name"] = json!(name);
                    }
                    row
                })
                .collect(),
        );
        Ok(page)
    }

    fn cursor(&self, tool: ToolName, key: (u8, Id)) -> String {
        self.scoped_cursor(tool, None, key)
    }

    fn scoped_cursor(&self, tool: ToolName, vm: Option<Id>, (kind, id): (u8, Id)) -> String {
        let mut bytes = [0; 51];
        bytes[0] = 1;
        bytes[1] = kind;
        bytes[2..18].copy_from_slice(&id);
        let tag = self.cursor_mac(tool, vm, &bytes[..19]);
        bytes[19..].copy_from_slice(tag.as_ref());
        encode_cursor(bytes)
    }

    fn cursor_mac(&self, tool: ToolName, vm: Option<Id>, bytes: &[u8]) -> hmac::Tag {
        let mut mac = hmac::Context::with_key(&self.supervisor.cursor_key);
        mac.update(b"arxcovo.vm.cursor.v1\0");
        mac.update(tool.name().as_bytes());
        mac.update(&[0]);
        mac.update(self.principal.as_bytes());
        mac.update(&[0]);
        if let Some(vm) = vm {
            mac.update(&self.supervisor.host_id);
            mac.update(&vm);
        }
        mac.update(bytes);
        mac.sign()
    }

    fn decode_cursor(&self, tool: ToolName, value: &str) -> Outcome<(u8, Id)> {
        self.decode_scoped_cursor(tool, None, value)
    }

    fn decode_scoped_cursor(
        &self,
        tool: ToolName,
        vm: Option<Id>,
        value: &str,
    ) -> Outcome<(u8, Id)> {
        use subtle::ConstantTimeEq;
        let bytes = decode_cursor(value)?;
        let valid_kind = if tool == ToolName::Catalog {
            (1..=3).contains(&bytes[1])
        } else {
            bytes[1] == 0
        };
        let expected = self.cursor_mac(tool, vm, &bytes[..19]);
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
}

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_cursor(bytes: [u8; 51]) -> String {
    let mut output = String::with_capacity(68);
    for chunk in bytes.chunks_exact(3) {
        let [a, b, c] = [chunk[0], chunk[1], chunk[2]];
        for index in [
            a >> 2,
            (a << 4 | b >> 4) & 63,
            (b << 2 | c >> 6) & 63,
            c & 63,
        ] {
            output.push(char::from(BASE64URL[index as usize]));
        }
    }
    output
}

fn decode_cursor(value: &str) -> Outcome<[u8; 51]> {
    if value.len() != 68 {
        return Err(INVALID_CURSOR);
    }
    let mut output = [0; 51];
    for (packed, chunk) in output
        .chunks_exact_mut(3)
        .zip(value.as_bytes().chunks_exact(4))
    {
        let mut digits = [0u8; 4];
        for (digit, byte) in digits.iter_mut().zip(chunk) {
            *digit = BASE64URL
                .iter()
                .position(|candidate| candidate == byte)
                .and_then(|pos| u8::try_from(pos).ok())
                .ok_or(INVALID_CURSOR)?;
        }
        let [a, b, c, d] = digits;
        packed.copy_from_slice(&[a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d]);
    }
    Ok(output)
}

fn static_row(row: &crate::store::vm::static_vm::StaticRow, gate: &Gate) -> Value {
    let state = match row.state {
        StaticState::Creating => "creating",
        StaticState::Stopped => "stopped",
        StaticState::Running => "running",
        StaticState::Recovering => "recovering",
        StaticState::Failed => "failed",
    };
    let ready = false;
    #[cfg(test)]
    let ready = ready
        || (state == "running"
            && gate
                .fixture
                .as_ref()
                .is_some_and(|fixture| fixture.web_ready(row.id)));
    let _ = gate;
    json!({"vm_id":hex::encode(row.id),"name":row.name.as_str(),"kind":"static",
        "guest":"ubuntu","arch":"x86_64","state":state,"ready":ready,
        "web_health":if ready { "healthy" } else { "unavailable" },
        "provenance":{"template_id":hex::encode(row.template),
            "source_generation":hex::encode(row.provenance.source_generation),
            "recipe_digest":hex::encode(row.provenance.recipe_digest),
            "disk_digest":hex::encode(row.provenance.disk_digest),
            "vars_digest":hex::encode(row.provenance.vars_digest)}})
}

fn catalog_row(entry: &crate::vm::CatalogEntry, buildable: bool) -> Outcome<Value> {
    let id = hex::encode(entry.id);
    Ok(
        match (
            entry.kind,
            entry.recipe.as_deref(),
            entry.guest.map(guest_wire),
        ) {
            (1, None, Some(guest)) if buildable => {
                json!({"recipe_id":id,"guest":guest,"state":"buildable"})
            }
            (1, None, Some(guest)) => {
                json!({"recipe_id":id,"guest":guest,"state":"unqualified","reason":"recipe_unqualified"})
            }
            (2, Some(recipe), Some(guest)) => {
                json!({"template_id":id,"recipe_id":recipe,"guest":guest,"state":"sealed"})
            }
            (3, Some(recipe), None) => {
                json!({"operation_id":id,"recipe_id":recipe,"state":"building"})
            }
            _ => return Err(STATE_UNAVAILABLE),
        },
    )
}

fn guest_wire(guest: Guest) -> &'static str {
    match guest {
        Guest::UbuntuX86_64 => "ubuntu",
        Guest::WindowsX86_64 => "windows",
    }
}

fn vm_row(status: &VmStatus, gate: &Gate, get: bool) -> Value {
    let ready = status.ready;
    #[cfg(test)]
    let ready = ready
        || (status.state == "running" && gate.fixture.as_ref().is_some_and(|f| f.ready(status.id)));
    let _ = gate;
    let mut value = json!({"vm_id":hex::encode(status.id),"state":status.state,"ready":ready});
    if let Some(template) = status.template {
        value["template_id"] = json!(hex::encode(template));
    }
    if let Some(guest) = status.guest {
        value["guest"] = json!(guest_wire(guest));
    }
    if let Some(expires) = status.expires_at_ms {
        value["expires_at_ms"] = json!(expires);
    }
    if let Some(expired) = status.expired_at_ms {
        value["expired_at_ms"] = json!(expired);
    }
    if get {
        value["snapshots"] = json!([]);
        if let Some(activity) = status.cleanup_activity {
            value["cleanup_activity_id"] = json!(activity);
        }
        if let Some(cleanup) = status.cleanup.and_then(cleanup_wire) {
            value["cleanup"] = json!(cleanup);
        }
    }
    value
}

fn status_label(status: Status) -> &'static str {
    match status {
        Status::Pending => "pending",
        Status::Succeeded => "succeeded",
        Status::Failed => "failed",
        Status::Interrupted => "interrupted",
    }
}

fn operation_row(operation: OperationStatus) -> Value {
    let mut value = receipt(operation.id, operation.expires_at_ms);
    value["action"] = json!(operation.action);
    value["state"] = json!(status_label(operation.state));
    if let Some(stage) = operation.stage {
        value["stage"] = json!(stage);
    }
    if let Some(cleanup) = operation.cleanup.and_then(cleanup_wire) {
        value["cleanup"] = json!(cleanup);
    }
    if let Some(vm) = operation.vm {
        value["vm_id"] = json!(hex::encode(vm));
    }
    if let Some(snapshot) = operation.snapshot {
        value["snapshot_id"] = json!(hex::encode(snapshot));
    }
    if let Some(recipe) = operation.recipe {
        value["recipe_id"] = json!(recipe);
    }
    if let Some(template) = operation.template {
        value["template_id"] = json!(hex::encode(template));
    }
    if let Some(result) = operation.script {
        value["script_status"] = json!(match result {
            ScriptResult::Exited(code) => {
                value["exit_code"] = json!(code);
                "exited"
            }
            ScriptResult::Unavailable => "unavailable",
            ScriptResult::TimedOut => "timed_out",
            ScriptResult::LaunchFailed => "launch_failed",
            ScriptResult::Terminated => "terminated",
        });
    }
    if let Some(reason) = operation.failure {
        value["reason"] = json!(reason.wire());
    }
    value
}

fn action_wire(code: i64) -> Option<&'static str> {
    Some(match code {
        1 => "create",
        2 => "run_script",
        3 => "start",
        4 => "stop",
        5 => "snapshot",
        6 => "restore",
        7 => "expire",
        8 => "extend",
        9 => "seal_template",
        10 => "recover",
        BUILD_ACTION => "template_build",
        STATIC_CREATE_ACTION => "static_create",
        READ_REFUSAL_ACTION => "read",
        HOST_REFUSAL_ACTION => "host_execution",
        PUBLISH_ACTION => "publish",
        UNPUBLISH_ACTION => "unpublish",
        SNAPSHOT_DELETE_ACTION => "snapshot_delete",
        20 => "compose_deploy",
        21 => "compose_start",
        22 => "compose_stop",
        23 => "compose_down",
        COMPOSE_BACKUP_ACTION => "compose_backup",
        _ => return None,
    })
}

fn activity_state_wire(code: i64) -> Option<&'static str> {
    Some(match code {
        0 => "pending",
        1 => "succeeded",
        2 => "failed",
        3 => "interrupted",
        4 => "refused",
        _ => return None,
    })
}

fn activity_row(row: &crate::vm::ActivityReceipt) -> Outcome<Value> {
    let action = action_wire(row.action).ok_or(STATE_UNAVAILABLE)?;
    let state = activity_state_wire(row.state).ok_or(STATE_UNAVAILABLE)?;
    let mut value = json!({"activity_id":row.id,"action":action,"state":state,
        "identity_mode":"local_vm_principal","actor":"agent","started_at_ms":row.started_ms});
    if let Some(finished) = row.finished_ms {
        value["finished_at_ms"] = json!(finished);
    }
    if let Some(vm) = row.vm {
        value["vm_id"] = json!(hex::encode(vm));
    }
    if let Some(id) = row.operation {
        value["operation_id"] = json!(hex::encode(id));
    }
    if let Some(reason) = row.reason {
        value["reason"] = json!(refusal_wire(refusal_code(reason).ok_or(STATE_UNAVAILABLE)?));
    }
    if let Some(failure) = row.publication_failure {
        value["failure_reason"] = json!(failure.wire());
    }
    if let Some(cleanup) = row.cleanup {
        value["cleanup"] = json!(proof_wire(cleanup));
    }
    Ok(value)
}

/// Coordinator steering (2026-11-23): explicit proof maps `true` to
/// `confirmed` and `false` to `cleanup_unconfirmed`; absent proof is omitted.
pub(super) fn proof_wire(confirmed: bool) -> &'static str {
    if confirmed {
        "confirmed"
    } else {
        "cleanup_unconfirmed"
    }
}

/// Closed projection of a store cleanup label. `pending` is the current VM
/// teardown state, never operation proof; any other label is omitted.
fn cleanup_wire(label: &str) -> Option<&'static str> {
    match label {
        "confirmed" => Some(proof_wire(true)),
        "unconfirmed" => Some(proof_wire(false)),
        "pending" => Some("pending"),
        _ => None,
    }
}
