use super::{Refusal, TestJob, Vault, VaultTester, mcp, utc_ms};
use crate::{service::application::tests::private_temp, vm::UbuntuRecipe};
use arx_guest::{MAX_SCRIPT, ScriptOutcome};
use rmcp::model::Tool;
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};

const OWNER: &str = "vault-mcp-owner";
const ID_PATTERN: &str = "^[a-f0-9]{32}$";
const PAGE_CURSOR_PATTERN: &str = "^[a-f0-9]{82}$";

#[derive(Default)]
struct CaptureTester(Mutex<Option<TestJob>>);

impl VaultTester for CaptureTester {
    fn enqueue(&self, job: TestJob) {
        assert!(self.0.lock().unwrap().replace(job).is_none());
    }
}

impl CaptureTester {
    fn take(&self) -> TestJob {
        self.0.lock().unwrap().take().unwrap()
    }

    fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_none()
    }
}

fn obj(value: Value) -> Map<String, Value> {
    let Value::Object(map) = value else {
        panic!("JSON object");
    };
    map
}

fn request_id(nonce: u64) -> String {
    let now = utc_ms().unwrap();
    format!("{now:016x}{nonce:016x}")
}

fn open_vault(tester: Option<Arc<dyn VaultTester>>) -> (tempfile::TempDir, Arc<Vault>) {
    let dir = private_temp();
    let vault = Vault::open(dir.path(), tester, utc_ms().unwrap()).unwrap();
    (dir, vault)
}

#[test]
fn tools_and_schemas_enforce_closed_objects_patterns_and_required_fields() {
    let tools: Vec<Tool> = mcp::tools().collect();
    let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_ref()).collect();
    assert_eq!(
        names,
        vec![
            "vault_list",
            "vault_get",
            "vault_add_version",
            "vault_test_version",
            "vault_activate",
            "vault_history",
            "template_tools",
        ]
    );

    let page_props = json!({
        "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 20},
        "cursor": {"type": "string", "pattern": PAGE_CURSOR_PATTERN},
    });
    let id_prop = json!({"type": "string", "pattern": ID_PATTERN});
    let expected: [(&str, Option<Value>, Value); 7] = [
        ("vault_list", None, page_props.clone()),
        (
            "vault_get",
            Some(json!(["version_id"])),
            json!({
                "version_id": id_prop,
                "include_content": {"type": "boolean", "default": false},
            }),
        ),
        (
            "vault_add_version",
            Some(json!(["os", "name", "script", "request_id"])),
            json!({
                "os": {"type": "string", "enum": ["windows", "ubuntu"]},
                "name": {"type": "string", "pattern": "^[a-z0-9_-]{1,48}$"},
                "script": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SCRIPT,
                    "description": "At most 4096 UTF-8 bytes, with no NUL",
                },
                "request_id": id_prop,
            }),
        ),
        (
            "vault_test_version",
            Some(json!(["version_id", "request_id"])),
            json!({"version_id": id_prop, "request_id": id_prop}),
        ),
        (
            "vault_activate",
            Some(json!(["version_id", "request_id"])),
            json!({"version_id": id_prop, "request_id": id_prop}),
        ),
        (
            "vault_history",
            Some(json!(["script_id"])),
            json!({
                "limit": page_props["limit"],
                "cursor": page_props["cursor"],
                "script_id": id_prop,
            }),
        ),
        ("template_tools", None, json!({})),
    ];

    for (tool, (name, required, properties)) in tools.iter().zip(expected) {
        assert_eq!(tool.name.as_ref(), name);
        assert!(tool.description.as_deref().is_some_and(|d| !d.is_empty()));
        let schema = tool.input_schema.as_ref();
        assert_eq!(schema.get("type"), Some(&json!("object")));
        assert_eq!(schema.get("additionalProperties"), Some(&json!(false)));
        assert_eq!(schema.get("properties"), Some(&properties));
        assert_eq!(schema.get("required"), required.as_ref());
    }
}

#[test]
fn extend_activity_schema_adds_closed_vault_audit_branch() {
    let legacy = obj(json!({
        "type": "object",
        "properties": {"limit": {"type": "integer"}},
        "additionalProperties": false,
    }));
    let mut tool = Tool::new("list_activity", "Legacy activity", Arc::new(legacy.clone()));

    mcp::extend_activity_schema(&mut tool);

    assert_eq!(
        tool.description.as_deref(),
        Some("Read caller-scoped activity. Use source vault for vault mutations and test results.")
    );
    let schema = tool.input_schema.as_ref();
    assert_eq!(schema.get("type"), Some(&json!("object")));
    assert_eq!(schema.len(), 2);
    let branches = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .expect("oneOf branches");
    assert_eq!(branches.len(), 2);
    assert_eq!(branches[0], Value::Object(legacy));
    assert_eq!(
        branches[1],
        json!({
            "type": "object",
            "properties": {
                "source": {"const": "vault"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 20},
                "cursor": {"type": "string", "pattern": PAGE_CURSOR_PATTERN},
            },
            "additionalProperties": false,
            "required": ["source"],
        })
    );
}

#[test]
fn handles_routes_only_vault_tools_and_sourced_list_activity() {
    let empty = Map::new();
    let sourced_vault = obj(json!({"source": "vault"}));
    let sourced_other = obj(json!({"source": "other"}));
    let limit_only = obj(json!({"limit": 5}));

    for name in [
        "vault_list",
        "vault_get",
        "vault_add_version",
        "vault_test_version",
        "vault_activate",
        "vault_history",
        "template_tools",
    ] {
        assert!(mcp::handles(name, None), "{name} without args");
        assert!(mcp::handles(name, Some(&empty)), "{name} with empty args");
        assert!(
            mcp::handles(name, Some(&sourced_vault)),
            "{name} with sourced args"
        );
    }

    assert!(!mcp::handles("list_activity", None));
    assert!(!mcp::handles("list_activity", Some(&empty)));
    assert!(!mcp::handles("list_activity", Some(&limit_only)));
    assert!(mcp::handles("list_activity", Some(&sourced_vault)));
    assert!(mcp::handles("list_activity", Some(&sourced_other)));

    for unrelated in ["", "vm_list", "vault_delete", "activity"] {
        assert!(!mcp::handles(unrelated, None));
        assert!(!mcp::handles(unrelated, Some(&empty)));
        assert!(!mcp::handles(unrelated, Some(&sourced_vault)));
    }
}

#[test]
fn invoke_returns_template_inventory_only_for_empty_args() {
    let (_dir, vault) = open_vault(None);

    let inventory = mcp::invoke(&vault, OWNER, "template_tools", Map::new(), None).unwrap();
    assert_eq!(
        inventory,
        json!({
            "entries": [
                {
                    "os": "ubuntu",
                    "arch": "x86_64",
                    "recipe": UbuntuRecipe::ID,
                    "inventory": "declared",
                    "tools": ["arx-guest"],
                },
                {
                    "os": "windows",
                    "inventory": "unavailable",
                    "reason": "recipe_unavailable",
                },
            ]
        })
    );
    assert_eq!(
        mcp::invoke(
            &vault,
            OWNER,
            "template_tools",
            obj(json!({"extra": 1})),
            None
        ),
        Err(Refusal::Invalid)
    );
}

#[test]
fn invoke_runs_add_test_and_activate_lifecycle() {
    let tester = Arc::new(CaptureTester::default());
    let (_dir, vault) = open_vault(Some(tester.clone()));

    let add_req = request_id(1);
    let add_args = obj(json!({
        "os": "ubuntu",
        "name": "build_01-a",
        "script": "exit 0",
        "request_id": add_req,
    }));
    let added = mcp::invoke(&vault, OWNER, "vault_add_version", add_args.clone(), None).unwrap();
    let version_id = added["version_id"].as_str().unwrap().to_owned();
    assert_eq!(
        mcp::invoke(&vault, OWNER, "vault_add_version", add_args, None).unwrap(),
        added
    );
    assert_eq!(
        mcp::invoke(
            &vault,
            OWNER,
            "vault_add_version",
            obj(json!({
                "os": "ubuntu",
                "name": "build_01-a",
                "script": "exit 1",
                "request_id": add_req,
            })),
            None,
        ),
        Err(Refusal::KeyCollision)
    );

    assert_eq!(
        mcp::invoke(
            &vault,
            OWNER,
            "vault_test_version",
            obj(json!({"version_id": version_id, "request_id": request_id(2)})),
            Some(Refusal::VmAdmissionClosed),
        ),
        Err(Refusal::VmAdmissionClosed)
    );
    assert!(tester.is_empty());

    let queued = mcp::invoke(
        &vault,
        OWNER,
        "vault_test_version",
        obj(json!({"version_id": version_id, "request_id": request_id(3)})),
        None,
    )
    .unwrap();
    assert_eq!(queued["version_id"], version_id);
    tester
        .take()
        .complete(ScriptOutcome::Exited { exit_code: 0 }, true)
        .unwrap();

    let activated = mcp::invoke(
        &vault,
        OWNER,
        "vault_activate",
        obj(json!({"version_id": version_id, "request_id": request_id(4)})),
        None,
    )
    .unwrap();
    assert_eq!(activated["version_id"], version_id);
    let active_row = mcp::invoke(
        &vault,
        OWNER,
        "vault_get",
        obj(json!({"version_id": version_id})),
        None,
    )
    .unwrap();
    assert_eq!(active_row["state"], "active");
}

#[test]
fn invoke_reads_versions_lists_history_and_vault_audit() {
    let (_dir, vault) = open_vault(None);
    let first = mcp::invoke(
        &vault,
        OWNER,
        "vault_add_version",
        obj(json!({
            "os": "ubuntu",
            "name": "script-one",
            "script": "echo one",
            "request_id": request_id(5),
        })),
        None,
    )
    .unwrap();
    let second = mcp::invoke(
        &vault,
        OWNER,
        "vault_add_version",
        obj(json!({
            "os": "windows",
            "name": "script-two",
            "script": "echo two",
            "request_id": request_id(6),
        })),
        None,
    )
    .unwrap();
    let version_id = first["version_id"].as_str().unwrap().to_owned();
    assert_ne!(second["version_id"], first["version_id"]);

    let metadata = mcp::invoke(
        &vault,
        OWNER,
        "vault_get",
        obj(json!({"version_id": version_id})),
        None,
    )
    .unwrap();
    assert!(metadata.get("content").is_none());
    let script_id = metadata["script_id"].as_str().unwrap().to_owned();

    let with_content = mcp::invoke(
        &vault,
        OWNER,
        "vault_get",
        obj(json!({"version_id": version_id, "include_content": true})),
        None,
    )
    .unwrap();
    assert_eq!(with_content["content"], "echo one");

    let page_one =
        mcp::invoke(&vault, OWNER, "vault_list", obj(json!({"limit": 1})), None).unwrap();
    let cursor = page_one["next_cursor"].as_str().unwrap().to_owned();
    let page_two = mcp::invoke(
        &vault,
        OWNER,
        "vault_list",
        obj(json!({"limit": 1, "cursor": cursor})),
        None,
    )
    .unwrap();
    assert_eq!(page_two["entries"][0]["script_id"], script_id);

    let history = mcp::invoke(
        &vault,
        OWNER,
        "vault_history",
        obj(json!({"script_id": script_id, "limit": 5})),
        None,
    )
    .unwrap();
    assert_eq!(history["entries"][0]["version_id"], version_id);

    let audit = mcp::invoke(
        &vault,
        OWNER,
        "list_activity",
        obj(json!({"source": "vault", "limit": 10})),
        None,
    )
    .unwrap();
    assert_eq!(audit["activities"].as_array().unwrap().len(), 2);
}

#[test]
fn invoke_rejects_invalid_principals_nulls_and_unknown_fields() {
    let (_dir, vault) = open_vault(None);
    let req = request_id(10);
    let added = mcp::invoke(
        &vault,
        OWNER,
        "vault_add_version",
        obj(json!({
            "os": "windows",
            "name": "a",
            "script": "x".repeat(MAX_SCRIPT),
            "request_id": req,
        })),
        None,
    )
    .unwrap();
    let version_id = added["version_id"].as_str().unwrap().to_owned();
    let script_id = mcp::invoke(
        &vault,
        OWNER,
        "vault_get",
        obj(json!({"version_id": version_id})),
        None,
    )
    .unwrap()["script_id"]
        .as_str()
        .unwrap()
        .to_owned();

    for bad_owner in ["", "../escape", "bad principal", &"a".repeat(65)] {
        assert_eq!(
            mcp::invoke(&vault, bad_owner, "vault_list", Map::new(), None),
            Err(Refusal::Invalid)
        );
        assert_eq!(
            mcp::invoke(&vault, bad_owner, "template_tools", Map::new(), None),
            Err(Refusal::Invalid)
        );
    }

    for (tool, bad_args) in [
        ("vault_list", json!({"cursor": null})),
        ("vault_list", json!({"limit": null})),
        ("vault_list", json!({"unknown": 1})),
        (
            "vault_get",
            json!({"version_id": version_id, "include_content": null}),
        ),
        ("vault_get", json!({"version_id": version_id, "extra": 1})),
        (
            "vault_history",
            json!({"script_id": script_id, "cursor": null}),
        ),
        (
            "vault_history",
            json!({"script_id": script_id, "extra": true}),
        ),
        ("list_activity", json!({"source": "vault", "cursor": null})),
        ("list_activity", json!({"source": "vault", "extra": 1})),
        ("list_activity", json!({"source": "other"})),
        ("list_activity", json!({"source": null})),
        ("list_activity", json!({"source": 1})),
        ("list_activity", json!({})),
        ("unknown_tool", json!({})),
    ] {
        assert_eq!(
            mcp::invoke(&vault, OWNER, tool, obj(bad_args.clone()), None),
            Err(Refusal::Invalid),
            "{tool} with {bad_args}"
        );
    }
}

#[test]
fn invoke_rejects_bad_write_and_read_argument_bounds() {
    let (_dir, vault) = open_vault(None);
    let valid_id = "0123456789abcdef0123456789abcdef";
    let bad_hex = "0123456789ABCDEF0123456789ABCDEF";
    let valid_req = request_id(20);
    let long_name = "a".repeat(49);
    let overlong_script = "x".repeat(MAX_SCRIPT + 1);

    for (tool, bad_args) in [
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": "", "script": "exit 0", "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": "Build", "script": "exit 0", "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": "../escape", "script": "exit 0", "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": long_name, "script": "exit 0", "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": "ok", "script": "", "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": "ok", "script": "echo\0nul", "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": "ok", "script": overlong_script, "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "macos", "name": "ok", "script": "exit 0", "request_id": valid_req}),
        ),
        (
            "vault_add_version",
            json!({"os": "ubuntu", "name": "ok", "script": "exit 0", "request_id": bad_hex}),
        ),
        (
            "vault_add_version",
            json!({
                "os": "ubuntu",
                "name": "ok",
                "script": "exit 0",
                "request_id": valid_req,
                "extra": false,
            }),
        ),
        (
            "vault_test_version",
            json!({"version_id": valid_id, "request_id": bad_hex}),
        ),
        (
            "vault_test_version",
            json!({"version_id": bad_hex, "request_id": valid_req}),
        ),
        (
            "vault_test_version",
            json!({"version_id": valid_id, "request_id": valid_req, "extra": 1}),
        ),
        (
            "vault_activate",
            json!({"version_id": valid_id, "request_id": bad_hex}),
        ),
        (
            "vault_activate",
            json!({"version_id": bad_hex, "request_id": valid_req}),
        ),
        (
            "vault_activate",
            json!({"version_id": valid_id, "request_id": valid_req, "extra": 1}),
        ),
        ("vault_get", json!({})),
        ("vault_get", json!({"version_id": bad_hex})),
        (
            "vault_get",
            json!({"version_id": valid_id, "include_content": 1}),
        ),
        ("vault_history", json!({})),
        ("vault_history", json!({"script_id": 123})),
        ("vault_history", json!({"script_id": bad_hex})),
    ] {
        assert_eq!(
            mcp::invoke(&vault, OWNER, tool, obj(bad_args.clone()), None),
            Err(Refusal::Invalid),
            "{tool} with {bad_args}"
        );
    }
}

#[test]
fn call_wraps_ok_and_error_structured_envelopes() {
    let (_dir, vault) = open_vault(None);

    let ok_reply = mcp::call(&vault, OWNER, "template_tools", Map::new(), None);
    assert_ne!(ok_reply.is_error, Some(true));
    let ok_body = ok_reply.structured_content.expect("structured ok payload");
    assert_eq!(ok_body["ok"], true);
    assert_eq!(ok_body["entries"][0]["recipe"], UbuntuRecipe::ID);
    assert_eq!(ok_body["entries"][1]["reason"], "recipe_unavailable");

    let added = mcp::call(
        &vault,
        OWNER,
        "vault_add_version",
        obj(json!({
            "os": "ubuntu",
            "name": "envelope",
            "script": "exit 0",
            "request_id": request_id(30),
        })),
        None,
    );
    assert_ne!(added.is_error, Some(true));
    let added_body = added.structured_content.expect("structured add payload");
    assert_eq!(added_body["ok"], true);
    let version_id = added_body["version_id"].as_str().unwrap().to_owned();

    let invalid = mcp::call(&vault, OWNER, "unknown_tool", Map::new(), None);
    assert_eq!(invalid.is_error, Some(true));
    assert_eq!(
        invalid.structured_content,
        Some(json!({"ok": false, "reason": "invalid"}))
    );

    let refused = mcp::call(
        &vault,
        OWNER,
        "vault_test_version",
        obj(json!({"version_id": version_id, "request_id": request_id(31)})),
        Some(Refusal::VmAdmissionClosed),
    );
    assert_eq!(refused.is_error, Some(true));
    assert_eq!(
        refused.structured_content,
        Some(json!({"ok": false, "reason": "vm_admission_closed"}))
    );
}
