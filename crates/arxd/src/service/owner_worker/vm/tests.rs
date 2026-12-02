//! ADR 0086 PR 5: the VM request set and the shape checks on worker replies.
use super::*;
use crate::mcp::vm::{call_forwarded, tests::idle_supervisor};
use serde_json::json;

fn tool(principal: &str, name: &str, arguments: &Value) -> VmOperation {
    VmOperation::Tool {
        principal: principal.into(),
        name: name.into(),
        arguments: arguments.as_object().unwrap().clone(),
    }
}
fn row(id: &str) -> CatalogVm {
    CatalogVm {
        id: id.into(),
        template: "0f".repeat(16),
        guest: CatalogGuest::WindowsX86_64,
        state: CatalogState::Stopped,
        expires_at_ms: 1,
        cpus: None,
        memory: None,
        disk: 0,
        snapshots: Vec::new(),
    }
}

#[test]
fn forwarded_tools_are_the_foreground_vm_set_without_any_static_or_backup_delete() {
    let names: Vec<String> = crate::mcp::vm::forwarded_tools()
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect();
    assert_eq!(names.len(), 27);
    assert!(names.iter().all(|name| forwarded(name)));
    // The service serves its own inventory and activity.
    for own in ["list_hosts", "list_activity"] {
        assert!(!forwarded(own), "{own}");
    }
    // The only delete is a TEST restore point; the controller refuses it for
    // static VMs. No name deletes a static VM, a backup or a VM outright.
    let deletes: Vec<&String> = names.iter().filter(|n| n.contains("delete")).collect();
    assert_eq!(deletes, ["vm_snapshot_delete"]);
    for refused in [
        "static_vm_delete",
        "static_vm_destroy",
        "compose_backup_delete",
        "backup_delete",
        "vm_delete",
        "vm_destroy",
        "VM_CATALOG",
        "",
    ] {
        assert!(!forwarded(refused), "{refused}");
        assert!(!tool("agent", refused, &json!({})).valid(), "{refused}");
    }
}

#[test]
fn static_vm_and_backup_maintenance_names_never_reach_dispatch() {
    let state = crate::service::application::tests::private_temp();
    let connection = idle_supervisor(&state).connection("agent".into());
    let inventory = connection.inventory();

    for name in [
        "static_vm_delete",
        "vm_delete",
        "backup_delete",
        "vm_backup_delete",
        "compose_backup_delete",
        "compose_volume_delete",
        "compose_project_delete",
        "compose_backup_restore",
        "backup-retire",
        "backup_retire",
        "compose_backup_retire",
    ] {
        let (ok, value) = call_forwarded(&inventory, name, Default::default(), &|| {
            panic!("{name} reached VM dispatch");
        });
        assert!(!ok, "{name}");
        assert_eq!(Value::Object(value), json!({"reason":"invalid"}), "{name}");
    }
}

#[test]
fn forwarded_replies_keep_success_and_refusal_in_the_worker_envelope() {
    let state = crate::service::application::tests::private_temp();
    let connection = idle_supervisor(&state).connection("agent".into());
    let inventory = connection.inventory();
    let (ok, value) = call_forwarded(&inventory, "vm_list", Default::default(), &|| false);
    assert!(ok);
    assert_eq!(value.get("entries"), Some(&json!([])));
    assert!(!value.contains_key("ok"));

    // The shared snapshot-delete name reaches the foreground and returns
    // its typed refusal for an unknown VM and restore point.
    let now_ms = std::time::UNIX_EPOCH.elapsed().unwrap().as_millis();
    let arguments = json!({
        "vm_id":"01".repeat(16),
        "snapshot_id":"02".repeat(16),
        "request_id":format!("{now_ms:016x}0000000000000001"),
    });
    let (ok, value) = call_forwarded(
        &inventory,
        "vm_snapshot_delete",
        arguments.as_object().unwrap().clone(),
        &|| false,
    );
    assert!(!ok);
    assert_eq!(Value::Object(value), json!({"reason":"not_found"}));
}

#[test]
fn vm_requests_are_validated_before_dispatch() {
    assert!(tool("agent-1", "vm_catalog", &json!({})).valid());
    assert!(VmOperation::Catalog { vm: None }.valid());
    assert!(
        VmOperation::Catalog {
            vm: Some("ab".repeat(16))
        }
        .valid()
    );
    for principal in ["", "arxd", "ARXD", "a b", "a/b", &"a".repeat(65)] {
        assert!(
            !tool(principal, "vm_catalog", &json!({})).valid(),
            "{principal:?}"
        );
    }
    let script = json!({"vm_id":"ab".repeat(16),"request_id":"cd".repeat(16),
        "script":"\u{1}".repeat(4096)});
    // The largest guest script fits, fully escaped.
    assert!(tool("agent", "vm_run_script", &script).valid());
    let oversized = json!({"script":"a".repeat(VM_ARGUMENTS)});
    assert!(!tool("agent", "vm_run_script", &oversized).valid());
    let mut deep = json!(1);
    for _ in 0..=MAX_DEPTH {
        deep = json!([deep]);
    }
    assert!(!tool("agent", "vm_list", &json!({ "cursor": deep })).valid());
    for id in ["AB".repeat(16), "ab".repeat(15), "zz".repeat(16)] {
        assert!(!VmOperation::Catalog { vm: Some(id) }.valid());
    }
}

#[test]
fn worker_replies_must_match_their_request_and_carry_only_inert_data() {
    let list = tool("agent", "vm_list", &json!({}));
    let all = VmOperation::Catalog { vm: None };
    let ok = |value: Value| VmOutput::Tool {
        ok: true,
        value: value.as_object().unwrap().clone(),
    };
    let refusal = |value: Value| VmOutput::Tool {
        ok: false,
        value: value.as_object().unwrap().clone(),
    };
    assert!(ok(json!({"vms":[]})).validate(&list).is_ok());
    assert!(
        refusal(json!({"reason":"not_found"}))
            .validate(&list)
            .is_ok()
    );
    assert!(
        refusal(json!({"reason":"cleanup_unconfirmed","retryable":true,"retry_after_ms":30000}))
            .validate(&list)
            .is_ok()
    );
    for bad in [
        ok(json!({"ok":true})),
        refusal(json!({})),
        refusal(json!({"reason":"Not Found"})),
        refusal(json!({"reason":"not_found","path":"C:\\state"})),
        refusal(json!({"reason":"not_found","retryable":"yes"})),
    ] {
        assert_eq!(bad.validate(&list), Err(Refusal::Protocol), "{bad:?}");
    }
    let catalog = |vms: Vec<CatalogVm>| VmOutput::Catalog {
        vms,
        truncated: false,
    };
    assert!(
        catalog(vec![row(&"01".repeat(16)), row(&"02".repeat(16))])
            .validate(&all)
            .is_ok()
    );
    // Kind mismatches, order, identity and bounds.
    assert!(catalog(vec![]).validate(&list).is_err());
    assert!(ok(json!({})).validate(&all).is_err());
    assert!(
        catalog(vec![row(&"02".repeat(16)), row(&"01".repeat(16))])
            .validate(&all)
            .is_err()
    );
    assert!(
        catalog(vec![row(&"01".repeat(16)), row(&"01".repeat(16))])
            .validate(&all)
            .is_err()
    );
    let one = VmOperation::Catalog {
        vm: Some("01".repeat(16)),
    };
    assert!(catalog(vec![row(&"01".repeat(16))]).validate(&one).is_ok());
    assert!(catalog(vec![row(&"02".repeat(16))]).validate(&one).is_err());
    assert!(catalog(vec![row("not-hex")]).validate(&all).is_err());
    let rows = (0..=CATALOG_VMS)
        .map(|n| row(&format!("{n:032x}")))
        .collect();
    assert!(catalog(rows).validate(&all).is_err());
    let mut snapshots = row(&"01".repeat(16));
    snapshots.snapshots = (0..=CATALOG_SNAPSHOTS)
        .map(|n| CatalogSnapshot {
            id: format!("{n:032x}"),
            created_at_ms: None,
            size: None,
        })
        .collect();
    assert!(catalog(vec![snapshots]).validate(&all).is_err());
}

#[test]
fn replies_parse_strictly() {
    let good = json!({"catalog":{"vms":[{"id":"01".repeat(16),"template":"02".repeat(16),
        "guest":"ubuntu_x86_64","state":"running","expires_at_ms":5,"cpus":2,"memory":3,
        "disk":4,"snapshots":[]}],"truncated":false}});
    assert!(serde_json::from_value::<VmOutput>(good.clone()).is_ok());
    for (pointer, value) in [
        ("/catalog/vms/0/path", json!("C:\\state")),
        ("/catalog/vms/0/state", json!("paused")),
        ("/catalog/vms/0/guest", json!("macos")),
        ("/catalog/handle", json!(4)),
    ] {
        let mut bad = good.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        bad.pointer_mut(parent).unwrap()[key] = value;
        assert!(
            serde_json::from_value::<VmOutput>(bad).is_err(),
            "{pointer}"
        );
    }
    assert!(
        serde_json::from_value::<VmOperation>(json!({"tool":{"principal":"a",
        "name":"vm_list","arguments":{},"handle":1}}))
        .is_err()
    );
}

#[test]
fn catalog_pages_are_bounded_and_mark_truncation() {
    let dashboard = |n: usize, snapshots: usize| DashboardVm {
        id: u128::try_from(n).unwrap().to_be_bytes(),
        template: [7; 16],
        guest: Guest::UbuntuX86_64,
        state: "running",
        expires_at_ms: 9,
        cpus: Some(1),
        memory: Some(2),
        disk: 3,
        snapshots: (0..snapshots)
            .map(|s| crate::store::vm::DashboardSnapshot {
                id: u128::try_from(s).unwrap().to_be_bytes(),
                created_at_ms: Some(1),
                size: Some(2),
            })
            .collect(),
    };
    let (page, truncated) = catalog_page(vec![dashboard(1, 2)]).unwrap();
    assert!(!truncated);
    let back = page[0].clone().into_dashboard().unwrap();
    assert_eq!((back.id, back.snapshots.len()), (dashboard(1, 0).id, 2));
    let (page, truncated) =
        catalog_page((0..=CATALOG_VMS).map(|n| dashboard(n, 0)).collect()).unwrap();
    assert!(truncated && page.len() == CATALOG_VMS);
    let (page, truncated) = catalog_page(vec![dashboard(1, CATALOG_SNAPSHOTS + 1)]).unwrap();
    assert!(truncated && page[0].snapshots.len() == CATALOG_SNAPSHOTS);
    let output = VmOutput::Catalog {
        vms: page,
        truncated,
    };
    assert!(output.validate(&VmOperation::Catalog { vm: None }).is_ok());
}
