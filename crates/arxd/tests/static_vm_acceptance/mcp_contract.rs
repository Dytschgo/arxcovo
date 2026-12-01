//! Static VM tool discovery, refusal mapping, and evidence projections.

use super::*;

#[test]
fn discovery_enforces_static_compose_schemas_and_forbids_delete_tools() {
    assert_eq!(discover(Err(Failure::Discovery)), Err(Failure::Discovery));
    let mut tools: Vec<_> = schemas()
        .into_iter()
        .map(|(name, schema)| json!({"name":name,"inputSchema":schema}))
        .collect();
    assert_eq!(discover(Ok(json!({"tools":tools}))), Ok(()));

    // Duplicate tool fails.
    tools.push(tools[0].clone());
    assert_eq!(
        discover(Ok(json!({"tools":tools}))),
        Err(Failure::Discovery)
    );
    tools.pop();

    // Schema drift fails.
    let backup_idx = tools
        .iter()
        .position(|t| t["name"] == "compose_backup")
        .unwrap();
    tools[backup_idx]["inputSchema"]["additionalProperties"] = json!(true);
    assert_eq!(
        discover(Ok(json!({"tools":tools}))),
        Err(Failure::SchemaChanged("compose_backup"))
    );
    tools[backup_idx]["inputSchema"]["additionalProperties"] = json!(false);

    // Removing any required tool fails.
    for required in [
        "static_vm_create",
        "compose_deploy",
        "compose_backup",
        "publish_site",
        "publish_status",
        "vm_snapshot_delete",
    ] {
        let pruned: Vec<_> = tools
            .iter()
            .filter(|t| t["name"] != required)
            .cloned()
            .collect();
        assert_eq!(
            discover(Ok(json!({"tools":pruned}))),
            Err(Failure::MissingTool(required))
        );
    }

    // Exposing any forbidden agent delete/restore/host tool fails closed.
    for forbidden in FORBIDDEN_TOOLS {
        let mut exposed = tools.clone();
        exposed.push(json!({"name":forbidden,"inputSchema":{"type":"object"}}));
        assert_eq!(
            discover(Ok(json!({"tools":exposed}))),
            Err(Failure::ForbiddenToolExposed(forbidden))
        );
    }
}

#[test]
fn refusal_mapping_preserves_closed_reasons_and_redacts_unknown_values() {
    let closed = |r: &str| json!({"capability":{"available":false,"reason":r}});
    for expected in [
        "qualification_missing",
        "network_fence_unverified",
        "disabled",
        "unsupported_platform",
    ] {
        assert_eq!(
            assert_admitted(&closed(expected)),
            Err(Failure::AdmissionClosed(expected))
        );
    }
    assert_eq!(
        assert_admitted(&closed(r"D:\private\secret.dpapi")),
        Err(Failure::AdmissionClosed("unrecognized_refusal"))
    );
    assert!(assert_admitted(&json!({"capability":{"available":"true"}})).is_err());

    assert_eq!(
        assert_refused(
            &json!({"ok":false,"reason":"public_sites_disabled"}),
            "public_sites_disabled"
        ),
        Ok("public_sites_disabled")
    );
    assert_eq!(
        assert_refused(
            &json!({"ok":true,"operation_id":"aa".repeat(16)}),
            "public_sites_disabled"
        ),
        Err(Failure::RefusalMismatch("public_sites_disabled"))
    );
    assert_eq!(
        assert_refused(
            &json!({"ok":false,"reason":"not_found"}),
            "static_delete_forbidden"
        ),
        Err(Failure::RefusalMismatch("not_found"))
    );
    assert_eq!(
        assert_refused(
            &json!({"ok":false,"reason":r"D:\private\leak"}),
            "static_delete_forbidden"
        ),
        Err(Failure::RefusalMismatch("unrecognized_refusal"))
    );

    for (tool, expected) in [
        ("static_vm_delete", "static_delete_forbidden"),
        ("vm_delete", "static_delete_forbidden"),
        ("backup_delete", "static_delete_forbidden"),
        ("vm_backup_delete", "static_delete_forbidden"),
        ("compose_backup_delete", "static_backup_delete_forbidden"),
        ("compose_volume_delete", "static_backup_delete_forbidden"),
        ("compose_project_delete", "static_backup_delete_forbidden"),
        ("compose_backup_restore", "static_backup_delete_forbidden"),
        ("vm_snapshot_delete", "static_backup_delete_forbidden"),
        ("run_command", "host_execution_disabled"),
        ("discover_tools", "host_execution_disabled"),
    ] {
        assert_eq!(expected_delete_refusal(tool), Ok(expected));
        assert_eq!(
            assert_refused(&json!({"ok":false,"reason":expected}), expected),
            Ok(expected)
        );
    }
    assert!(expected_delete_refusal("unknown_tool").is_err());
}

#[test]
fn evidence_projections_drop_hostnames_passwords_paths_ips_and_scripts() {
    let op = operation_evidence(&json!({
        "operation_id": "aa".repeat(16),
        "vm_id": "bb".repeat(16),
        "backup_id": "cc".repeat(16),
        "action": "compose_backup",
        "state": "succeeded",
        "size_bytes": 4096,
        "sha256": "dd".repeat(32),
        "hostname": "calm.example.invalid",
        "admin_password": "secret-admin-canary",
        "script": "curl https://secret",
        "path": r"D:\acceptance\private\secret.dpapi",
        "reason": r"D:\acceptance\private\leak"
    }));
    assert_eq!(
        op,
        json!({
            "action": "compose_backup",
            "state": "succeeded",
            "size_bytes": 4096,
            "sha256": "dd".repeat(32),
        })
    );

    let pub_ev = publish_status_evidence(&json!({
        "vm_id": "bb".repeat(16),
        "phase": "unpublished",
        "host_count": 0,
        "hosts": [],
        "hostname": "calm.example.invalid",
        "tunnel_id": "secret-tunnel"
    }));
    assert_eq!(pub_ev, json!({"phase": "unpublished", "host_count": 0}));

    let compose_ev = compose_status_evidence(&json!({
        "desired": "started",
        "revision": 2,
        "current_boot": true,
        "operation_id": null,
        "recovery": null,
        "observed": {"secret": "admin-canary"}
    }));
    assert_eq!(
        compose_ev,
        json!({"desired": "started", "revision": 2, "current_boot": true, "recovery_required": false})
    );

    let bundle = json!({"op": op, "pub": pub_ev, "compose": compose_ev});
    assert_evidence_sanitized(
        &bundle,
        &[
            "calm.example.invalid",
            "secret-admin-canary",
            r"D:\acceptance",
            "secret-tunnel",
            "admin-canary",
        ],
    )
    .unwrap();
    assert_eq!(
        assert_evidence_sanitized(
            &json!({"leaked": "calm.example.invalid"}),
            &["calm.example.invalid"]
        ),
        Err(Failure::Check("evidence_sanitization_leak"))
    );
}
