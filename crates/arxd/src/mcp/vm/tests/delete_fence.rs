const PROTECTED_DELETE_NAMES: [([&str; 4], &str, Refusal); 2] = [
    (
        [
            "static_vm_delete",
            "vm_delete",
            "backup_delete",
            "vm_backup_delete",
        ],
        "static_delete_forbidden",
        Refusal::StaticDeleteForbidden,
    ),
    (
        [
            "compose_backup_delete",
            "compose_volume_delete",
            "compose_project_delete",
            "compose_backup_restore",
        ],
        "static_backup_delete_forbidden",
        Refusal::StaticBackupDeleteForbidden,
    ),
];

#[test]
fn foreground_delete_fence_refuses_only_protected_names() {
    let registered = ToolName::ALL
        .into_iter()
        .map(ToolName::name)
        .map(std::borrow::Cow::Borrowed)
        .chain(crate::vault::mcp::tools().map(|tool| tool.name));
    for name in registered {
        assert_eq!(delete_fence::refusal(&name), None, "registered tool {name}");
    }
    for (names, _, code) in PROTECTED_DELETE_NAMES {
        for name in names {
            assert_eq!(
                delete_fence::refusal(name),
                Some(code),
                "protected tool {name}"
            );
            assert_eq!(delete_fence::refusal(&name.to_ascii_uppercase()), None);
        }
    }
}

#[tokio::test]
async fn foreground_delete_fence_keeps_exact_refusals_and_leaves_shared_tools_routable() {
    let mut h = Harness::start(false, false).await;
    let agent = h.client(0).await;
    for (names, reason, _) in PROTECTED_DELETE_NAMES {
        for name in names {
            let reply = call(&agent, name, json!({"vm_id":false})).await;
            assert_eq!(reply, json!({"ok":false,"reason":reason}), "{name}");
        }
    }
    let audit = h.audit();
    assert_eq!(audit.len(), 8);
    assert!(audit.iter().all(|row| row.action == HOST_REFUSAL_ACTION
        && row.vm.is_none()
        && row.operation.is_none()));
    for (names, _, code) in PROTECTED_DELETE_NAMES {
        assert_eq!(
            audit
                .iter()
                .filter(|row| row.reason == Some(code as i64))
                .count(),
            names.len()
        );
    }

    assert_eq!(call(&agent, "static_vm_list", json!({})).await["ok"], true);
    for (name, args, reason) in [
        ("compose_backup", json!({}), "invalid"),
        (
            "vm_snapshot_delete",
            json!({"vm_id":"01".repeat(16),"snapshot_id":"02".repeat(16),"request_id":key(6000)}),
            "not_found",
        ),
        ("compose_backup_remove", json!({}), "unknown_tool"),
    ] {
        assert_eq!(
            call(&agent, name, args).await,
            json!({"ok":false,"reason":reason}),
            "{name}"
        );
    }
    drop(agent);
    h.shutdown().await.unwrap();
}
