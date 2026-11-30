//! ADR 0086 PR 5: the worker's real VM host over a real owner VM config and
//! VM state. These run as the test user, which stands in for the owner.
use super::*;
use crate::service::owner_worker::{
    Operation, Settings,
    protocol::{Output, Runner},
    vm::{VmOperation, VmOutput},
};
use serde_json::json;
use std::path::PathBuf;

const STATIC_ID: &str = "01010101010101010101010101010101";

/// A private file the foreground loader accepts: owner-only, as the owner.
fn private_file(path: &Path, body: &[u8]) {
    std::fs::write(path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    crate::dashboard::tests::set_owner_private(path);
    crate::security::private(path).unwrap();
}

struct Fixture {
    _dir: tempfile::TempDir,
    config: PathBuf,
    state: PathBuf,
}

/// A minimal owner VM profile (`test_vms` disabled) with one static VM row
/// owned by `fixture`, the same shape the foreground VM tests use.
fn fixture(test_vms: bool) -> Fixture {
    let dir = crate::service::application::tests::private_temp();
    let state = dir.path().join("state");
    crate::dashboard::tests::private_dir(&state);
    let me = crate::local::vm_supervisor_identity().unwrap();
    // On Windows the VM client must differ from the VM supervisor identity.
    #[cfg(windows)]
    let (address, client) = (
        format!(
            r"\\.\pipe\arxcovo-test-vmhost-{}",
            hex::encode(super::super::random::<8>().unwrap())
        ),
        if me == "S-1-5-21-11-22-33-1001" {
            "S-1-5-21-11-22-33-1002".to_owned()
        } else {
            "S-1-5-21-11-22-33-1001".to_owned()
        },
    );
    #[cfg(unix)]
    let (address, client) = (dir.path().join("mcp.sock").to_str().unwrap().to_owned(), me);
    let mut body = json!({"state_dir":state,"local":{"address":address,"client_identity":client},
        "agents":[{"principal":"fixture","token_sha256":"a".repeat(64)}]});
    if test_vms {
        body["test_vms"] = json!({"enabled":false});
    }
    let config = dir.path().join("owner-vm.json");
    private_file(&config, &serde_json::to_vec(&body).unwrap());
    crate::store::vm::VmStore::open(&state, 1)
        .unwrap()
        .transact(|tx| {
            tx.execute_batch(
                "INSERT INTO vm_static_instances
                (id, name, principal, host, template, source_generation, recipe_digest,
                 disk_digest, vars_digest, state, persistent, staging)
                SELECT X'01010101010101010101010101010101','fixture','fixture',id,
                       zeroblob(16),zeroblob(16),zeroblob(32),zeroblob(32),zeroblob(32),1,1,0
                FROM vm_state_host",
            )?;
            Ok(())
        })
        .unwrap();
    Fixture {
        _dir: dir,
        config,
        state,
    }
}

fn static_rows(state: &Path) -> i64 {
    let db = rusqlite::Connection::open(state.join("activity.sqlite3")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.query_row("SELECT count(*) FROM vm_static_instances", [], |r| r.get(0))
        .unwrap()
}

fn call(host: &VmHost, principal: &str, name: &str, args: &Value) -> (bool, Value) {
    let (ok, value) = host.tool(principal, name, args.as_object().unwrap().clone(), &|| {
        false
    });
    (ok, Value::Object(value))
}

#[tokio::test]
async fn the_worker_vm_host_serves_owner_tools_and_keeps_the_static_vm_fence() {
    let fixture = fixture(true);
    let host = Arc::new(VmHost::open(&fixture.config).unwrap());
    host.clone().start();
    let (ok, catalog) = call(&host, "fixture", "vm_catalog", &json!({}));
    assert!(ok, "{catalog}");
    let (ok, statics) = call(&host, "fixture", "static_vm_list", &json!({}));
    assert!(ok && statics.to_string().contains(STATIC_ID), "{statics}");
    // VM tools stay caller-scoped under the forwarded principal.
    let (ok, other) = call(&host, "other-agent", "static_vm_list", &json!({}));
    assert!(ok && !other.to_string().contains(STATIC_ID), "{other}");
    // The only forwarded delete targets TEST restore points: a static VM is
    // refused, and the static VM survives.
    let (ok, refused) = call(
        &host,
        "fixture",
        "vm_snapshot_delete",
        &json!({"vm_id":STATIC_ID,"snapshot_id":"02".repeat(16),"request_id":"03".repeat(16)}),
    );
    assert!(!ok, "{refused}");
    assert!(refused["reason"].is_string(), "{refused}");
    // Names outside the forwarded set never reach dispatch.
    for name in ["static_vm_delete", "compose_backup_delete", "list_hosts"] {
        let (ok, value) = call(&host, "fixture", name, &json!({}));
        assert!(!ok && value["reason"] == "invalid", "{name}: {value}");
    }
    assert_eq!(static_rows(&fixture.state), 1);
    // The dashboard view lists TEST VMs only, from the read-only catalog.
    let (rows, truncated) = host.catalog(None).unwrap();
    assert!(rows.is_empty() && !truncated);
    // Drain fences VM admission: later calls refuse.
    host.clone().drain(Duration::from_secs(2)).await;
    let (ok, value) = call(&host, "fixture", "vm_catalog", &json!({}));
    assert!(!ok && value["reason"] == "shutdown", "{value}");
    drop(host);
    assert_eq!(static_rows(&fixture.state), 1);
}

#[tokio::test]
async fn the_production_runner_opens_the_configured_owner_vm_state_only_in_the_worker() {
    let fixture = fixture(true);
    let mut runner = Runner::default();
    let settings = Settings {
        workspace: fixture.state.clone(),
        environment: std::collections::BTreeMap::new(),
        limits: crate::development::Limits {
            memory_bytes: 512 * 1024 * 1024,
            pids: 16,
        },
        vm_config: Some(fixture.config.clone()),
    };
    let output = runner
        .execute(
            settings.clone(),
            Operation::Vm(VmOperation::Catalog { vm: None }),
            crate::development::Cancellation::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        output,
        Output::Vm(VmOutput::Catalog {
            vms: Vec::new(),
            truncated: false
        })
    );
    let tool = VmOperation::Tool {
        principal: "fixture".into(),
        name: "static_vm_get".into(),
        arguments: json!({"vm_id":STATIC_ID}).as_object().unwrap().clone(),
    };
    let Output::Vm(VmOutput::Tool { ok, value }) = runner
        .execute(
            settings,
            Operation::Vm(tool),
            crate::development::Cancellation::default(),
        )
        .await
        .unwrap()
    else {
        panic!("tool reply expected");
    };
    let value = Value::Object(value);
    assert!(ok && value.to_string().contains(STATIC_ID), "{value}");
    runner.drain(Duration::from_secs(2)).await;
}

#[test]
fn only_an_owner_private_vm_profile_opens() {
    // An inventory-only config is not a VM profile.
    let inventory = fixture(false);
    assert!(VmHost::open(&inventory.config).is_err());
    // A missing file refuses.
    assert!(VmHost::open(&inventory.state.join("absent.json")).is_err());
}
