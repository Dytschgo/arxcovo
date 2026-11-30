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
    // Drain fences VM admission: later calls refuse. With no live run, the
    // real stages settle and recovery confirms custody: a clean teardown.
    assert_eq!(
        host.clone().drain(Duration::from_secs(4)).await,
        Teardown::Clean
    );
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

/// A running-VM fixture behind the drain stages. Each live run models the
/// production static run's shutdown path: on the fence it retires its local
/// ingress, requests a QMP powerdown and waits for the guest within its
/// powerdown bound; a guest that stops releases its process and media
/// cleanly, and one that ignores the powerdown is ended by Job termination,
/// which leaves its media retained for recovery and marks the release forced.
mod running {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Clone, Copy)]
    pub(super) enum Guest {
        /// Shuts down this long after the powerdown request.
        Stops(Duration),
        /// Ignores the powerdown; Job termination follows its bound.
        Ignores,
    }

    #[derive(Default)]
    pub(super) struct Runs {
        pub(super) events: Mutex<Vec<String>>,
        pub(super) media_released: Mutex<Vec<&'static str>>,
        pub(super) media_retained: Mutex<Vec<&'static str>>,
        forced: AtomicBool,
        stop: Shutdown,
        tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
        pub(super) recovery_fails: AtomicBool,
    }

    impl Runs {
        fn event(&self, event: impl Into<String>) {
            self.events.lock().unwrap().push(event.into());
        }
        pub(super) fn position(&self, event: &str) -> usize {
            let events = self.events.lock().unwrap();
            events
                .iter()
                .position(|e| e == event)
                .unwrap_or_else(|| panic!("{event} missing from {events:?}"))
        }
        pub(super) fn saw(&self, event: &str) -> bool {
            self.events.lock().unwrap().iter().any(|e| e == event)
        }

        /// Boot one live run whose powerdown bound is `powerdown`.
        pub(super) fn fail_start(self: &Arc<Self>) {
            let runs = self.clone();
            let task = tokio::spawn(async move {
                use crate::vm::runtime::{DrainRelease, StopDisposition};
                let release = DrainRelease::new(&runs.stop, &runs.forced);
                release.launched();
                runs.stop.cancelled().await;
                release.checked(StopDisposition::DirtyRelease);
                runs.event("failed_start_released");
            });
            self.tasks.lock().unwrap().push(task);
        }

        pub(super) fn boot(self: &Arc<Self>, vm: &'static str, guest: Guest, powerdown: Duration) {
            let runs = self.clone();
            let task = tokio::spawn(async move {
                runs.stop.cancelled().await;
                runs.event(format!("{vm}:ingress_retired"));
                runs.event(format!("{vm}:powerdown"));
                let stopped = match guest {
                    Guest::Stops(after) if after <= powerdown => {
                        tokio::time::sleep(after).await;
                        true
                    }
                    _ => {
                        tokio::time::sleep(powerdown).await;
                        false
                    }
                };
                if stopped {
                    runs.event(format!("{vm}:released"));
                    runs.media_released.lock().unwrap().push(vm);
                } else {
                    runs.event(format!("{vm}:job_terminated"));
                    runs.media_retained.lock().unwrap().push(vm);
                    runs.forced.store(true, Ordering::SeqCst);
                }
            });
            self.tasks.lock().unwrap().push(task);
        }
    }

    impl Stages for Runs {
        fn fence_runs(&self) {
            self.event("fence");
            self.stop.cancel();
        }
        async fn close_admission(self: Arc<Self>, _: Duration) -> anyhow::Result<()> {
            self.event("close");
            Ok(())
        }
        async fn join_runs(self: Arc<Self>, bound: Duration) -> anyhow::Result<Drained> {
            let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
            tokio::time::timeout(bound, async {
                for task in tasks {
                    task.await?;
                }
                Ok::<_, tokio::task::JoinError>(())
            })
            .await
            .map_err(|_| anyhow::anyhow!("run stop unconfirmed"))??;
            self.event("joined");
            Ok(Drained::Clean)
        }
        async fn recover_custody(self: Arc<Self>, _: Duration) -> anyhow::Result<()> {
            self.event("recover");
            anyhow::ensure!(
                !self.recovery_fails.load(Ordering::SeqCst),
                "recovery failed"
            );
            Ok(())
        }
        fn forced_release(&self) -> bool {
            self.forced.load(Ordering::SeqCst)
        }
    }
}

use running::{Guest, Runs};

fn reaper(runs: &Arc<Runs>) -> super::Reaper {
    let stop = Shutdown::default();
    let watched = stop.clone();
    let runs = runs.clone();
    let task = tokio::spawn(async move {
        watched.cancelled().await;
        runs.events.lock().unwrap().push("reaper_joined".into());
        Ok(())
    });
    (stop, task)
}

const POWERDOWN: Duration = Duration::from_secs(30);

#[tokio::test(start_paused = true)]
async fn a_clean_checked_stop_of_every_live_run_is_a_clean_teardown() {
    let runs = Arc::new(Runs::default());
    runs.boot("web", Guest::Stops(Duration::from_millis(20)), POWERDOWN);
    runs.boot(
        "compose",
        Guest::Stops(Duration::from_millis(600)),
        POWERDOWN,
    );
    let cleared = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let marked = cleared.clone();
    let teardown = teardown(
        runs.clone(),
        Some(reaper(&runs)),
        super::super::VM_TEARDOWN,
        move || marked.store(true, std::sync::atomic::Ordering::SeqCst),
    )
    .await;
    assert_eq!(teardown, Teardown::Clean);
    assert!(cleared.load(std::sync::atomic::Ordering::SeqCst));
    // Ingress retires before each powerdown; every release is confirmed
    // before the runs join, and recovery follows quiescence.
    for vm in ["web", "compose"] {
        assert!(runs.position("fence") < runs.position(&format!("{vm}:ingress_retired")));
        assert!(
            runs.position(&format!("{vm}:ingress_retired"))
                < runs.position(&format!("{vm}:powerdown"))
        );
        assert!(runs.position(&format!("{vm}:released")) < runs.position("joined"));
    }
    assert!(runs.position("reaper_joined") < runs.position("close"));
    assert!(runs.position("joined") < runs.position("recover"));
    let mut released = runs.media_released.lock().unwrap().clone();
    released.sort_unstable();
    assert_eq!(released, ["compose", "web"]);
    assert!(runs.media_retained.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_guest_that_ignores_powerdown_is_never_a_clean_teardown() {
    // Its checked stop outlasts the teardown budget: unconfirmed, and its
    // media is not released (the service's Job close ends the process and
    // the next launch's startup sweep recovers the retained media).
    let runs = Arc::new(Runs::default());
    runs.boot("web", Guest::Stops(Duration::from_millis(10)), POWERDOWN);
    runs.boot("stuck", Guest::Ignores, POWERDOWN);
    let teardown_result = teardown(runs.clone(), None, Duration::from_millis(300), || {}).await;
    assert_eq!(teardown_result, Teardown::Unconfirmed);
    assert!(runs.saw("stuck:powerdown"));
    assert!(
        !runs.saw("joined") && !runs.saw("recover"),
        "recovery needs quiescence"
    );
    assert_eq!(runs.media_released.lock().unwrap().as_slice(), ["web"]);
    assert!(
        runs.media_retained.lock().unwrap().is_empty(),
        "never released"
    );

    // Within the budget, the run's own bound ends the guest by Job
    // termination: every stage settles, the teardown is forced and the
    // media is retained for recovery rather than released.
    let runs = Arc::new(Runs::default());
    runs.boot("stuck", Guest::Ignores, Duration::from_millis(50));
    let teardown_result = teardown(runs.clone(), None, Duration::from_secs(4), || {}).await;
    assert_eq!(teardown_result, Teardown::Forced);
    assert!(runs.position("stuck:job_terminated") < runs.position("joined"));
    assert_eq!(runs.media_retained.lock().unwrap().as_slice(), ["stuck"]);
    assert!(runs.media_released.lock().unwrap().is_empty());
}

#[tokio::test]
async fn reaper_join_errors_and_recovery_failures_are_unconfirmed() {
    // A panicked reaper is a join error, never joined.
    let runs = Arc::new(Runs::default());
    runs.boot("web", Guest::Stops(Duration::from_millis(10)), POWERDOWN);
    let panicked = tokio::spawn(async { panic!("reaper failed") });
    let result = teardown(
        runs.clone(),
        Some((Shutdown::default(), panicked)),
        Duration::from_secs(4),
        || {},
    )
    .await;
    assert_eq!(result, Teardown::Unconfirmed);
    assert!(!runs.saw("close") && !runs.saw("recover"));

    // A reaper that never stops times out: unconfirmed, no recovery.
    let runs = Arc::new(Runs::default());
    let hung = tokio::spawn(std::future::pending::<anyhow::Result<()>>());
    let result = teardown(
        runs.clone(),
        Some((Shutdown::default(), hung)),
        Duration::from_millis(200),
        || {},
    )
    .await;
    assert_eq!(result, Teardown::Unconfirmed);
    assert!(!runs.saw("recover"));

    // A reaper reporting lost custody is also a failed stage even when the
    // task itself joined successfully.
    let runs = Arc::new(Runs::default());
    let failed = tokio::spawn(async { anyhow::bail!("VM root custody lost") });
    assert_eq!(
        teardown(
            runs.clone(),
            Some((Shutdown::default(), failed)),
            Duration::from_secs(4),
            || {}
        )
        .await,
        Teardown::Unconfirmed
    );
    assert!(!runs.saw("close") && !runs.saw("recover"));

    // Every run stopped cleanly but recovery failed: unconfirmed.
    let runs = Arc::new(Runs::default());
    runs.boot("web", Guest::Stops(Duration::from_millis(10)), POWERDOWN);
    runs.recovery_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let result = teardown(
        runs.clone(),
        Some(reaper(&runs)),
        Duration::from_secs(4),
        || {},
    )
    .await;
    assert_eq!(result, Teardown::Unconfirmed);
    assert!(runs.saw("recover"));
    assert_eq!(runs.media_released.lock().unwrap().as_slice(), ["web"]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_start_with_confirmed_custody_recovery_stays_forced() {
    let runs = Arc::new(Runs::default());
    runs.fail_start();
    assert_eq!(
        teardown(runs.clone(), None, super::super::VM_TEARDOWN, || {}).await,
        Teardown::Forced
    );
    assert!(runs.position("failed_start_released") < runs.position("recover"));
}
