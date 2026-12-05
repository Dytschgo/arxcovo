use super::*;
use crate::service::application::{Hooks, ServiceApplication};
use crate::service::{Application, ExitCode};
use std::sync::{Mutex, atomic::AtomicBool};

#[derive(Default)]
struct Gate {
    reached: AtomicBool,
    release: AtomicBool,
}
impl Gate {
    fn hold(&self) {
        self.reached.store(true, Ordering::Release);
        let end = std::time::Instant::now() + Duration::from_secs(15);
        while !self.release.load(Ordering::Acquire) && std::time::Instant::now() < end {
            std::thread::yield_now();
        }
        assert!(self.release.load(Ordering::Acquire), "bounded test gate");
    }
    async fn reached(&self) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !self.reached.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    fn open(&self) {
        self.release.store(true, Ordering::Release);
    }
}
struct TestHooks {
    domain: Arc<StartupDomain>,
    seam: Arc<dyn Fn(&'static str) + Send + Sync>,
}
impl Hooks for TestHooks {
    fn load(&self) -> Result<(Layout, ServiceConfig), ExitCode> {
        unreachable!()
    }
    fn layout(&self, _: &Layout) -> Result<Vec<crate::service::native::Observed>, ExitCode> {
        unreachable!()
    }
    fn store(&self, _: &Layout) -> Result<Activity, ExitCode> {
        unreachable!()
    }
    fn bind(&self, _: &Layout, _: String) -> Result<crate::local::Listener, ExitCode> {
        unreachable!()
    }
    fn preflight(&self, _: &Layout, _: &ServiceConfig) -> Unavailable {
        Unavailable::MechanismUnavailable
    }
    fn executor(&self, _: &Layout, _: &ServiceConfig) -> Arc<Execution> {
        self.domain.domain.handle()
    }
    fn start_discovery(&self) -> Option<StartupSetup> {
        self.domain.setup.lock().unwrap().take()
    }
    fn discovery_barrier(&self, point: &'static str) {
        (self.seam)(point);
    }
}
fn probe() -> exec::RunResult {
    let mut r = result();
    r.stdout = exec::CapturedOutput {
        head: table(),
        tail: vec![],
        dropped_bytes: 0,
    };
    r
}
fn rows(dir: &tempfile::TempDir) -> Vec<(String, String, String, Option<String>)> {
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    db.prepare(
        "SELECT actor_kind,principal,outcome,reason FROM activity WHERE tool='discover_tools'",
    )
    .unwrap()
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
    .unwrap()
    .map(Result::unwrap)
    .collect()
}
type App = ServiceApplication<TestHooks>;
fn app(
    dir: &tempfile::TempDir,
    failure: bool,
    waiting: bool,
    seam: Arc<dyn Fn(&'static str) + Send + Sync>,
    step: impl Fn(
        &exec::RunSpec,
        &Cancellation,
        &Cancellation,
    ) -> Result<exec::RunResult, exec::RunError>
    + Send
    + Sync
    + 'static,
) -> (
    App,
    Arc<Activity>,
    Arc<Execution>,
    Arc<AtomicUsize>,
    Readiness,
) {
    let allocations = Arc::new(AtomicUsize::new(0));
    let count = allocations.clone();
    let setup_seam = seam.clone();
    let mut value = fixture();
    value["limits"]["memory_bytes"] = json!(16_777_216);
    value["limits"]["max_concurrent_runs"] = json!(2);
    let config = parse(value, &FakeResolver::default()).unwrap();
    let location = wiring_location(Ok(exec::hierarchy::setup::ProcFile {
        magic: exec::hierarchy::setup::PROC_MAGIC,
        bytes: b"0::/arxd.service/supervisor\n".to_vec(),
    }))
    .unwrap();
    let expected_parent = location.runs();
    let setup_components = location.unit_components().to_vec();
    let d = Arc::new(StartupDomain::new(
        &Layout::for_test(Platform::Linux),
        &config,
        Some(location),
        live_check(config.clone()),
        move |owner| {
            assert_eq!(owner.cgroup_parent, Some(expected_parent));
            count.fetch_add(1, Ordering::AcqRel);
            Ok(Box::new(FakePort(Box::new(step))))
        },
        move |location, stop| {
            assert_eq!(location.unit_components(), setup_components);
            setup_seam("setup");
            let outcome = crate::exec::hierarchy::fake::startup_setup(
                location,
                stop,
                failure,
                waiting,
                setup_seam.clone(),
            );
            setup_seam("s10");
            outcome
        },
    ));
    let state = d.readiness.clone();
    let e = d.domain.handle();
    assert!(Arc::ptr_eq(&e, &d.domain.handle()));
    let mut a = Activity::open_service_fixture(dir.path()).unwrap();
    a.dedicated = Some(e.clone());
    let a = Arc::new(a);
    (
        ServiceApplication::discovery_fixture(TestHooks { domain: d, seam }, a.clone()),
        a,
        e,
        allocations,
        state,
    )
}
async fn done(app: &mut App) {
    // A held post-dispatch barrier gives deterministic ownership to drain.
    tokio::task::yield_now().await;
    app.drain().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w1_w4_t20b_order_single_domain() {
    let dir = private_temp();
    let log = Arc::new(Mutex::new(Vec::new()));
    let events = log.clone();
    let gate = Arc::new(Gate::default());
    let g = gate.clone();
    let seam = Arc::new(move |p| {
        events.lock().unwrap().push(p);
        if p == "dispatch" {
            g.hold();
        }
    });
    let events = log.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let (mut app, a, e, allocations, _) = app(&dir, false, false, seam, move |_, _, _| {
        events.lock().unwrap().push("port");
        if count.fetch_add(1, Ordering::AcqRel) == 0 {
            Ok(probe())
        } else {
            Err(exec::RunError::NotStarted(exec::NotStarted::Containment))
        }
    });
    app.start_discovery();
    app.start_discovery();
    gate.reached().await;
    assert_eq!(
        *log.lock().unwrap(),
        ["setup", "s9", "s10", "ready", "row", "port", "dispatch"]
    );
    assert_eq!(
        rows(&dir),
        [("daemon".into(), "arxd".into(), "succeeded".into(), None)]
    );
    assert!(list(&a).activities.is_empty());
    assert!(a.tool_cache().is_some());
    assert_eq!(allocations.load(Ordering::Acquire), 1);
    let clone = e.clone();
    drop(e);
    assert!(Arc::ptr_eq(a.dedicated.as_ref().unwrap(), &clone));
    for handle in [clone.clone(), a.dedicated.as_ref().unwrap().clone()] {
        let id = a.start_dedicated("alpha", "run_command").unwrap();
        let out = handle.dispatch(Some(request()), a.clone(), id).await;
        assert!(
            out.err()
                .is_some_and(|f| f.execution_reason == Some(Unavailable::MechanismUnavailable))
        );
    }
    assert_eq!(
        calls.load(Ordering::Acquire),
        2,
        "shared latch across startup and handles"
    );
    gate.open();
    done(&mut app).await;
    assert_eq!(
        &log.lock().unwrap()[8..],
        ["drain_execution", "drain_sequence", "drain_blocking"]
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w2_w3_shutdown_boundaries() {
    for point in [
        "failure",
        "wait",
        "s9",
        "s10",
        "ready",
        "row",
        "admission",
        "port",
    ] {
        let dir = private_temp();
        let gate = Arc::new(Gate::default());
        let g = gate.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let (mut app, a, e, _, state) = app(
            &dir,
            point == "failure",
            point == "wait",
            Arc::new(move |p| {
                if p == point || (point == "failure" && p == "setup") {
                    g.hold();
                }
            }),
            {
                let g = gate.clone();
                move |_, _, stop| {
                    count.fetch_add(1, Ordering::AcqRel);
                    if point == "port" {
                        g.hold();
                        assert!(stop.is_cancelled());
                        let mut r = probe();
                        r.outcome = exec::Outcome::Shutdown;
                        r.exit_code = None;
                        return Ok(r);
                    }
                    Ok(probe())
                }
            },
        );
        if point == "admission" {
            let g = gate.clone();
            e.admission_barrier_for_test(Arc::new(move || g.hold()));
        }
        app.start_discovery();
        gate.reached().await;
        if point != "failure" {
            app.stop_accepting().unwrap();
        }
        gate.open();
        if point == "failure" {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !app.discovery_finished_for_test() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(rows(&dir).is_empty(), "failure never writes a daemon row");
        }
        done(&mut app).await;
        if matches!(point, "wait" | "s9" | "s10") {
            assert_eq!(
                state.check(),
                Err(Unavailable::Stopping),
                "Stopped, never Ready"
            );
        } else if point == "ready" {
            assert_eq!(
                state.check(),
                Ok(()),
                "already Ready; shutdown is independent"
            );
        }
        let r = rows(&dir);
        if matches!(point, "row" | "admission" | "port") {
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].2, if point == "port" { "failed" } else { "refused" });
            if point != "port" {
                assert_eq!(r[0].3.as_deref(), Some("shutdown"));
            }
        } else {
            assert!(r.is_empty());
        }
        assert_eq!(calls.load(Ordering::Acquire), usize::from(point == "port"));
        assert!(a.tool_cache().is_none());
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w9_stuck_drain_is_failure_not_interruption() {
    let dir = private_temp();
    let gate = Arc::new(Gate::default());
    let g = gate.clone();
    let (mut app, a, _, _, _) = app(&dir, false, false, Arc::new(|_| {}), move |_, _, _| {
        g.hold();
        Ok(probe())
    });
    app.start_discovery();
    gate.reached().await;
    app.stop_accepting().unwrap();
    // The production ten-second bound is covered with paused time in
    // service::tests::stuck_drain_is_bounded_and_never_claims_stop_audit.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), app.drain())
            .await
            .is_err(),
        "stuck sequence remains owned"
    );
    assert_eq!(rows(&dir)[0].2, "started");
    assert!(!gate.release.load(Ordering::Acquire));
    gate.open();
    // The timed out blocking call remains owned by the sequence, not interrupted.
    done(&mut app).await;
    assert_eq!(rows(&dir)[0].2, "succeeded");
    assert!(a.tool_cache().is_some());
}
#[tokio::test]
async fn w5_only_success_response_and_strict_tickets() {
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let initial = a.discovery_observation().unwrap();
    let seed = json!({"outcome":"succeeded", "tools":["older"], "observed_identity":{"id":null}});
    a.cache_discovery(initial, &seed);
    for case in ["K", "M", "G", "refused"] {
        let e = execution(bridge(move |_, _, _| match case {
            "G" => Err(exec::RunError::AfterSpawn),
            "refused" => Err(exec::RunError::NotStarted(exec::NotStarted::Unsupported)),
            "K" => Ok(result()),
            _ => {
                let mut r = probe();
                r.exit_code = Some(2);
                Ok(r)
            }
        }));
        let observation = a.discovery_observation().unwrap();
        let id = a.start_dedicated("alpha", "discover_tools").unwrap();
        if let Ok(response) = e.dispatch(None, a.clone(), id).await {
            a.cache_discovery(observation, &response);
        }
        assert_eq!(a.tool_cache().unwrap().tools, seed["tools"]);
        e.drain().await.unwrap();
    }
    let early = a.discovery_observation().unwrap();
    let late = a.discovery_observation().unwrap();
    assert!(late.0 > early.0);
    let newer = json!({"outcome":"succeeded", "tools":["new"],"observed_identity":{"id":"response-metadata-marker"}});
    a.cache_discovery(late, &newer);
    a.cache_discovery(early, &seed);
    a.cache_discovery(late, &seed);
    let c = a.tool_cache().unwrap();
    assert_eq!(c.ticket, late.0);
    assert_eq!(c.tools, newer["tools"]);
    assert_eq!(c.observed_identity, newer["observed_identity"]);
    assert_eq!(c.observed_at_ms, late.1);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w5_overlapping_discoveries_keep_later_start() {
    let dir = private_temp();
    let gate = Arc::new(Gate::default());
    let worker_gate = gate.clone();
    let count = Arc::new(AtomicUsize::new(0));
    let seq = count.clone();
    let fake_bridge = bridge(move |_, _, _| {
        let call_index = seq.fetch_add(1, Ordering::AcqRel);
        if call_index == 0 {
            worker_gate.hold();
        }
        let mut result = probe();
        if call_index == 1 {
            result.stdout.head = String::from_utf8(table())
                .unwrap()
                .replace("synthetic 1", "synthetic 2")
                .into_bytes();
        }
        Ok(result)
    });
    let mut raw_config = fixture();
    raw_config["limits"]["memory_bytes"] = json!(16_777_216);
    raw_config["limits"]["max_concurrent_runs"] = json!(2);
    let config = parse(raw_config, &FakeResolver::default()).unwrap();
    let execution = Execution::unix_bridge_for_test(Arc::new(fake_bridge), &config);
    let activity = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let early = activity.discovery_observation().unwrap();
    let id = activity.start_dedicated("alpha", "discover_tools").unwrap();
    let first = execution.dispatch(None, activity.clone(), id);
    gate.reached().await;
    let late = activity.discovery_observation().unwrap();
    let id = activity.start_dedicated("alpha", "discover_tools").unwrap();
    let second = execution
        .dispatch(None, activity.clone(), id)
        .await
        .ok()
        .unwrap();
    activity.cache_discovery(late, &second);
    gate.open();
    let first = first.await.ok().unwrap();
    activity.cache_discovery(early, &first);
    assert_ne!(first["tools"], second["tools"]);
    assert_eq!(activity.tool_cache().unwrap().tools, second["tools"]);
    execution.drain().await.unwrap();
}
#[tokio::test]
async fn w6_w7_mcp_cache_and_no_cache_golden() {
    use rmcp::{ServiceExt, model::CallToolRequestParams};
    let dir = private_temp();
    let execution = execution(bridge(|_, _, _| Ok(probe())));
    let mut activity = Activity::open_service_fixture(dir.path()).unwrap();
    activity.dedicated = Some(execution.clone());
    let activity = Arc::new(activity);
    let inventory = crate::mcp::Inventory {
        activity: activity.clone(),
        execution: None,
        principal: Some(crate::mcp::Principal("alpha".into())),
    };
    let (server_io, client_io) = tokio::io::duplex(65536);
    let server =
        tokio::spawn(async move { inventory.serve(server_io).await.unwrap().waiting().await });
    let client = ().serve(client_io).await.unwrap();
    let before = client
        .call_tool(CallToolRequestParams::new("list_hosts"))
        .await
        .unwrap();
    let before: Value = serde_json::from_str(&before.content[0].as_text().unwrap().text).unwrap();
    let host = &before["hosts"][0];
    assert_eq!(host["tools"], json!([]));
    assert!(host["tools_observed_at"].is_null());
    assert!(host["last_observed_identity"].is_null());
    let response = client
        .call_tool(CallToolRequestParams::new("discover_tools"))
        .await
        .unwrap();
    let response: Value =
        serde_json::from_str(&response.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(response["outcome"], "succeeded");
    let after = client
        .call_tool(CallToolRequestParams::new("list_hosts"))
        .await
        .unwrap();
    let after: Value = serde_json::from_str(&after.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(after["hosts"][0]["tools"], response["tools"]);
    assert_eq!(
        after["hosts"][0]["last_observed_identity"],
        response["observed_identity"]
    );
    assert_eq!(
        after["hosts"][0]["tools_observed_at"],
        activity.tool_cache().unwrap().observed_at_ms
    );
    let text = after.to_string();
    assert!(!text.contains("no_new_privs") && !text.contains("sudo") && !text.contains(MARKER));
    client.cancel().await.unwrap();
    server.await.unwrap().unwrap();
    execution.drain().await.unwrap();
    // Pin the complete no-cache rendering block to the accepted golden source.
    let golden = include_str!("e7-no-cache-golden.txt");
    let now = include_str!("../../../mcp.rs");
    let block = |source: &str| {
        source
            .split("        let mut value = json!({\"hosts\"")
            .nth(1)
            .unwrap()
            .split("        self.activity\n            .finish(id, \"succeeded\")")
            .next()
            .unwrap()
            .to_owned()
    };
    let new = block(now);
    let cache = new
        .find("        if let Some(cache) = self.activity.tool_cache()")
        .unwrap();
    assert_eq!(&new[..cache], golden);
}
#[test]
fn w8_production_and_domain_source_pins() {
    let application = include_str!("../../application.rs");
    let native = application
        .split("impl Hooks for Native {")
        .nth(1)
        .unwrap()
        .split("fn store_category")
        .next()
        .unwrap();
    assert!(!native.contains("start_discovery"));
    let start = application
        .split("    fn start_discovery(&mut self) {")
        .nth(1)
        .unwrap()
        .split("    async fn serve")
        .next()
        .unwrap();
    assert!(start.starts_with("\n        // No build-account backend: never probe the privileged service's PATH.\n        #[cfg(test)]\n        {"));
    let block_start = start.find("#[cfg(test)]").unwrap();
    let open = start[block_start..].find('{').unwrap() + block_start;
    let mut depth = 0;
    let mut end = open;
    for (offset, ch) in start[open..].char_indices() {
        if ch == '{' {
            depth += 1;
        }
        if ch == '}' {
            depth -= 1;
        }
        if depth == 0 {
            end = open + offset + 1;
            break;
        }
    }
    assert_eq!(start[end..].trim(), "}", "production start remains empty");
    assert_eq!(
        include_str!("e7.rs")
            .matches(concat!("StartupDomain", "::new("))
            .count(),
        4
    );
    let e = include_str!("../../executor.rs");
    let configured = e
        .split("pub(crate) fn configured")
        .nth(1)
        .unwrap()
        .split("    pub")
        .next()
        .unwrap();
    assert!(configured.contains("Self::native("));
    assert!(!configured.contains("UnixBridge"));
    assert!(e.contains("\"available\":false"));
    assert!(e.contains("\"service_hardening\":null"));
    let wiring = include_str!("../../unix_bridge.rs")
        .split("struct StartupDomain")
        .nth(1)
        .unwrap();
    assert_eq!(wiring.matches("AdmissionDomain::new(").count(), 1);
    assert!(!wiring.contains("|| Ok(())"));
    assert_eq!(wiring.matches("Readiness::pending()").count(), 1);
    assert!(!wiring.contains("Runner::new("));
    let handle = include_str!("../../unix_bridge.rs")
        .split("fn handle(&self)")
        .nth(1)
        .unwrap()
        .split("// Inactive owned")
        .next()
        .unwrap();
    assert!(!handle.contains("::new("));
    assert!(handle.contains("self.execution.clone()"));
}
#[tokio::test]
async fn w2_nonstandard_and_hardening_fail_before_ready() {
    let mut v = fixture();
    v["rights"] = json!("admin");
    v["limits"]["memory_bytes"] = json!(16_777_216);
    let c = parse(
        v,
        &FakeResolver {
            admin: true,
            ..Default::default()
        },
    )
    .unwrap();
    for platform in [Platform::Linux, Platform::Macos, Platform::Windows] {
        let c = if platform == Platform::Linux {
            c.clone()
        } else {
            config()
        };
        let domain = StartupDomain::new(
            &Layout::for_test(platform),
            &c,
            Some(locate(b"0::/arxd.service/supervisor\n").unwrap()),
            live_check(c.clone()),
            |_| panic!("nonstandard factory must not run"),
            |_, _| panic!("nonstandard setup must not run"),
        );
        let setup = domain.setup.lock().unwrap().take().unwrap();
        assert!(!setup(Cancellation::default()));
        assert!(domain.setup.lock().unwrap().is_none());
    }
    let outcome = crate::exec::hierarchy::fake::startup_setup(
        &locate(b"0::/arxd.service/supervisor\n").unwrap(),
        &Cancellation::default(),
        true,
        false,
        Arc::new(|_| {}),
    );
    assert!(matches!(
        outcome,
        exec::hierarchy::setup::SetupOutcome::Unavailable(
            exec::hierarchy::setup::SetupFailure::Hardening
        )
    ));
    // Exercise the wiring's actual transition as well as the typed setup result.
    let domain = StartupDomain::new(
        &Layout::for_test(Platform::Linux),
        &config(),
        Some(locate(b"0::/arxd.service/supervisor\n").unwrap()),
        live_check(config()),
        |_| {
            Ok(Box::new(FakePort(Box::new(|_, _, _| {
                panic!("hardening port must not run")
            }))))
        },
        move |_, _| outcome,
    );
    assert!(!domain.setup.lock().unwrap().take().unwrap()(
        Cancellation::default()
    ));
    assert!(domain.domain.handle().capability()["available"] == false);
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let id = a.start_dedicated("alpha", "discover_tools").unwrap();
    let e = domain.domain.handle();
    let out = e.dispatch(None, a, id).await;
    assert!(
        out.err()
            .is_some_and(|e| e.execution_reason == Some(Unavailable::MechanismUnavailable))
    );
    e.drain().await.unwrap();
}

// Exercise allocation in the actual callers, never placing Activity tickets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pa1_actual_callers_reverse_finish() {
    use rmcp::{ServiceExt, model::CallToolRequestParams};
    for startup_first in [true, false] {
        let dir = private_temp();
        let gate = Arc::new(Gate::default());
        let worker_gate = gate.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let held_call = usize::from(!startup_first);
        let (mut app, activity, execution, _, _) =
            app(&dir, false, false, Arc::new(|_| {}), move |_, _, _| {
                let call_index = count.fetch_add(1, Ordering::AcqRel);
                if call_index == held_call {
                    worker_gate.hold();
                }
                let mut result = probe();
                result.stdout.head = String::from_utf8(table())
                    .unwrap()
                    .replace("synthetic 1", &format!("synthetic {}", call_index + 10))
                    .into_bytes();
                Ok(result)
            });
        app.start_discovery();
        if !startup_first {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !app.discovery_finished_for_test() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(
                activity.tool_cache().is_some(),
                "existing cache will be replaced"
            );
        }
        let inventory = crate::mcp::Inventory {
            activity: activity.clone(),
            execution: None,
            principal: Some(crate::mcp::Principal("alpha".into())),
        };
        let (server_io, client_io) = tokio::io::duplex(65536);
        let server =
            tokio::spawn(async move { inventory.serve(server_io).await.unwrap().waiting().await });
        let client = ().serve(client_io).await.unwrap();
        let first = if startup_first {
            None
        } else {
            let peer = client.peer().clone();
            Some(tokio::spawn(async move {
                peer.call_tool(CallToolRequestParams::new("discover_tools"))
                    .await
                    .unwrap()
            }))
        };
        gate.reached().await;
        let newer = client
            .call_tool(CallToolRequestParams::new("discover_tools"))
            .await
            .unwrap();
        let newer: Value = serde_json::from_str(&newer.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(newer["outcome"], "succeeded");
        let ticket = activity.tool_cache().unwrap().ticket;
        gate.open();
        if let Some(first) = first {
            first.await.unwrap();
        }
        done(&mut app).await;
        let hosts = client
            .call_tool(CallToolRequestParams::new("list_hosts"))
            .await
            .unwrap();
        let hosts: Value = serde_json::from_str(&hosts.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(
            activity.tool_cache().unwrap().ticket,
            ticket,
            "older completion cannot replace newer start"
        );
        assert_eq!(hosts["hosts"][0]["tools"], newer["tools"]);
        assert_eq!(
            calls.load(Ordering::Acquire),
            if startup_first { 2 } else { 3 }
        );
        client.cancel().await.unwrap();
        server.await.unwrap().unwrap();
        execution.drain().await.unwrap();
    }
}

// SP1/SP2: observe Execution itself, independently of application hook labels.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sp1_sp2_actual_drain_precedes_sequence_and_empties_workers() {
    let dir = private_temp();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let (mut app, _, e, _, _) = app(&dir, false, false, Arc::new(|_| {}), move |_, _, _| {
        count.fetch_add(1, Ordering::AcqRel);
        Ok(probe())
    });
    let reached = Arc::new(AtomicBool::new(false));
    let entered = reached.clone();
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    // Reuse E6's sole admission seam; disconnect also releases on test failure.
    e.admission_barrier_for_test(Arc::new(move || {
        entered.store(true, Ordering::Release);
        let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(1));
    }));
    app.start_discovery();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !reached.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker reached existing admission seam");
    assert_eq!(e.drain_snapshot_for_test().1, 1, "real worker registered");
    app.stop_accepting().unwrap();
    let draining = tokio::spawn(async move { app.drain().await });
    // The sequence cannot finish while its dispatch worker is held. The real
    // execution drain must nevertheless have taken ownership before release.
    let observed = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let snapshot = e.drain_snapshot_for_test();
            if snapshot.0.entered {
                break snapshot;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    let returned_while_held = draining.is_finished();
    // Always release and join before asserting the counterfactual failure.
    drop(release);
    let drained = tokio::time::timeout(Duration::from_secs(1), draining)
        .await
        .expect("bounded application drain")
        .expect("drain task");
    assert!(drained.is_ok());
    let (held, registered) = observed.expect("actual Execution::drain before sequence join");
    assert_eq!(held.remaining, 1, "drain owns held real JoinSet worker");
    assert!(!held.completed, "actual drain must wait for held worker");
    assert_eq!(registered, 0, "worker transferred from registration set");
    assert!(
        !returned_while_held,
        "application must await worker completion"
    );
    let (finished, registered) = e.drain_snapshot_for_test();
    assert!(finished.completed, "actual drain completed");
    assert_eq!(finished.remaining, 0, "actual drained JoinSet empty");
    assert_eq!(registered, 0, "real replacement JoinSet empty");
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(
        rows(&dir),
        [(
            "daemon".into(),
            "arxd".into(),
            "refused".into(),
            Some("shutdown".into())
        )]
    );
}

fn live_check(config: ServiceConfig) -> impl Fn() -> Result<(), Unavailable> + Send + Sync {
    let layout = Layout::for_test(Platform::Linux);
    move || config.execution_preflight(&layout, &FakeResolver::default())
}

// A8's nonnative join: run the real host lifecycle around the existing injected
// application. Only environment startup and the listener are replaced; discovery,
// setup/readiness, dispatch, audit, stop and drain remain the actual code paths.
mod a8 {
    use super::*;
    use crate::service::{Host, Reporter, Shutdown, State};

    // Test-only scalar evidence: no locks, waits, paths or successful-run output.
    // First timestamps keep repeated manual-clock and heartbeat events bounded.
    const PHASES: [&str; 26] = [
        "load",
        "layout",
        "store",
        "start_enter",
        "start_exit",
        "bind",
        "preflight",
        "discovery_start",
        "serve",
        "setup_enter",
        "gate_seen",
        "gate_open",
        "setup_exit",
        "ready",
        "row",
        "dispatch",
        "discovery_done",
        "cancel",
        "stop_accepting",
        "drain_enter",
        "drain_execution",
        "drain_sequence",
        "drain_blocking",
        "drain_exit",
        "stop_audit",
        "release",
    ];
    struct PhaseTrace {
        start: std::sync::OnceLock<std::time::Instant>,
        micros: [std::sync::atomic::AtomicU64; PHASES.len()],
    }
    impl PhaseTrace {
        fn new() -> Self {
            Self {
                start: std::sync::OnceLock::new(),
                micros: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(u64::MAX)),
            }
        }
        fn mark(&self, phase: usize) {
            if let Some(start) = self.start.get() {
                // Keep u64::MAX reserved for phases that have not run.
                let elapsed = u64::try_from(start.elapsed().as_micros())
                    .unwrap_or(u64::MAX)
                    .min(u64::MAX - 1);
                let _ = self.micros[phase].compare_exchange(
                    u64::MAX,
                    elapsed,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
        }
        fn emit(&self, iteration: usize) {
            eprintln!(
                "[DEBUG-e7-a8] iteration={iteration} elapsed_us={}",
                self.start.get().unwrap().elapsed().as_micros()
            );
            for (name, time) in PHASES.iter().zip(&self.micros) {
                let time = time.load(Ordering::Relaxed);
                if time != u64::MAX {
                    eprintln!("[DEBUG-e7-a8] {name}_us={time}");
                }
            }
        }
    }

    struct LifecycleFixture<'a> {
        app: App,
        trace: Arc<PhaseTrace>,
        dir: &'a tempfile::TempDir,
        request: Shutdown,
        gate: Arc<Gate>,
        calls: Arc<AtomicUsize>,
        state: Readiness,
        expected: Result<(), Unavailable>,
    }
    impl Application for LifecycleFixture<'_> {
        async fn load_config(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(0);
            Ok(()) // E7 fixture already owns synthetic configuration and store.
        }
        async fn verify_layout(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(1);
            Ok(())
        }
        async fn open_store(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(2);
            Ok(())
        }
        async fn service_start(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(3);
            let result = self.app.service_start().await;
            self.trace.mark(4);
            result
        }
        async fn bind(&mut self, _: Shutdown) -> Result<(), ExitCode> {
            self.trace.mark(5);
            Ok(()) // No socket, service manager or native identity operations.
        }
        async fn preflight(&mut self) {
            self.trace.mark(6);
        }
        fn start_discovery(&mut self) {
            self.trace.mark(7);
            self.app.start_discovery();
        }
        async fn serve(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(8);
            self.gate.reached().await;
            self.trace.mark(10);
            let pending = self.state.check();
            let before = rows(self.dir);
            let calls = self.calls.load(Ordering::Acquire);
            self.trace.mark(11);
            self.gate.open(); // Release before assertions, including on failure.
            assert_eq!(pending, Err(Unavailable::MechanismUnavailable));
            assert!(before.is_empty(), "no discovery row before Ready");
            assert_eq!(calls, 0, "no probe before Ready");
            tokio::time::timeout(Duration::from_secs(5), async {
                while !self.app.discovery_finished_for_test() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("bounded startup discovery completion");
            self.trace.mark(16);
            assert_eq!(self.state.check(), self.expected);
            // A second call after completion must not start another sequence.
            self.app.start_discovery();
            self.trace.mark(17);
            self.request.cancel();
            std::future::pending().await
        }
        fn stop_accepting(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(18);
            self.app.stop_accepting()
        }
        async fn drain(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(19);
            let result = self.app.drain().await;
            self.trace.mark(23);
            result
        }
        async fn service_stop(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(24);
            self.app.service_stop().await
        }
        fn release(&mut self) -> Result<(), ExitCode> {
            self.trace.mark(25);
            self.app.release()
        }
    }
    #[derive(Default)]
    struct Reports(Vec<State>);
    impl Reporter for Reports {
        fn report(&mut self, state: State, code: ExitCode) -> Result<(), ExitCode> {
            assert_eq!(code, ExitCode::Clean);
            self.0.push(state);
            Ok(())
        }
    }

    fn assert_persisted_lifecycle(state_dir: &std::path::Path, discovery_succeeded: bool) {
        // Reopen after application release: inspect every persisted row, so
        // a wrong tool, actor, principal or mode cannot hide behind a filter.
        let db = rusqlite::Connection::open(state_dir.join("activity.sqlite3")).unwrap();
        let persisted: Vec<Value> = db.prepare(
            "SELECT actor_kind,principal,class,tool,outcome,identity_mode,finished_at_ms IS NOT NULL FROM activity ORDER BY id LIMIT 8",
        ).unwrap().query_map([], |r| Ok(json!([
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, Option<String>>(5)?,
            r.get::<_, bool>(6)?,
        ]))).unwrap().map(Result::unwrap).collect();
        let mut wanted = vec![json!([
            "daemon",
            "arxd",
            "lifecycle",
            "service_start",
            "succeeded",
            null,
            true
        ])];
        if discovery_succeeded {
            wanted.push(json!([
                "daemon",
                "arxd",
                "action",
                "discover_tools",
                "succeeded",
                "dedicated_account",
                true
            ]));
        }
        wanted.push(json!([
            "daemon",
            "arxd",
            "lifecycle",
            "service_stop",
            "succeeded",
            null,
            true
        ]));
        assert_eq!(persisted, wanted);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_ready_discovery_persisted_once_or_absent_on_setup_failure() {
        for (iteration, (failure, waiting, expected)) in [
            (false, false, Ok(())),
            (true, false, Err(Unavailable::MechanismUnavailable)),
            (false, true, Err(Unavailable::Quarantined)),
        ]
        .into_iter()
        .enumerate()
        {
            let trace = Arc::new(PhaseTrace::new());
            let setup_trace = trace.clone();
            let dir = private_temp();
            let gate = Arc::new(Gate::default());
            let setup_gate = gate.clone();
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let (app, activity, _, allocations, state) = app(
                &dir,
                failure,
                waiting,
                Arc::new(move |point| {
                    let phase = match point {
                        "setup" => Some(9),
                        "s10" => Some(12),
                        "ready" => Some(13),
                        "row" => Some(14),
                        "dispatch" => Some(15),
                        "drain_execution" => Some(20),
                        "drain_sequence" => Some(21),
                        "drain_blocking" => Some(22),
                        _ => None,
                    };
                    if let Some(phase) = phase {
                        setup_trace.mark(phase);
                    }
                    if point == "setup" {
                        setup_gate.hold();
                    }
                }),
                move |spec, _, _| {
                    assert_eq!(spec.arguments, ["tool-probe"]);
                    count.fetch_add(1, Ordering::AcqRel);
                    Ok(probe())
                },
            );
            let request = Shutdown::default();
            let mut fixture = LifecycleFixture {
                app,
                trace: trace.clone(),
                dir: &dir,
                request: request.clone(),
                gate,
                calls: calls.clone(),
                state,
                expected,
            };
            let mut reports = Reports::default();
            trace.start.set(std::time::Instant::now()).unwrap();
            let code = tokio::time::timeout(
                Duration::from_secs(10),
                Host::run(&mut fixture, request, &mut reports),
            )
            .await;
            if code.is_err() {
                trace.emit(iteration);
            }
            let code = code.expect("bounded host lifecycle");
            assert_eq!(code, ExitCode::Clean);
            // Heartbeats may repeat pending states on a slow worker.
            reports.0.dedup();
            assert_eq!(
                reports.0,
                [
                    State::Starting,
                    State::Running,
                    State::Stopping,
                    State::Stopped
                ]
            );
            assert_eq!(allocations.load(Ordering::Acquire), 1);
            assert_eq!(calls.load(Ordering::Acquire), usize::from(expected.is_ok()));
            drop(fixture);
            drop(activity);
            assert_persisted_lifecycle(dir.path(), expected.is_ok());
        }
    }
}

mod s1 {
    use super::*;
    use crate::exec::hierarchy::setup::{FsError, PROC_MAGIC, ProcFile};
    fn file(bytes: &[u8], magic: u64) -> ProcFile {
        ProcFile {
            bytes: bytes.to_vec(),
            magic,
        }
    }
    fn domain(
        location: Option<exec::hierarchy::parse::Location>,
        refused: bool,
        factories: Arc<AtomicUsize>,
        checks: Arc<AtomicUsize>,
        setups: Arc<AtomicUsize>,
    ) -> StartupDomain {
        let config = config();
        let live = live_check(config.clone());
        StartupDomain::new(
            &Layout::for_test(Platform::Linux),
            &config,
            location,
            move || {
                checks.fetch_add(1, Ordering::AcqRel);
                if refused {
                    Err(Unavailable::AccountIdentityChanged)
                } else {
                    live()
                }
            },
            move |_| {
                factories.fetch_add(1, Ordering::AcqRel);
                Ok(Box::new(FakePort(Box::new(|_, _, _| {
                    panic!("S1 Runner must not run")
                }))))
            },
            move |location, stop| {
                setups.fetch_add(1, Ordering::AcqRel);
                crate::exec::hierarchy::fake::startup_setup(
                    location,
                    stop,
                    false,
                    false,
                    Arc::new(|_| {}),
                )
            },
        )
    }
    #[tokio::test]
    async fn l_a_missing_location_matrix() {
        for input in [
            Ok(file(b"", PROC_MAGIC)),
            Ok(file(b"1:memory:/arxd.service/supervisor\n", PROC_MAGIC)),
            Ok(file(b"0::/wrong.service/supervisor\n", PROC_MAGIC)),
            Ok(file(&vec![b'x'; 4097], PROC_MAGIC)),
            Ok(file(b"0::/arxd.service/supervisor\n", 0)),
            Err(FsError::Io),
        ] {
            let location = wiring_location(input);
            assert!(location.is_none(), "L-a Locate refuses");
            let factories = Arc::new(AtomicUsize::new(0));
            let setups = Arc::new(AtomicUsize::new(0));
            let d = Arc::new(domain(
                location,
                false,
                factories.clone(),
                Arc::default(),
                setups.clone(),
            ));
            assert_eq!(factories.load(Ordering::Acquire), 0, "L-a no factory");
            assert!(d.setup.lock().unwrap().is_none(), "L-a setup consumed");
            assert_eq!(
                d.domain.handle().preflight_for_test(),
                Err(Unavailable::MechanismUnavailable)
            );
            let state = d.readiness.clone();
            let e = d.domain.handle();
            let dir = private_temp();
            let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
            let mut app = ServiceApplication::discovery_fixture(
                TestHooks {
                    domain: d,
                    seam: Arc::new(|_| {}),
                },
                a.clone(),
            );
            app.start_discovery();
            assert!(rows(&dir).is_empty(), "L-a no daemon rows");
            let id = a.start_dedicated("alpha", "discover_tools").unwrap();
            assert_eq!(
                e.dispatch(None, a, id).await.unwrap_err().execution_reason,
                Some(Unavailable::MechanismUnavailable)
            );
            assert_eq!(
                rows(&dir),
                [(
                    "agent".into(),
                    "alpha".into(),
                    "refused".into(),
                    Some("preflight_failed".into())
                )]
            );
            assert_eq!(setups.load(Ordering::Acquire), 0, "L-a no setup or janitor");
            state.set_ready();
            assert!(state.check().is_err(), "L-a never Ready");
            done(&mut app).await;
            e.drain().await.unwrap();
        }
    }
    #[test]
    fn l_b_live_check_first_with_and_without_location() {
        for located in [true, false] {
            let factories = Arc::new(AtomicUsize::new(0));
            let checks = Arc::new(AtomicUsize::new(0));
            let setups = Arc::new(AtomicUsize::new(0));
            let location = if located {
                wiring_location(Ok(file(b"0::/arxd.service/supervisor\n", PROC_MAGIC)))
            } else {
                None
            };
            let d = domain(
                location,
                true,
                factories.clone(),
                checks.clone(),
                setups.clone(),
            );
            for n in 1..=2 {
                assert_eq!(
                    d.domain.handle().preflight_for_test(),
                    Err(Unavailable::AccountIdentityChanged),
                    "L-b live check token FIRST only"
                );
                assert_eq!(checks.load(Ordering::Acquire), n, "L-b check is live");
            }
            assert_eq!(factories.load(Ordering::Acquire), usize::from(located));
            assert!(d.readiness.check().is_err(), "L-b pending until setup");
            assert_eq!(setups.load(Ordering::Acquire), 0);
            if located {
                assert!(d.setup.lock().unwrap().take().unwrap()(
                    Cancellation::default()
                ));
                assert!(d.readiness.check().is_ok());
                assert_eq!(
                    d.domain.handle().preflight_for_test(),
                    Err(Unavailable::AccountIdentityChanged)
                );
            }
        }
    }
}
