use super::*;
use crate::mcp::vm::tests::{InstalledEnrollment, InstalledPause, InstalledWitness};
use std::{future::Future, path::Path, pin::Pin};
use tokio::sync::oneshot;

mod receipt_edges;

fn installed(
    dir: &Path,
    enrollment: &InstalledEnrollment,
    exercise: impl AsyncFnOnce(Endpoint),
) -> Pin<Box<impl Future<Output = ExitCode>>> {
    Box::pin(async move {
        let mut hooks = injected(dir, None);
        hooks.linux_owner = true;
        hooks.local_frames = FramePolicy::StrictTools;
        hooks.installed_vm = Some(enrollment.clone());
        let endpoint = hooks.endpoint.clone();
        let mut app = ServiceApplication::new(hooks);
        let request = Shutdown::default();
        let ready = Arc::new(Notify::new());
        let mut reporter = Report {
            ready: ready.clone(),
            running: false,
        };
        let client = async {
            ready.notified().await;
            exercise(endpoint).await;
            request.cancel();
        };
        let (code, ()) = bounded(async {
            tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
        })
        .await;
        assert!(reporter.running);
        code
    })
}

async fn bounded<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), work)
        .await
        .expect("installed TEST fixture deadline")
}

async fn eventually(condition: impl Fn() -> bool) {
    bounded(async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>, frame: Value) {
    raw.get_mut()
        .write_all(format!("{frame}\n").as_bytes())
        .await
        .unwrap();
}

async fn vm_tool<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    name: &str,
    arguments: Value,
) -> Value {
    vm_result(&exchange(raw, call(name, &arguments)).await)
}

fn vm_result(reply: &Value) -> Value {
    let row = &reply["result"]["structuredContent"];
    assert!(row["ok"].is_boolean(), "{reply}");
    assert_eq!(reply["result"]["isError"], row["ok"] == false);
    row.clone()
}

async fn terminal<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    reference: &Value,
) -> Value {
    vm_result(&terminal_reply(raw, reference).await)
}

async fn terminal_reply<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    reference: &Value,
) -> Value {
    assert_eq!(reference["ok"], true, "{reference}");
    let args = json!({"operation_id":reference["operation_id"]});
    bounded(async {
        loop {
            let reply = exchange(raw, call("vm_operation", &args)).await;
            let receipt = vm_result(&reply);
            assert_eq!(receipt["ok"], true, "{receipt}");
            if receipt["state"] != "pending" {
                return reply;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
}

async fn catalog<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>) -> Value {
    let catalog = vm_tool(raw, "vm_catalog", json!({})).await;
    assert_eq!(catalog["ok"], true);
    assert_eq!(catalog["entries"].as_array().unwrap().len(), 1);
    assert_eq!(catalog["entries"][0]["guest"], "ubuntu");
    assert_eq!(catalog["entries"][0]["state"], "sealed");
    catalog
}

fn create_args(template: &Value, key: &str) -> Value {
    json!({"template_id":template,"request_id":key,"ttl_s":120})
}

fn vm_args(vm: &Value, key: &str) -> Value {
    json!({"vm_id":vm,"request_id":key})
}

fn refused(reason: &str) -> Value {
    json!({"ok":false,"reason":reason})
}

// Read independent of MCP projection and worker counters.
fn counts(enrollment: &InstalledEnrollment) -> (i64, i64) {
    let db = enrollment.ledger();
    db.busy_timeout(Duration::from_millis(250)).unwrap();
    let admissions = db
        .query_row(
            "SELECT count(*) FROM vm_operations WHERE action IN (1,3,4)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let claims = db
        .query_row("SELECT count(*) FROM vm_disk_claims", [], |r| r.get(0))
        .unwrap();
    (admissions, claims)
}

#[derive(Debug, PartialEq, Eq)]
struct CloneCharge {
    activity_id: i64,
    vm_id: String,
    expires_at_ms: i64,
    persistent: i64,
    staging: i64,
}

fn clone_charge(enrollment: &InstalledEnrollment, receipt: &Value) -> Option<CloneCharge> {
    use rusqlite::OptionalExtension;

    let db = enrollment.ledger();
    db.busy_timeout(Duration::from_millis(250)).unwrap();
    db.query_row(
        "SELECT c.activity_id,lower(hex(c.vm)),o.lease_end_ms,c.persistent,c.staging
         FROM vm_operations o
         JOIN vm_disk_claims c ON c.activity_id=o.activity_id AND c.vm=o.vm
         JOIN vm_instances v ON v.id=c.vm AND v.principal=o.principal AND v.expires_ms=o.lease_end_ms
         WHERE o.principal='test' AND o.operation_id=unhex(?1) AND o.action=1 AND c.snapshot IS NULL",
        [receipt["operation_id"].as_str().unwrap()],
        |r| {
            Ok(CloneCharge {
                activity_id: r.get(0)?,
                vm_id: r.get(1)?,
                expires_at_ms: r.get(2)?,
                persistent: r.get(3)?,
                staging: r.get(4)?,
            })
        },
    )
    .optional()
    .unwrap()
}

fn pause_clone(
    enrollment: &InstalledEnrollment,
    after_write: bool,
) -> (oneshot::Receiver<()>, oneshot::Sender<bool>) {
    let (entered, parked) = oneshot::channel();
    let (resume, settle) = oneshot::channel();
    enrollment.pause_clone(InstalledPause {
        after_write,
        entered,
        resume: settle,
    });
    (parked, resume)
}

async fn assert_surface<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>) {
    let reply = exchange(raw, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    let tools = reply["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "list_hosts",
            "list_activity",
            "run_command",
            "discover_tools",
            "vm_catalog",
            "vm_list",
            "vm_get",
            "vm_operation",
            "vm_create",
            "vm_start",
            "vm_stop",
        ]
    );
    for schema in crate::mcp::vm::forwarded_tools() {
        if let Some(listed) = tools
            .iter()
            .find(|tool| tool["name"] == schema.name.as_ref())
        {
            assert_eq!(*listed, serde_json::to_value(schema).unwrap());
        }
    }
    for (tool, args) in [
        ("run_command", json!({"tool":"git","args":["--version"]})),
        ("discover_tools", json!({})),
    ] {
        let response = exchange(raw, call(tool, &args)).await;
        assert_eq!(
            response["error"]["data"]["execution_reason"],
            "owner_session_absent"
        );
    }
    assert!(exchange(raw, call("list_activity", &json!({}))).await["result"].is_object());
    assert_eq!(
        vm_tool(raw, "vm_list", Value::Null).await,
        refused("invalid")
    );
}

async fn assert_hidden_vms(
    owner: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    enrollment: &InstalledEnrollment,
    hidden_ids: &[String],
) {
    assert_eq!(
        vm_tool(owner, "vm_list", json!({"limit":1})).await["entries"],
        json!([])
    );
    for id in hidden_ids {
        assert_eq!(
            vm_tool(owner, "vm_get", json!({"vm_id":id})).await,
            refused("not_found")
        );
        for (tool, nonce) in [("vm_start", 80), ("vm_stop", 81)] {
            let args = vm_args(&json!(id), &enrollment.request_key(nonce));
            assert_eq!(vm_tool(owner, tool, args).await, refused("not_found"));
        }
    }
}

async fn qualify_after_witness_refusals(
    owner: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    enrollment: &InstalledEnrollment,
    create: &Value,
) {
    assert_eq!(
        vm_tool(owner, "vm_create", create.clone()).await,
        refused("qualification_missing")
    );
    assert_eq!(counts(enrollment), (0, 0));

    enrollment.qualify();
    assert_eq!(catalog(owner).await["capability"]["available"], true);
    // A cached catalog result carries no authority at admission.
    for class in InstalledWitness::ALL {
        for present in [false, true] {
            enrollment.witness(class, present, true);
            assert_eq!(
                catalog(owner).await["capability"]["available"],
                false,
                "{class:?}"
            );
            assert_eq!(
                vm_tool(owner, "vm_create", create.clone()).await,
                refused("qualification_missing")
            );
        }
        enrollment.witness(class, true, false);
    }
    enrollment.advance(30_001);
    assert_eq!(
        vm_tool(owner, "vm_create", create.clone()).await,
        refused("qualification_missing")
    );
    assert_eq!(enrollment.effects(), [0, 0, 0]);
    assert_eq!(counts(enrollment), (0, 0));

    enrollment.qualify();
}

async fn exercise_run_custody(
    owner: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    other: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    enrollment: &InstalledEnrollment,
    vm: &Value,
    original: &Value,
) -> Value {
    let get = json!({"vm_id":vm});
    let vm_key = enrollment.request_key(2);
    let start = vm_args(vm, &vm_key);
    enrollment.witness(InstalledWitness::OwnerKvm, false, false);
    assert_eq!(
        vm_tool(owner, "vm_start", start.clone()).await,
        refused("qualification_missing")
    );
    assert_eq!(vm_tool(owner, "vm_get", get.clone()).await, *original);
    assert_eq!(counts(enrollment), (1, 1));
    enrollment.qualify();
    let started = vm_tool(owner, "vm_start", start.clone()).await;
    assert_eq!(terminal(owner, &started).await["state"], "succeeded");
    eventually(|| enrollment.workers_idle()).await;
    assert_eq!(vm_tool(owner, "vm_get", get.clone()).await["ready"], true);
    let epoch = enrollment.boot_epoch(vm).unwrap();

    enrollment.witness(InstalledWitness::PinnedAssets, true, true);
    assert_eq!(vm_tool(owner, "vm_start", start.clone()).await, started);
    assert_eq!(
        vm_tool(other, "vm_stop", vm_args(vm, &vm_key)).await,
        refused("not_found")
    );
    let stop = vm_args(vm, &enrollment.request_key(3));
    enrollment.set_boot_epoch(vm, [0; 16]);
    assert_eq!(
        vm_tool(owner, "vm_stop", stop.clone()).await,
        refused("not_ready")
    );
    assert_eq!(enrollment.effects(), [1, 1, 0]);
    enrollment.set_boot_epoch(vm, epoch);
    let stopped = vm_tool(owner, "vm_stop", stop.clone()).await;
    assert_eq!(terminal(owner, &stopped).await["cleanup"], "confirmed");
    eventually(|| enrollment.workers_idle()).await;
    assert_eq!(vm_tool(owner, "vm_stop", stop).await, stopped);
    assert_eq!(vm_tool(owner, "vm_get", get.clone()).await, *original);
    assert_eq!(enrollment.boot_epoch(vm), None);

    enrollment.qualify();
    let restarted = vm_tool(owner, "vm_start", vm_args(vm, &enrollment.request_key(4))).await;
    assert_eq!(terminal(owner, &restarted).await["vm_id"], *vm);
    eventually(|| enrollment.workers_idle()).await;
    assert_eq!(vm_tool(owner, "vm_get", get.clone()).await["ready"], true);
    assert_ne!(enrollment.boot_epoch(vm).unwrap(), epoch);
    restarted
}

async fn assert_pre_admission_cancellation(
    first: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    endpoint: &Endpoint,
    enrollment: &InstalledEnrollment,
    args: &Value,
) {
    let mut stall = enrollment.stall_dispatch();
    send(first, call("vm_create", args)).await;
    stall.entered().await;
    send(
        first,
        json!({"jsonrpc":"2.0","method":"notifications/cancelled",
        "params":{"requestId":1}}),
    )
    .await;
    let ping = exchange(first, json!({"jsonrpc":"2.0","id":2,"method":"ping"})).await;
    assert!(ping["result"].is_object());
    stall.release_and_join().await;
    assert_eq!(counts(enrollment), (0, 0));
    // A fresh socket avoids depending on how the SDK handles the cancelled reply.
    let mut disconnect = connect(endpoint).await;
    let mut stall = enrollment.stall_dispatch();
    send(&mut disconnect, call("vm_create", args)).await;
    stall.entered().await;
    let closed = enrollment.closed_connections();
    drop(disconnect);
    eventually(|| enrollment.closed_connections() == closed + 1).await;
    stall.release_and_join().await;
    assert_eq!(counts(enrollment), (0, 0));
    assert_eq!(enrollment.effects(), [0, 0, 0]);
}

#[tokio::test]
async fn installed_test_vm_lifecycle_rechecks_readiness_and_custody() {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        let mut other = connect_as(&endpoint, 'b').await;
        assert_surface(&mut owner).await;

        let hidden_ids = enrollment.seed_other_scope();
        assert_hidden_vms(&mut owner, &enrollment, &hidden_ids).await;
        let closed = catalog(&mut owner).await;
        assert_eq!(closed["capability"]["available"], false);
        let template = &closed["entries"][0]["template_id"];
        let create = create_args(template, &enrollment.request_key(1));
        qualify_after_witness_refusals(&mut owner, &enrollment, &create).await;

        let created = vm_tool(&mut owner, "vm_create", create).await;
        let clone = terminal(&mut owner, &created).await;
        assert_eq!(clone["state"], "succeeded", "{clone}");
        assert_eq!(clone["template_id"], *template);
        assert_eq!(clone["expires_at_ms"], created["expires_at_ms"]);
        let charge = clone_charge(&enrollment, &created).expect("settled clone charge");
        let vm = &clone["vm_id"];
        assert_eq!(*vm, charge.vm_id);
        assert_eq!((charge.persistent, charge.staging), (128, 0));
        let get = json!({"vm_id":vm});
        let original = vm_tool(&mut owner, "vm_get", get.clone()).await;
        assert_eq!(original["state"], "stopped");
        assert_eq!(original["ready"], false);
        assert_eq!(original["guest"], "ubuntu");
        assert_eq!(
            vm_tool(&mut other, "vm_list", json!({})).await["entries"],
            json!([])
        );
        assert_eq!(
            vm_tool(&mut other, "vm_get", get.clone()).await,
            refused("not_found")
        );
        assert_eq!(
            vm_tool(
                &mut other,
                "vm_operation",
                json!({"operation_id":created["operation_id"]})
            )
            .await,
            refused("not_found")
        );

        let restarted =
            exercise_run_custody(&mut owner, &mut other, &enrollment, vm, &original).await;

        for (name, subject) in [
            ("static_vm_get", json!({"vm_id":hidden_ids[1]})),
            (
                "vm_template_build",
                json!({"recipe_id":template,"request_id":enrollment.request_key(5)}),
            ),
            (
                "publish_site",
                vm_args(&json!(hidden_ids[1]), &enrollment.request_key(5)),
            ),
            ("vm_run_script", vm_args(vm, &enrollment.request_key(5))),
            ("compose_backup", vm_args(vm, &enrollment.request_key(5))),
        ] {
            assert_invalid(&exchange(&mut owner, call(name, &subject)).await);
        }
        enrollment.advance(120_000);
        assert_eq!(
            vm_tool(&mut owner, "vm_get", get.clone()).await["state"],
            "teardown"
        );
        assert_eq!(clone_charge(&enrollment, &created), Some(charge));
        enrollment.sweep().await;
        assert_eq!(clone_charge(&enrollment, &created), None);
        let expired = vm_tool(&mut owner, "vm_get", get).await;
        assert_eq!(expired["state"], "expired", "{expired}");
        assert_eq!(expired["cleanup"], "confirmed");
        assert_eq!(
            vm_tool(
                &mut owner,
                "vm_operation",
                json!({"operation_id":restarted["operation_id"]})
            )
            .await["state"],
            "succeeded"
        );
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(enrollment.effects(), [1, 2, 1]);
    assert_eq!(counts(&enrollment), (4, 0));

    let service = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let sanitized: i64 = service.query_row(
        "SELECT count(*) FROM activity WHERE principal='test' AND tool='unknown_tool' AND outcome='rejected'",
        [], |r| r.get(0),
    ).unwrap();
    assert_eq!(sanitized, 5);
}

#[tokio::test]
async fn installed_test_vm_cancels_before_admission_and_replays_after_lost_reply() {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let receipt = installed(dir.path(), &enrollment, async |endpoint| {
        let mut first = connect(&endpoint).await;
        let template = catalog(&mut first).await["entries"][0]["template_id"].clone();
        enrollment.qualify();
        assert_eq!(catalog(&mut first).await["capability"]["available"], true);
        let key = enrollment.request_key(10);
        let args = create_args(&template, &key);

        assert_pre_admission_cancellation(&mut first, &endpoint, &enrollment, &args).await;

        let (parked, resume) = pause_clone(&enrollment, false);
        let mut lost = connect(&endpoint).await;
        send(&mut lost, call("vm_create", &args)).await;
        parked.await.unwrap();
        assert_eq!(counts(&enrollment), (1, 1));
        assert_eq!(enrollment.effects(), [0, 0, 0]);
        let closed = enrollment.closed_connections();
        drop(lost);
        eventually(|| enrollment.closed_connections() == closed + 1).await;
        enrollment.witness(InstalledWitness::DiskReserve, false, false);

        let mut reconnect = connect(&endpoint).await;
        let mut parallel = connect(&endpoint).await;
        let (recovered, retried) = tokio::join!(
            vm_tool(&mut reconnect, "vm_create", args.clone()),
            vm_tool(&mut parallel, "vm_create", args.clone()),
        );
        assert_eq!(recovered["ok"], true);
        assert_eq!(recovered, retried);
        let mut changed = args.clone();
        changed["ttl_s"] = json!(121);
        assert_eq!(
            vm_tool(&mut parallel, "vm_create", changed).await,
            refused("key_collision")
        );
        let pending = vm_tool(
            &mut reconnect,
            "vm_operation",
            json!({"operation_id":recovered["operation_id"]}),
        )
        .await;
        assert_eq!(pending["stage"], "cloning");
        assert_eq!(pending["state"], "pending");
        assert_eq!(
            vm_tool(&mut reconnect, "vm_start", vm_args(&pending["vm_id"], &key)).await,
            refused("key_collision")
        );
        assert_eq!(counts(&enrollment), (1, 1));

        resume.send(true).unwrap();
        assert_eq!(
            terminal(&mut reconnect, &recovered).await["state"],
            "succeeded"
        );
        let mut other = connect_as(&endpoint, 'b').await;
        let foreign = json!({"operation_id":recovered["operation_id"]});
        assert_eq!(
            vm_tool(&mut other, "vm_operation", foreign).await,
            refused("not_found")
        );
        assert_eq!(
            vm_tool(&mut other, "vm_create", args.clone()).await,
            refused("qualification_missing")
        );
        enrollment.qualify();
        let second_actor = vm_tool(&mut other, "vm_create", args).await;
        assert_ne!(second_actor["operation_id"], recovered["operation_id"]);
        assert_eq!(
            terminal(&mut other, &second_actor).await["state"],
            "succeeded"
        );
    })
    .await;
    assert_eq!(receipt, ExitCode::Clean);
    assert_eq!(enrollment.effects(), [2, 0, 0]);
    assert_eq!(counts(&enrollment), (2, 2));
}

#[tokio::test]
async fn installed_test_vm_recovers_interruption_before_clone_write() {
    interrupted_clone(false).await;
}

#[tokio::test]
async fn installed_test_vm_recovers_interruption_after_clone_write() {
    interrupted_clone(true).await;
}

async fn interrupted_clone(after_write: bool) {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let key = enrollment.request_key(20);
    let mut receipt = Value::Null;
    let mut create = Value::Null;
    let mut charge = None;
    let expected_effects = [u64::from(after_write), 0, 0];
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        let template = catalog(&mut owner).await["entries"][0]["template_id"].clone();
        enrollment.qualify();
        create = create_args(&template, &key);
        let (parked, resume) = pause_clone(&enrollment, after_write);
        receipt = vm_tool(&mut owner, "vm_create", create.clone()).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        // The post-write barrier is entered only after both fake writes return.
        parked.await.unwrap();
        let row = vm_tool(
            &mut owner,
            "vm_operation",
            json!({"operation_id":receipt["operation_id"]}),
        )
        .await;
        assert_eq!(row["state"], "pending");
        assert_eq!(row["operation_id"], receipt["operation_id"]);
        let durable = clone_charge(&enrollment, &receipt).expect("admitted clone charge");
        assert_eq!(row["vm_id"], durable.vm_id);
        assert_eq!(row["expires_at_ms"], durable.expires_at_ms);
        assert_eq!(receipt["expires_at_ms"], durable.expires_at_ms);
        assert_eq!((durable.persistent, durable.staging), (128, 0));
        assert_eq!(counts(&enrollment), (1, 1));
        assert_eq!(enrollment.effects(), expected_effects);
        charge = Some(durable);
        resume.send(false).unwrap();
    })
    .await;
    let charge = charge.unwrap();
    let assert_retained = || {
        assert_eq!(counts(&enrollment), (1, 1));
        assert_eq!(clone_charge(&enrollment, &receipt).as_ref(), Some(&charge));
        assert_eq!(enrollment.effects(), expected_effects);
    };
    assert_eq!(code, ExitCode::Store, "ambiguous release must fail drain");
    assert_retained();

    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        assert_eq!(catalog(&mut owner).await["capability"]["available"], false);
        assert_retained();
        let interrupted = terminal(&mut owner, &receipt).await;
        assert_eq!(interrupted["state"], "interrupted");
        assert_eq!(interrupted["cleanup"], "cleanup_unconfirmed");
        assert_eq!(interrupted["action"], "create");
        assert_eq!(interrupted["operation_id"], receipt["operation_id"]);
        assert_eq!(interrupted["vm_id"], charge.vm_id);
        assert_eq!(interrupted["expires_at_ms"], charge.expires_at_ms);
        assert_eq!(interrupted["template_id"], create["template_id"]);
        assert_eq!(
            vm_tool(&mut owner, "vm_create", create.clone()).await,
            receipt
        );
        assert_retained();
        enrollment.qualify();
        assert_eq!(catalog(&mut owner).await["capability"]["available"], false);
        let mut fresh = create.clone();
        fresh["request_id"] = json!(enrollment.request_key(21));
        assert_eq!(
            vm_tool(&mut owner, "vm_create", fresh).await,
            refused("qualification_missing")
        );
        assert_eq!(terminal(&mut owner, &receipt).await, interrupted);
        assert_retained();
    })
    .await;
    assert_eq!(code, ExitCode::Store);
    assert_retained();
}

#[tokio::test]
async fn installed_test_vm_run_receipts_outlive_pruned_create_receipt() {
    const LEASE_MS: i64 = 120_000;
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let mut scenario = None;
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        let catalog = catalog(&mut owner).await;
        enrollment.qualify();
        let create = create_args(
            &catalog["entries"][0]["template_id"],
            &enrollment.request_key(30),
        );
        let created = vm_tool(&mut owner, "vm_create", create).await;
        let cloned = terminal(&mut owner, &created).await;
        assert_eq!(cloned["state"], "succeeded");
        let vm = cloned["vm_id"].clone();

        let mut operations = Vec::new();
        for (tool, nonce) in [("vm_start", 31), ("vm_stop", 32)] {
            enrollment.advance(1);
            let args = vm_args(&vm, &enrollment.request_key(nonce));
            let admitted = vm_tool(&mut owner, tool, args.clone()).await;
            let settled = terminal(&mut owner, &admitted).await;
            assert_eq!(settled["state"], "succeeded");
            eventually(|| enrollment.workers_idle()).await;
            operations.push((tool, args, admitted, settled));
        }
        enrollment.advance(LEASE_MS);
        enrollment.sweep().await;
        let expired = vm_tool(&mut owner, "vm_get", json!({"vm_id":vm})).await;
        assert_eq!(expired["state"], "expired");
        assert_eq!(expired["cleanup"], "confirmed");
        assert_eq!(counts(&enrollment), (3, 0));
        scenario = Some((created, vm, operations));
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(enrollment.effects(), [1, 1, 1]);

    let (created, vm, operations) = scenario.unwrap();
    // The first start is at its inclusive limit. The stop has one millisecond left.
    enrollment.advance(crate::vm::RETRY_WINDOW_MS - LEASE_MS - 1);
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        // A fresh key exercises ordinary ledger pruning. The expired VM cannot start.
        let pruner = vm_args(&vm, &enrollment.request_key(33));
        assert_eq!(
            vm_tool(&mut owner, "vm_start", pruner).await,
            refused("not_found")
        );
        assert_eq!(counts(&enrollment), (2, 0));
        let create_retained: bool = enrollment
            .ledger()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM vm_operations WHERE operation_id=unhex(?1))",
                [created["operation_id"].as_str().unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!create_retained);

        for (tool, args, admitted, settled) in operations {
            let lookup = json!({"operation_id":admitted["operation_id"]});
            assert_eq!(
                vm_tool(&mut owner, "vm_operation", lookup.clone()).await,
                settled,
                "{tool}"
            );
            assert_eq!(vm_tool(&mut owner, tool, args.clone()).await, admitted);
            assert_eq!(counts(&enrollment), (2, 0));

            enrollment.advance(1);
            assert_eq!(
                vm_tool(&mut owner, "vm_operation", lookup).await,
                refused("not_found")
            );
            assert_eq!(vm_tool(&mut owner, tool, args).await, refused("stale_key"));
        }

        let pruner = vm_args(&vm, &enrollment.request_key(34));
        assert_eq!(
            vm_tool(&mut owner, "vm_start", pruner).await,
            refused("not_found")
        );
        assert_eq!(counts(&enrollment), (0, 0));
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(enrollment.effects(), [1, 1, 1]);
    let scope_rows: i64 = enrollment
        .ledger()
        .query_row("SELECT count(*) FROM installed_run_scope", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(scope_rows, 0);
}

#[tokio::test]
async fn installed_test_vm_hides_other_template_tombstone_and_operation() {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        let [vm, _] = enrollment.seed_other_scope();
        let operation = enrollment.expire_other_scope(&vm);
        for (tool, args) in [
            ("vm_get", json!({"vm_id":vm})),
            ("vm_operation", json!({"operation_id":operation})),
            ("vm_start", vm_args(&json!(vm), &enrollment.request_key(92))),
            ("vm_stop", vm_args(&json!(vm), &enrollment.request_key(93))),
        ] {
            assert_eq!(vm_tool(&mut owner, tool, args).await, refused("not_found"));
        }
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(counts(&enrollment), (2, 0));
    assert_eq!(enrollment.effects(), [0, 0, 0]);
}

#[tokio::test]
async fn installed_test_vm_enrollment_requires_strict_intake_and_linux_owner() {
    for owner in [false, true] {
        let dir = private_temp();
        let mut hooks = injected(dir.path(), None);
        hooks.linux_owner = owner;
        hooks.local_frames = if owner {
            FramePolicy::Opaque
        } else {
            FramePolicy::StrictTools
        };
        hooks.installed_vm = Some(InstalledEnrollment::new(dir.path()));
        let mut app = ServiceApplication::new(hooks);
        let mut reporter = Report {
            ready: Arc::new(Notify::new()),
            running: false,
        };
        assert_eq!(
            Host::run(&mut app, Shutdown::default(), &mut reporter).await,
            ExitCode::Config
        );
        assert!(!reporter.running);
        assert!(!dir.path().join("state").exists());
    }
}
