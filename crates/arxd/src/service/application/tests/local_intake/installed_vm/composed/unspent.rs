//! The refused Start's local cancellation meets a busy store (ADR 0096 addition, 2026-12-24).
//! The scripted actor holds the runtime's own VM store from inside the refused Start for clearly
//! longer than the proxy's 250 ms local slice and lets it go well inside the 2 s release budget,
//! so the Start completes `StartFailed(None)`. Its boot's permission is still unspent, so the
//! real projector settles it as cleanup unconfirmed instead of fencing: the VM is recovering,
//! expiry later releases the boot by cancelling the permission, disposes the clone, and a fresh
//! Create is admitted. Everything else is the composed route of `refusal_to_expiry_to_fresh_create`.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::linux_test_installed::{GrantRegistry, RuntimeGuestAuthorization},
    store::vm::{
        installed_linux::load_vm_storage_meta,
        linux_test::{current_boot_with_release, disposal_owner, start_permit},
    },
    vm::linux_installed::{LiveAuthorization, ScriptedDispose, composed_server_with},
};

/// Clearly past the proxy's 250 ms local slice, well inside the 2 s release budget.
const HOLD: Duration = Duration::from_millis(700);
const LOCAL_SLICE: Duration = Duration::from_millis(250);

fn text(db: &Path, sql: &str) -> String {
    read_only_db(db)
        .query_row(sql, [], |r| r.get::<_, Option<String>>(0))
        .unwrap()
        .unwrap_or_else(|| "none".into())
}

/// The durable state the assertions need, read through a separate read-only connection.
fn snapshot(root: &Path, db: &Path, vm_id: &str) -> Value {
    json!({
        "permit_states": text(db, "SELECT group_concat(state) FROM linux_test_start_permit_v1"),
        "guest_attempts": count(db, "SELECT count(*) FROM linux_test_guest_attempt_v1"),
        "start_activity_status_cleanup": text(db,
            "SELECT group_concat(status||':'||coalesce(cleanup_confirmed,'-'))
             FROM activity WHERE action=3"),
        "start_outbox_state_intent": text(db,
            "SELECT group_concat(state||':'||(boot_intent IS NOT NULL))
             FROM installed_linux_outbox WHERE kind='start'"),
        "runs": count(db, "SELECT count(*) FROM linux_test_run_v1"),
        "released_runs": count(db,
            "SELECT count(*) FROM linux_test_run_v1 WHERE release_owner IS NOT NULL"),
        "disk_claims": count(db, "SELECT count(*) FROM vm_disk_claims"),
        "disposals": count(db, "SELECT count(*) FROM linux_test_disposal_v1"),
        "allocation_states": text(db, "SELECT group_concat(state) FROM linux_test_allocation_v1"),
        "installed_vms": count(db, "SELECT count(*) FROM installed_linux_vms"),
        "tombstone": vm_tombstone_committed(root, vm_id),
    })
}

/// A raw tool reply: the structured row, or the closed error a fenced runtime answers.
async fn raw_tool<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    name: &str,
    arguments: Value,
) -> Value {
    let reply = exchange(raw, call(name, &arguments)).await;
    let row = &reply["result"]["structuredContent"];
    if row["ok"].is_boolean() {
        return row.clone();
    }
    json!({"error": reply["error"]["message"]})
}

fn is_fenced(reply: &Value) -> bool {
    reply["error"] == "unknown tool or arguments"
}

/// Poll an operation until it is terminal or the runtime answers fenced, at most `limit`.
async fn settle_operation<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    op: &str,
    limit: Duration,
) -> Value {
    let until = std::time::Instant::now() + limit;
    loop {
        let row = raw_tool(raw, "vm_operation", json!({"operation_id": op})).await;
        if is_fenced(&row) || row["state"] != "pending" || std::time::Instant::now() >= until {
            return row;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What storage read when the real records path authorized the nested Dispose: the boot's
/// permission is cancelled and unused on this host boot (`start_permit::cancelled`, the predicate
/// `readbacks::released` uses for this case), the run is unreleased, and expiry is the designated
/// disposal owner.
#[derive(Default)]
struct Readback(Mutex<Vec<Value>>);

impl Readback {
    fn read(&self, store: &crate::store::vm::VmStore, offline: &OfflineTestVm) -> bool {
        let vm = offline.vm();
        let seen = store.read_only(|db| {
            let (prep, scope, generation) =
                load_vm_storage_meta(db, vm.vm_id)?.ok_or_else(|| anyhow::anyhow!("no VM"))?;
            let host_boot: Id = db.query_row(
                "SELECT boot_id FROM linux_test_writer_v1 WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            let (boot, owner) =
                current_boot_with_release(db, scope)?.ok_or_else(|| anyhow::anyhow!("no run"))?;
            Ok(json!({
                "offline_matches": (scope, generation) == (vm.claim, vm.generation),
                "cancelled": start_permit::cancelled(db, scope, prep, boot, host_boot)?,
                "run_released": owner.is_some(),
                "expiry_owner": disposal_owner(db, prep, scope)?.is_some(),
            }))
        });
        let seen = seen.unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
        let ok = seen
            == json!({"offline_matches": true, "cancelled": true, "run_released": false,
                      "expiry_owner": true});
        self.0.lock().unwrap().push(seen);
        ok
    }
}

/// The real route, with each nested Dispose authorized by the runtime's own `authorize_guest`
/// (through `registry`, which the runtime binds at open) and answered by [`Readback`].
fn real_disposal_route(
    actor: &Arc<Actor>,
    registry: Arc<GrantRegistry>,
    readback: Arc<Readback>,
) -> Route {
    route_over(actor, move |store| {
        let release: Arc<dyn LiveAuthorization> =
            Arc::new(RuntimeGuestAuthorization(registry.clone()));
        let (read, held) = (readback.clone(), store.clone());
        let dispose: ScriptedDispose =
            Box::new(move |offline: &OfflineTestVm| read.read(&held, offline));
        composed_server_with(store, (UID, GID), Some((release, dispose))).unwrap()
    })
}

/// One refused Start across a held store, through expiry to a fresh Create. Returns every
/// observation and the service's exit code.
async fn refused_start(
    seed: u8,
    nonce: u8,
    answer_released: bool,
    readback: Option<Arc<Readback>>,
) -> (Value, ExitCode) {
    let dir = private_temp();
    let actor = Arc::new(Actor::default());
    actor
        .answer_released
        .store(answer_released, Ordering::SeqCst);
    let mut effects = ControlledEffects::new(seed);
    let route = if let Some(readback) = readback {
        *actor.nested.lock().unwrap() = Some(Vec::new());
        let registry = Arc::new(GrantRegistry::new(7).unwrap());
        effects.guest_grants = Some(registry.clone());
        real_disposal_route(&actor, registry, readback)
    } else {
        route(&actor)
    };
    let effects = Arc::new(effects);
    *effects.counters.route.lock().unwrap() = Some(route);
    let root = dir.path().to_path_buf();
    let db = root.join("linux-test/vm/activity.sqlite3");
    let script = actor.clone();
    let seen = Arc::new(Mutex::new(json!({})));
    let out = seen.clone();
    let code = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        let mut obs = serde_json::Map::new();
        qualify_and_activate(&endpoint, &fx, nonce).await;
        let mut raw = connect(&endpoint).await;
        let first = create(&mut raw, &fx, 1).await;
        assert_eq!(first["state"], "succeeded", "{first}");
        let vm_id = first["vm_id"].as_str().unwrap().to_owned();
        *script.hold.lock().unwrap() = Some(StoreHold {
            counters: fx.counters.clone(),
            span: HOLD,
        });
        let start = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
        )
        .await;
        assert_eq!(start["ok"], true, "{start}");
        let op = start["operation_id"].as_str().unwrap().to_owned();
        // Touch nothing that needs the store until the hold has ended.
        tokio::time::timeout(Duration::from_secs(5), async {
            while script.held.lock().unwrap().to.is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the store hold ran");
        obs.insert(
            "start_operation".into(),
            settle_operation(&mut raw, &op, Duration::from_secs(4)).await,
        );
        // Ample time for a projector that would still fence.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (from, to) = {
            let held = script.held.lock().unwrap();
            (held.from.unwrap(), held.to.unwrap())
        };
        obs.insert("hold_ms".into(), json!(to.duration_since(from).as_millis()));
        let releases: Vec<Value> = script
            .releases
            .lock()
            .unwrap()
            .iter()
            .map(|t| {
                json!({
                    "ms_after_hold_taken": t.saturating_duration_since(from).as_millis(),
                    "before_hold_end": *t <= to,
                })
            })
            .collect();
        obs.insert("actor_releases".into(), json!(releases));
        obs.insert("before_expiry".into(), snapshot(&root, &db, &vm_id));
        obs.insert(
            "vm_get_before_expiry".into(),
            raw_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await,
        );
        let again = json!({"vm_id": vm_id, "request_id": fx.request_key(5)});
        obs.insert(
            "vm_start_before_expiry".into(),
            raw_tool(&mut raw, "vm_start", again).await,
        );
        let template = hex::encode(TEMPLATE_ID);
        let early_args =
            json!({"template_id": template, "request_id": fx.request_key(3), "ttl_s": 120});
        obs.insert(
            "vm_create_before_expiry".into(),
            raw_tool(&mut raw, "vm_create", early_args).await,
        );
        obs.insert("after_refusals".into(), snapshot(&root, &db, &vm_id));

        fx.advance(120_000);
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < until && !vm_tombstone_committed(&root, &vm_id) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Ample time for a sweep that would still act.
        tokio::time::sleep(Duration::from_millis(500)).await;
        obs.insert("after_expiry".into(), snapshot(&root, &db, &vm_id));
        obs.insert(
            "vm_get_after_expiry".into(),
            raw_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await,
        );
        obs.insert(
            "start_operation_after_expiry".into(),
            raw_tool(&mut raw, "vm_operation", json!({"operation_id": op})).await,
        );
        obs.insert(
            "actor".into(),
            json!({
                "starts": script.starts.load(Ordering::SeqCst),
                "disposes": script.disposes.load(Ordering::SeqCst),
                "settlements": script.settlements.load(Ordering::SeqCst),
                "other": script.other.load(Ordering::SeqCst),
                "nested": script.nested.lock().unwrap().clone(),
            }),
        );
        let fresh = create(&mut raw, &fx, 4).await;
        obs.insert("fresh_create".into(), fresh);
        *out.lock().unwrap() = Value::Object(obs);
        request.cancel();
    })
    .await;
    let mut seen = seen.lock().unwrap().clone();
    seen["exit_code"] = json!(format!("{code:?}"));
    println!(
        "REFUSED-UNSPENT {}",
        serde_json::to_string_pretty(&seen).unwrap()
    );
    (seen, code)
}

/// The local cancellation missed the held store: the proxy asks the actor to release only after
/// its local slice ran out, so exactly one actor Release at least one slice after the hold took
/// the store, with the boot's permission still `Pending`, means the slice met the held store
/// and committed nothing (a slice that reached a free store cancels the permission and never
/// asks the actor). The Release itself may queue behind the hold, so when it reached the actor
/// is not bounded by the hold's end and is only recorded (`before_hold_end`). Then nothing
/// fences: the Start reads interrupted with cleanup unconfirmed, the VM is recovering with its
/// boot's permission still `Pending` and no attempt, no release is recorded, and a second Start
/// or a Create is refused without a write. Expiry releases the boot (no further actor Release),
/// disposes the clone once, settles the allocation, and a fresh Create succeeds.
fn assert_unspent_settles(seen: &Value, code: ExitCode) {
    assert!(seen["hold_ms"].as_u64().unwrap() >= 690, "{seen}");
    let releases = seen["actor_releases"].as_array().unwrap();
    assert_eq!(releases.len(), 1, "{seen}");
    let after = releases[0]["ms_after_hold_taken"].as_u64().unwrap();
    assert!(
        after >= u64::try_from(LOCAL_SLICE.as_millis()).unwrap(),
        "{seen}"
    );
    let start = &seen["start_operation"];
    assert!(!is_fenced(start), "{seen}");
    assert_eq!(start["state"], "interrupted", "{seen}");
    assert_eq!(start["cleanup"], "cleanup_unconfirmed", "{seen}");
    let before = &seen["before_expiry"];
    for (key, want) in [
        ("permit_states", json!("1")),
        ("guest_attempts", json!(0)),
        ("start_activity_status_cleanup", json!("3:0")),
        ("start_outbox_state_intent", json!("failed:0")),
        ("runs", json!(1)),
        ("released_runs", json!(0)),
        ("disk_claims", json!(1)),
        ("allocation_states", json!("prepared")),
    ] {
        assert_eq!(before[key], want, "before expiry {key}: {seen}");
    }
    assert_eq!(
        seen["vm_get_before_expiry"]["state"], "recovering",
        "{seen}"
    );
    assert_eq!(seen["vm_start_before_expiry"]["ok"], false, "{seen}");
    for key in ["vm_start_before_expiry", "vm_create_before_expiry"] {
        assert!(!is_fenced(&seen[key]), "{key}: {seen}");
        assert_ne!(seen[key]["state"], "succeeded", "{key}: {seen}");
    }
    // The busy Start is audited as one refused (status 4) Start activity; nothing else moves.
    let mut refused = before.clone();
    refused["start_activity_status_cleanup"] = json!("3:0,4:-");
    assert_eq!(
        seen["after_refusals"], refused,
        "refusals wrote only the refusal audit: {seen}"
    );
    let after = &seen["after_expiry"];
    for (key, want) in [
        ("permit_states", json!("none")),
        ("runs", json!(0)),
        ("disk_claims", json!(0)),
        ("disposals", json!(1)),
        ("allocation_states", json!("settled")),
        ("installed_vms", json!(0)),
        ("tombstone", json!(true)),
    ] {
        assert_eq!(after[key], want, "after expiry {key}: {seen}");
    }
    assert_eq!(seen["vm_get_after_expiry"]["state"], "expired", "{seen}");
    assert_eq!(
        seen["vm_get_after_expiry"]["cleanup"], "confirmed",
        "{seen}"
    );
    assert_eq!(
        seen["start_operation_after_expiry"]["state"], "interrupted",
        "{seen}"
    );
    for (key, want) in [
        ("starts", 1),
        ("disposes", 1),
        ("settlements", 1),
        ("other", 1),
    ] {
        assert_eq!(seen["actor"][key], want, "actor {key}: {seen}");
    }
    assert_eq!(seen["fresh_create"]["state"], "succeeded", "{seen}");
    assert_eq!(code, ExitCode::Clean, "{seen}");
}

/// The actor refuses the Release too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_store_refused_start_settles_unconfirmed_until_expiry() {
    let (seen, code) = refused_start(0x71, 0xe5, false, None).await;
    assert_unspent_settles(&seen, code);
    assert_eq!(seen["actor"]["nested"], Value::Null, "{seen}");
}

/// The actor answers `Released`: the service still has no closed record for a boot that never
/// reserved, so the Start carries no release proof and settles the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_store_actor_released_still_settles_unconfirmed() {
    let (seen, code) = refused_start(0x72, 0xe6, true, None).await;
    assert_unspent_settles(&seen, code);
}

/// The same route, with the disposal through the real authorization: expiry's Dispose reaches
/// the scripted actor, which sends the nested Dispose over a real paired session with its own
/// `RecordsProxy`; the service's journal server authorizes it with the runtime's own
/// `authorize_guest` (no fence latched, live release, receipts window, enrollment scope), and
/// storage reads the cancelled, unused permission and the expiry owner before answering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovering_to_expiry_disposes_through_the_real_authorization() {
    let readback = Arc::new(Readback::default());
    let (seen, code) = refused_start(0x74, 0xe8, false, Some(readback.clone())).await;
    assert_unspent_settles(&seen, code);
    assert_eq!(seen["actor"]["nested"], json!([true]), "{seen}");
    let read = readback.0.lock().unwrap();
    assert_eq!(
        *read,
        vec![
            json!({"offline_matches": true, "cancelled": true, "run_released": false,
                    "expiry_owner": true})
        ],
        "{seen}"
    );
}
