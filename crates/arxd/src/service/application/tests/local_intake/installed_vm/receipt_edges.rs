use super::super::super::Injected;
use super::*;

pub(super) fn setup_installed_app(
    dir: &Path,
    effects: Arc<ControlledEffects>,
) -> (Endpoint, ServiceApplication<Injected>) {
    let mut hooks = injected(dir, None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    hooks.linux_test_enrollment = Some((UID, GID));
    hooks.linux_test_effects = Some(effects);
    let endpoint = hooks.endpoint.clone();
    (endpoint, ServiceApplication::new(hooks))
}

pub(super) async fn run_installed_session<F, Fut>(
    dir: &Path,
    effects: Arc<ControlledEffects>,
    drive: F,
) -> ExitCode
where
    F: FnOnce(Endpoint, Arc<ControlledEffects>, Shutdown) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (endpoint, mut app) = setup_installed_app(dir, effects.clone());
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let client = async {
        ready.notified().await;
        drive(endpoint, effects, request.clone()).await;
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    code
}

pub(super) async fn qualify_and_activate(endpoint: &Endpoint, fx: &ControlledEffects, nonce: u8) {
    assert_eq!(arxq_qualify(endpoint).await, Outcome::Qualified);
    let (act, _) = fx.sign_activate(nonce, 600_000);
    assert_eq!(send_arxq(endpoint, 'a', &act).await, Some(Outcome::Active));
}

fn seed_unassociated_and_foreign_vms(dir: &Path, unassoc_vm: Id, foreign_vm: Id) {
    let db = rusqlite::Connection::open(dir.join("linux-test/vm/activity.sqlite3")).unwrap();
    let future_ms = i64::try_from(START_UTC_MS + 86_400_000).unwrap();
    for vm_id in [unassoc_vm, foreign_vm] {
        db.execute(
            "INSERT INTO vm_instances(id,template,principal,expires_ms,state)
             VALUES(?1,?2,?3,?4,1)",
            rusqlite::params![vm_id, TEMPLATE_ID, PRINCIPAL, future_ms],
        )
        .unwrap();
    }
    let foreign_enroll = [0x93u8; 16];
    let foreign_owner = [0x94u8; 16];
    db.execute(
        "INSERT INTO installed_linux_enrollments(
            id,owner_id,credential_incarnation,principal,uid,gid,
            template_id,golden_generation,binding_digest
         ) VALUES(?1,?2,1,?3,?4,?5,?6,?7,?8)",
        rusqlite::params![
            foreign_enroll,
            foreign_owner,
            PRINCIPAL,
            UID,
            GID,
            TEMPLATE_ID,
            GOLDEN_GEN,
            [0xeeu8; 32],
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO installed_linux_vms(
            vm_id,enrollment_id,owner_id,credential_incarnation,principal,
            template_id,golden_generation,generation,claim_scope,
            create_operation,create_activity_id,expires_ms
         ) VALUES(?1,?2,?3,1,?4,?5,?6,?7,?8,?9,9999,?10)",
        rusqlite::params![
            foreign_vm,
            foreign_enroll,
            foreign_owner,
            PRINCIPAL,
            TEMPLATE_ID,
            GOLDEN_GEN,
            [0x95u8; 16],
            [0x96u8; 16],
            [0x97u8; 16],
            future_ms,
        ],
    )
    .unwrap();
}

#[tokio::test]
async fn installed_scope_isolation_pagination_and_cursor_mac() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x71));
    let dir_path = dir.path().to_path_buf();
    let code = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xa1).await;
        let mut raw = connect(&endpoint).await;

        let unassoc_vm = [0x91u8; 16];
        let foreign_vm = [0x92u8; 16];
        seed_unassociated_and_foreign_vms(&dir_path, unassoc_vm, foreign_vm);

        // Neither unassociated nor foreign-enrollment VM (even with same principal+template!) is visible.
        assert_eq!(vm_tool(&mut raw, "vm_list", json!({})).await["entries"], json!([]));
        for hidden in [hex::encode(unassoc_vm), hex::encode(foreign_vm), "ff".repeat(16)] {
            assert_eq!(
                vm_tool(&mut raw, "vm_get", json!({"vm_id": hidden})).await,
                json!({"ok": false, "reason": "not_found"})
            );
            assert_eq!(
                vm_tool(
                    &mut raw,
                    "vm_start",
                    json!({"vm_id": hidden, "request_id": fx.request_key(10 + u64::from(hidden.as_bytes()[0]))})
                )
                .await,
                json!({"ok": false, "reason": "not_found"})
            );
        }

        // Create VM 1, expire it to create a scoped tombstone (settling F-2a allocation 1),
        // then create VM 2 -> mixed live + tombstone pagination with page size 1!
        let template = hex::encode(TEMPLATE_ID);
        let c1 = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": template, "request_id": fx.request_key(1), "ttl_s": 60}),
        )
        .await;
        let op1 = wait_terminal(&mut raw, c1["operation_id"].as_str().unwrap()).await;
        let vm1_id = op1["vm_id"].as_str().unwrap().to_owned();
        fx.advance(60_000);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if vm_tool(&mut raw, "vm_get", json!({"vm_id": vm1_id})).await["state"] == "expired"
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("VM 1 must expire before mixed-page creation");
        let c2 = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": template, "request_id": fx.request_key(2), "ttl_s": 300}),
        )
        .await;
        let op2 = wait_terminal(&mut raw, c2["operation_id"].as_str().unwrap()).await;

        let p1 = vm_tool(&mut raw, "vm_list", json!({"limit": 1})).await;
        assert_eq!(p1["entries"].as_array().unwrap().len(), 1);
        let cursor = p1["next_cursor"].as_str().unwrap().to_owned();
        let p1_text = p1.to_string();
        assert!(!p1_text.contains("enrollment_id") && !p1_text.contains("owner_id"));

        let mut forged = cursor.clone().into_bytes();
        forged[10] = if forged[10] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            vm_tool(&mut raw, "vm_list", json!({"limit": 1, "cursor": String::from_utf8(forged).unwrap()})).await,
            json!({"ok": false, "reason": "invalid_cursor"})
        );
        assert_eq!(
            vm_tool(&mut raw, "vm_catalog", json!({"limit": 1, "cursor": cursor})).await,
            json!({"ok": false, "reason": "invalid_cursor"})
        );

        let p2 = vm_tool(&mut raw, "vm_list", json!({"limit": 1, "cursor": cursor})).await;
        assert_eq!(p2["entries"].as_array().unwrap().len(), 1);
        assert!(p2["next_cursor"].is_null());
        let mut ids = [
            p1["entries"][0]["vm_id"].as_str().unwrap().to_owned(),
            p2["entries"][0]["vm_id"].as_str().unwrap().to_owned(),
        ];
        let mut expected = [
            op1["vm_id"].as_str().unwrap().to_owned(),
            op2["vm_id"].as_str().unwrap().to_owned(),
        ];
        ids.sort();
        expected.sort();
        assert_eq!(ids, expected);
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

async fn drive_replay_run1(endpoint: &Endpoint, fx: &ControlledEffects) -> (String, Value) {
    qualify_and_activate(endpoint, fx, 0xb1).await;
    let mut raw = connect(endpoint).await;
    let create_args = json!({
        "template_id": hex::encode(TEMPLATE_ID),
        "request_id": fx.request_key(1),
        "ttl_s": 120
    });
    let c1 = vm_tool(&mut raw, "vm_create", create_args.clone()).await;
    assert_eq!(
        c1,
        vm_tool(&mut raw, "vm_create", create_args.clone()).await
    );
    let mut bad = create_args.clone();
    bad["ttl_s"] = json!(121);
    assert_eq!(
        vm_tool(&mut raw, "vm_create", bad).await,
        json!({"ok": false, "reason": "key_collision"})
    );
    let c1_done = wait_terminal(&mut raw, c1["operation_id"].as_str().unwrap()).await;
    let vm_id = c1_done["vm_id"].as_str().unwrap().to_owned();

    fx.advance(5);
    let s1 = vm_tool(
        &mut raw,
        "vm_start",
        json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
    )
    .await;
    assert_eq!(
        wait_terminal(&mut raw, s1["operation_id"].as_str().unwrap()).await["state"],
        "succeeded"
    );

    // Advance so create is 1 ms past RETRY_WINDOW_MS while start still has 4 ms remaining.
    // Wait for the passive observer to drain and retire the expired activation before reactivating.
    fx.advance(crate::vm::RETRY_WINDOW_MS - 4);
    tokio::time::timeout(Duration::from_secs(5), async {
        while fx.counters.restores.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("passive observer must complete expired activation inverse before reactivation");
    qualify_and_activate(endpoint, fx, 0xb2).await;
    let mut raw = connect(endpoint).await; // qualification turned the incarnation over
    assert_eq!(
        vm_tool(
            &mut raw,
            "vm_operation",
            json!({"operation_id": c1["operation_id"]})
        )
        .await,
        json!({"ok": false, "reason": "not_found"})
    );
    assert_eq!(
        vm_tool(
            &mut raw,
            "vm_operation",
            json!({"operation_id": s1["operation_id"]})
        )
        .await["state"],
        "succeeded"
    );
    (c1["operation_id"].as_str().unwrap().to_owned(), create_args)
}

#[tokio::test]
async fn installed_replay_collision_pruned_create_and_regressed_clock() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x75));
    let retained: Arc<std::sync::Mutex<Option<(String, Value)>>> = Arc::default();

    let retained_r1 = retained.clone();
    let code1 = run_installed_session(
        dir.path(),
        effects.clone(),
        |endpoint, fx, request| async move {
            *retained_r1.lock().unwrap() = Some(drive_replay_run1(&endpoint, &fx).await);
            request.cancel();
        },
    )
    .await;
    assert_eq!(code1, ExitCode::Clean);

    // Run 2: reopen with regressed clock AND new invocation ID -> defaults closed until requalified,
    // and expired create receipt stays hidden/stale!
    effects.advance(-2);
    effects
        .state
        .lock()
        .unwrap()
        .witnesses
        .service_invocation_id = hex16(0x76);
    let (expired_op_id, expired_create_args) = retained.lock().unwrap().take().unwrap();
    let dir_path = dir.path().to_path_buf();
    let code2 = run_installed_session(
        dir.path(),
        effects.clone(),
        |endpoint, fx, request| async move {
            let mut raw = connect(&endpoint).await;
            assert_all_seven_closed_zero_audit(&mut raw, &dir_path).await;
            qualify_and_activate(&endpoint, &fx, 0xb3).await;
            let mut raw = connect(&endpoint).await;
            assert_eq!(
                vm_tool(
                    &mut raw,
                    "vm_operation",
                    json!({"operation_id": expired_op_id})
                )
                .await,
                json!({"ok": false, "reason": "not_found"})
            );
            assert_eq!(
                vm_tool(&mut raw, "vm_create", expired_create_args).await,
                json!({"ok": false, "reason": "stale_key"})
            );
            request.cancel();
        },
    )
    .await;
    assert_eq!(code2, ExitCode::Clean);
    assert_eq!(effects.counters.clones.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn installed_unconfirmed_drain_fails_stop_audit_and_preserves_charge() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x81));
    let code = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xc1).await;
        let mut raw = connect(&endpoint).await;
        let c = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 300}),
        )
        .await;
        let vm_id = wait_terminal(&mut raw, c["operation_id"].as_str().unwrap()).await["vm_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let s = vm_tool(&mut raw, "vm_start", json!({"vm_id": vm_id, "request_id": fx.request_key(2)})).await;
        assert_eq!(wait_terminal(&mut raw, s["operation_id"].as_str().unwrap()).await["state"], "succeeded");
        fx.counters.fail_release.store(true, Ordering::SeqCst);
        request.cancel();
    })
    .await;
    assert_eq!(
        code,
        ExitCode::Store,
        "unconfirmed VM drain must fail with ExitCode::Store"
    );
    let service_db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let stop_outcome: String = service_db
        .query_row(
            "SELECT outcome FROM activity WHERE tool='service_stop'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stop_outcome, "failed");
    let vm_db =
        rusqlite::Connection::open(dir.path().join("linux-test/vm/activity.sqlite3")).unwrap();
    let claims: i64 = vm_db
        .query_row("SELECT count(*) FROM vm_disk_claims", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        claims, 1,
        "uncertain charge must remain intact until proved settled"
    );
}

fn seed_crash_outbox_state(dir: &Path, ambiguous_op_id: Id) {
    let live_db = rusqlite::Connection::open(dir.join("linux-test/live.sqlite3")).unwrap();
    live_db.execute("DELETE FROM test_live_vms", []).unwrap();

    let vm_db = rusqlite::Connection::open(dir.join("linux-test/vm/activity.sqlite3")).unwrap();
    vm_db
        .execute(
            "UPDATE installed_linux_outbox SET state='pending' WHERE kind='enroll'",
            [],
        )
        .unwrap();
    let (enroll_id, owner_id, vm_blob, generation, claim_scope): (Id, Id, Id, Id, Id) = vm_db
        .query_row(
            "SELECT enrollment_id, owner_id, vm_id, generation, claim_scope FROM installed_linux_vms LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    let now_ms = i64::try_from(START_UTC_MS + 1000).unwrap();
    vm_db
        .execute(
            "INSERT INTO activity(principal,actor,vm,action,started_ms,status)
             VALUES(?1,'agent',?2,3,?3,0)",
            rusqlite::params![PRINCIPAL, vm_blob, now_ms],
        )
        .unwrap();
    let act_id = vm_db.last_insert_rowid();
    let req_key = [0xcd_u8; 16];
    vm_db
        .execute(
            "INSERT INTO vm_operations(
                principal,request_key,operation_id,vm,action,activity_id,
                valid_through_ms,status,binding_kind,subject_id
             ) VALUES(?1,?2,?3,?4,3,?5,?6,0,'vm',?4)",
            rusqlite::params![
                PRINCIPAL,
                req_key,
                ambiguous_op_id,
                vm_blob,
                act_id,
                now_ms + crate::vm::RETRY_WINDOW_MS,
            ],
        )
        .unwrap();
    vm_db
        .execute(
            "INSERT INTO installed_linux_operations(
                operation_id,enrollment_id,owner_id,principal,vm_id,
                request_key,request_time_ms,live_key
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?1)",
            rusqlite::params![
                ambiguous_op_id,
                enroll_id,
                owner_id,
                PRINCIPAL,
                vm_blob,
                req_key,
                now_ms
            ],
        )
        .unwrap();
    vm_db
        .execute(
            "INSERT INTO installed_linux_outbox(
                operation_id,enrollment_id,owner_id,vm_id,generation,claim_scope,
                activity_id,kind,live_key,expires_ms,state,created_ms
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,'start',?1,NULL,'pending',?8)",
            rusqlite::params![
                ambiguous_op_id,
                enroll_id,
                owner_id,
                vm_blob,
                generation,
                claim_scope,
                act_id,
                now_ms,
            ],
        )
        .unwrap();
}

#[tokio::test]
async fn installed_crash_outbox_reconciles_enroll_and_ambiguous_start_without_second_boot() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x85));
    let ambiguous_op_id = [0xab_u8; 16];
    let created_vm: Arc<std::sync::Mutex<String>> = Arc::default();

    let vm_out = created_vm.clone();
    let code1 = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xd1).await;
        let mut raw = connect(&endpoint).await;
        let c = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 300}),
        )
        .await;
        let cd = wait_terminal(&mut raw, c["operation_id"].as_str().unwrap()).await;
        *vm_out.lock().unwrap() = cd["vm_id"].as_str().unwrap().to_owned();
        request.cancel();
    })
    .await;
    assert_eq!(code1, ExitCode::Clean);
    let vm_id_hex = created_vm.lock().unwrap().clone();

    seed_crash_outbox_state(dir.path(), ambiguous_op_id);
    effects
        .state
        .lock()
        .unwrap()
        .witnesses
        .service_invocation_id = hex16(0x86);

    let code2 = run_installed_session(
        dir.path(),
        effects.clone(),
        |endpoint, fx, request| async move {
            qualify_and_activate(&endpoint, &fx, 0xd2).await;
            let mut raw = connect(&endpoint).await;
            let op = vm_tool(
                &mut raw,
                "vm_operation",
                json!({"operation_id": hex::encode(ambiguous_op_id)}),
            )
            .await;
            assert_eq!(op["state"], "interrupted", "{op}");
            let got = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm_id_hex})).await;
            assert_eq!(got["ok"], true, "{got}");
            request.cancel();
        },
    )
    .await;
    assert_eq!(code2, ExitCode::Clean);
    assert_eq!(effects.counters.starts.load(Ordering::SeqCst), 0);
    let live_db = rusqlite::Connection::open(dir.path().join("linux-test/live.sqlite3")).unwrap();
    let enrolled: i64 = live_db
        .query_row("SELECT count(*) FROM test_live_vms", [], |r| r.get(0))
        .unwrap();
    assert_eq!(enrolled, 1);
}

#[tokio::test]
async fn installed_fatal_endpoint_failure_closes_and_drains_live_vm() {
    use crate::service::Application;

    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x91));
    let (endpoint, mut app) = setup_installed_app(dir.path(), effects.clone());
    let endpoint_fail = app.endpoint_failure().unwrap();
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let fx = effects.clone();
    let client = async {
        ready.notified().await;
        qualify_and_activate(&endpoint, &fx, 0xe1).await;
        let mut raw = connect(&endpoint).await;
        let c = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 300}),
        )
        .await;
        let vm_id = wait_terminal(&mut raw, c["operation_id"].as_str().unwrap()).await["vm_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let s = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
        )
        .await;
        assert_eq!(
            wait_terminal(&mut raw, s["operation_id"].as_str().unwrap()).await["state"],
            "succeeded"
        );
        // Trigger fatal endpoint failure while VM is live.
        endpoint_fail.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request, &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Endpoint);
    assert_eq!(
        effects.counters.stops.load(Ordering::SeqCst),
        1,
        "fatal endpoint failure must cleanly drain the live VM"
    );
}
