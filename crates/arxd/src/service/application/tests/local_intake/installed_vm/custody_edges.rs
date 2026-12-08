//! Focused regression tests for Astra R1 custody, release-inverse, pre-recovery,
//! scope-filtered expiry, post-revoke reaping, lock-free shutdown, lazy ARXQ, and job lifecycle.
#![forbid(unsafe_code)]

use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::*;
use crate::{
    mcp::vm::linux_test_run::{
        Action as LiveAction, BootIdentity, Completion as LiveCompletion, OwnedTestVm,
        ReadinessChallenge, Receipt as LiveReceipt,
    },
    service::linux_test_installed::{InstalledLinuxSelection, InstalledTestRuntime},
    store::vm::installed_linux::EnrollmentInput,
    vm::{VmController, VmPolicy},
};

/// Item 4: A held clone request crossing expiry/revocation produces ZERO newly authorized effects.
#[tokio::test]
async fn held_clone_crossing_expiry_produces_zero_allocated_clones() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x92));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *effects.counters.hold_clone_gate.lock().unwrap() = Some((entered.clone(), release.clone()));

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let (act, _) = fx.sign_activate(0xf1, 10_000);
        assert_eq!(send_arxq(&endpoint, 'a', &act).await, Some(Outcome::Active));
        let mut raw = connect(&endpoint).await;

        let create = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 120}),
        )
        .await;
        assert_eq!(create["ok"], true, "{create}");
        // Wait until the worker enters prepare_clone, then expire the release BEFORE letting it proceed.
        entered.notified().await;
        fx.advance(10_000);
        release.notify_one();
        // Give the worker a moment to observe the expired release and settle failed with 0 clones.
        tokio::time::sleep(Duration::from_millis(80)).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(
        effects.counters.clones.load(Ordering::SeqCst),
        0,
        "held clone crossing expiry boundary must allocate ZERO clones"
    );
}

/// Item 5: Service-owned observer latches expiry/witness loss WITHOUT public traffic,
/// runs the durable inverse, drains the active boot, restores preimage, and refuses rollback.
#[tokio::test]
async fn passive_observer_drains_live_boot_and_revokes_without_public_traffic() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x93));
    let dir_path = dir.path().to_path_buf();

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let (act, _) = fx.sign_activate(0xf2, 10_000);
        assert_eq!(send_arxq(&endpoint, 'a', &act).await, Some(Outcome::Active));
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

        // Expire release on UTC clock and make ZERO public MCP calls!
        fx.advance_utc(10_000);
        // The restore counter moves before the inverse commits `revoked`; a shutdown in between
        // would leave the obligation pending, so wait for the durable completion as well.
        wait_until(
            "passive observer must drain active boot, restore preimage and durably revoke without public traffic",
            || {
                fx.counters.stops.load(Ordering::SeqCst) >= 1
                    && fx.counters.restores.load(Ordering::SeqCst) >= 1
                    && release_inverse_committed(&dir_path)
            },
        )
        .await;

        // Roll UTC clock back: surface MUST remain closed because activation was durably revoked!
        fx.advance_utc(-100);
        assert_all_seven_closed_zero_audit(&mut raw, &dir_path).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    let rel_db = rusqlite::Connection::open(dir.path().join("linux-test/release.sqlite3")).unwrap();
    let status: String = rel_db
        .query_row("SELECT status FROM release_activations LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(status, "revoked");
}

fn seed_due_vm_for_scope(
    db: &rusqlite::Connection,
    scope: &InstalledScope,
    vm_id: Id,
    salt: u8,
    term_order: i64,
    expires_ms: i64,
) {
    db.execute(
        "INSERT INTO vm_instances(id,template,principal,expires_ms,state)
         VALUES(?1,?2,?3,?4,1)",
        rusqlite::params![vm_id, TEMPLATE_ID, scope.principal, expires_ms],
    )
    .unwrap();
    db.execute(
        "INSERT INTO activity(principal,actor,vm,action,started_ms,finished_ms,terminal_order,status)
         VALUES(?1,'agent',?2,1,?3,?4,?5,1)",
        rusqlite::params![scope.principal, vm_id, expires_ms - 1000, expires_ms - 500, term_order],
    )
    .unwrap();
    let act_id = db.last_insert_rowid();
    db.execute(
        "INSERT INTO vm_disk_claims(vm,activity_id,persistent,staging) VALUES(?1,?2,128,0)",
        rusqlite::params![vm_id, act_id],
    )
    .unwrap();
    db.execute(
        "INSERT INTO installed_linux_vms(
            vm_id,enrollment_id,owner_id,credential_incarnation,principal,
            template_id,golden_generation,generation,claim_scope,
            create_operation,create_activity_id,expires_ms
         ) VALUES(?1,?2,?3,1,?4,?5,?6,?7,?8,?9,?10,?11)",
        rusqlite::params![
            vm_id,
            scope.enrollment_id,
            scope.owner_id,
            scope.principal,
            TEMPLATE_ID,
            GOLDEN_GEN,
            [salt; 16],
            [salt + 1; 16],
            [salt + 2; 16],
            act_id,
            expires_ms,
        ],
    )
    .unwrap();
}

fn seed_expired_tombstone_and_outbox(
    db: &rusqlite::Connection,
    scope: &InstalledScope,
    tombstone_vm: Id,
    outbox_op: Id,
    term_order: i64,
    old_ms: i64,
) {
    db.execute(
        "INSERT INTO activity(principal,actor,vm_owner,vm,action,started_ms,finished_ms,terminal_order,status)
         VALUES('arxd','daemon',?1,?2,7,?3,?4,?5,1)",
        rusqlite::params![scope.principal, tombstone_vm, old_ms - 100, old_ms, term_order],
    )
    .unwrap();
    let cleanup_act = db.last_insert_rowid();
    db.execute(
        "INSERT INTO vm_tombstones(id,principal,activity_id,expired_at_ms)
         VALUES(?1,?2,?3,?4)",
        rusqlite::params![tombstone_vm, scope.principal, cleanup_act, old_ms],
    )
    .unwrap();
    db.execute(
        "INSERT INTO installed_linux_tombstones(
            vm_id,enrollment_id,owner_id,principal,template_id,
            golden_generation,generation,cleanup_activity_id,expired_at_ms
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        rusqlite::params![
            tombstone_vm,
            scope.enrollment_id,
            scope.owner_id,
            scope.principal,
            TEMPLATE_ID,
            GOLDEN_GEN,
            [0x77u8; 16],
            cleanup_act,
            old_ms,
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO installed_linux_outbox(
            operation_id,enrollment_id,owner_id,vm_id,generation,claim_scope,
            activity_id,kind,live_key,expires_ms,state,created_ms
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,'enroll',?1,NULL,'settled',?8)",
        rusqlite::params![
            outbox_op,
            scope.enrollment_id,
            scope.owner_id,
            tombstone_vm,
            [0x77u8; 16],
            [0x78u8; 16],
            cleanup_act,
            old_ms,
        ],
    )
    .unwrap();
}

fn seed_settled_outbox_batch(
    db: &rusqlite::Connection,
    scope: &InstalledScope,
    vm_id: Id,
    start_ms: i64,
) {
    for i in 0..65u8 {
        let mut op = [0x90u8; 16];
        op[0] = i + 1;
        db.execute(
            "INSERT INTO installed_linux_outbox(
                operation_id,enrollment_id,owner_id,vm_id,generation,claim_scope,
                activity_id,kind,live_key,expires_ms,state,created_ms
             ) VALUES(?1,?2,?3,?4,?5,?6,1,'enroll',?1,NULL,'settled',?7)",
            rusqlite::params![
                op,
                scope.enrollment_id,
                scope.owner_id,
                vm_id,
                [0xa8u8; 16],
                [0xa9u8; 16],
                start_ms + i64::from(i),
            ],
        )
        .unwrap();
    }
}

/// Item 7: Scope-filtered expiry & settlement for Enrollment A completes A's actual
/// expiry, tombstone purge, and outbox pruning while leaving Enrollment B's due VM,
/// disk claim, retained expired tombstone, and settled outbox rows 100% untouched.
#[tokio::test]
async fn expiry_scheduler_does_not_mutate_other_enrollments_due_rows() {
    let dir = private_temp();
    // `private_temp()` is already owner-only; a fresh subdirectory would take the umask mode.
    let vm_dir = dir.path();
    let effects = Arc::new(ControlledEffects::new(0x94));
    let clock = crate::service::linux_test_installed::runtime::InstalledClock(effects.clone());
    let controller = VmController::open(vm_dir, VmPolicy::default(), clock).unwrap();

    let scope_a = controller
        .installed_ensure_enrollment(&EnrollmentInput {
            principal: PRINCIPAL,
            uid: UID,
            gid: GID,
            credential_incarnation: 1,
            template_id: TEMPLATE_ID,
            golden_generation: GOLDEN_GEN,
            binding_digest: [0xa1; 32],
        })
        .unwrap();
    let scope_b = controller
        .installed_ensure_enrollment(&EnrollmentInput {
            principal: "second",
            uid: UID + 1,
            gid: GID + 1,
            credential_incarnation: 1,
            template_id: TEMPLATE_ID,
            golden_generation: GOLDEN_GEN,
            binding_digest: [0xb2; 32],
        })
        .unwrap();
    controller
        .installed_seed_template(TEMPLATE_ID, GOLDEN_GEN, RECIPE_ID, RECIPE_DIGEST)
        .unwrap();

    let vm_a = [0xa7u8; 16];
    let vm_b = [0xb7u8; 16];
    let tomb_a = [0xa9u8; 16];
    let tomb_b = [0xb9u8; 16];
    let outbox_b = [0xbbu8; 16];
    let now_ms = i64::try_from(START_UTC_MS).unwrap();
    let earlier_ms = now_ms - 5_000;
    let ancient_ms = now_ms - (48 * 60 * 60 * 1000);
    {
        let db = rusqlite::Connection::open(vm_dir.join("activity.sqlite3")).unwrap();
        seed_due_vm_for_scope(&db, &scope_a, vm_a, 0xa8, 1, earlier_ms);
        seed_due_vm_for_scope(&db, &scope_b, vm_b, 0xb8, 2, earlier_ms);
        seed_expired_tombstone_and_outbox(&db, &scope_a, tomb_a, [0xaau8; 16], 3, ancient_ms);
        seed_expired_tombstone_and_outbox(&db, &scope_b, tomb_b, outbox_b, 4, ancient_ms);
        // Add 65 newer settled outbox rows for A so A's outbox pruning actually triggers!
        seed_settled_outbox_batch(&db, &scope_a, vm_a, earlier_ms);
    }

    // Enrollment A claims AND completes its own actual expiry + retention sweep!
    let claimed = controller.installed_begin_expiry(&scope_a, now_ms).unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].0.vm_id, vm_a);
    controller
        .installed_complete_expiry(&scope_a, claimed[0].1, None, now_ms)
        .unwrap();

    let db = rusqlite::Connection::open(vm_dir.join("activity.sqlite3")).unwrap();
    // Enrollment A's old tombstone was purged and A's due VM was tombstoned.
    let a_old_tomb: i64 = db
        .query_row(
            "SELECT count(*) FROM vm_tombstones WHERE id=?1",
            [tomb_a],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(a_old_tomb, 0, "A's own expired tombstone must be purged");
    let a_new_tomb: i64 = db
        .query_row(
            "SELECT count(*) FROM vm_tombstones WHERE id=?1",
            [vm_a],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(a_new_tomb, 1, "A's due VM must be tombstoned cleanly");
    let a_outbox: i64 = db
        .query_row(
            "SELECT count(*) FROM installed_linux_outbox WHERE enrollment_id=?1",
            [scope_a.enrollment_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        a_outbox, 64,
        "A's settled outbox batch must actually be pruned down to the 64-row cap"
    );

    // Enrollment B's due VM, disk claim, expired tombstone, and settled outbox row MUST be untouched!
    assert_foreign_scope_untouched(&db, vm_b, tomb_b, outbox_b);
}

fn assert_foreign_scope_untouched(db: &rusqlite::Connection, vm_b: Id, tomb_b: Id, outbox_b: Id) {
    let (state_b, cleanup_b, route_b): (i64, Option<i64>, Option<String>) = db
        .query_row(
            "SELECT state, cleanup_id, cleanup_route FROM vm_instances WHERE id=?1",
            [vm_b],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((state_b, cleanup_b, route_b), (1, None, None));
    let claims_b: i64 = db
        .query_row(
            "SELECT count(*) FROM vm_disk_claims WHERE vm=?1",
            [vm_b],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        claims_b, 1,
        "foreign enrollment's disk claim must remain intact"
    );
    let b_tomb: i64 = db
        .query_row(
            "SELECT count(*) FROM vm_tombstones WHERE id=?1",
            [tomb_b],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        b_tomb, 1,
        "A's expiry settlement must NEVER purge foreign enrollment B's tombstones"
    );
    let b_outbox: i64 = db
        .query_row(
            "SELECT count(*) FROM installed_linux_outbox WHERE operation_id=?1",
            [outbox_b],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        b_outbox, 1,
        "A's outbox retention prune must NEVER delete foreign enrollment B's outbox rows"
    );
}

/// Item 8: Mismatching `StorageRelease` proof on expiry preserves disk charge and does NOT tombstone.
#[tokio::test]
async fn wrong_vm_storage_release_on_expiry_preserves_charge() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x95));
    effects
        .counters
        .wrong_dispose_vm
        .store(true, Ordering::SeqCst);

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xf3).await;
        let mut raw = connect(&endpoint).await;
        let c = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 60}),
        )
        .await;
        let op = wait_terminal(&mut raw, c["operation_id"].as_str().unwrap()).await;
        let vm_id = op["vm_id"].as_str().unwrap().to_owned();
        fx.advance(60_000);
        // Wait for at least one expiry sweep attempt.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if fx.counters.disposes.load(Ordering::SeqCst) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("expiry scheduler must attempt dispose");
        tokio::time::sleep(Duration::from_millis(60)).await;
        let got = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await;
        assert_ne!(got["state"], "expired", "mismatched StorageRelease must never tombstone VM");
        request.cancel();
    })
    .await;
    assert_eq!(
        code,
        ExitCode::Store,
        "shutdown must report uncertain custody while mismatched disposal leaves VM in Cleaning"
    );
    let vm_db =
        rusqlite::Connection::open(dir.path().join("linux-test/vm/activity.sqlite3")).unwrap();
    let claims: i64 = vm_db
        .query_row("SELECT count(*) FROM vm_disk_claims", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        claims, 1,
        "disk claim must remain preserved on mismatched StorageRelease"
    );
}

pub(super) fn seed_durable_f1_guest_ready(
    dir: &Path,
    pending_op_id: Id,
    boot_id: Id,
    storage_epoch_boot: Option<Id>,
) {
    let vm_db = rusqlite::Connection::open(dir.join("linux-test/vm/activity.sqlite3")).unwrap();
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
    let req_key = [0xef_u8; 16];
    vm_db
        .execute(
            "INSERT INTO vm_operations(
                principal,request_key,operation_id,vm,action,activity_id,
                valid_through_ms,status,binding_kind,subject_id
             ) VALUES(?1,?2,?3,?4,3,?5,?6,0,'vm',?4)",
            rusqlite::params![
                PRINCIPAL,
                req_key,
                pending_op_id,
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
                pending_op_id,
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
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,'start',?1,NULL,'dispatched',?8)",
            rusqlite::params![
                pending_op_id,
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
    if let Some(epoch_boot_id) = storage_epoch_boot {
        seed_storage_boot_epoch(
            &vm_db,
            vm_blob,
            claim_scope,
            pending_op_id,
            act_id,
            epoch_boot_id,
        );
    }
    let owned = OwnedTestVm {
        owner: owner_id,
        vm_id: vm_blob,
        generation,
        claim: claim_scope,
    };
    insert_f1_guest_ready_row(dir, owned, pending_op_id, boot_id);
}

fn seed_storage_boot_epoch(
    vm_db: &rusqlite::Connection,
    vm_blob: Id,
    claim_scope: Id,
    pending_op_id: Id,
    act_id: i64,
    epoch_boot_id: Id,
) {
    let req = crate::store::vm::installed_linux::derive_boot_request(
        pending_op_id,
        act_id,
        epoch_boot_id,
    );
    vm_db
        .execute(
            "INSERT INTO linux_test_run_v1(scope_id,epoch,operation,activity,boot,worker,transport)
             VALUES(?1,1,?2,?3,?4,?5,?6)",
            rusqlite::params![
                claim_scope,
                req.operation,
                req.activity,
                req.boot,
                req.worker,
                req.transport,
            ],
        )
        .unwrap();
    vm_db
        .execute(
            "UPDATE installed_linux_vms SET boot_delivery_state=2 WHERE vm_id=?1",
            [vm_blob],
        )
        .unwrap();
}

fn insert_f1_guest_ready_row(dir: &Path, owned: OwnedTestVm, pending_op_id: Id, boot_id: Id) {
    let receipt = LiveReceipt {
        operation: pending_op_id,
        action: LiveAction::Start,
        boot: BootIdentity { vm: owned, boot_id },
    };
    let challenge = ReadinessChallenge::fixture(receipt.boot, [0x55; 16]);
    let mut ack_frame = Vec::new();
    write_frame(
        &mut ack_frame,
        &GuestResponse::HelloAck {
            version: arx_guest::protocol::PROTOCOL_VERSION,
            challenge: hex::encode([0x55u8; 16]),
            script_execution: ScriptExecution::Available,
        },
    )
    .unwrap();
    let witness = challenge.verify(&ack_frame).unwrap();
    let completion = LiveCompletion::GuestReady(witness);
    let live_db = rusqlite::Connection::open(dir.join("linux-test/live.sqlite3")).unwrap();
    live_db
        .execute(
            "INSERT INTO test_live_operations(owner,operation,receipt,completion,boot_id,challenge_digest)
             VALUES(?1,?2,?3,?4,?5,?6)",
            rusqlite::params![
                owned.owner,
                pending_op_id,
                serde_json::to_string(&receipt).unwrap(),
                serde_json::to_string(&completion).unwrap(),
                boot_id,
                witness.challenge_digest(),
            ],
        )
        .unwrap();
    let release_receipt = crate::mcp::vm::linux_test_run::ReleaseReceipt {
        evidence: ReleaseEvidence::verified(receipt.boot, true, true).unwrap(),
        disposition: crate::mcp::vm::linux_test_run::ReleaseDisposition::Recovered,
    };
    let stopped_phase = serde_json::json!({ "Stopped": release_receipt }).to_string();
    live_db
        .execute(
            "UPDATE test_live_vms SET phase=?2 WHERE vm=?1",
            rusqlite::params![owned.vm_id, stopped_phase],
        )
        .unwrap();
}

/// Item 9 & Standards #3: Durable F-1 `GuestReady` completion awaiting VM-ledger projection
/// reconciles as `succeeded` BEFORE generic recovery can mark it `interrupted`!
#[tokio::test]
async fn startup_pre_recovery_projects_durable_f1_success_as_succeeded() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x96));
    let pending_op_id = [0xee_u8; 16];
    let boot_id = [0xdd_u8; 16];

    // Run 1: create a VM cleanly, then shut down.
    let code1 = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xf4).await;
        let mut raw = connect(&endpoint).await;
        let c = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 300}),
        )
        .await;
        assert_eq!(
            wait_terminal(&mut raw, c["operation_id"].as_str().unwrap()).await["state"],
            "succeeded"
        );
        request.cancel();
    })
    .await;
    assert_eq!(code1, ExitCode::Clean);

    // Simulate crash AFTER BOTH storage epoch and F-1 GuestReady committed, BEFORE VM ledger projection.
    seed_durable_f1_guest_ready(dir.path(), pending_op_id, boot_id, Some(boot_id));

    // Run 2: reopen — pre-recovery must project durable F-1 GuestReady as `succeeded`!
    effects
        .state
        .lock()
        .unwrap()
        .witnesses
        .service_invocation_id = hex16(0x97);
    let code2 = run_installed_session(
        dir.path(),
        effects.clone(),
        |endpoint, fx, request| async move {
            qualify_and_activate(&endpoint, &fx, 0xf5).await;
            let mut raw = connect(&endpoint).await;
            let op = vm_tool(
                &mut raw,
                "vm_operation",
                json!({"operation_id": hex::encode(pending_op_id)}),
            )
            .await;
            assert_eq!(
                op["state"], "succeeded",
                "durable F-1 GuestReady must reconcile as succeeded before generic recovery: {op}"
            );
            request.cancel();
        },
    )
    .await;
    assert_eq!(code2, ExitCode::Clean);
}

/// Items 11 & 12:
/// - Stale/duplicate revoke of an older digest does NOT tear down a newer active digest.
/// - Explicit revoke preserves private TTL reaping of stopped expired VMs.
/// - Authorized reactivation establishes a fresh coherent admission epoch.
#[tokio::test]
async fn stale_revoke_preserves_active_and_post_revoke_reaps_ttl_before_reactivation() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x98));
    let dir_path = dir.path().to_path_buf();

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let (act_a, digest_a) = fx.sign_activate(0xf6, 600_000);
        assert_eq!(send_arxq(&endpoint, 'a', &act_a).await, Some(Outcome::Active));
        let mut raw = connect(&endpoint).await;

        // Create a stopped VM with 60s TTL under activation A.
        let c1 = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 60}),
        )
        .await;
        let op1 = wait_terminal(&mut raw, c1["operation_id"].as_str().unwrap()).await;
        let vm1_id = op1["vm_id"].as_str().unwrap().to_owned();

        // Explicitly revoke activation A -> public surface closes, BUT private TTL reaping MUST still work!
        let rev_a = fx.sign_revoke(digest_a, 0xf7);
        assert_eq!(send_arxq(&endpoint, 'a', &rev_a).await, Some(Outcome::Revoked));
        fx.advance(60_000);
        // The dispose counter moves before the reaper commits the tombstone, so wait for the
        // durable `expired` transition too, all while still revoked and before reactivation.
        wait_until(
            "private TTL scheduler must still reap and tombstone stopped expired VM after explicit revoke",
            || {
                fx.counters.disposes.load(Ordering::SeqCst) >= 1
                    && vm_tombstone_committed(&dir_path, &vm1_id)
            },
        )
        .await;

        // Fresh authorized reactivation (activation B) establishes a fresh coherent admission epoch!
        let (act_b, _) = fx.sign_activate(0xf8, 600_000);
        assert_eq!(send_arxq(&endpoint, 'a', &act_b).await, Some(Outcome::Active));
        assert_eq!(tool_names(&mut raw).await.len(), 11);

        // Stale duplicate revoke of older digest A MUST return Revoked without tearing down activation B!
        assert_eq!(send_arxq(&endpoint, 'a', &rev_a).await, Some(Outcome::Revoked));
        assert_eq!(
            tool_names(&mut raw).await.len(),
            11,
            "stale revoke of older digest A must NOT tear down currently active digest B"
        );
        // Verify VM 1 was tombstoned while revoked AND a new VM can be created & started on epoch B!
        let vm1 = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm1_id})).await;
        assert_eq!(vm1["state"], "expired");
        let c2 = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(2), "ttl_s": 300}),
        )
        .await;
        let vm2 = wait_terminal(&mut raw, c2["operation_id"].as_str().unwrap()).await["vm_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let s2 = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm2, "request_id": fx.request_key(3)}),
        )
        .await;
        assert_eq!(
            wait_terminal(&mut raw, s2["operation_id"].as_str().unwrap()).await["state"],
            "succeeded",
            "reactivated epoch B must admit fresh starts"
        );
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

/// Items 13 & 16:
/// - `InstalledTestRuntime::open` spawns ZERO background jobs before `start_background`.
/// - `stop_accepting` is lock-free even while a VM store transaction holds the `SQLite` lock.
/// - Tracked job registry continuously reaps finished tasks and preserves ownership across timeout.
#[tokio::test]
async fn lock_free_shutdown_safe_startup_and_continuous_job_reaping() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x99));
    let selection = Arc::new(InstalledLinuxSelection::default());
    selection
        .replace(Some(Arc::new(active_for_peer(UID, GID))))
        .unwrap();
    let runtime = InstalledTestRuntime::open(
        dir.path(),
        selection,
        effects,
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    // Item 13: Cancelled startup before `start_background` leaves ZERO orphan schedulers!
    assert_eq!(runtime.tracked_job_count(), 0);

    // Item 16: Continuous reaping of completed jobs prevents unbounded growth.
    for _ in 0..8 {
        assert!(runtime.spawn_tracked(async {}));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    runtime.reap_finished_jobs();
    assert_eq!(runtime.tracked_job_count(), 0);

    // Item 13: Hold the VM store mutex in a blocking thread and confirm `stop_accepting` is lock-free!
    let ctrl = runtime.controller.clone();
    let entered = Arc::new(Notify::new());
    let release_tx = Arc::new(Notify::new());
    let entered_bg = entered.clone();
    let release_bg = release_tx.clone();
    let blocker = std::thread::spawn(move || {
        let _ = ctrl.compose_store().transact(|_db| {
            entered_bg.notify_one();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(release_bg.notified());
            Ok(())
        });
    });
    entered.notified().await;
    let start = std::time::Instant::now();
    runtime.stop_accepting();
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "stop_accepting must be lock-free and never wait for a contended VM store transaction"
    );
    release_tx.notify_one();
    blocker.join().unwrap();

    // Item 16: Timed-out drain preserves the task registry instead of aborting tasks unconfirmed.
    let rt2_dir = private_temp();
    let effects2 = Arc::new(ControlledEffects::new(0x9a));
    let sel2 = Arc::new(InstalledLinuxSelection::default());
    sel2.replace(Some(Arc::new(active_for_peer(UID, GID))))
        .unwrap();
    let rt2 = InstalledTestRuntime::open(
        rt2_dir.path(),
        sel2,
        effects2,
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let gate = Arc::new(Notify::new());
    let gate_task = gate.clone();
    assert!(rt2.spawn_tracked(async move {
        gate_task.notified().await;
    }));
    assert_eq!(rt2.tracked_job_count(), 1);
    let timed_out = rt2
        .drain_within(TokioInstant::now() + Duration::from_millis(30))
        .await;
    assert!(timed_out.is_err());
    assert_eq!(
        rt2.tracked_job_count(),
        1,
        "timed-out drain must keep ownership of unfinished tasks rather than dropping/aborting them"
    );
    gate.notify_one();
    assert!(
        rt2.drain_within(TokioInstant::now() + Duration::from_secs(2))
            .await
            .is_ok()
    );
    assert_eq!(rt2.tracked_job_count(), 0);
}

/// Item 15: Inactive-baseline lazy authenticated `ARXQ` route opens zero DBs/schedulers at startup,
/// then lazily opens on authenticated `ARXQ qualify` + `activate` and drains cleanly on shutdown.
#[tokio::test]
async fn inactive_baseline_lazy_arxq_route_opens_on_demand_and_drains() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x9b));
    effects.stage_candidate();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    hooks.linux_test_staged_peer = Some((UID, GID, PRINCIPAL));
    hooks.linux_test_lazy_effects = Some(effects.clone());
    // Note: linux_test_enrollment = None AND linux_test_effects = None -> pristine inactive baseline!
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let dir_path = dir.path().to_path_buf();
    let fx = effects.clone();
    let client = async {
        ready.notified().await;
        // Zero linux-test files/DBs exist at readiness!
        assert!(!dir_path.join("linux-test").exists());
        let mut ordinary = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut ordinary, &dir_path).await;
        // Wrong control peer rejected before ACK with zero files created.
        assert_eq!(
            send_arxq(&endpoint, 'b', br#"{"verb":"qualify"}"#).await,
            None
        );
        assert!(!dir_path.join("linux-test").exists());

        // Authenticated staged ARXQ peer lazily opens runtime and qualifies!
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        assert!(dir_path.join("linux-test/release.sqlite3").exists());
        let (act, _) = fx.sign_activate(0xf9, 600_000);
        assert_eq!(send_arxq(&endpoint, 'a', &act).await, Some(Outcome::Active));
        let mut strict = connect(&endpoint).await;
        assert_eq!(tool_names(&mut strict).await, EXPECTED_ELEVEN);
        // Earlier ordinary connection still NEVER upgrades!
        assert_all_seven_closed_zero_audit(&mut ordinary, &dir_path).await;
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
}
