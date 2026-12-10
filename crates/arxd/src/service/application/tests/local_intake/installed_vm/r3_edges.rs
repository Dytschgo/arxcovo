//! Regression tests closing every R3 finding (Spec #1–#9 & Standards #1–#2):
//! - Reopened `release_pending_inverse` blocking fresh activation across process restart
//! - Post-`prepare_clone` publication failure committing 52-byte member custody + hold + `Interrupted`
//! - Local held-handle custody loss while active latching inverse, draining live boot, restoring preimage
//! - Single active activation refusal & historical revoke isolation
//! - Cross-journal F-1 submit failure rolling back unstarted storage boot epoch & `StartFailed(Some)` release
//! - Fail-closed projection/recovery when prepared allocation or storage boot epoch is absent
//! - Read-side `vm_operation` retry high-water write fenced when release ends
#![forbid(unsafe_code)]

use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::*;
use crate::{
    store::vm::installed_linux::{EnrollmentInput, OutboxKind},
    vm::{Completion, Refusal, RunSettlement, VmController, VmPolicy},
};

/// Standards #2: A durable `release_pending_inverse` row persisted in `release.sqlite3` MUST
/// survive process restart and keep fresh `Activate` refused until drain + preimage readback complete.
#[tokio::test]
async fn reopened_pending_inverse_blocks_activation_across_restart() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xb1));

    // Run 1: activate, inject preimage restore failure, revoke -> leaves durable pending inverse.
    let code1 = run_installed_session(
        dir.path(),
        effects.clone(),
        |endpoint, fx, request| async move {
            assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
            let (act_a, digest_a) = fx.sign_activate(0xd1, 600_000);
            assert_eq!(
                send_arxq(&endpoint, 'a', &act_a).await,
                Some(Outcome::Active)
            );
            fx.state.lock().unwrap().restore_fail = true;
            let rev_a = fx.sign_revoke(digest_a, 0xd2);
            assert_eq!(
                send_arxq(&endpoint, 'a', &rev_a).await,
                Some(Outcome::Unconfirmed)
            );
            request.cancel();
        },
    )
    .await;
    assert_eq!(code1, ExitCode::Clean);

    // Verify durable `release_pending_inverse` survived clean shutdown on disk.
    let revoked_digest: [u8; 32] = {
        let rel_db =
            rusqlite::Connection::open(dir.path().join("linux-test/release.sqlite3")).unwrap();
        rel_db
            .query_row(
                "SELECT activation_digest FROM release_pending_inverse WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };

    // Run 2: reopen with restore still failing -> fresh Activate MUST be refused!
    let code2 = run_installed_session(
        dir.path(),
        effects.clone(),
        move |endpoint, fx, request| async move {
            // The reopened obligation refuses requalification as well as activation.
            assert_eq!(arxq_qualify(&endpoint).await, Outcome::Refused);
            let (act_b, _) = fx.sign_activate(0xd3, 600_000);
            assert_eq!(
                send_arxq(&endpoint, 'a', &act_b).await,
                Some(Outcome::Refused),
                "reopened release_pending_inverse must block fresh activation across restart"
            );
            // Allow restore -> retry revoke clears durable interlock, then fresh activation succeeds.
            fx.state.lock().unwrap().restore_fail = false;
            let rev_retry = fx.sign_revoke(revoked_digest, 0xd4);
            assert_eq!(
                send_arxq(&endpoint, 'a', &rev_retry).await,
                Some(Outcome::Revoked)
            );
            assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
            let (act_c, _) = fx.sign_activate(0xd5, 600_000);
            assert_eq!(
                send_arxq(&endpoint, 'a', &act_c).await,
                Some(Outcome::Active),
                "activation must succeed once reopened pending inverse is confirmed"
            );
            request.cancel();
        },
    )
    .await;
    assert_eq!(code2, ExitCode::Clean);
}

/// Spec #1: When `prepare_clone` finishes creating artifacts on disk and release authorization ends
/// BEFORE `installed_publish_create_guarded` commits, `installed_fail_create` MUST commit cleanly
/// (never rolling back on `holds_generation`) with preserved 52-byte member records, `recovering=1`,
/// non-null `held_generation`, `vm_instances.state=4`, retained disk claim, and `Interrupted` op.
#[tokio::test]
async fn post_prepare_publication_failure_preserves_52_byte_custody_and_hold() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xb2));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *effects.counters.after_clone_gate.lock().unwrap() = Some((entered.clone(), release.clone()));

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let (act, _) = fx.sign_activate(0xd6, 10_000);
        assert_eq!(send_arxq(&endpoint, 'a', &act).await, Some(Outcome::Active));
        let mut raw = connect(&endpoint).await;

        let create = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 120}),
        )
        .await;
        assert_eq!(create["ok"], true, "{create}");
        // Wait until `prepare_clone` has ALREADY written artifacts on disk, THEN expire release!
        entered.notified().await;
        fx.advance(10_000);
        release.notify_one();
        // Give clone worker time to run `installed_fail_create` cleanly.
        tokio::time::sleep(Duration::from_millis(120)).await;
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(effects.counters.clones.load(Ordering::SeqCst), 1);

    let vm_db =
        rusqlite::Connection::open(dir.path().join("linux-test/vm/activity.sqlite3")).unwrap();
    let (scope_id, recovering, held_gen_nonnull, alloc_state): (Id, i64, bool, String) = vm_db
        .query_row(
            "SELECT scope_id, recovering, held_generation IS NOT NULL, state
             FROM linux_test_allocation_v1 LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        recovering, 1,
        "unconfirmed preparation must set recovering=1"
    );
    assert!(
        held_gen_nonnull,
        "unconfirmed preparation must retain held_generation"
    );
    assert_eq!(alloc_state, "preparing");
    // Verify ALL FIVE 52-byte member records survived commit and pass native decoder verification!
    crate::vm::linux_storage::verify_recorded_preparation(&vm_db, scope_id)
        .expect("52-byte member custody records must be durably committed and valid");
    let (vm_state, op_status, cleanup_confirmed, claims): (i64, i64, Option<i64>, i64) = vm_db
        .query_row(
            "SELECT v.state, o.status, a.cleanup_confirmed,
                    (SELECT count(*) FROM vm_disk_claims)
             FROM vm_instances v
             JOIN vm_operations o ON o.vm=v.id
             JOIN activity a ON a.id=o.activity_id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        vm_state, 4,
        "VM must transition to state=4 (unconfirmed cleanup)"
    );
    assert_eq!(op_status, 3, "operation must settle as Interrupted");
    assert_eq!(
        cleanup_confirmed,
        Some(0),
        "cleanup_confirmed must be false"
    );
    assert_eq!(
        claims, 1,
        "disk claim must stay charged while generation is held"
    );
}

/// Spec #2: Local held-handle custody loss (e.g. extra hard link on `live.lock`) while active
/// MUST NOT silently drop `state.active`; it MUST latch `release_pending_inverse`, drain the
/// running boot, restore preimage, and keep fresh activation refused.
#[tokio::test]
async fn local_custody_loss_while_active_latches_inverse_drains_boot_and_restores_preimage() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xb3));
    let dir_path = dir.path().to_path_buf();

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xd7).await;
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

        // Break single-link local file custody on `live.lock` while `release.sqlite3` stays writable!
        let live_lock = dir_path.join("linux-test/live.lock");
        let alias = dir_path.join("linux-test/live.lock.tamper");
        std::fs::hard_link(&live_lock, &alias).expect("hard-link local custody tamper");

        // Passive observer MUST drain the running boot AND restore preimage without public traffic!
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if fx.counters.stops.load(Ordering::SeqCst) >= 1
                    && fx.counters.restores.load(Ordering::SeqCst) >= 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("local custody loss while active must latch inverse, drain live boot, and restore preimage");

        // Remove alias; unresolved local custody must STILL keep fresh activation refused!
        let _ = std::fs::remove_file(&alias);
        let (act_b, _) = fx.sign_activate(0xd8, 600_000);
        assert_eq!(
            send_arxq(&endpoint, 'a', &act_b).await,
            Some(Outcome::Refused),
            "unresolved local custody must continue blocking fresh activation"
        );
        // The restore counter moves before the inverse commits `revoked`; cancelling in between
        // would stop the confirmation, so let the durable completion land before shutdown.
        wait_until(
            "local custody inverse must durably revoke the active release before shutdown",
            || release_inverse_committed(&dir_path),
        )
        .await;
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
    assert_eq!(
        status, "revoked",
        "local custody loss must durably revoke the active release"
    );
}

/// Spec #3: At most ONE activation may be active at a time (a second `Activate` while live is
/// refused), and revoking a historical digest never disturbs a newer active release or live boot.
#[tokio::test]
async fn second_activation_while_active_is_refused_and_historical_revoke_never_drains_live() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xb4));

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let (act_a, digest_a) = fx.sign_activate(0xd9, 600_000);
        assert_eq!(
            send_arxq(&endpoint, 'a', &act_a).await,
            Some(Outcome::Active)
        );
        // Second Activate while A is still live MUST be refused!
        let (act_concurrent, _) = fx.sign_activate(0xda, 600_000);
        assert_eq!(
            send_arxq(&endpoint, 'a', &act_concurrent).await,
            Some(Outcome::Refused),
            "only one active activation may exist at a time"
        );
        // Revoke A cleanly, then Activate B and start a live VM under B.
        let rev_a = fx.sign_revoke(digest_a, 0xdb);
        assert_eq!(
            send_arxq(&endpoint, 'a', &rev_a).await,
            Some(Outcome::Revoked)
        );
        let (act_b, _) = fx.sign_activate(0xdc, 600_000);
        assert_eq!(
            send_arxq(&endpoint, 'a', &act_b).await,
            Some(Outcome::Active)
        );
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
        let stops_before = fx.counters.stops.load(Ordering::SeqCst);
        // Historical revoke of A MUST return Revoked without stopping B's live boot or closing B!
        assert_eq!(
            send_arxq(&endpoint, 'a', &rev_a).await,
            Some(Outcome::Revoked)
        );
        assert_eq!(fx.counters.stops.load(Ordering::SeqCst), stops_before);
        assert_eq!(tool_names(&mut raw).await.len(), 11);
        let got = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await;
        assert_eq!(got["state"], "running");
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

fn read_storage_boot_epoch(root: &Path) -> (i64, Option<i64>) {
    let db = rusqlite::Connection::open(root.join("linux-test/vm/activity.sqlite3")).unwrap();
    db.query_row(
        "SELECT epoch, release_owner FROM linux_test_run_v1 LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

/// Spec #6:
/// - `StartFailed(Some(release))` releases the failed boot epoch in `linux_test_run_v1` so the
///   clone can be restarted later.
/// - If F-1 `submit_guarded` fails AFTER `installed_record_boot_epoch` writes the next restart
///   epoch (e.g. release expires right after checkpoint), `installed_settle_submit_failure`
///   atomically rolls `linux_test_run_v1` back to the prior released epoch so a later start works.
#[tokio::test]
async fn cross_journal_submit_failure_rolls_back_epoch_and_start_failed_releases_epoch() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0xb5));
    let dir_path = dir.path().to_path_buf();

    let code = run_installed_session(dir.path(), effects.clone(), |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xdd).await;
        let mut raw = connect(&endpoint).await;
        let c = vm_tool(
            &mut raw,
            "vm_create",
            json!({"template_id": hex::encode(TEMPLATE_ID), "request_id": fx.request_key(1), "ttl_s": 3600}),
        )
        .await;
        let vm_id = wait_terminal(&mut raw, c["operation_id"].as_str().unwrap()).await["vm_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let vm_blob: Id = hex::decode(&vm_id).unwrap().try_into().unwrap();

        fx.counters
            .fail_start_with_release
            .store(true, Ordering::SeqCst);
        let s1 = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
        )
        .await;
        assert_eq!(
            wait_terminal(&mut raw, s1["operation_id"].as_str().unwrap()).await["state"],
            "failed"
        );
        fx.counters
            .fail_start_with_release
            .store(false, Ordering::SeqCst);
        let (ep1, owner1) = read_storage_boot_epoch(&dir_path);
        assert_eq!(ep1, 1);
        assert!(
            owner1.is_some(),
            "StartFailed(Some(release)) must release the failed boot epoch in linux_test_run_v1"
        );

        if let Some((disk_path, _)) = fx.counters.clone_files.lock().unwrap().get(&vm_blob) {
            let mut payload = [0xaau8; 64];
            payload[0] = 0x77;
            std::fs::write(disk_path, payload).unwrap();
        }
        fx.counters
            .expire_on_restart_checkpoint
            .store(true, Ordering::SeqCst);
        let s2 = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(3)}),
        )
        .await;
        assert_eq!(s2["ok"], true, "{s2}");

        // The restore counter moves before the inverse commits, and the failed submit settles
        // its epoch rollback on its own task: wait for both durable transitions.
        let rolled_back = (1, owner1);
        wait_until(
            "observer must durably complete inverse and roll back the unstarted epoch after expiry",
            || {
                fx.counters.restores.load(Ordering::SeqCst) >= 1
                    && release_inverse_committed(&dir_path)
                    && read_storage_boot_epoch(&dir_path) == rolled_back
            },
        )
        .await;
        assert_eq!(
            read_storage_boot_epoch(&dir_path),
            (1, owner1),
            "unstarted restart epoch 2 must be rolled back to exact prior released epoch 1"
        );

        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let (act2, _) = fx.sign_activate(0xde, 600_000);
        assert_eq!(send_arxq(&endpoint, 'a', &act2).await, Some(Outcome::Active));
        let mut raw = connect(&endpoint).await; // qualification turned the incarnation over
        let s3 = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(4)}),
        )
        .await;
        assert_eq!(
            wait_terminal(&mut raw, s3["operation_id"].as_str().unwrap()).await["state"],
            "succeeded",
            "subsequent restart must succeed cleanly after unstarted epoch rollback"
        );
        assert_eq!(read_storage_boot_epoch(&dir_path).0, 2);
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

fn seed_missing_alloc_and_expired_op(
    vm_dir: &Path,
    scope: &InstalledScope,
    vm_id: Id,
    op_id: Id,
    exp_op_id: Id,
    now_ms: i64,
) -> i64 {
    let db = rusqlite::Connection::open(vm_dir.join("activity.sqlite3")).unwrap();
    db.execute(
        "INSERT INTO vm_instances(id,template,principal,expires_ms,state)
         VALUES(?1,?2,?3,?4,1)",
        rusqlite::params![vm_id, TEMPLATE_ID, PRINCIPAL, now_ms + 60_000],
    )
    .unwrap();
    db.execute(
        "INSERT INTO activity(principal,actor,vm,action,started_ms,status)
         VALUES(?1,'agent',?2,3,?3,0)",
        rusqlite::params![PRINCIPAL, vm_id, now_ms],
    )
    .unwrap();
    let act_id = db.last_insert_rowid();
    db.execute(
        "INSERT INTO activity(principal,actor,vm,action,started_ms,status)
         VALUES('arxd','daemon',?1,9,?2,0)",
        rusqlite::params![vm_id, now_ms],
    )
    .unwrap();
    let cleanup_id = db.last_insert_rowid();
    db.execute(
        "UPDATE vm_instances SET state=3, cleanup_id=?2 WHERE id=?1",
        rusqlite::params![vm_id, cleanup_id],
    )
    .unwrap();
    db.execute(
        "INSERT INTO vm_operations(
            principal,request_key,operation_id,vm,action,activity_id,
            valid_through_ms,status,binding_kind,subject_id
         ) VALUES(?1,?2,?3,?4,3,?5,?6,0,'vm',?4)",
        rusqlite::params![
            PRINCIPAL,
            [0x11u8; 16],
            op_id,
            vm_id,
            act_id,
            now_ms + 60_000
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO installed_linux_vms(
            vm_id,enrollment_id,owner_id,credential_incarnation,principal,
            template_id,golden_generation,generation,claim_scope,
            create_operation,create_activity_id,expires_ms,boot_delivery_state
         ) VALUES(?1,?2,?3,1,?4,?5,?6,?7,?8,?9,?10,?11,0)",
        rusqlite::params![
            vm_id,
            scope.enrollment_id,
            scope.owner_id,
            PRINCIPAL,
            TEMPLATE_ID,
            GOLDEN_GEN,
            [0x12u8; 16],
            [0x13u8; 16],
            [0x14u8; 16],
            act_id,
            now_ms + 60_000,
        ],
    )
    .unwrap();
    seed_expired_operation_row(&db, scope, vm_id, exp_op_id, now_ms);
    act_id
}

fn seed_expired_operation_row(
    db: &rusqlite::Connection,
    scope: &InstalledScope,
    vm_id: Id,
    exp_op_id: Id,
    now_ms: i64,
) {
    db.execute(
        "INSERT INTO activity(principal,actor,vm,action,started_ms,finished_ms,terminal_order,status)
         VALUES(?1,'agent',?2,3,?3,?4,1,1)",
        rusqlite::params![PRINCIPAL, vm_id, now_ms - 5000, now_ms - 4000],
    )
    .unwrap();
    let exp_act = db.last_insert_rowid();
    db.execute(
        "INSERT INTO vm_operations(
            principal,request_key,operation_id,vm,action,activity_id,
            valid_through_ms,status,binding_kind,subject_id
         ) VALUES(?1,?2,?3,?4,3,?5,?6,1,'vm',?4)",
        rusqlite::params![
            PRINCIPAL,
            [0x22u8; 16],
            exp_op_id,
            vm_id,
            exp_act,
            now_ms - 1000
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO installed_linux_operations(
            operation_id,enrollment_id,owner_id,principal,vm_id,
            request_key,request_time_ms,live_key
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?1)",
        rusqlite::params![
            exp_op_id,
            scope.enrollment_id,
            scope.owner_id,
            PRINCIPAL,
            vm_id,
            [0x22u8; 16],
            now_ms - 5000,
        ],
    )
    .unwrap();
}

fn read_retry_high_water(vm_dir: &Path) -> i64 {
    let db = rusqlite::Connection::open(vm_dir.join("activity.sqlite3")).unwrap();
    db.query_row("SELECT high_water_ms FROM vm_retry_clock", [], |r| r.get(0))
        .unwrap()
}

/// Spec #4 (part B) & Spec #8:
/// - `installed_operation` refuses and rolls back the retry high-water write if `hold_commit` fails.
/// - `installed_settle_run` (Start/Stop Succeeded) and `installed_complete_recovery` fail closed
///   when prepared storage allocation is absent or when F-1 supplies a release for a missing epoch.
#[tokio::test]
async fn fail_closed_missing_allocation_and_fenced_operation_high_water() {
    let dir = private_temp();
    // `private_temp()` is already owner-only; a fresh subdirectory would take the umask mode.
    let vm_dir = dir.path();
    let effects = Arc::new(ControlledEffects::new(0xb6));
    let clock = crate::service::linux_test_installed::runtime::InstalledClock(effects.clone());
    let controller = VmController::open(vm_dir, VmPolicy::default(), clock).unwrap();
    let scope = controller
        .installed_ensure_enrollment(&EnrollmentInput {
            principal: PRINCIPAL,
            uid: UID,
            gid: GID,
            credential_incarnation: 1,
            template_id: TEMPLATE_ID,
            golden_generation: GOLDEN_GEN,
            binding_digest: [0xb6; 32],
        })
        .unwrap();
    controller
        .installed_seed_template(TEMPLATE_ID, GOLDEN_GEN, RECIPE_ID, RECIPE_DIGEST)
        .unwrap();

    let vm_id = [0xc8u8; 16];
    let op_id = [0xc9u8; 16];
    let exp_op_id = [0xcau8; 16];
    let now_ms = i64::try_from(START_UTC_MS).unwrap();
    let act_id = seed_missing_alloc_and_expired_op(vm_dir, &scope, vm_id, op_id, exp_op_id, now_ms);

    assert!(
        controller
            .installed_settle_run(RunSettlement {
                vm_id,
                activity_id: act_id,
                operation_id: op_id,
                kind: OutboxKind::Start,
                boot_id: Some([0x33u8; 16]),
                completion: Completion::Succeeded,
                cause: None,
            })
            .is_err(),
        "Start Succeeded projection must fail closed when prepared allocation is absent"
    );
    assert!(
        controller
            .installed_complete_recovery(vm_id, None, now_ms)
            .is_err(),
        "installed_complete_recovery must fail closed when prepared allocation is absent"
    );

    let floor_before = read_retry_high_water(vm_dir);
    assert!(floor_before < now_ms);
    let fenced = controller
        .installed_operation(&scope, exp_op_id, |_| -> std::result::Result<(), Refusal> {
            Err(Refusal::QualificationMissing)
        })
        .unwrap();
    assert_eq!(fenced, Err(Refusal::QualificationMissing));
    assert_eq!(
        read_retry_high_water(vm_dir),
        floor_before,
        "fenced vm_operation lookup must never mutate retry clock high-water mark"
    );
    let unfenced = controller
        .installed_operation(&scope, exp_op_id, |_| -> std::result::Result<(), Refusal> {
            Ok(())
        })
        .unwrap();
    assert_eq!(unfenced, Err(Refusal::NotFound));
    assert_eq!(read_retry_high_water(vm_dir), now_ms);
}
