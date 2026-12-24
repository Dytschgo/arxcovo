#[test]
fn v14_upgrades_without_inventing_a_namespace_for_legacy_partials() -> Result<()> {
    let (dir, store, target, generation) = backup_owner_fixture()?;
    let id = store.transact(|db| {
        let intent = compose::admit_backup(
            db,
            "alice",
            &target,
            RequestId {
                key: [3; 16],
                issued_at_ms: NOW,
            },
            generation,
            1,
            NOW,
            |_, _| Ok(Ok(())),
        )?
        .unwrap();
        compose::settle_backup_failed(db, &intent, "interrupted", true, false, NOW)?;
        db.execute_batch(linux_test::DROP_V26)?;
        db.execute_batch(linux_test::DROP_V25)?;
        db.execute_batch(linux_test::DROP_V24)?;
        db.execute_batch(crate::store::vm::linux_test::DROP_V23)?;
        db.execute_batch(crate::store::vm::installed_linux::DROP_V22)?;
        db.execute_batch(crate::store::vm::linux_committed::DROP_V20)?;
        db.execute_batch(crate::store::vm::linux_test::DROP_V19)?;
        db.execute_batch(static_vm::DROP_V18)?;
        db.execute_batch(
            "DROP TRIGGER vm_native_writer_reservation; DROP TABLE vm_native_writer;
                 DROP TRIGGER vm_native_artifact_identity;
                 DROP TABLE vm_native_slots; DROP TABLE vm_native_generations;
                 DROP INDEX vm_artifact_slot;
                 DROP TABLE vm_compose_backup_retirements;
                 ALTER TABLE vm_compose_backups DROP COLUMN namespace_tracked;
                 PRAGMA user_version=14;",
        )?;
        Ok(intent.backup_id)
    })?;
    drop(store);
    assert!(VmStore::open_for_backup_owner(dir.path(), true).is_err());
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        assert_eq!(
            count(db, "PRAGMA user_version", [])?,
            i64::from(VM_SCHEMA_VERSION)
        );
        let row = compose::owner_backups(db, Some(id))?.pop().unwrap();
        assert!(!row.namespace_tracked);
        assert!(row.directory_id.is_none());
        assert!(row.finished_ms.is_none());
        assert_eq!(
            count(
                db,
                "SELECT host_staging_charge FROM vm_compose_backups WHERE id=?1",
                [id]
            )?,
            65_536
        );
        assert_eq!(
            count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?,
            0
        );
        Ok(())
    })
}

/// Exact v6 state as the merged v6 opener wrote it. Proof for 20 and 21
/// is retained, 22 has none and 23 was already pruned. Twenty is the oldest
/// of a full audit window, so settling the pending 300 at startup prunes it.
fn v6_fixture(dir: &Path) -> Connection {
    let db = fixture_db(dir);
    db.execute_batch("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;")
        .unwrap();
    db.execute_batch(SCHEMA_V5).unwrap();
    db.execute_batch(MIGRATE_V6).unwrap();
    db.execute_batch(
        "PRAGMA user_version=6; COMMIT; PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;
             INSERT INTO activity(id,principal,actor,vm,action,started_ms,status,reason,
                 finished_ms,terminal_order,cleanup_confirmed) VALUES
                 (20,'alice','agent',unhex(printf('%032x',1)),3,10,3,NULL,11,1,1),
                 (21,'alice','agent',unhex(printf('%032x',2)),3,12,3,NULL,13,2,0),
                 (22,'alice','agent',unhex(printf('%032x',1)),8,14,1,NULL,15,3,NULL),
                 (300,'alice','agent',unhex(printf('%032x',4)),3,20,0,NULL,NULL,NULL,NULL);
             WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<124)
             INSERT INTO activity(id,principal,actor,vm,action,started_ms,status,reason,
                 finished_ms,terminal_order)
                 SELECT 100+i,'alice','agent',unhex(printf('%032x',5)),3,16,4,1,16,4+i FROM n;
             INSERT INTO vm_operations(principal,request_key,vm,action,activity_id,
                 valid_through_ms,status,lease_end_ms) VALUES
                 ('alice',unhex(printf('%032x',20)),unhex(printf('%032x',1)),3,20,86400000,3,NULL),
                 ('alice',unhex(printf('%032x',21)),unhex(printf('%032x',2)),3,21,86400000,3,NULL),
                 ('alice',unhex(printf('%032x',22)),unhex(printf('%032x',1)),8,22,86400000,1,400),
                 ('alice',unhex(printf('%032x',23)),unhex(printf('%032x',3)),3,23,86400000,1,NULL),
                 ('alice',unhex(printf('%032x',300)),unhex(printf('%032x',4)),3,300,86400000,0,NULL);
             COMMIT;",
    )
    .unwrap();
    assert_eq!(
        count(&db, "SELECT count(*) FROM activity WHERE status<>0", []).unwrap(),
        MAX_RECEIPTS
    );
    db
}

fn ledger_state(db: &Connection) -> Result<Vec<(i64, Id, i64)>> {
    let mut stmt = db.prepare(
        "SELECT activity_id,operation_id,status FROM vm_operations ORDER BY activity_id",
    )?;
    Ok(stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn receipts(db: &Connection, ids: &[(i64, Id, i64)]) -> Result<Vec<OperationStatus>> {
    ids.iter()
        .map(|(_, id, _)| Ok(operation_status(db, "alice", *id, NOW)?.unwrap()))
        .collect()
}

fn proof_column(db: &Connection) -> i64 {
    count(
        db,
        "SELECT count(*) FROM pragma_table_info('vm_operations') WHERE name='cleanup_confirmed'",
        [],
    )
    .unwrap()
}

#[test]
fn v6_upgrade_backfills_cleanup_proof_before_recovery_prunes_it() {
    let dir = private_temp();
    let before = ledger_state(&v6_fixture(dir.path())).unwrap();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    let settled = store
        .transact(|db| {
            assert_eq!(
                count(db, "PRAGMA user_version", [])?,
                i64::from(VM_SCHEMA_VERSION)
            );
            assert_eq!(count(db, "PRAGMA foreign_keys", [])?, 1);
            assert_eq!(
                count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?,
                0
            );
            // Startup recovery settled 300 and pruned the oldest proof row.
            assert_eq!(
                count(db, "SELECT count(*) FROM activity WHERE id=20", [])?,
                0
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM activity WHERE id IN (21,22)", [])?,
                2
            );
            let after = ledger_state(db)?;
            let expected: Vec<_> = before
                .iter()
                .map(|&(activity, id, status)| {
                    (activity, id, if activity == 300 { 3 } else { status })
                })
                .collect();
            assert_eq!(after, expected);
            let receipts = receipts(db, &after)?;
            let summary: Vec<_> = receipts
                .iter()
                .map(|r| (r.action, r.state, r.cleanup))
                .collect();
            assert_eq!(
                summary,
                [
                    ("start", Status::Interrupted, Some("confirmed")),
                    ("start", Status::Interrupted, Some("unconfirmed")),
                    ("extend", Status::Succeeded, None),
                    ("start", Status::Succeeded, None),
                    ("start", Status::Interrupted, Some("unconfirmed")),
                ]
            );
            assert_eq!(receipts[2].expires_at_ms, Some(400));
            Ok(receipts)
        })
        .unwrap();
    drop(store);

    let reopened = VmStore::open(dir.path(), NOW).unwrap();
    reopened
        .transact(|db| {
            assert_eq!(
                count(db, "PRAGMA user_version", [])?,
                i64::from(VM_SCHEMA_VERSION)
            );
            let state = ledger_state(db)?;
            assert_eq!(receipts(db, &state)?, settled);
            // Proof is limited to 0 and 1 on terminal ledger rows.
            assert!(
                db.execute(
                    "UPDATE vm_operations SET cleanup_confirmed=2 WHERE activity_id=23",
                    []
                )
                .is_err()
            );
            let pending =
                legacy_binding(9, [9; 16], Action::Start).record(db, NOW, Some([9; 16]), None)?;
            assert!(
                db.execute(
                    "UPDATE vm_operations SET cleanup_confirmed=1 WHERE activity_id=?1",
                    [pending.receipt.activity_id]
                )
                .is_err()
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn v6_upgrade_rolls_back_proof_column_on_recovery_error_and_can_retry() {
    let dir = private_temp();
    let db = v6_fixture(dir.path());
    db.execute_batch(
        "INSERT INTO vm_tombstones(id,principal,activity_id,expired_at_ms)
             VALUES(randomblob(16),'alice',20,1);
             CREATE TRIGGER fixture_error BEFORE DELETE ON vm_tombstones
             BEGIN SELECT raise(ABORT,'fixture migration fault'); END;",
    )
    .unwrap();
    drop(db);
    let path = dir.path().join("activity.sqlite3");
    let before = fs::read(&path).unwrap();
    let error = VmStore::open(dir.path(), NOW + TOMBSTONE_LIFETIME_MS)
        .err()
        .unwrap();
    assert!(error.to_string().contains("fixture migration fault"));
    assert_eq!(fs::read(&path).unwrap(), before);
    let db = open_sqlite(&path).unwrap();
    assert_eq!(count(&db, "PRAGMA user_version", []).unwrap(), 6);
    assert_eq!(proof_column(&db), 0);
    db.execute_batch("DROP TRIGGER fixture_error").unwrap();
    drop(db);
    VmStore::open(dir.path(), NOW + TOMBSTONE_LIFETIME_MS)
        .unwrap()
        .transact(|db| {
            assert_eq!(proof_column(db), 1);
            assert_eq!(
                count(
                    db,
                    "SELECT cleanup_confirmed FROM vm_operations WHERE activity_id=20",
                    []
                )?,
                1
            );
            Ok(())
        })
        .unwrap();
}

fn v5_fixture(dir: &Path) -> Connection {
    let db = fixture_db(dir);
    db.execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
        .unwrap();
    db.execute_batch(SCHEMA_V5).unwrap();
    db.execute_batch(
        "INSERT INTO activity(id,principal,actor,vm_owner,vm,action,started_ms,status,
                  finished_ms,terminal_order,cleanup_confirmed) VALUES
                  (10,'alice','agent',NULL,unhex(printf('%032x',1)),1,10,1,11,1,1),
                  (11,'alice','agent',NULL,unhex(printf('%032x',1)),2,21,0,NULL,NULL,NULL),
                  (12,'bob','agent',NULL,unhex(printf('%032x',2)),1,12,2,13,2,1),
                  (13,'arxd','daemon','bob',unhex(printf('%032x',2)),7,15,0,NULL,NULL,NULL),
                  (14,'arxd','daemon','bob',unhex(printf('%032x',3)),7,16,1,17,3,1),
                  (15,'alice','agent',NULL,unhex(printf('%032x',1)),8,17,1,17,4,NULL),
                  (16,'bob','agent',NULL,unhex(printf('%032x',4)),1,18,0,NULL,NULL,NULL),
                  (17,'bob','agent',NULL,unhex(printf('%032x',5)),1,19,1,20,5,1),
                  (18,'arxd','daemon','bob',unhex(printf('%032x',5)),7,99,0,NULL,NULL,NULL),
                  (19,'arxd','daemon','bob',unhex(printf('%032x',6)),7,99,0,NULL,NULL,NULL);
             INSERT INTO vm_operations(principal,request_key,vm,action,activity_id,valid_through_ms,
                 status,lease_end_ms)
                 SELECT principal,unhex(printf('%032x',id)),vm,action,id,86400000+started_ms,status,
                     CASE WHEN action=8 THEN 400 END FROM activity WHERE actor='agent';
             INSERT INTO vm_operations VALUES
                 ('bob',unhex(printf('%032x',11)),unhex(printf('%032x',3)),2,9,86400009,3,NULL);
             INSERT INTO vm_templates VALUES(zeroblob(16),1,zeroblob(32),zeroblob(32),zeroblob(32),40);
             INSERT INTO vm_instances(id,template,principal,expires_ms,state,cleanup_id) VALUES
                 (unhex(printf('%032x',1)),zeroblob(16),'alice',400,2,NULL),
                 (unhex(printf('%032x',2)),zeroblob(16),'bob',200,4,13),
                 (unhex(printf('%032x',4)),zeroblob(16),'bob',300,0,NULL),
                 (unhex(printf('%032x',5)),zeroblob(16),'bob',99,4,18),
                 (unhex(printf('%032x',6)),zeroblob(16),'bob',99,4,19);
             INSERT INTO vm_tombstones VALUES(unhex(printf('%032x',3)),'bob',14,17);
             INSERT INTO vm_snapshots(vm,id,ready) VALUES(unhex(printf('%032x',1)),zeroblob(16),1);
             INSERT INTO vm_disk_claims VALUES
                 (8,unhex(printf('%032x',6)),NULL,17,0),
                 (10,unhex(printf('%032x',1)),NULL,5,0),
                 (12,unhex(printf('%032x',2)),NULL,7,2),
                 (16,unhex(printf('%032x',4)),NULL,11,3),
                 (17,unhex(printf('%032x',5)),NULL,13,0);
             UPDATE sqlite_sequence SET seq=80 WHERE name='activity';
             UPDATE vm_retry_clock SET high_water_ms=90;
             COMMIT;",
    )
    .unwrap();
    db
}

fn ledger_ids(db: &Connection) -> Result<Vec<(i64, Id)>> {
    let mut stmt =
        db.prepare("SELECT activity_id,operation_id FROM vm_operations ORDER BY activity_id")?;
    Ok(stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

#[test]
fn v9_backfills_only_known_failure_and_scrubs_foreign_refusal() {
    let dir = private_temp();
    let db = v6_fixture(dir.path());
    db.execute_batch(MIGRATE_V7).unwrap();
    db.execute_batch(MIGRATE_V8).unwrap();
    db.execute_batch(
        "INSERT INTO activity(id,principal,actor,vm,action,started_ms,status,reason,finished_ms,terminal_order)
             VALUES(400,'beta','agent',unhex(printf('%032x',2)),3,20,4,6,20,400);
             UPDATE sqlite_sequence SET seq=900 WHERE name='activity';
             PRAGMA user_version=8;"
    ).unwrap();
    let existing = ledger_state(&db).unwrap();
    drop(db);
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let actual = ledger_state(db)?;
            assert_eq!(
                actual.iter().map(|row| row.1).collect::<Vec<_>>(),
                existing.iter().map(|row| row.1).collect::<Vec<_>>()
            );
            let projected = receipts(db, &actual)?;
            assert_eq!(projected[0].failure, None);
            assert_eq!(
                projected[1].failure,
                Some(FailureReason::CleanupUnconfirmed)
            );
            assert_eq!(projected[2].expires_at_ms, Some(400));
            assert_eq!(projected[3].failure, None);
            assert_eq!(
                projected[4].failure,
                Some(FailureReason::CleanupUnconfirmed)
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM activity WHERE id=400 AND vm IS NULL",
                    []
                )?,
                1
            );
            assert_eq!(
                count(
                    db,
                    "SELECT seq FROM sqlite_sequence WHERE name='activity'",
                    []
                )?,
                900
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?,
                0
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn v12_keeps_v9_through_v11_activity_replay_and_static_generation() {
    for version in [9, 10, 11] {
        verify_compose_upgrade(version);
    }
}

/// Record a finished v9–v11 fixture operation using the original audit window.
fn finish_historical_fixture(db: &Connection, activity: i64, status: Status) -> Result<()> {
    assert_eq!(
        db.execute(
            "UPDATE activity SET status=?2,finished_ms=?3,cleanup_confirmed=1,
               terminal_order=(SELECT coalesce(max(terminal_order),0)+1 FROM activity)
             WHERE id=?1 AND status=0",
            params![activity, status.code(), NOW],
        )?,
        1
    );
    assert_eq!(
        db.execute(
            "UPDATE vm_operations SET status=?2,cleanup_confirmed=1,
               script_exit_code=NULL,failure_reason=NULL WHERE activity_id=?1",
            params![activity, status.code()],
        )?,
        1
    );
    db.execute(
        "DELETE FROM activity WHERE id IN
         (SELECT id FROM activity WHERE status<>0
          ORDER BY (EXISTS(SELECT 1 FROM vm_tombstones WHERE activity_id=activity.id)
                 OR EXISTS(SELECT 1 FROM vm_instances WHERE cleanup_id=activity.id)) DESC,
                   terminal_order DESC LIMIT -1 OFFSET ?1)",
        [MAX_RECEIPTS],
    )?;
    Ok(())
}

fn seed_v10_rollback_fixture(dir: &Path, vm: Id) -> Id {
    let db = v6_fixture(dir);
    db.execute_batch(MIGRATE_V7).unwrap();
    db.execute_batch(MIGRATE_V8).unwrap();
    db.execute_batch(MIGRATE_V9).unwrap();
    let slots = static_fixture(&db, vm, "rollback-site").unwrap();
    commit_static(&db, vm, slots, 1).unwrap();
    let generation: Id = db
        .query_row(
            "SELECT id FROM vm_generations WHERE static_id=?1 AND active=1",
            [vm],
            |row| row.get(0),
        )
        .unwrap();
    let binding = Binding {
        principal: "alice",
        key: RequestId {
            key: [0x19; 16],
            issued_at_ms: NOW,
        },
        subject: Subject::Vm(vm),
        action: Action::Start as i64,
    };
    let recorded = binding.record(&db, NOW, Some(vm), None).unwrap();
    finish_historical_fixture(&db, recorded.receipt.activity_id, Status::Failed).unwrap();
    db.execute_batch(
        "UPDATE sqlite_sequence SET seq=900 WHERE name='activity'; PRAGMA user_version=9;",
    )
    .unwrap();
    db.execute_batch(publish::MIGRATE_V10).unwrap();
    db.pragma_update(None, "user_version", 10).unwrap();
    db.execute(
        "INSERT INTO vm_publication(singleton,vm,generation,boot,revision,hostname,
                 tunnel,zone,credential_ref,nonce,phase,post_possible)
             VALUES(1,?1,?2,zeroblob(16),zeroblob(32),'rollback.example.invalid',
                 '00000000-0000-0000-0000-000000000001',?3,'fixture.dpapi',?4,'publishing',1)",
        params![vm, generation, "a".repeat(32), "b".repeat(32)],
    )
    .unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_v11_upgrade BEFORE UPDATE ON vm_static_instances
             BEGIN SELECT RAISE(ABORT,'injected v11 upgrade failure'); END;",
    )
    .unwrap();
    generation
}

fn assert_older_openers_refuse_migrated_copy(source_dir: &Path) {
    let copy_dir = private_temp();
    let copy_path = copy_dir.path().join("activity.sqlite3");
    fs::copy(source_dir.join("activity.sqlite3"), &copy_path).unwrap();
    let before_copy = fs::read(&copy_path).unwrap();
    {
        let db = Connection::open_with_flags(&copy_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let version: u32 = db
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, VM_SCHEMA_VERSION);
        // Exact v10 VmStore::open and DashboardCatalog::open version gates.
        assert!(!matches!(version, 0 | 5..=10));
        assert_ne!(version, 10);
        // Exact v11 writer and read-only dashboard gates.
        assert!(!matches!(version, 0 | 5..=11));
        assert_ne!(version, 11);
    }
    assert_eq!(fs::read(&copy_path).unwrap(), before_copy);
}

#[test]
fn v11_direct_v10_rollback_retry_nonempty_v0_and_v10_opener_refusal() {
    // 1. Nonempty version-0 database is refused without altering bytes.
    let dir0 = private_temp();
    let path0 = dir0.path().join("activity.sqlite3");
    {
        let db = Connection::open(&path0).unwrap();
        db.execute_batch("CREATE TABLE stray(x INTEGER);").unwrap();
    }
    let before0 = fs::read(&path0).unwrap();
    assert!(VmStore::open(dir0.path(), NOW).is_err());
    assert_eq!(fs::read(&path0).unwrap(), before0);

    // 2. Direct populated v10 -> v11 rolls back on failure and retries cleanly.
    let dir = private_temp();
    let vm = [0x73; 16];
    let generation = seed_v10_rollback_fixture(dir.path(), vm);
    let expected_ledger = {
        let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        ledger_ids(&db).unwrap()
    };

    assert!(VmStore::open(dir.path(), NOW).is_err());
    {
        let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        assert_eq!(count(&db, "PRAGMA user_version", []).unwrap(), 10);
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM sqlite_schema WHERE name='vm_restore_points'",
                []
            )
            .unwrap(),
            0
        );
        assert_eq!(
            count(&db, "SELECT count(*) FROM vm_publication", []).unwrap(),
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT seq FROM sqlite_sequence WHERE name='activity'",
                []
            )
            .unwrap(),
            900
        );
        db.execute_batch("DROP TRIGGER fail_v11_upgrade;").unwrap();
    }

    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            assert_eq!(
                count(db, "PRAGMA user_version", [])?,
                i64::from(VM_SCHEMA_VERSION)
            );
            assert_eq!(
                db.query_row(
                    "SELECT origin_generation FROM vm_static_instances WHERE id=?1",
                    [vm],
                    |row| row.get::<_, Id>(0)
                )?,
                generation
            );
            assert_eq!(ledger_ids(db)?, expected_ledger);
            assert_eq!(
                count(
                    db,
                    "SELECT seq FROM sqlite_sequence WHERE name='activity'",
                    []
                )?,
                900
            );
            assert!(
                publish::current(db)?.expect("v10 route retained").phase
                    == publish::Phase::CleanupPending
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?,
                0
            );
            Ok(())
        })
        .unwrap();
    drop(store);

    // 3. A v10 opener refuses a copy of the migrated v11 database without altering bytes.
    assert_older_openers_refuse_migrated_copy(dir.path());
}

fn seed_v10_and_v11_upgrade_fixture(db: &Connection, version: u32, vm: Id, generation: Id) {
    if version >= 10 {
        db.execute_batch(publish::MIGRATE_V10).unwrap();
        db.pragma_update(None, "user_version", 10).unwrap();
        db.execute(
            "INSERT INTO vm_publication(singleton,vm,generation,boot,revision,hostname,
                     tunnel,zone,credential_ref,nonce,phase,post_possible)
                 VALUES(1,?1,?2,zeroblob(16),zeroblob(32),'site.example.invalid',
                     '00000000-0000-0000-0000-000000000001',?3,'fixture.dpapi',?4,'publishing',1)",
            params![vm, generation, "a".repeat(32), "b".repeat(32)],
        )
        .unwrap();
    }
    if version == 11 {
        db.execute_batch(snapshot::MIGRATE_V11).unwrap();
        db.pragma_update(None, "user_version", 11).unwrap();
        let snapshot = Binding {
            principal: "alice",
            key: RequestId {
                key: [10; 16],
                issued_at_ms: NOW,
            },
            subject: Subject::Snapshot(vm, [6; 32]),
            action: Action::Snapshot as i64,
        }
        .record(db, NOW, Some(vm), None)
        .unwrap();
        let point = [0x56_u8; 16];
        db.execute(
            "INSERT INTO vm_generations(id,static_id,generation) VALUES(?1,?2,2)",
            params![point, vm],
        )
        .unwrap();
        db.execute(
            "INSERT INTO vm_restore_points(id,static_vm,host,name,captured_ms,state,provenance,generation,lineage,charge)
                SELECT ?1,id,host,'kept',?3,'ready',origin_generation,?1,zeroblob(32),500 FROM vm_static_instances WHERE id=?2",
            params![point, vm, NOW],
        )
        .unwrap();
        db.execute(
            "UPDATE vm_operations SET snapshot_result=?1 WHERE activity_id=?2",
            params![point, snapshot.receipt.activity_id],
        )
        .unwrap();
        finish_historical_fixture(db, snapshot.receipt.activity_id, Status::Succeeded).unwrap();
        // Force a failure halfway through v12 DDL; retry from the populated v11 store.
        db.execute_batch("CREATE TABLE vm_compose_operations(injected INTEGER)")
            .unwrap();
    }
}

fn assert_compose_upgrade_tables(
    db: &Connection,
    version: u32,
    vm: Id,
    generation: Id,
) -> Result<()> {
    assert_eq!(
        count(db, "PRAGMA user_version", [])?,
        i64::from(VM_SCHEMA_VERSION)
    );
    for table in [
        "projects",
        "releases",
        "volumes",
        "secrets",
        "release_epochs",
        "boots",
        "operations",
        "compacted_keys",
    ] {
        assert_eq!(
            count(db, &format!("SELECT count(*) FROM vm_compose_{table}"), [])?,
            0
        );
    }
    if version == 11 {
        assert_eq!(
            count(
                db,
                "SELECT charge FROM vm_restore_points WHERE name='kept' AND state='ready'",
                []
            )?,
            500
        );
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM vm_operations o JOIN vm_restore_points p ON o.snapshot_result=p.id
                    JOIN activity a ON a.id=o.activity_id WHERE o.binding_kind='snapshot' AND a.status=1 AND p.static_vm=o.vm",
                []
            )?,
            1
        );
    }
    assert_eq!(
        db.query_row(
            "SELECT origin_generation FROM vm_static_instances WHERE id=?1",
            [vm],
            |row| row.get::<_, Id>(0)
        )?,
        generation
    );
    if version >= 10 {
        let route = publish::current(db)?.expect("v10 route retained");
        assert_eq!(route.generation, generation);
        assert_eq!(route.nonce, "b".repeat(32));
        assert_eq!(route.hosts.len(), 1);
        assert_eq!(route.hosts[0].hostname.as_str(), "site.example.invalid");
        assert_eq!(route.hosts[0].marker, "b".repeat(32));
        assert!(route.hosts[0].post_possible);
        assert!(route.hosts[0].ambiguous);
        assert!(route.phase == publish::Phase::CleanupPending);
        assert!(!snapshot::route_quiescent(db, vm)?);
    } else {
        assert!(publish::current(db)?.is_none());
    }
    Ok(())
}

fn verify_compose_upgrade(version: u32) {
    let dir = private_temp();
    let db = v6_fixture(dir.path());
    db.execute_batch(MIGRATE_V7).unwrap();
    db.execute_batch(MIGRATE_V8).unwrap();
    db.execute_batch(MIGRATE_V9).unwrap();
    let vm = [0x72; 16];
    let slots = static_fixture(&db, vm, "upgrade-site").unwrap();
    commit_static(&db, vm, slots, 1).unwrap();
    // A publication-independent v9 binding and the active generation.
    let binding = Binding {
        principal: "alice",
        key: RequestId {
            key: [9; 16],
            issued_at_ms: NOW,
        },
        subject: Subject::Vm(vm),
        action: Action::Start as i64,
    };
    let recorded = binding.record(&db, NOW, Some(vm), None).unwrap();
    // A settled receipt: a pending start would make the reopen recover.
    finish_historical_fixture(&db, recorded.receipt.activity_id, Status::Failed).unwrap();
    let active = |db: &Connection| -> Result<Vec<Id>> {
        let mut stmt =
            db.prepare("SELECT id FROM vm_generations WHERE static_id=?1 AND active=1")?;
        Ok(stmt
            .query_map([vm], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    };
    let generation = active(&db).unwrap();
    assert_eq!(generation.len(), 1);
    db.execute_batch(
        "UPDATE sqlite_sequence SET seq=900 WHERE name='activity'; PRAGMA user_version=9;",
    )
    .unwrap();
    seed_v10_and_v11_upgrade_fixture(&db, version, vm, generation[0]);
    let ledger = ledger_ids(&db).unwrap();
    let sequence = count(
        &db,
        "SELECT seq FROM sqlite_sequence WHERE name='activity'",
        [],
    )
    .unwrap();
    drop(db);
    if version == 11 {
        assert!(VmStore::open(dir.path(), NOW).is_err());
        let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        assert_eq!(count(&db, "PRAGMA user_version", []).unwrap(), 11);
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM sqlite_schema WHERE name='vm_compose_projects'",
                []
            )
            .unwrap(),
            0
        );
        assert_eq!(ledger_ids(&db).unwrap(), ledger);
        db.execute_batch("DROP TABLE vm_compose_operations")
            .unwrap();
    }
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            assert_compose_upgrade_tables(db, version, vm, generation[0])?;
            assert_eq!(ledger_ids(db)?, ledger);
            let replay = binding.replay(db, NOW, false)?.unwrap().unwrap();
            assert_eq!(replay.operation.id, recorded.id);
            assert_eq!(active(db)?, generation);
            assert_eq!(
                static_vm::owned_state(db, "alice", vm)?,
                Some(StaticState::Stopped)
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM vm_static_instances WHERE publication_failure IS NULL",
                    []
                )?,
                1
            );
            assert_eq!(
                count(
                    db,
                    "SELECT seq FROM sqlite_sequence WHERE name='activity'",
                    []
                )?,
                sequence
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?,
                0
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn v13_migrates_b2_singleton_publication_without_losing_ownership_proof() {
    for (label, phase, post_possible, record, expect_ambiguous) in [
        (
            "published_with_record",
            "published",
            1_i64,
            Some("e".repeat(32)),
            false,
        ),
        (
            "ambiguous_post_without_record",
            "publishing",
            1_i64,
            None,
            true,
        ),
        ("pre_post_publishing", "publishing", 0_i64, None, false),
    ] {
        let dir = private_temp();
        let db = v6_fixture(dir.path());
        db.execute_batch(MIGRATE_V7).unwrap();
        db.execute_batch(MIGRATE_V8).unwrap();
        db.execute_batch(MIGRATE_V9).unwrap();
        let vm = [0x83; 16];
        let slots = static_fixture(&db, vm, "migrate-site").unwrap();
        commit_static(&db, vm, slots, 1).unwrap();
        let generation: Id = db
            .query_row(
                "SELECT id FROM vm_generations WHERE static_id=?1 AND active=1",
                [vm],
                |row| row.get(0),
            )
            .unwrap();
        db.execute_batch(publish::MIGRATE_V10).unwrap();
        db.execute_batch(snapshot::MIGRATE_V11).unwrap();
        db.execute_batch(compose::MIGRATE_V12).unwrap();
        db.pragma_update(None, "user_version", 12).unwrap();
        let old_nonce = "c".repeat(32);
        let zone = "a".repeat(32);
        let tunnel = "12345678-1234-4321-8234-123456789abc";
        db.execute(
            "INSERT INTO vm_publication(singleton,vm,generation,boot,revision,hostname,
                     tunnel,zone,credential_ref,nonce,phase,post_possible,record)
                 VALUES(1,?1,?2,?3,?4,'legacy.example.invalid',?5,?6,'D:/priv/dns.dpapi',?7,?8,?9,?10)",
            params![
                vm,
                generation,
                [4_u8; 16],
                [5_u8; 32],
                tunnel,
                zone,
                old_nonce,
                phase,
                post_possible,
                record,
            ],
        )
        .unwrap();
        drop(db);

        let store = VmStore::open(dir.path(), NOW).unwrap();
        store
            .transact(|db| {
                assert_eq!(
                    count(db, "PRAGMA user_version", [])?,
                    i64::from(VM_SCHEMA_VERSION),
                    "{label}"
                );
                let intent = publish::current(db)?.expect("migrated singleton intent");
                assert_eq!(intent.vm, vm, "{label}");
                assert_eq!(intent.generation, generation, "{label}");
                assert_eq!(intent.boot, [4_u8; 16], "{label}");
                assert_eq!(intent.revision, [5_u8; 32], "{label}");
                assert_eq!(intent.tunnel, tunnel, "{label}");
                assert_eq!(intent.zone, zone, "{label}");
                assert_eq!(intent.credential_ref, "D:/priv/dns.dpapi", "{label}");
                assert_eq!(intent.nonce, old_nonce, "{label}");
                assert_eq!(intent.phase, publish::Phase::CleanupPending, "{label}");
                assert_eq!(intent.hosts.len(), 1, "{label}");
                let child = &intent.hosts[0];
                assert_eq!(child.position, 0, "{label}");
                assert_eq!(child.hostname.as_str(), "legacy.example.invalid", "{label}");
                assert_eq!(child.marker, old_nonce, "{label}");
                assert_eq!(child.post_possible, post_possible == 1, "{label}");
                assert_eq!(child.record, record, "{label}");
                assert_eq!(child.ambiguous, expect_ambiguous, "{label}");
                assert_eq!(child.state, publish::HostState::CleanupPending, "{label}");
                assert_eq!(
                    count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?,
                    0
                );
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn v7_upgrade_preserves_rows_with_null_dashboard_columns() {
    let dir = private_temp();
    let db = v5_fixture(dir.path());
    db.execute_batch("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;")
        .unwrap();
    db.execute_batch(MIGRATE_V6).unwrap();
    db.execute_batch(MIGRATE_V7).unwrap();
    // Keep the catalog and audit row counts after recovery stable. This
    // case is about dashboard columns and uses a stopped v7 catalog.
    db.execute_batch(
        "UPDATE vm_instances SET state=1 WHERE state=2;
            UPDATE activity SET status=3,finished_ms=5000,terminal_order=id+100
                WHERE status=0 AND action<=6;
            UPDATE vm_operations SET status=3 WHERE status=0;",
    )
    .unwrap();
    db.execute_batch("PRAGMA user_version=7; COMMIT;").unwrap();
    let rows = |db: &Connection| -> Result<[i64; 4]> {
        Ok([
            count(db, "SELECT count(*) FROM vm_instances", [])?,
            count(db, "SELECT count(*) FROM vm_snapshots", [])?,
            count(db, "SELECT count(*) FROM activity", [])?,
            count(db, "SELECT count(*) FROM vm_operations", [])?,
        ])
    };
    let before = rows(&db).unwrap();
    assert!(before[0] > 0 && before[1] > 0);
    drop(db);
    assert!(DashboardCatalog::open(dir.path()).is_err());
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            assert_eq!(
                count(db, "PRAGMA user_version", [])?,
                i64::from(VM_SCHEMA_VERSION)
            );
            assert_eq!(rows(db)?, before);
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM vm_instances
                         WHERE dashboard_cpus IS NULL AND dashboard_memory IS NULL",
                    []
                )?,
                before[0]
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM vm_snapshots WHERE dashboard_created_ms IS NULL",
                    []
                )?,
                before[1]
            );
            Ok(())
        })
        .unwrap();
    drop(store);
    let catalog = DashboardCatalog::open(dir.path()).unwrap();
    let vms = catalog.list(None, NOW).unwrap();
    assert_eq!(i64::try_from(vms.len()).unwrap(), before[0]);
    assert!(
        vms.iter()
            .all(|vm| vm.cpus.is_none() && vm.memory.is_none())
    );
    assert!(
        vms.iter()
            .flat_map(|vm| &vm.snapshots)
            .all(|snapshot| snapshot.created_at_ms.is_none())
    );
}

#[test]
fn v5_upgrade_preserves_rows_and_recovers_with_stable_operation_ids() {
    let dir = private_temp();
    drop(v5_fixture(dir.path()));
    let store = VmStore::open(dir.path(), NOW).unwrap();
    let ids = store.transact(|db| {
        assert_eq!(count(db, "PRAGMA user_version", [])?, i64::from(VM_SCHEMA_VERSION));
        // The v5 and v6 VM openers' gates were exactly 0 | 5 and 0 | 5 | 6.
        assert!(!matches!(count(db, "PRAGMA user_version", [])?, 0 | 5 | 6));
        assert_eq!(count(db, "PRAGMA foreign_keys", [])?, 1);
        assert_eq!(count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?, 0);
        assert_eq!(count(db, "SELECT seq FROM sqlite_sequence WHERE name='activity'", [])?, 81);
        assert_eq!(count(db, "SELECT high_water_ms FROM vm_retry_clock", [])?, 90);
        assert_eq!(disk_bytes(db)?, Some(98));
        assert_eq!(count(db, "SELECT count(*) FROM vm_snapshots WHERE ready=1", [])?, 1);
        assert_eq!(count(db, "SELECT activity_id FROM vm_tombstones WHERE principal='bob' AND expired_at_ms=17", [])?, 14);
        assert_eq!(count(db, "SELECT count(*) FROM vm_instances WHERE (principal='alice' AND
                 expires_ms=400 AND state=3 AND cleanup_id=81) OR (principal='bob' AND state=4 AND
                 cleanup_route='staging' AND ((expires_ms=200 AND cleanup_id=13) OR
                 (expires_ms=300 AND cleanup_id IS NULL)))", [])?, 3);
        assert_eq!(count(db, "SELECT count(*) FROM vm_instances WHERE expires_ms=99 AND state=4
                 AND ((cleanup_id=18 AND cleanup_route='lease')
                 OR (cleanup_id=19 AND cleanup_route='legacy_unknown'))", [])?, 2);
        assert_eq!(count(db, "SELECT count(*) FROM activity WHERE id IN (11,16) AND
                 status=3 AND finished_ms=?1 AND cleanup_confirmed=0", [NOW])?, 2);
        assert_eq!(count(db, "SELECT count(*) FROM vm_operations WHERE action=2 AND
                 script_result='legacy' AND script_exit_code IS NULL AND status=3", [])?, 2);
        assert_eq!(count(db, "SELECT count(*) FROM vm_operations WHERE binding_kind='legacy_vm'
                 AND subject_id IS NULL AND request_digest IS NULL", [])?, 7);
        assert_eq!(count(db, "SELECT count(*) FROM vm_operations WHERE
                 (activity_id IN (10,12,17) AND cleanup_confirmed=1)
                 OR (activity_id IN (11,16) AND cleanup_confirmed=0)
                 OR (activity_id IN (9,15) AND cleanup_confirmed IS NULL)", [])?, 7);

        let key = RequestId::parse("0000000000000000000000000000000b").unwrap();
        for (principal, vm, id) in [("alice", 1, 11), ("bob", 3, 9)] {
            let mut subject = [0; 16];
            subject[15] = vm;
            let replay = Binding { principal, key, subject: Subject::Vm(subject), action: Action::Script as i64 }
                .replay(db, NOW, false)?.unwrap().unwrap();
            assert_eq!(replay.operation.receipt, Receipt { activity_id: id, status: Status::Interrupted });
        }
        let mut vm = [0; 16];
        vm[15] = 1;
        let extend = Binding {
            principal: "alice", subject: Subject::Vm(vm), action: Action::Extend as i64,
            key: RequestId::parse("0000000000000000000000000000000f").unwrap(),
        }.replay(db, NOW, false)?.unwrap().unwrap();
        assert_eq!(extend.operation.receipt, Receipt { activity_id: 15, status: Status::Succeeded });
        assert_eq!(extend.lease_end, Some(400));

        assert_eq!(count(db, "SELECT count(DISTINCT operation_id) FROM vm_operations", [])?, 7);
        assert!(headroom(db)?);
        ledger_ids(db)
    }).unwrap();
    assert_eq!(
        ids.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        [9, 10, 11, 12, 15, 16, 17]
    );
    drop(store);

    let reopened = VmStore::open(dir.path(), NOW).unwrap();
    reopened
        .transact(|db| {
            assert_eq!(ledger_ids(db)?, ids);
            assert_eq!(
                count(
                    db,
                    "SELECT seq FROM sqlite_sequence WHERE name='activity'",
                    []
                )?,
                81
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM activity WHERE id>80", [])?,
                1
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn v5_upgrade_rolls_back_on_recovery_error_and_can_retry() {
    let dir = private_temp();
    let db = v5_fixture(dir.path());
    db.execute_batch(
        "CREATE TRIGGER fixture_error BEFORE UPDATE OF state ON vm_instances
             BEGIN SELECT raise(ABORT,'fixture migration fault'); END;",
    )
    .unwrap();
    drop(db);
    let path = dir.path().join("activity.sqlite3");
    let before = fs::read(&path).unwrap();
    let error = VmStore::open(dir.path(), NOW).err().unwrap();
    assert!(error.to_string().contains("fixture migration fault"));
    assert_eq!(fs::read(&path).unwrap(), before);
    let db = open_sqlite(&path).unwrap();
    assert_eq!(count(&db, "PRAGMA user_version", []).unwrap(), 5);
    db.execute_batch("DROP TRIGGER fixture_error").unwrap();
    drop(db);
    assert!(VmStore::open(dir.path(), NOW).is_ok());
}

#[test]
fn v5_upgrade_rolls_back_when_state_has_no_headroom() {
    let dir = private_temp();
    let db = v5_fixture(dir.path());
    db.execute_batch(
        "BEGIN IMMEDIATE;
             CREATE TABLE fixture_padding(bytes BLOB);
             INSERT INTO fixture_padding VALUES(zeroblob(3940000));
             COMMIT;",
    )
    .unwrap();
    check_size(&db).unwrap();
    drop(db);
    let path = dir.path().join("activity.sqlite3");
    let before = fs::read(&path).unwrap();
    let error = VmStore::open(dir.path(), NOW).err().unwrap();
    assert!(full(&error), "{error}");
    assert!(fs::read(&path).unwrap() == before);
    let db = open_sqlite(&path).unwrap();
    assert_eq!(count(&db, "PRAGMA user_version", []).unwrap(), 5);
    db.execute_batch("DROP TABLE fixture_padding").unwrap();
    drop(db);
    assert!(VmStore::open(dir.path(), NOW).is_ok());
}

#[test]
fn v6_checks_bindings_evidence_and_script_result_in_db_and_journal() {
    let dir = private_temp();
    let path = dir.path().join("activity.sqlite3");
    let journal = dir.path().join("activity.sqlite3-journal");
    let sentinels = [
        "fixture-script-contents-9cc20e7f",
        "fixture-token-23deea7d903170f8",
        "C:/fixture-absolute-path-48fd070a",
        "S-1-5-21-11112222-33334444-55556666-7777",
    ];
    let scan = |path: &Path| {
        let bytes = fs::read(path).unwrap();
        for sentinel in sentinels {
            assert!(
                !bytes
                    .windows(sentinel.len())
                    .any(|w| w == sentinel.as_bytes())
            );
        }
    };
    let old = v5_fixture(dir.path());
    old.execute_batch("BEGIN IMMEDIATE; UPDATE vm_retry_clock SET high_water_ms=91;")
        .unwrap();
    scan(&path);
    scan(&journal);
    old.execute_batch("ROLLBACK;").unwrap();
    drop(old);
    let store = VmStore::open(dir.path(), NOW).unwrap();
    scan(&path);
    store.transact(|db| {
        for sentinel in sentinels {
            assert!(db.execute("UPDATE vm_operations SET script_result=?1 WHERE activity_id=9", [sentinel]).is_err());
        }
        assert!(db.execute("UPDATE vm_operations SET script_result='exited' WHERE activity_id=9", []).is_err());
        assert!(db.execute("UPDATE vm_operations SET script_result='timed_out',script_exit_code=7 WHERE activity_id=9", []).is_err());
        db.execute("UPDATE vm_operations SET script_result='exited',script_exit_code=7 WHERE activity_id=9", [])?;
        assert!(db.execute("UPDATE vm_operations SET binding_kind='template',subject_id=zeroblob(16) WHERE activity_id=10", []).is_err());
        db.execute("UPDATE vm_operations SET binding_kind='template',subject_id=zeroblob(16),
                request_digest=zeroblob(32) WHERE activity_id=10", [])?;

        db.execute_batch(
            "INSERT INTO activity(principal,actor,action,started_ms) VALUES('alice','agent',11,100);
                 INSERT INTO vm_operations(principal,request_key,operation_id,action,activity_id,
                    valid_through_ms,binding_kind,recipe_id,recipe_digest)
                    VALUES('alice',zeroblob(16),zeroblob(16),11,last_insert_rowid(),86400100,
                        'recipe','ubuntu-fixture',zeroblob(32));
                 INSERT INTO vm_build_intents(id,operation_id,recipe_id,recipe_digest,staging_bytes,state)
                    VALUES(zeroblob(16),zeroblob(16),'ubuntu-fixture',zeroblob(32),100,'pending');
                 INSERT INTO vm_generations(id,build_id,generation) VALUES(zeroblob(16),zeroblob(16),1);
                 INSERT INTO vm_artifacts(generation_id,role,object_key,state)
                    VALUES(zeroblob(16),'disk',zeroblob(16),'planned');",
        )?;
        for sentinel in sentinels {
            assert!(db.execute("UPDATE vm_artifacts SET object_key=CAST(?1 AS BLOB)", [sentinel]).is_err());
        }
        assert!(db.execute("UPDATE vm_artifacts SET state='identified'", []).is_err());
        assert!(db.execute("UPDATE vm_build_intents SET staging_bytes=-1", []).is_err());
        assert!(db.execute("UPDATE vm_generations SET build_id=randomblob(16)", []).is_err());
        assert!(db.execute("INSERT INTO vm_generations(id,build_id,generation) VALUES(randomblob(16),zeroblob(16),1)", []).is_err());
        db.execute("UPDATE vm_artifacts SET state='identified',volume_id=zeroblob(8),
                directory_id=zeroblob(8),file_id=zeroblob(8)", [])?;
        db.execute("INSERT INTO vm_operations(principal,request_key,operation_id,action,
                activity_id,valid_through_ms,binding_kind,recipe_id,recipe_digest)
                VALUES('bob',zeroblob(16),randomblob(16),11,200,86400100,'recipe',
                    'ubuntu-fixture',zeroblob(32))", [])?;
        assert!(db.execute("INSERT INTO vm_build_intents(id,operation_id,recipe_id,recipe_digest,staging_bytes,state)
                SELECT randomblob(16),operation_id,'ubuntu-fixture',zeroblob(32),100,'pending'
                FROM vm_operations WHERE activity_id=200", []).is_err());
        scan(&journal);
        Ok(())
    }).unwrap();
    scan(&path);
}

#[test]
fn v13_migrates_forward_to_v14_preserving_state_and_enforcing_backup_invariants() -> Result<()> {
    // Build the v13 seed from the real fixtures so every NOT NULL column
    // and foreign key matches a live v13 store.
    let dir = private_temp();
    let vm = [0x11u8; 16];
    let (gen_id, seq_before, ledger_before) = {
        let db = v6_fixture(dir.path());
        db.execute_batch(MIGRATE_V7)?;
        db.execute_batch(MIGRATE_V8)?;
        db.execute_batch(MIGRATE_V9)?;
        let slots = static_fixture(&db, vm, "v13-static")?;
        commit_static(&db, vm, slots, 1)?;
        let gen_id: Id = db.query_row(
            "SELECT id FROM vm_generations WHERE static_id=?1 AND active=1",
            [vm],
            |row| row.get(0),
        )?;
        db.execute_batch(publish::MIGRATE_V10)?;
        db.execute_batch(snapshot::MIGRATE_V11)?;
        db.execute_batch(compose::MIGRATE_V12)?;
        db.execute_batch(publish::MIGRATE_V13)?;
        db.execute_batch(
            "UPDATE sqlite_sequence SET seq=900 WHERE name='activity'; PRAGMA user_version=13;",
        )?;
        db.execute(
            "INSERT INTO vm_compose_projects(vm,project) VALUES(?1,'calm-life')",
            [vm],
        )?;
        db.execute(
            "INSERT INTO vm_compose_volumes(vm,project,slot,uid,gid) VALUES(?1,'calm-life','data',10001,10001)",
            [vm],
        )?;
        let seq = count(
            &db,
            "SELECT seq FROM sqlite_sequence WHERE name='activity'",
            [],
        )?;
        (gen_id, seq, ledger_ids(&db)?)
    };

    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        assert_eq!(count(db, "PRAGMA user_version", [])?, i64::from(VM_SCHEMA_VERSION));
        assert_eq!(
            count(db, "SELECT count(*) FROM vm_compose_projects WHERE vm=?1", [vm])?,
            1
        );
        assert_eq!(ledger_ids(db)?, ledger_before);
        assert_eq!(
            count(db, "SELECT seq FROM sqlite_sequence WHERE name='activity'", [])?,
            seq_before
        );
        assert_eq!(count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?, 0);
        // Enroll backup target on migrated v13 volume.
        compose::enroll_backup_target(db, vm, "calm-life", "data", "calm-life.sqlite3", 65_536)?;
        // Insert settled backup and confirm disk_bytes includes retained_charge
        // and immutability triggers block delete and state downgrade.
        let b_id = [0x55u8; 16];
        let op_id = [0x66u8; 16];
        let before = disk_bytes(db)?.unwrap();
        db.execute(
            "INSERT INTO vm_compose_backups(
                    id,operation_id,principal,vm,project,generation,boot,revision,volume,database,
                    state,host_staging_charge,guest_staging_charge,retained_charge,size_bytes,sha256,created_ms,settled_ms
                 ) VALUES(?1,?2,'alice',?3,'calm-life',?4,1,1,'data','calm-life.sqlite3',
                    'settled',0,0,12345,12345,?5,1000,1001)",
            params![b_id, op_id, vm, gen_id, [0x77u8; 32]],
        )?;
        assert_eq!(disk_bytes(db)?.unwrap() - before, 12_345);
        assert!(
            db.execute("DELETE FROM vm_compose_backups WHERE id=?1", [b_id])
                .is_err()
        );
        // Full immutability: updating ANY column on a settled row is refused.
        for sql in [
            "UPDATE vm_compose_backups SET state='cleaned', retained_charge=0 WHERE id=?1",
            "UPDATE vm_compose_backups SET retained_charge=1 WHERE id=?1",
            "UPDATE vm_compose_backups SET size_bytes=1 WHERE id=?1",
            "UPDATE vm_compose_backups SET sha256=zeroblob(32) WHERE id=?1",
        ] {
            assert!(
                db.execute(sql, [b_id]).is_err(),
                "settled immutability trigger failed to block: {sql}"
            );
        }
        Ok(())
    })?;
    Ok(())
}

fn assert_v14_rollback_and_open(dir: &Path, vm: Id) -> Result<(VmStore, Id)> {
    let (gen_id, seq_before, ledger_before) = {
        let db = v6_fixture(dir);
        db.execute_batch(MIGRATE_V7)?;
        db.execute_batch(MIGRATE_V8)?;
        db.execute_batch(MIGRATE_V9)?;
        let slots = static_fixture(&db, vm, "v14-rollback")?;
        commit_static(&db, vm, slots, 1)?;
        let gen_id: Id = db.query_row(
            "SELECT id FROM vm_generations WHERE static_id=?1 AND active=1",
            [vm],
            |row| row.get(0),
        )?;
        db.execute_batch(publish::MIGRATE_V10)?;
        db.execute_batch(snapshot::MIGRATE_V11)?;
        db.execute_batch(compose::MIGRATE_V12)?;
        db.execute_batch(publish::MIGRATE_V13)?;
        db.execute_batch(
            "UPDATE sqlite_sequence SET seq=900 WHERE name='activity'; PRAGMA user_version=13;",
        )?;
        db.execute(
            "INSERT INTO vm_compose_projects(vm,project,desired,last_revision,committed,committed_release,rendered_revision,rendered_release,settled_generation)
                 VALUES(?1,'calm-life','started',1,NULL,NULL,NULL,NULL,?2)",
            params![vm, gen_id],
        )?;
        // Inject a mid-migration failure AFTER activity is rebuilt by pre-creating
        // vm_compose_backups so CREATE TABLE vm_compose_backups fails inside tx.
        db.execute_batch("CREATE TABLE vm_compose_backups(stub INTEGER);")?;
        let seq = count(
            &db,
            "SELECT seq FROM sqlite_sequence WHERE name='activity'",
            [],
        )?;
        (gen_id, seq, ledger_ids(&db)?)
    };
    assert!(VmStore::open(dir, NOW).is_err());
    {
        let db = Connection::open(dir.join("activity.sqlite3"))?;
        assert_eq!(count(&db, "PRAGMA user_version", [])?, 13);
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM sqlite_schema WHERE name='vm_compose_backup_targets'",
                []
            )?,
            0
        );
        assert_eq!(ledger_ids(&db)?, ledger_before);
        assert_eq!(
            count(
                &db,
                "SELECT seq FROM sqlite_sequence WHERE name='activity'",
                []
            )?,
            seq_before
        );
        db.execute_batch("DROP TABLE vm_compose_backups;")?;
    }
    let store = VmStore::open(dir, NOW)?;
    store.transact(|db| {
        assert_eq!(count(db, "PRAGMA user_version", [])?, i64::from(VM_SCHEMA_VERSION));
        assert_eq!(ledger_ids(db)?, ledger_before);
        assert_eq!(count(db, "SELECT count(*) FROM pragma_foreign_key_check", [])?, 0);
        // Set up two projects on the same VM with committed revisions and backup targets.
        for (project, rel) in [("calm-life", [0xa1u8; 16]), ("second-app", [0xa2u8; 16])] {
            db.execute(
                "INSERT OR IGNORE INTO vm_compose_projects(vm,project) VALUES(?1,?2)",
                params![vm, project],
            )?;
            db.execute(
                "INSERT INTO vm_compose_releases(vm,project,id,digest,manifest)
                     VALUES(?1,?2,?3,?4,X'7B7D')",
                params![vm, project, rel, "a".repeat(64)],
            )?;
            db.execute(
                "UPDATE vm_compose_projects SET desired='started',last_revision=1,
                     committed=1,committed_release=?3,rendered_revision=1,rendered_release=?3,
                     settled_generation=?4 WHERE vm=?1 AND project=?2",
                params![vm, project, rel, gen_id],
            )?;
            db.execute(
                "INSERT INTO vm_compose_volumes(vm,project,slot,uid,gid) VALUES(?1,?2,'data',10001,10001)",
                params![vm, project],
            )?;
            compose::enroll_backup_target(db, vm, project, "data", "app.sqlite3", 65_536)?;
        }
        db.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1", [vm])?;
        compose::register_boot(db, vm, gen_id, 1)?;
        Ok(())
    })?;
    Ok((store, gen_id))
}

fn assert_v14_synthetic_cap_refusal(
    db: &Connection,
    vm: Id,
    gen_id: Id,
    target1: &crate::vm::compose::Target,
    t: i64,
) -> Result<()> {
    // Settle-time cap re-check refuses settling a 3rd backup even if a
    // real staging row bypassed admission (kills settle-time cap mutant G1).
    let syn_op = [0xe1u8; 16];
    let syn_bk = [0xe2u8; 16];
    let syn_req = [0xe3u8; 16];
    db.execute(
        "INSERT INTO vm_compose_backups(
                id,operation_id,principal,vm,project,generation,boot,revision,volume,database,
                state,host_staging_charge,guest_staging_charge,retained_charge,created_ms
             ) VALUES(?1,?2,'alice',?3,'calm-life',?4,1,1,'data','app.sqlite3',
                'staging',65536,65536,0,?5)",
        params![syn_bk, syn_op, vm, gen_id, t],
    )?;
    db.execute(
        "INSERT INTO vm_compose_backup_ops(
                id,backup_id,principal,request,vm,project,generation,boot,revision,
                volume,database,max_bytes,valid_through_ms,sent,status
             ) VALUES(?1,?2,'alice',?3,?4,'calm-life',?5,1,1,'data','app.sqlite3',
                65536,?6,1,'pending')",
        params![
            syn_op,
            syn_bk,
            syn_req,
            vm,
            gen_id,
            t + crate::vm::RETRY_WINDOW_MS
        ],
    )?;
    let synthetic_intent = crate::vm::compose_backup::BackupIntent {
        id: syn_op,
        has_staging_witness: false,
        backup_id: syn_bk,
        target: target1.clone(),
        generation: gen_id,
        boot: 1,
        revision: 1,
        volume: "data".into(),
        database: "app.sqlite3".into(),
        max_bytes: 65_536,
        sent: true,
        status: crate::vm::compose_backup::BackupOpStatus::Pending,
        failure: None,
        size_bytes: None,
        sha256: None,
        backup_state: crate::vm::compose_backup::BackupRecordState::Staging,
        host_staging_charge: 65_536,
        retained_charge: 0,
    };
    assert!(
        compose::settle_backup_succeeded(
            db,
            &synthetic_intent,
            4096,
            [0xee; 32],
            1,
            [2; 16],
            [0xee; 16],
            t,
        )
        .is_err()
    );
    // Clean up synthetic staging row so it does not affect later checks.
    compose::settle_backup_failed(db, &synthetic_intent, "backup_limit", false, true, t)?;
    Ok(())
}

fn v14_req_key(n: u64, ts: i64) -> crate::vm::RequestId {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&n.to_be_bytes());
    crate::vm::RequestId {
        key,
        issued_at_ms: ts,
    }
}

fn assert_v14_bounded_failed_rows(
    store: &VmStore,
    target2: &crate::vm::compose::Target,
    gen_id: Id,
    mut t: i64,
) -> Result<()> {
    // 4. Loop 260 failed attempts across advancing retry windows: both
    // vm_compose_backup_ops and vm_compose_backups stay bounded (<= 240
    // cleaned/op rows plus the 2 settled + 1 partial_uncertain rows).
    store.transact(|db| {
        for i in 0u64..260 {
            if i == 200 {
                t += crate::vm::RETRY_WINDOW_MS + 10_000;
            }
            let intent = compose::admit_backup(
                db,
                "alice",
                target2,
                v14_req_key(1000 + i, t),
                gen_id,
                2,
                t,
                |_, _| Ok(Ok(())),
            )?
            .unwrap();
            compose::settle_backup_failed(db, &intent, "backup_not_found", false, true, t)?;
        }
        let ops_count = count(
            db,
            "SELECT count(*) FROM vm_compose_backup_ops WHERE principal='alice'",
            [],
        )?;
        let cleaned_count = count(
            db,
            "SELECT count(*) FROM vm_compose_backups WHERE state='cleaned'",
            [],
        )?;
        let settled_count = count(
            db,
            "SELECT count(*) FROM vm_compose_backups WHERE state='settled'",
            [],
        )?;
        assert!(ops_count <= 240, "ops unbounded: {ops_count}");
        assert!(
            cleaned_count <= 240,
            "cleaned backups unbounded: {cleaned_count}"
        );
        assert_eq!(settled_count, 2, "settled backups must never be pruned");
        Ok(())
    })
}

fn assert_v14_failed_and_settled_cap(
    db: &Connection,
    vm: Id,
    gen_id: Id,
    target: &crate::vm::compose::Target,
    t: i64,
) -> Result<()> {
    let i_clean = compose::admit_backup(
        db,
        "alice",
        target,
        v14_req_key(1, t),
        gen_id,
        1,
        t,
        |_, _| Ok(Ok(())),
    )?
    .unwrap();
    compose::settle_backup_failed(db, &i_clean, "backup_not_found", false, true, t)?;

    let i_partial = compose::admit_backup(
        db,
        "alice",
        target,
        v14_req_key(2, t),
        gen_id,
        1,
        t,
        |_, _| Ok(Ok(())),
    )?
    .unwrap();
    compose::settle_backup_failed(db, &i_partial, "simulated_crash", false, false, t)?;
    assert_eq!(compose::settled_backup_count(db, target)?, 0);

    // Settle 2 backups on target.
    for n in [3u8, 4] {
        let intent = compose::admit_backup(
            db,
            "alice",
            target,
            v14_req_key(u64::from(n), t),
            gen_id,
            1,
            t,
            |_, _| Ok(Ok(())),
        )?
        .unwrap();
        compose::settle_backup_succeeded(db, &intent, 4096, [n; 32], 1, [2; 16], [n; 16], t)?;
    }
    assert_v14_synthetic_cap_refusal(db, vm, gen_id, target, t)
}

#[test]
fn v14_rollback_retry_retention_cap_retire_and_bounded_failed_rows() -> Result<()> {
    // 1. Injected v14 upgrade failure rolls back cleanly and retries to v14.
    let dir = private_temp();
    let vm = [0x21u8; 16];
    let (store, gen_id) = assert_v14_rollback_and_open(dir.path(), vm)?;

    let target1 = crate::vm::compose::Target {
        vm,
        project: "calm-life".into(),
    };
    let target2 = crate::vm::compose::Target {
        vm,
        project: "second-app".into(),
    };

    // 2. Failed, cleaned, and partial_uncertain rows do NOT count toward the 2-copy cap.
    let t = NOW;
    store.transact(|db| assert_v14_failed_and_settled_cap(db, vm, gen_id, &target1, t))?;
    drop(store);

    // 3. Reopen store: retention cap survives reopen and applies per project.
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        let refused = compose::admit_backup(
            db,
            "alice",
            &target1,
            v14_req_key(5, t),
            gen_id,
            1,
            t,
            |_, _| Ok(Ok(())),
        )?;
        assert!(matches!(
            refused,
            Err(crate::vm::compose_backup::BackupFault::BackupLimit)
        ));
        // Second project on the same VM can still admit a backup!
        let i_other = compose::admit_backup(
            db,
            "alice",
            &target2,
            v14_req_key(6, t),
            gen_id,
            1,
            t,
            |_, _| Ok(Ok(())),
        )?
        .unwrap();
        // Retire trigger while backup is staging -> op interrupted + backup partial_uncertain.
        db.execute("UPDATE vm_static_instances SET state=1 WHERE id=?1", [vm])?;
        let replayed = compose::backup_replay(db, "alice", v14_req_key(6, t).key)?.unwrap();
        assert_eq!(
            replayed.status,
            crate::vm::compose_backup::BackupOpStatus::Interrupted
        );
        assert_eq!(replayed.failure.as_deref(), Some("retired_boot"));
        assert_eq!(
            replayed.backup_state,
            crate::vm::compose_backup::BackupRecordState::PartialUncertain
        );
        assert_eq!(replayed.host_staging_charge, 65_536);
        // Post-retire confirmed cleanup via settle_backup_failed updates the
        // backup row even though the op row was already interrupted.
        compose::settle_backup_failed(db, &i_other, "cancelled", true, true, t)?;
        let after_clean = compose::backup_replay(db, "alice", v14_req_key(6, t).key)?.unwrap();
        assert_eq!(
            after_clean.backup_state,
            crate::vm::compose_backup::BackupRecordState::Cleaned
        );
        assert_eq!(after_clean.host_staging_charge, 0);

        // Re-activate VM to test bounded failed rows across retry windows (B6).
        db.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1", [vm])?;
        compose::register_boot(db, vm, gen_id, 2)?;
        Ok(())
    })?;
    assert_v14_bounded_failed_rows(&store, &target2, gen_id, t)
}

#[test]
fn v21_upgrade_is_idempotent_without_inventing_scope_and_keeps_v6_isolated() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let (vm_id, before_instances, before_ops) = store.transact(|db| {
        let tpl = [0x41u8; 16];
        let vm_id = [0x42u8; 16];
        db.execute(
            "INSERT INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
             VALUES(?1,1,?2,?3,?4,4096)",
            params![tpl, [1u8; 32], [2u8; 32], [3u8; 32]],
        )?;
        let act = crate::store::vm::activity(db, "alice", vm_id, crate::vm::Action::Clone, NOW)?;
        db.execute(
            "INSERT INTO vm_instances(id,principal,template,state,expires_ms)
             VALUES(?1,'alice',?2,1,?3)",
            params![vm_id, tpl, NOW + 3_600_000],
        )?;
        crate::store::vm::finish(db, act, crate::vm::Status::Succeeded, NOW, Some(true))?;
        let instances = count(db, "SELECT count(*) FROM vm_instances", [])?;
        let ops = count(db, "SELECT count(*) FROM activity", [])?;
        Ok((vm_id, instances, ops))
    })?;
    drop(store);

    // Downgrade to populated v21.
    let db = open_sqlite(&dir.path().join("activity.sqlite3"))?;
    db.execute_batch(linux_test::DROP_V26)?;
    db.execute_batch(linux_test::DROP_V25)?;
    db.execute_batch(linux_test::DROP_V24)?;
    db.execute_batch(crate::store::vm::linux_test::DROP_V23)?;
    db.execute_batch(crate::store::vm::installed_linux::DROP_V22)?;
    db.pragma_update(None, "user_version", 21)?;
    drop(db);

    // Upgrade v21 and reopen at the current schema twice.
    for _ in 0..3 {
        let store = VmStore::open(dir.path(), NOW)?;
        store.transact(|db| {
            assert_eq!(
                count(db, "PRAGMA user_version", [])?,
                i64::from(VM_SCHEMA_VERSION)
            );
            assert_eq!(
                count(
                    db,
                    "SELECT NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                    []
                )?,
                1
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM vm_instances WHERE id=?1", [vm_id])?,
                before_instances
            );
            assert_eq!(count(db, "SELECT count(*) FROM activity", [])?, before_ops);
            assert_eq!(
                count(db, "SELECT count(*) FROM installed_linux_enrollments", [])?,
                0
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM installed_linux_vms", [])?,
                0
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM installed_linux_outbox", [])?,
                0
            );
            Ok(())
        })?;
    }

    // Corrupt v21 migration target rolls back cleanly including user_version.
    let corrupt_dir = private_temp();
    let store = VmStore::open(corrupt_dir.path(), NOW)?;
    drop(store);
    let db = open_sqlite(&corrupt_dir.path().join("activity.sqlite3"))?;
    db.execute_batch(linux_test::DROP_V26)?;
    db.execute_batch(linux_test::DROP_V25)?;
    db.execute_batch(linux_test::DROP_V24)?;
    db.execute_batch(crate::store::vm::linux_test::DROP_V23)?;
    db.execute_batch(crate::store::vm::installed_linux::DROP_V22)?;
    db.execute_batch("CREATE TABLE installed_linux_vms(bad INTEGER);")?;
    db.pragma_update(None, "user_version", 21)?;
    drop(db);
    assert!(VmStore::open(corrupt_dir.path(), NOW).is_err());
    let db = open_sqlite(&corrupt_dir.path().join("activity.sqlite3"))?;
    assert_eq!(count(&db, "PRAGMA user_version", [])?, 21);
    drop(db);

    // Ordinary service activity v6 store stays isolated with zero installed_linux_* tables.
    let svc_dir = private_temp();
    let _svc = crate::store::Activity::open(svc_dir.path())?;
    let svc_db = open_sqlite(&svc_dir.path().join("activity.sqlite3"))?;
    assert_eq!(count(&svc_db, "PRAGMA user_version", [])?, 6);
    assert_eq!(
        count(
            &svc_db,
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'installed_linux_%'",
            []
        )?,
        0
    );
    Ok(())
}

#[test]
fn v23_upgrades_v22_and_reopens_with_existing_writer_history() -> Result<()> {
    let dir = private_temp();
    let writer = ([1_u8; 32], [2_u8; 16], [3_u8; 32], 17_i64);
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        db.execute_batch(linux_test::DROP_V26)?;
        db.execute_batch(linux_test::DROP_V25)?;
        db.execute_batch(linux_test::DROP_V24)?;
        db.execute_batch(linux_test::DROP_V23)?;
        db.pragma_update(None, "user_version", 22)?;
        db.execute(
            "INSERT INTO linux_test_writer_v1 VALUES(1,?1,?2,?3,?4)",
            params![writer.0, writer.1, writer.2, writer.3],
        )?;
        Ok(())
    })?;
    drop(store);

    for _ in 0..2 {
        let store = VmStore::open(dir.path(), NOW)?;
        store.read_only(|db| {
            assert_eq!(
                count(db, "PRAGMA user_version", [])?,
                i64::from(VM_SCHEMA_VERSION)
            );
            assert_eq!(
                count(db, "SELECT COUNT(*) FROM linux_test_grant_v1", [])?,
                0
            );
            assert_eq!(
                count(db, "SELECT COUNT(*) FROM pragma_foreign_key_check", [])?,
                0
            );
            assert_eq!(
                count(
                    db,
                    "SELECT COUNT(*) FROM pragma_table_list
                WHERE name='linux_test_grant_v1' AND strict=1 AND wr=1",
                    []
                )?,
                1
            );
            let actual = db.query_row(
                "SELECT journal,boot_id,binding,epoch FROM linux_test_writer_v1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            assert_eq!(writer, actual);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn v23_failure_rolls_back_the_earlier_migration_in_the_same_upgrade() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        db.execute_batch(linux_test::DROP_V26)?;
        db.execute_batch(linux_test::DROP_V25)?;
        db.execute_batch(linux_test::DROP_V24)?;
        db.execute_batch(linux_test::DROP_V23)?;
        db.execute_batch(installed_linux::DROP_V22)?;
        db.execute_batch("CREATE TABLE linux_test_grant_v1 (unexpected INTEGER);")?;
        db.pragma_update(None, "user_version", 21)?;
        Ok(())
    })?;
    drop(store);

    assert!(VmStore::open(dir.path(), NOW).is_err());
    let db = open_sqlite(&dir.path().join("activity.sqlite3"))?;
    assert_eq!(count(&db, "PRAGMA user_version", [])?, 21);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM sqlite_schema
        WHERE name='installed_linux_enrollments'",
            []
        )?,
        0
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM pragma_table_info('linux_test_grant_v1')
        WHERE name='unexpected'",
            []
        )?,
        1
    );
    db.execute_batch(linux_test::DROP_V23)?;
    drop(db);
    VmStore::open(dir.path(), NOW)?;
    Ok(())
}
