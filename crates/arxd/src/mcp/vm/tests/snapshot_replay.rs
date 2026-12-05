fn fixture_pair_paths(h: &Harness, vm: &Value, active: bool) -> [std::path::PathBuf; 2] {
    let vm = parse_id(vm.as_str().unwrap()).unwrap();
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            let mut query = db.prepare(
                "SELECT a.role,a.object_key FROM vm_generations g
                 JOIN vm_artifacts a ON a.generation_id=g.id
                 WHERE (g.vm_id=?1 OR g.static_id=?1) AND g.active=?2
                    AND a.state=CASE WHEN ?2 THEN 'active' ELSE 'pending_disposal' END
                 ORDER BY role LIMIT 3",
            )?;
            let files = query
                .query_map(rusqlite::params![vm, active], |row| {
                    Ok(h.media.join(format!(
                        "{}-{}",
                        row.get::<_, String>(0)?,
                        hex::encode(row.get::<_, Id>(1)?)
                    )))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(files.try_into().expect("exact fixture pair"))
        })
        .unwrap()
}

fn simulate_pair_write(paths: &[std::path::PathBuf; 2]) -> [Vec<u8>; 2] {
    use std::io::{Seek, SeekFrom, Write};
    let saved = paths.each_ref().map(|path| fs::read(path).unwrap());
    for (path, offset, marker) in [(&paths[0], 4096, b'D'), (&paths[1], 0, b'V')] {
        let mut writer = fs::OpenOptions::new().write(true).open(path).unwrap();
        writer.seek(SeekFrom::Start(offset)).unwrap();
        writer.write_all(&[marker]).unwrap();
        writer.sync_all().unwrap();
    }
    saved
}

#[tokio::test]
async fn static_snapshot_keeps_origin_and_refuses_a_durable_b2_route() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let (vm, fake) = enrolled(&h, &a, 1800).await;
    let args = |nonce| json!({"vm_id":vm,"request_id":key(nonce)});
    let published = call(&a, "publish_site", args(1803)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let capture = json!({"vm_id":vm,"request_id":key(1804),"name":"Before-Update"});
    assert_eq!(
        call(&a, "vm_snapshot_create", capture.clone()).await["reason"],
        "snapshot_publish_not_quiesced"
    );
    let unpublished = call(&a, "unpublish_site", args(1805)).await;
    assert_eq!(terminal(&a, &unpublished).await["state"], "succeeded");
    let stop = call(&a, "vm_stop", args(1806)).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");

    let store = h.supervisor().controller.store_for_test();
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let generation = |column: &str| {
        let sql = match column {
            "origin" => "SELECT origin_generation FROM vm_static_instances WHERE id=?1",
            _ => "SELECT id FROM vm_generations WHERE static_id=?1 AND active=1",
        };
        store
            .transact(|db| Ok(db.query_row(sql, [vm_id], |row| row.get::<_, Id>(0))?))
            .unwrap()
    };
    let original = generation("origin");
    assert_eq!(original, generation("active"));

    let created = call(&a, "vm_snapshot_create", capture.clone()).await;
    let row = terminal(&a, &created).await;
    assert_eq!(row["state"], "succeeded", "{row}");
    let point = row["snapshot_id"].clone();
    assert_eq!(
        call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm,"request_id":key(1804),"name":"before-update"})
        )
        .await,
        created
    );
    assert_eq!(
        call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm,"request_id":key(1804),"name":"other"})
        )
        .await["reason"],
        "key_collision"
    );
    let running = call(&a, "vm_start", args(1811)).await;
    assert_eq!(
        terminal_static_start(&a, &running).await["state"],
        "succeeded"
    );
    let original_paths = fixture_pair_paths(&h, &vm, true);
    let saved = simulate_pair_write(&original_paths);
    let stopped = call(&a, "vm_stop", args(1812)).await;
    assert_eq!(terminal(&a, &stopped).await["state"], "succeeded");
    let restore = json!({"vm_id":vm,"snapshot_id":point,"request_id":key(1807)});
    let restored = call(&a, "vm_snapshot_restore", restore.clone()).await;
    let row = terminal(&a, &restored).await;
    assert_eq!(row["state"], "succeeded", "{row}");
    assert_eq!(row["snapshot_id"], point);
    assert_eq!(
        fixture_pair_paths(&h, &vm, true).map(|path| fs::read(path).unwrap()),
        saved
    );
    assert_eq!(fs::read(&original_paths[0]).unwrap()[4096], b'D');
    assert_eq!(fs::read(&original_paths[1]).unwrap()[0], b'V');
    assert_ne!(generation("active"), original);
    assert_eq!(generation("origin"), original);
    assert_restore_point_delete_trigger(store, vm_id);
    assert_static_snapshot_list_and_delete_protection(&a, &b, &vm, &point, &restore, &restored)
        .await;
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));
    let started = call(&a, "vm_start", args(1809)).await;
    assert_eq!(
        terminal_static_start(&a, &started).await["state"],
        "succeeded"
    );
    let republished = call(&a, "publish_site", args(1810)).await;
    assert_eq!(terminal(&a, &republished).await["state"], "succeeded");
    drop(a);
    drop(b);
    h.shutdown().await.unwrap();
}

fn assert_restore_point_delete_trigger(store: &crate::store::vm::VmStore, vm_id: Id) {
    store
        .transact(|db| {
            assert!(
                db.execute("DELETE FROM vm_restore_points WHERE static_vm=?1", [vm_id])
                    .is_err()
            );
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM vm_restore_points WHERE static_vm=?1",
                    [vm_id],
                    |row| row.get::<_, i64>(0)
                )?,
                2
            );
            Ok(())
        })
        .unwrap();
}

async fn assert_static_snapshot_list_and_delete_protection(
    a: &Client,
    b: &Client,
    vm: &Value,
    point: &Value,
    restore: &Value,
    restored: &Value,
) {
    let list_args = json!({"vm_id":vm,"limit":1});
    let page = call(a, "vm_snapshot_list", list_args).await;
    assert_eq!(page["entries"][0]["protected"], true);
    assert!(page["next_cursor"].is_string());
    let next = json!({"vm_id":vm,"limit":1,"cursor":page["next_cursor"]});
    assert_eq!(
        call(b, "vm_snapshot_list", next.clone()).await["reason"],
        "invalid_cursor"
    );
    let page2 = call(a, "vm_snapshot_list", next).await;
    assert_eq!(page2["entries"][0]["protected"], true);
    assert!(page2["next_cursor"].is_null());
    let delete = json!({"vm_id":vm,"snapshot_id":point,"request_id":key(1808)});
    // Non-retryable delete refusals keep the exact two-key shape.
    assert_eq!(
        call(b, "vm_snapshot_delete", delete.clone()).await,
        json!({"ok":false,"reason":"not_found"})
    );
    assert_eq!(
        call(a, "vm_snapshot_delete", delete).await,
        json!({"ok":false,"reason":"static_backup_delete_forbidden"})
    );
    assert_eq!(
        call(a, "vm_snapshot_restore", restore.clone()).await,
        *restored
    );
}

#[test]
fn only_the_retiring_snapshot_delete_fault_carries_a_retry_hint() {
    assert_eq!(REAPER_RETRY_AFTER_MS, 5000);
    assert_eq!(
        u128::from(REAPER_RETRY_AFTER_MS),
        crate::vm::reaper::PERIOD.as_millis()
    );
    // Same wire reason and audit code as every other cleanup_unconfirmed.
    assert_eq!(
        SNAPSHOT_DELETE_RETIRING.0,
        refusal_wire(Refusal::CleanupUnconfirmed)
    );
    assert_eq!(
        refusal_from_wire(SNAPSHOT_DELETE_RETIRING.0),
        Some(Refusal::CleanupUnconfirmed)
    );
    assert_eq!(
        refusal_value(SNAPSHOT_DELETE_RETIRING),
        json!({"ok":false,"reason":"cleanup_unconfirmed","retryable":true,"retry_after_ms":5000})
    );
    let faults = REFUSAL_CODES.into_iter().map(Fault::from).chain([
        INVALID,
        INVALID_CURSOR,
        SHUTDOWN,
        NOT_FOUND,
        STATE_UNAVAILABLE,
        NOT_READY,
        HOST_EXECUTION_DISABLED,
    ]);
    for fault in faults {
        assert_eq!(fault.1, Retry::Never, "{}", fault.0);
        assert_eq!(
            refusal_value(fault),
            json!({"ok":false,"reason":fault.0}),
            "{}",
            fault.0
        );
    }
}

#[tokio::test]
async fn test_snapshot_delete_after_restore_hints_one_reaper_period() {
    let mut h = Harness::start(false, false).await;
    h.fixture(|fixture| fixture.snapshot_test_media = true);
    let a = h.client(0).await;
    let build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(1860)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(&a, &build).await["template_id"].clone();
    let clone = call(
        &a,
        "vm_create",
        json!({"template_id":template,"request_id":key(1861),"ttl_s":60}),
    )
    .await;
    let vm = terminal(&a, &clone).await["vm_id"].clone();
    let created = call(
        &a,
        "vm_snapshot_create",
        json!({"vm_id":vm,"request_id":key(1862)}),
    )
    .await;
    let captured = terminal(&a, &created).await;
    assert_eq!(captured["state"], "succeeded", "{captured}");
    let point = captured["snapshot_id"].clone();
    let start = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(1863)})).await;
    assert_eq!(terminal(&a, &start).await["state"], "succeeded");
    let stop = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(1864)})).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    let restore = call(
        &a,
        "vm_snapshot_restore",
        json!({"vm_id":vm,"snapshot_id":point,"request_id":key(1865)}),
    )
    .await;
    let restored = terminal(&a, &restore).await;
    assert_eq!(restored["state"], "succeeded", "{restored}");
    assert_eq!(restored["cleanup"], "cleanup_unconfirmed");
    let unknown = json!({"vm_id":vm,"snapshot_id":key(1866),"request_id":key(1867)});
    assert_eq!(
        call(&a, "vm_snapshot_delete", unknown).await,
        json!({"ok":false,"reason":"not_found"})
    );
    // Before the reaper sweeps the retired generation, the refusal says
    // when to retry: one production reaper period.
    let delete = json!({"vm_id":vm,"snapshot_id":point,"request_id":key(1868)});
    let refused = call(&a, "vm_snapshot_delete", delete.clone()).await;
    assert_eq!(
        refused,
        json!({"ok":false,"reason":"cleanup_unconfirmed","retryable":true,
            "retry_after_ms":u64::try_from(crate::vm::reaper::PERIOD.as_millis()).expect("period fits in u64")})
    );
    assert_eq!(refused["retry_after_ms"], 5000);
    // The same reason from another tool keeps the two-key shape.
    assert_eq!(
        call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm,"request_id":key(1869)})
        )
        .await,
        json!({"ok":false,"reason":"cleanup_unconfirmed"})
    );
    h.sweep().await;
    // The refusal bound nothing: the same request now deletes the point.
    let deleted = call(&a, "vm_snapshot_delete", delete.clone()).await;
    assert_eq!(terminal(&a, &deleted).await["state"], "succeeded");
    assert_eq!(call(&a, "vm_snapshot_delete", delete).await, deleted);
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_snapshot_delete_behind_quarantined_copy_has_no_retry_hint() {
    let mut h = Harness::start(false, false).await;
    h.fixture(|fixture| fixture.snapshot_test_media = true);
    let a = h.client(0).await;
    let build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(1870)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(&a, &build).await["template_id"].clone();
    let clone = call(
        &a,
        "vm_create",
        json!({"template_id":template,"request_id":key(1871),"ttl_s":600}),
    )
    .await;
    let vm = terminal(&a, &clone).await["vm_id"].clone();
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let created = call(
        &a,
        "vm_snapshot_create",
        json!({"vm_id":vm,"request_id":key(1872)}),
    )
    .await;
    let captured = terminal(&a, &created).await;
    assert_eq!(captured["state"], "succeeded", "{captured}");
    let point = captured["snapshot_id"].clone();
    // A later copy attempts its disk create without recording an identity:
    // the abandoned leaf is quarantined while the older point stays ready.
    h.fixture(|f| f.snapshot_fault = Some(SnapshotFault::FailAfterDiskAttemptNoId));
    let failed = call(
        &a,
        "vm_snapshot_create",
        json!({"vm_id":vm,"request_id":key(1873)}),
    )
    .await;
    assert_eq!(terminal(&a, &failed).await["state"], "failed");
    h.fixture(|f| f.snapshot_fault = None);
    let delete = json!({"vm_id":vm,"snapshot_id":point,"request_id":key(1874)});
    let held = json!({"ok":false,"reason":"cleanup_unconfirmed"});
    assert_eq!(call(&a, "vm_snapshot_delete", delete.clone()).await, held);
    h.sweep().await;
    h.sweep().await;
    let quarantined = |db: &rusqlite::Connection| {
        crate::store::vm::count(
            db,
            "SELECT count(*) FROM vm_snapshot_work w
                 JOIN vm_artifacts a ON a.generation_id=w.candidate
                 WHERE w.vm=?1 AND w.phase='abandoned' AND w.quarantine_audited=1
                   AND a.state='quarantined'",
            [vm_id],
        )
    };
    let store = h.supervisor().controller.store_for_test();
    assert_eq!(store.transact(|db| quarantined(db)).unwrap(), 1);
    // Sweeps do not clear quarantine, so the refusal never hints a retry.
    assert_eq!(call(&a, "vm_snapshot_delete", delete.clone()).await, held);
    h.sweep().await;
    assert_eq!(store.transact(|db| quarantined(db)).unwrap(), 1);
    assert_eq!(call(&a, "vm_snapshot_delete", delete).await, held);
    drop(a);
    // The held quarantine is exactly what keeps the drain unconfirmed.
    assert_eq!(
        h.shutdown().await.unwrap_err().to_string(),
        "server-drain-unconfirmed"
    );
}

#[tokio::test]
async fn test_snapshot_replay_survives_delete_and_original_lease_expiry() {
    let mut h = Harness::start(false, false).await;
    h.fixture(|fixture| fixture.snapshot_test_media = true);
    let a = h.client(0).await;
    let build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(1850)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(&a, &build).await["template_id"].clone();
    let clone = call(
        &a,
        "vm_create",
        json!({"template_id":template,"request_id":key(1851),"ttl_s":60}),
    )
    .await;
    let vm = terminal(&a, &clone).await["vm_id"].clone();
    let capture = json!({"vm_id":vm,"request_id":key(1852)});
    let created = call(&a, "vm_snapshot_create", capture.clone()).await;
    let captured = terminal(&a, &created).await;
    assert_eq!(captured["state"], "succeeded", "{captured}");
    let point = captured["snapshot_id"].clone();
    let start = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(1855)})).await;
    assert_eq!(terminal(&a, &start).await["state"], "succeeded");
    let original_paths = fixture_pair_paths(&h, &vm, true);
    let saved = simulate_pair_write(&original_paths);
    let stop = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(1856)})).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    let restore_args = json!({"vm_id":vm,"snapshot_id":point,"request_id":key(1857)});
    let restore = call(&a, "vm_snapshot_restore", restore_args.clone()).await;
    let restored = terminal(&a, &restore).await;
    assert_eq!(restored["state"], "succeeded", "{restored}");
    assert_eq!(restored["cleanup"], "cleanup_unconfirmed");
    assert_eq!(
        fixture_pair_paths(&h, &vm, true).map(|path| fs::read(path).unwrap()),
        saved
    );
    assert_eq!(fixture_pair_paths(&h, &vm, false), original_paths);
    h.supervisor().sweep().unwrap();
    assert!(original_paths.iter().all(|path| !path.exists()));
    let cold = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(1858)})).await;
    assert_eq!(terminal(&a, &cold).await["state"], "succeeded");
    assert_eq!(call(&a, "vm_snapshot_restore", restore_args).await, restore);
    let stop = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(1859)})).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    let delete = json!({"vm_id":vm,"snapshot_id":point,"request_id":key(1853)});
    let deleted = call(&a, "vm_snapshot_delete", delete.clone()).await;
    assert_eq!(terminal(&a, &deleted).await["state"], "succeeded");
    assert_eq!(
        call(&a, "vm_snapshot_delete", delete.clone()).await,
        deleted
    );
    let surviving = call(
        &a,
        "vm_snapshot_create",
        json!({"vm_id":vm,"request_id":key(1854)}),
    )
    .await;
    assert_eq!(terminal(&a, &surviving).await["state"], "succeeded");
    let deadline = clone["expires_at_ms"].as_i64().unwrap();
    h.now.store(deadline, Ordering::Relaxed);
    // The reaper proves and records each pair separately. Drive the exact
    // two turns synchronously so work can never be skipped by scheduling.
    h.supervisor().sweep().unwrap();
    h.supervisor().sweep().unwrap();
    assert_eq!(
        call(&a, "vm_get", json!({"vm_id":vm})).await["state"],
        "expired"
    );
    assert_eq!(call(&a, "vm_snapshot_delete", delete).await, deleted);
    assert_eq!(call(&a, "vm_snapshot_create", capture).await, created);
    assert_eq!(operation(&a, &created).await["snapshot_id"], point);
    drop(a);
    h.shutdown().await.unwrap();
}

fn invalid_snapshot_sdk_cases(
    vm1: &Value,
    snap1: &Value,
) -> Vec<(&'static str, Value, &'static str)> {
    vec![
        (
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2110),"extra":1}),
            "invalid",
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2111),"name":null}),
            "invalid",
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2112),"name":"-bad"}),
            "invalid",
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2113),"name":"bad-"}),
            "invalid",
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2114),"name":"a--b"}),
            "invalid",
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2115),"name":"a_b"}),
            "invalid",
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2116),"name":"a".repeat(49)}),
            "invalid",
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":"ZZ","request_id":key(2117)}),
            "invalid",
        ),
        (
            "vm_snapshot_list",
            json!({"vm_id":vm1,"extra":true}),
            "invalid",
        ),
        (
            "vm_snapshot_list",
            json!({"vm_id":vm1,"limit":null}),
            "invalid",
        ),
        (
            "vm_snapshot_list",
            json!({"vm_id":vm1,"limit":0}),
            "invalid",
        ),
        (
            "vm_snapshot_list",
            json!({"vm_id":vm1,"limit":5}),
            "invalid",
        ),
        (
            "vm_snapshot_list",
            json!({"vm_id":vm1,"cursor":null}),
            "invalid",
        ),
        (
            "vm_snapshot_list",
            json!({"vm_id":vm1,"cursor":"not-a-valid-cursor"}),
            "invalid_cursor",
        ),
        (
            "vm_snapshot_list",
            json!({"vm_id":vm1,"cursor":"a".repeat(97)}),
            "invalid_cursor",
        ),
        (
            "vm_snapshot_restore",
            json!({"vm_id":vm1,"snapshot_id":snap1,"request_id":key(2118),"extra":1}),
            "invalid",
        ),
        (
            "vm_snapshot_restore",
            json!({"vm_id":vm1,"snapshot_id":null,"request_id":key(2119)}),
            "invalid",
        ),
        (
            "vm_snapshot_delete",
            json!({"vm_id":vm1,"snapshot_id":snap1,"request_id":key(2120),"extra":1}),
            "invalid",
        ),
        (
            "vm_snapshot_delete",
            json!({"vm_id":vm1,"snapshot_id":"bad","request_id":key(2121)}),
            "invalid",
        ),
    ]
}

async fn assert_snapshot_input_validation_and_cursors(
    a: &Client,
    b: &Client,
    vm1: &Value,
    vm2: &Value,
    snap1: &Value,
) {
    for (tool, args, expected) in invalid_snapshot_sdk_cases(vm1, snap1) {
        let reply = call(a, tool, args).await;
        assert_eq!(reply["reason"], expected, "tool={tool} reply={reply}");
    }

    let page1 = call(a, "vm_snapshot_list", json!({"vm_id":vm1,"limit":1})).await;
    assert_eq!(page1["entries"].as_array().unwrap().len(), 1);
    let cursor = page1["next_cursor"].as_str().unwrap().to_owned();
    assert_eq!(
        call(a, "vm_snapshot_list", json!({"vm_id":vm2,"cursor":cursor})).await["reason"],
        "invalid_cursor"
    );
    assert_eq!(
        call(b, "vm_snapshot_list", json!({"vm_id":vm1,"cursor":cursor})).await["reason"],
        "invalid_cursor"
    );
    assert_eq!(
        call(a, "vm_list", json!({"cursor":cursor})).await["reason"],
        "invalid_cursor"
    );
    let page2 = call(a, "vm_snapshot_list", json!({"vm_id":vm1,"cursor":cursor})).await;
    assert_eq!(page2["entries"].as_array().unwrap().len(), 1);
    assert!(page2["next_cursor"].is_null());
}

async fn assert_legacy_snapshot_key_collisions(
    store: &crate::store::vm::VmStore,
    a: &Client,
    vm1: &Value,
    vm1_id: Id,
    snap1: &Value,
) {
    let legacy_snap: Id = [0x91; 16];
    let legacy_create_key = key(2150);
    let legacy_restore_key = key(2151);
    let charge_with_legacy = store
        .transact(|db| {
            db.execute(
                "INSERT INTO vm_snapshots(vm,id,ready,dashboard_created_ms) VALUES(?1,?2,1,?3)",
                rusqlite::params![vm1_id, legacy_snap, UTC],
            )?;
            let k5 = RequestId::parse(&legacy_create_key).unwrap();
            let op5 = crate::store::vm::Binding {
                principal: "alpha",
                key: k5,
                subject: crate::vm::Subject::Vm(vm1_id),
                action: Action::Snapshot as i64,
            }
            .record(db, UTC, Some(vm1_id), None)?;
            db.execute(
                "INSERT INTO vm_disk_claims(activity_id,vm,snapshot,persistent,staging) VALUES(?1,?2,?3,4096,0)",
                rusqlite::params![op5.receipt.activity_id, vm1_id, legacy_snap],
            )?;
            crate::store::vm::finish(db, op5.receipt.activity_id, Status::Succeeded, UTC, Some(true))?;
            let k6 = RequestId::parse(&legacy_restore_key).unwrap();
            let op6 = crate::store::vm::Binding {
                principal: "alpha",
                key: k6,
                subject: crate::vm::Subject::Vm(vm1_id),
                action: Action::Restore as i64,
            }
            .record(db, UTC, Some(vm1_id), None)?;
            crate::store::vm::finish(db, op6.receipt.activity_id, Status::Succeeded, UTC, Some(true))?;
            crate::store::vm::disk_bytes(db)
        })
        .unwrap();
    assert_eq!(
        call(a, "vm_snapshot_list", json!({"vm_id":vm1})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":legacy_create_key})
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_restore",
            json!({"vm_id":vm1,"snapshot_id":snap1,"request_id":legacy_restore_key})
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(
        store
            .transact(|db| crate::store::vm::disk_bytes(db))
            .unwrap(),
        charge_with_legacy
    );
}

async fn assert_typed_snapshot_key_collisions(
    h: &Harness,
    a: &Client,
    vm1: &Value,
    vm2: &Value,
    snap1: &Value,
    snap2: &Value,
) {
    assert_eq!(
        call(
            a,
            "vm_snapshot_create",
            json!({"vm_id":vm2,"request_id":key(2103),"name":"alpha-1"})
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(2103),"name":"other"})
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_restore",
            json!({"vm_id":vm1,"snapshot_id":snap1,"request_id":key(2103)})
        )
        .await["reason"],
        "key_collision"
    );
    let restored = call(
        a,
        "vm_snapshot_restore",
        json!({"vm_id":vm1,"snapshot_id":snap1,"request_id":key(2105)}),
    )
    .await;
    assert_eq!(terminal(a, &restored).await["state"], "succeeded");
    h.sweep().await;
    assert_eq!(
        call(
            a,
            "vm_snapshot_restore",
            json!({"vm_id":vm1,"snapshot_id":snap2,"request_id":key(2105)})
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_restore",
            json!({"vm_id":vm2,"snapshot_id":snap1,"request_id":key(2105)})
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_delete",
            json!({"vm_id":vm1,"snapshot_id":snap1,"request_id":key(2105)})
        )
        .await["reason"],
        "key_collision"
    );
}

#[tokio::test]
async fn snapshot_sdk_validation_cursor_replay_legacy_collision_and_pruning() {
    let mut h = Harness::start_configured(false, false, false, |fixture| {
        fixture.snapshot_test_media = true;
    })
    .await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(2100)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(&a, &build).await["template_id"].clone();
    let vm1 = terminal(
        &a,
        &call(
            &a,
            "vm_create",
            json!({"template_id":template,"request_id":key(2101),"ttl_s":600}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();
    let vm2 = terminal(
        &a,
        &call(
            &a,
            "vm_create",
            json!({"template_id":template,"request_id":key(2102),"ttl_s":600}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();

    let create1 = json!({"vm_id":vm1,"request_id":key(2103),"name":"Alpha-1"});
    let create_receipt = call(&a, "vm_snapshot_create", create1.clone()).await;
    let snap1 = terminal(&a, &create_receipt).await["snapshot_id"].clone();
    let created2 = call(
        &a,
        "vm_snapshot_create",
        json!({"vm_id":vm1,"request_id":key(2104)}),
    )
    .await;
    let snap2 = terminal(&a, &created2).await["snapshot_id"].clone();

    assert_snapshot_input_validation_and_cursors(&a, &b, &vm1, &vm2, &snap1).await;

    let vm1_id = parse_id(vm1.as_str().unwrap()).unwrap();
    let store = h.supervisor().controller.store_for_test();
    assert_legacy_snapshot_key_collisions(store, &a, &vm1, vm1_id, &snap1).await;
    assert_typed_snapshot_key_collisions(&h, &a, &vm1, &vm2, &snap1, &snap2).await;

    // Prune >128 audit rows, reopen, and verify accepted replay survives.
    let create_receipt_op = parse_id(create_receipt["operation_id"].as_str().unwrap()).unwrap();
    let create_receipt_activity: i64 = store
        .transact(|db| {
            let activity_id: i64 = db.query_row("SELECT activity_id FROM vm_operations WHERE operation_id=?1", [create_receipt_op], |row| row.get(0))?;
            for i in 0..135 {
                db.execute(
                    "INSERT INTO activity(principal,actor,vm,action,started_ms,status,reason,finished_ms,terminal_order)
                         VALUES('alpha','agent',?1,13,?2,4,1,?2,(SELECT coalesce(max(terminal_order),0)+1 FROM activity))",
                    rusqlite::params![vm1_id, UTC + i],
                )?;
            }
            crate::store::vm::prune(db)?;
            let remaining: i64 = db.query_row("SELECT count(*) FROM activity WHERE id=?1", [activity_id], |row| row.get(0))?;
            assert_eq!(remaining, 0);
            Ok(activity_id)
        })
        .unwrap();
    assert!(create_receipt_activity > 0);
    drop(a);
    drop(b);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|fixture| fixture.snapshot_test_media = true).await;
    let a = h.client(0).await;
    assert_eq!(
        call(&a, "vm_snapshot_create", create1).await,
        create_receipt
    );
    let op_after = operation(&a, &create_receipt).await;
    assert_eq!(op_after["state"], "succeeded");
    assert_eq!(op_after["snapshot_id"], snap1);
    assert_eq!(
        call(&a, "vm_snapshot_list", json!({"vm_id":vm1})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    drop(a);
    h.shutdown().await.unwrap();
}
