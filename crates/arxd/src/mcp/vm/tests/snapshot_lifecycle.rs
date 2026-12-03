#[tokio::test]
async fn test_windows_and_ubuntu_snapshot_lifecycle_reopen_custody_and_stale_epoch() {
    let mut h = Harness::start_configured(false, false, true, |fixture| {
        fixture.windows_recipe = true;
        fixture.snapshot_test_media = true;
    })
    .await;
    let a = h.client(0).await;
    let ubuntu_build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(2200)}),
    )
    .await;
    h.hold_build.notify_one();
    let ubuntu_tpl = terminal(&a, &ubuntu_build).await["template_id"].clone();
    let win_build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(Controller::windows_recipe_id()),"request_id":key(2201)}),
    )
    .await;
    let win_tpl = terminal(&a, &win_build).await["template_id"].clone();
    let web_build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(WEB_RECIPE_ID),"request_id":key(2202)}),
    )
    .await;
    let web_tpl = terminal(&a, &web_build).await["template_id"].clone();

    let win_clone = call(
        &a,
        "vm_create",
        json!({"template_id":win_tpl,"request_id":key(2203),"ttl_s":600}),
    )
    .await;
    let win_vm = terminal(&a, &win_clone).await["vm_id"].clone();
    let ubu_clone = call(
        &a,
        "vm_create",
        json!({"template_id":ubuntu_tpl,"request_id":key(2204),"ttl_s":600}),
    )
    .await;
    let ubu_vm = terminal(&a, &ubu_clone).await["vm_id"].clone();
    let sib_clone = call(
        &a,
        "vm_create",
        json!({"template_id":ubuntu_tpl,"request_id":key(2205),"ttl_s":600}),
    )
    .await;
    let sib_vm = terminal(&a, &sib_clone).await["vm_id"].clone();
    let stat_vm = terminal(
        &a,
        &call(
            &a,
            "static_vm_create",
            json!({"name":"sib-static","template_id":web_tpl,"request_id":key(2206)}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();

    let golden_paths = |tpl: &Value| -> [std::path::PathBuf; 2] {
        let tpl_id = parse_id(tpl.as_str().unwrap()).unwrap();
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| {
                let mut stmt = db.prepare(
                    "SELECT a.role,a.object_key FROM vm_build_intents b
                         JOIN vm_generations g ON g.build_id=b.id AND g.active=1
                         JOIN vm_artifacts a ON a.generation_id=g.id
                         WHERE b.template_id=?1 ORDER BY a.role",
                )?;
                let files = stmt
                    .query_map([tpl_id], |row| {
                        Ok(h.media.join(format!(
                            "{}-{}",
                            row.get::<_, String>(0)?,
                            hex::encode(row.get::<_, Id>(1)?)
                        )))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(files.try_into().expect("golden pair"))
            })
            .unwrap()
    };
    let win_golden_paths = golden_paths(&win_tpl);
    let ubu_golden_paths = golden_paths(&ubuntu_tpl);
    let win_golden_bytes = win_golden_paths.each_ref().map(|p| fs::read(p).unwrap());
    let ubu_golden_bytes = ubu_golden_paths.each_ref().map(|p| fs::read(p).unwrap());
    let sib_paths = fixture_pair_paths(&h, &sib_vm, true);
    let sib_bytes = sib_paths.each_ref().map(|p| fs::read(p).unwrap());
    let stat_paths = fixture_pair_paths(&h, &stat_vm, true);
    let stat_bytes = stat_paths.each_ref().map(|p| fs::read(p).unwrap());

    // Paired marker capture -> mutate -> restore -> charged retirement -> cold boot
    // for both Windows and Ubuntu TEST VMs, preserving original leases.
    let mut nonce = 2210u64;
    for (vm, orig_clone) in [(&win_vm, &win_clone), (&ubu_vm, &ubu_clone)] {
        let orig_deadline = orig_clone["expires_at_ms"].as_i64().unwrap();
        let p1 = terminal(
            &a,
            &call(
                &a,
                "vm_snapshot_create",
                json!({"vm_id":vm,"request_id":key(nonce)}),
            )
            .await,
        )
        .await["snapshot_id"]
            .clone();
        nonce += 1;
        assert_eq!(
            terminal(
                &a,
                &call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(nonce)})).await,
            )
            .await["state"],
            "succeeded"
        );
        nonce += 1;
        let active_before = fixture_pair_paths(&h, vm, true);
        let saved = simulate_pair_write(&active_before);
        assert_eq!(
            terminal(
                &a,
                &call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(nonce)})).await,
            )
            .await["state"],
            "succeeded"
        );
        nonce += 1;
        let restored = terminal(
            &a,
            &call(
                &a,
                "vm_snapshot_restore",
                json!({"vm_id":vm,"snapshot_id":p1,"request_id":key(nonce)}),
            )
            .await,
        )
        .await;
        nonce += 1;
        assert_eq!(restored["state"], "succeeded", "{restored}");
        assert_eq!(restored["cleanup"], "cleanup_unconfirmed");
        assert_eq!(
            fixture_pair_paths(&h, vm, true).map(|p| fs::read(p).unwrap()),
            saved
        );
        assert_eq!(fixture_pair_paths(&h, vm, false), active_before);
        let charge_retired = h
            .supervisor()
            .controller
            .store_for_test()
            .transact(|db| crate::store::vm::disk_bytes(db))
            .unwrap()
            .unwrap();
        h.sweep().await;
        assert!(active_before.iter().all(|p| !p.exists()));
        let charge_after = h
            .supervisor()
            .controller
            .store_for_test()
            .transact(|db| crate::store::vm::disk_bytes(db))
            .unwrap()
            .unwrap();
        assert!(charge_after < charge_retired);
        assert_eq!(
            call(&a, "vm_get", json!({"vm_id":vm})).await["expires_at_ms"],
            orig_deadline
        );
        assert_eq!(
            terminal(
                &a,
                &call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(nonce)})).await,
            )
            .await["state"],
            "succeeded"
        );
        nonce += 1;
        assert_eq!(
            terminal(
                &a,
                &call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(nonce)})).await,
            )
            .await["state"],
            "succeeded"
        );
        nonce += 1;
    }

    // Crash-after-commit before in-memory fixture map update still boots
    // via durable SQLite pair rehydration.
    let p2 = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":win_vm,"request_id":key(nonce)}),
        )
        .await,
    )
    .await["snapshot_id"]
        .clone();
    nonce += 1;
    h.fixture(|fixture| fixture.skip_restore_map_update = true);
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_snapshot_restore",
                json!({"vm_id":win_vm,"snapshot_id":p2,"request_id":key(nonce)}),
            )
            .await,
        )
        .await["state"],
        "succeeded"
    );
    nonce += 1;
    h.fixture(|fixture| fixture.skip_restore_map_update = false);
    h.sweep().await;
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_start",
                json!({"vm_id":win_vm,"request_id":key(nonce)}),
            )
            .await,
        )
        .await["state"],
        "succeeded"
    );
    nonce += 1;
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_stop",
                json!({"vm_id":win_vm,"request_id":key(nonce)})
            )
            .await,
        )
        .await["state"],
        "succeeded"
    );
    nonce += 1;

    // Reopen: committed TEST pair rehydrates and verifies on boot;
    // replacing a leaf refuses boot; stale writer epoch fails and rolls back.
    drop(a);
    h.shutdown().await.unwrap();
    let mut h = h
        .reopen(|fixture| {
            fixture.windows_recipe = true;
            fixture.snapshot_test_media = true;
        })
        .await;
    let a = h.client(0).await;
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_start",
                json!({"vm_id":win_vm,"request_id":key(nonce)}),
            )
            .await,
        )
        .await["state"],
        "succeeded"
    );
    nonce += 1;
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_stop",
                json!({"vm_id":win_vm,"request_id":key(nonce)})
            )
            .await,
        )
        .await["state"],
        "succeeded"
    );
    nonce += 1;

    // Tamper one leaf on ubu_vm: boot refuses before start.
    let ubu_active = fixture_pair_paths(&h, &ubu_vm, true);
    let backup_vars = h.media.join("tamper-backup-vars");
    fs::rename(&ubu_active[1], &backup_vars).unwrap();
    fs::copy(&backup_vars, &ubu_active[1]).unwrap();
    let bad_boot = terminal(
        &a,
        &call(
            &a,
            "vm_start",
            json!({"vm_id":ubu_vm,"request_id":key(nonce)}),
        )
        .await,
    )
    .await;
    assert_eq!(bad_boot["state"], "interrupted", "{bad_boot}");
    assert_eq!(bad_boot["reason"], "boot_failed");
    assert_eq!(
        call(&a, "vm_get", json!({"vm_id":ubu_vm})).await["ready"],
        false
    );
    fs::remove_file(&ubu_active[1]).unwrap();
    fs::rename(&backup_vars, &ubu_active[1]).unwrap();
    h.sweep().await;

    // Stale writer epoch on prove_stop rejects and rolls back digest updates.
    let win_id = parse_id(win_vm.as_str().unwrap()).unwrap();
    let store = h.supervisor().controller.store_for_test();
    let mut fake_pair = store
        .transact(|db| {
            Ok(crate::store::vm::snapshot::active(db, win_id, false)?
                .unwrap()
                .pair)
        })
        .unwrap();
    let orig_digest = fake_pair.1[0].pin.sha256;
    fake_pair.1[0].pin.sha256 = [0xAA; 32];
    assert_eq!(
        store
            .transact(|db| {
                // Model the next writer before its stop settles, so only the
                // epoch check rejects the displaced writer's digest.
                crate::store::vm::snapshot::invalidate_release(db, win_id, [0xEF; 16])?;
                crate::store::vm::snapshot::prove_stop(
                    db,
                    win_id,
                    [0xEE; 16],
                    fake_pair,
                    runtime::StopDisposition::CleanRelease,
                )
            })
            .unwrap_err()
            .to_string(),
        "snapshot stop writer epoch changed"
    );
    let after_digest = store
        .transact(|db| {
            Ok(crate::store::vm::snapshot::active(db, win_id, false)?
                .unwrap()
                .pair
                .1[0]
                .pin
                .sha256)
        })
        .unwrap();
    assert_eq!(after_digest, orig_digest);

    // Golden, TEST sibling and static sibling bytes are untouched.
    assert_eq!(
        win_golden_paths.each_ref().map(|p| fs::read(p).unwrap()),
        win_golden_bytes
    );
    assert_eq!(
        ubu_golden_paths.each_ref().map(|p| fs::read(p).unwrap()),
        ubu_golden_bytes
    );
    assert_eq!(
        sib_paths.each_ref().map(|p| fs::read(p).unwrap()),
        sib_bytes
    );
    assert_eq!(
        stat_paths.each_ref().map(|p| fs::read(p).unwrap()),
        stat_bytes
    );
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn snapshot_copy_delete_failure_graph_reopen_orphan_expiry_and_sql_retry() {
    let mut h = Harness::start_configured(false, false, false, |fixture| {
        fixture.snapshot_test_media = true;
    })
    .await;
    let a = h.client(0).await;
    let build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(2300)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(&a, &build).await["template_id"].clone();
    let mut nonce = 2301u64;
    let make_vm = async |client: &Client, ttl: u64, n: u64| {
        let c = call(
            client,
            "vm_create",
            json!({"template_id":template,"request_id":key(n),"ttl_s":ttl}),
        )
        .await;
        let res = terminal(client, &c).await;
        (res["vm_id"].clone(), c["expires_at_ms"].as_i64().unwrap())
    };
    let (before_create_vm, before_deadline) = make_vm(&a, 60, 2370).await;
    let (after_create_vm, after_deadline) = make_vm(&a, 120, 2371).await;
    let (vm_o1, _) = make_vm(&a, 600, 2372).await;
    let (vm1, _) = make_vm(&a, 600, nonce).await;
    nonce += 1;

    // 1. Both untouched + reopen: abandon_inactive must NOT rewrite planned -> quarantined.
    h.fixture(|f| f.snapshot_fault = Some(SnapshotFault::FailBeforeCreate));
    let fail_untouched = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(nonce)}),
        )
        .await,
    )
    .await;
    nonce += 1;
    assert_eq!(fail_untouched["state"], "failed");
    drop(a);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|f| f.snapshot_test_media = true).await;
    let a = h.client(0).await;
    let vm1_id = parse_id(vm1.as_str().unwrap()).unwrap();
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            assert_eq!(
                crate::store::vm::count(db, "SELECT count(*) FROM vm_snapshot_work WHERE vm=?1", [vm1_id])?,
                0
            );
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_snapshot_reconciliation WHERE vm=?1 AND cause='abandoned'",
                    [vm1_id]
                )?,
                1
            );
            Ok(())
        })
        .unwrap();

    // 2. Identified disk + untouched VARS + reopen: disposes disk, accepts planned VARS.
    h.fixture(|f| f.snapshot_fault = Some(SnapshotFault::FailAfterDiskIdentified));
    let fail_half = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(nonce)}),
        )
        .await,
    )
    .await;
    nonce += 1;
    assert_eq!(fail_half["state"], "failed");
    drop(a);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|f| f.snapshot_test_media = true).await;
    let a = h.client(0).await;
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            assert_eq!(
                crate::store::vm::count(db, "SELECT count(*) FROM vm_snapshot_work WHERE vm=?1", [vm1_id])?,
                0
            );
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_snapshot_reconciliation WHERE vm=?1 AND cause='abandoned'",
                    [vm1_id]
                )?,
                2
            );
            Ok(())
        })
        .unwrap();

    // 3. Fail after flush before commit + reopen: old active pointer stays, no auto-promotion.
    let active_gen_before: Id = h
        .supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT id FROM vm_generations WHERE vm_id=?1 AND active=1",
                [vm1_id],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    h.fixture(|f| f.snapshot_fault = Some(SnapshotFault::FailAfterFlushBeforeCommit));
    let fail_flush = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(nonce)}),
        )
        .await,
    )
    .await;
    nonce += 1;
    assert_eq!(fail_flush["state"], "failed");
    drop(a);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|f| f.snapshot_test_media = true).await;
    let a = h.client(0).await;
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            let gen_after: Id = db.query_row(
                "SELECT id FROM vm_generations WHERE vm_id=?1 AND active=1",
                [vm1_id],
                |row| row.get(0),
            )?;
            assert_eq!(gen_after, active_gen_before);
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_restore_points WHERE vm=?1",
                    [vm1_id]
                )?,
                0
            );
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_snapshot_work WHERE vm=?1",
                    [vm1_id]
                )?,
                0
            );
            Ok(())
        })
        .unwrap();

    // 4. Loss of host disk reserve during final recheck/settlement refuses commit.
    let controller = h.supervisor().controller.clone();
    h.fixture(|f| {
        f.host_observer = Some(Arc::new(move || {
            let both_identified = controller.store_for_test()
                .transact(|db| {
                    crate::store::vm::count(
                        db,
                        "SELECT count(*) FROM vm_artifacts a JOIN vm_snapshot_work w ON w.candidate=a.generation_id WHERE w.vm=?1 AND w.phase='copy' AND a.state='identified'",
                        [vm1_id],
                    )
                })
                .unwrap_or(0)
                >= 2;
            if both_identified {
                HostObservation {
                    capacity: Some(Capacity {
                        free_bytes: 0,
                        managed_bytes: 0,
                    }),
                    ..HOST
                }
            } else {
                HOST
            }
        }));
    });
    let cap_fail = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(nonce)}),
        )
        .await,
    )
    .await;
    nonce += 1;
    assert_eq!(cap_fail["state"], "failed");
    h.fixture(|f| f.host_observer = None);
    h.sweep().await;
    assert_eq!(
        call(&a, "vm_snapshot_list", json!({"vm_id":vm1})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 5. Reopen mid-TEST-delete (one leaf already removed, other remains).
    let snap_del = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm1,"request_id":key(nonce)}),
        )
        .await,
    )
    .await["snapshot_id"]
        .clone();
    nonce += 1;
    let snap_del_id = parse_id(snap_del.as_str().unwrap()).unwrap();
    let (del_work, _, _) = h
        .supervisor()
        .controller
        .admit_snapshot(
            "alpha",
            RequestId::parse(&key(nonce)).unwrap(),
            vm1_id,
            SNAPSHOT_DELETE_ACTION,
            &snapshot::Request::Delete(snap_del_id),
            None,
            HOST,
            RESOURCES,
        )
        .unwrap()
        .unwrap();
    nonce += 1;
    // Remove disk leaf manually to simulate crash between leaf removals.
    let del_disk = h.media.join(format!(
        "{}-{}",
        del_work.source.0.disk.role,
        hex::encode(del_work.source.0.disk.key)
    ));
    let del_vars = h.media.join(format!(
        "{}-{}",
        del_work.source.0.vars.role,
        hex::encode(del_work.source.0.vars.key)
    ));
    fs::remove_file(&del_disk).unwrap();
    assert!(del_vars.exists());
    drop(a);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|f| f.snapshot_test_media = true).await;
    let a = h.client(0).await;
    assert!(!del_vars.exists());
    assert_eq!(
        call(&a, "vm_snapshot_list", json!({"vm_id":vm1})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 6. Held copy + lease expiry cancellation and handoff:
    //    (a) held before create (untouched) and (b) held after both leaves identified.
    for (vm_exp, exp_deadline, hold_before_create, label) in [
        (before_create_vm, before_deadline, true, "before-create"),
        (after_create_vm, after_deadline, false, "after-identified"),
    ] {
        let vm_exp_id = parse_id(vm_exp.as_str().unwrap()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        h.fixture(|f| {
            f.snapshot_hold = Some((entered.clone(), release.clone()));
            if hold_before_create {
                f.snapshot_fault = Some(SnapshotFault::HoldBeforeCreate);
            }
        });
        let op = call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm_exp,"request_id":key(nonce)}),
        )
        .await;
        nonce += 1;
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        h.now.store(exp_deadline, Ordering::Relaxed);
        // Sweep 1 cancels the scoped snapshot worker, joins it, and settles
        // the candidate (untouched or identified) correlated to expiry.
        h.sweep().await;
        // Sweep 2 disposes the active pair last and writes the tombstone.
        h.sweep().await;
        assert_eq!(
            call(&a, "vm_get", json!({"vm_id":vm_exp})).await["state"],
            "expired",
            "case={label}"
        );
        assert_eq!(operation(&a, &op).await["state"], "interrupted");
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| {
                assert_eq!(
                    crate::store::vm::count(
                        db,
                        "SELECT count(*) FROM vm_snapshot_reconciliation
                             WHERE vm=?1 AND cause='abandoned' AND expiry_activity IS NOT NULL",
                        [vm_exp_id]
                    )?,
                    1
                );
                Ok(())
            })
            .unwrap();
    }

    // 7. Orphan live copy worker panic reconciliation + same-process foreground SDK recovery
    //    + shutdown failure preservation.
    let vm_o1_id = parse_id(vm_o1.as_str().unwrap()).unwrap();
    for fault in [
        SnapshotFault::OrphanPanicAfterDiskOnly,
        SnapshotFault::OrphanPanicAfterIdentified,
    ] {
        h.fixture(|f| f.snapshot_fault = Some(fault));
        let op = call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm_o1,"request_id":key(nonce)}),
        )
        .await;
        nonce += 1;
        until(|| !h.fixture(|f| f.live.lock().unwrap().working.contains(&vm_o1_id))).await;
        assert_eq!(operation(&a, &op).await["state"], "pending");
        h.sweep().await;
        let settled = operation(&a, &op).await;
        assert_eq!(settled["state"], "interrupted", "{settled}");
        assert_eq!(settled["cleanup"], "cleanup_unconfirmed");
    }
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_snapshot_reconciliation WHERE vm=?1 AND cause='orphan_copy'",
                    [vm_o1_id]
                )?,
                2
            );
            Ok(())
        })
        .unwrap();
    // Same-process foreground SDK recovers once the reaper reconciled the orphan intent.
    let recovered = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm_o1,"request_id":key(nonce)}),
        )
        .await,
    )
    .await;
    assert_eq!(recovered["state"], "succeeded", "{recovered}");
    drop(a);
    // Shutdown still preserves failure evidence from the panicked snapshot worker.
    assert!(h.shutdown().await.is_err());

    // 8. Quarantine cases (attempted-create without recorded identity, both
    //    disk-only and vars-after-disk, plus staging file rename/replacement):
    //    keep charges quarantined, never delete replaced identities, and emit
    //    ONE correlated daemon quarantine receipt without duplicates across sweeps.
    let mut h2 = Harness::start_configured(false, false, false, |fixture| {
        fixture.snapshot_test_media = true;
    })
    .await;
    let a2 = h2.client(0).await;
    let b2 = call(
        &a2,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(2350)}),
    )
    .await;
    h2.hold_build.notify_one();
    let tpl2 = terminal(&a2, &b2).await["template_id"].clone();
    let quarantine_a = terminal(
        &a2,
        &call(
            &a2,
            "vm_create",
            json!({"template_id":tpl2,"request_id":key(2351),"ttl_s":600}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();
    let quarantine_a_id = parse_id(quarantine_a.as_str().unwrap()).unwrap();
    let second_copy = terminal(
        &a2,
        &call(
            &a2,
            "vm_create",
            json!({"template_id":tpl2,"request_id":key(2352),"ttl_s":600}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();
    let second_copy_id = parse_id(second_copy.as_str().unwrap()).unwrap();
    let vm_rep = terminal(
        &a2,
        &call(
            &a2,
            "vm_create",
            json!({"template_id":tpl2,"request_id":key(2353),"ttl_s":600}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();
    let vm_rep_id = parse_id(vm_rep.as_str().unwrap()).unwrap();

    h2.fixture(|f| f.snapshot_fault = Some(SnapshotFault::FailAfterDiskAttemptNoId));
    assert_eq!(
        terminal(
            &a2,
            &call(
                &a2,
                "vm_snapshot_create",
                json!({"vm_id":quarantine_a,"request_id":key(2354)}),
            )
            .await,
        )
        .await["state"],
        "failed"
    );
    h2.fixture(|f| f.snapshot_fault = Some(SnapshotFault::FailAfterVarsAttemptNoId));
    assert_eq!(
        terminal(
            &a2,
            &call(
                &a2,
                "vm_snapshot_create",
                json!({"vm_id":second_copy,"request_id":key(2355)}),
            )
            .await,
        )
        .await["state"],
        "failed"
    );
    h2.fixture(|f| f.snapshot_fault = Some(SnapshotFault::FailAfterDiskIdentified));
    assert_eq!(
        terminal(
            &a2,
            &call(
                &a2,
                "vm_snapshot_create",
                json!({"vm_id":vm_rep,"request_id":key(2356)}),
            )
            .await,
        )
        .await["state"],
        "failed"
    );
    let staged_disk_path = h2
        .supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            let (role, obj): (String, Id) = db.query_row(
                "SELECT a.role,a.object_key FROM vm_snapshot_work w
                     JOIN vm_artifacts a ON a.generation_id=w.candidate
                     WHERE w.vm=?1 AND a.role='disk'",
                [vm_rep_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok(h2.media.join(format!("{role}-{}", hex::encode(obj))))
        })
        .unwrap();
    let moved_orig = h2.media.join("moved-staged-disk");
    let staged_bytes = fs::read(&staged_disk_path).unwrap();
    fs::rename(&staged_disk_path, &moved_orig).unwrap();
    fs::write(&staged_disk_path, &staged_bytes).unwrap();

    h2.sweep().await;
    h2.sweep().await;
    assert!(staged_disk_path.exists());
    h2.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            for vm_id in [quarantine_a_id, second_copy_id] {
                assert_eq!(
                    crate::store::vm::count(
                        db,
                        "SELECT count(*) FROM vm_snapshot_work WHERE vm=?1 AND quarantine_audited=1",
                        [vm_id]
                    )?,
                    1
                );
                assert_eq!(
                    crate::store::vm::count(
                        db,
                        "SELECT count(*) FROM vm_snapshot_reconciliation r
                             JOIN activity a ON a.id=r.activity_id
                             WHERE r.vm=?1 AND r.cause='quarantined' AND a.status=2 AND a.cleanup_confirmed=0",
                        [vm_id]
                    )?,
                    1
                );
            }
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_snapshot_work WHERE vm=?1",
                    [vm_rep_id]
                )?,
                1
            );
            Ok(())
        })
        .unwrap();
    drop(a2);
    let _ = h2.shutdown().await;
}
