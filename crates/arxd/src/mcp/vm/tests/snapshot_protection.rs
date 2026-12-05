fn overwrite_fixture_cert_marker(h: &Harness, vm: &Value, marker: &[u8]) {
    use std::io::{Seek, SeekFrom, Write};
    let paths = fixture_pair_paths(h, vm, true);
    let mut file = fs::OpenOptions::new().write(true).open(&paths[0]).unwrap();
    file.seek(SeekFrom::Start(FIXTURE_CERT_MARKER_OFFSET))
        .unwrap();
    file.write_all(marker).unwrap();
    file.sync_all().unwrap();
}

async fn assert_static_expired_cert_trust_refusal(
    h: &Harness,
    a: &Client,
    stat2: &Value,
    stat2_id: Id,
    orig2: Id,
    nonce: &mut u64,
) {
    let mut next_key = || {
        let current = *nonce;
        *nonce += 1;
        key(current)
    };
    assert_eq!(
        terminal_static_start(
            a,
            &call(
                a,
                "vm_start",
                json!({"vm_id":stat2,"request_id":next_key()})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    let boot_origin = h.fixture(|f| f.publish_origin(stat2_id)).unwrap();
    assert_eq!(boot_origin.source_generation, orig2);
    assert_ne!(boot_origin.generation, orig2);
    overwrite_fixture_cert_marker(h, stat2, b"E");
    assert_eq!(
        terminal(
            a,
            &call(a, "vm_stop", json!({"vm_id":stat2,"request_id":next_key()})).await
        )
        .await["state"],
        "succeeded"
    );
    assert_eq!(
        terminal(
            a,
            &call(
                a,
                "vm_snapshot_create",
                json!({"vm_id":stat2,"request_id":next_key()})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    let expired_boot = terminal(
        a,
        &call(
            a,
            "vm_start",
            json!({"vm_id":stat2,"request_id":next_key()}),
        )
        .await,
    )
    .await;
    assert_eq!(expired_boot["state"], "interrupted");
    assert_eq!(expired_boot["reason"], "boot_failed");
    h.sweep().await;
}

async fn assert_dirty_restore_point_protected(
    h: &Harness,
    a: &Client,
    stat2: &Value,
    stat2_id: Id,
    orig2: Id,
    c1: &Value,
    nonce: &mut u64,
) {
    let list2 = call(a, "vm_snapshot_list", json!({"vm_id":stat2})).await;
    let entries2 = list2["entries"].as_array().unwrap();
    assert_eq!(entries2.len(), 2);
    let dirty_entry = entries2
        .iter()
        .find(|e| e["restore_eligible"] == false)
        .expect("protected dirty_release point");
    assert_eq!(dirty_entry["protected"], true);
    let dirty_id = dirty_entry["snapshot_id"].clone();
    assert_eq!(
        call(
            a,
            "vm_snapshot_restore",
            json!({"vm_id":stat2,"snapshot_id":dirty_id,"request_id":key(*nonce)})
        )
        .await["reason"],
        "not_found"
    );
    *nonce += 1;
    for target in [c1, &dirty_id] {
        assert_eq!(
            call(
                a,
                "vm_snapshot_delete",
                json!({"vm_id":stat2,"snapshot_id":target,"request_id":key(*nonce)})
            )
            .await["reason"],
            "static_backup_delete_forbidden"
        );
        *nonce += 1;
    }
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            assert!(
                db.execute(
                    "DELETE FROM vm_restore_points WHERE static_vm=?1",
                    [stat2_id]
                )
                .is_err()
            );
            let (active_gen, origin_gen): (Id, Id) = db.query_row(
                "SELECT g.id,s.origin_generation FROM vm_static_instances s
                     JOIN vm_generations g ON g.static_id=s.id AND g.active=1 WHERE s.id=?1",
                [stat2_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            assert_eq!(origin_gen, orig2);
            assert_ne!(active_gen, orig2);
            Ok(())
        })
        .unwrap();
}

async fn assert_static_dirty_displacement_and_expired_cert(
    h: &Harness,
    a: &Client,
    stat2: &Value,
    nonce: &mut u64,
) {
    let mut next_key = || {
        let current = *nonce;
        *nonce += 1;
        key(current)
    };
    let stat2_id = parse_id(stat2.as_str().unwrap()).unwrap();
    let orig2: Id = h
        .supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT origin_generation FROM vm_static_instances WHERE id=?1",
                [stat2_id],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    let c1 = terminal(
        a,
        &call(
            a,
            "vm_snapshot_create",
            json!({"vm_id":stat2,"request_id":next_key()}),
        )
        .await,
    )
    .await["snapshot_id"]
        .clone();
    assert_eq!(
        terminal_static_start(
            a,
            &call(
                a,
                "vm_start",
                json!({"vm_id":stat2,"request_id":next_key()})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    h.fixture(|f| {
        f.live.lock().unwrap().dirty_stop.insert(stat2_id);
    });
    let dirty_stop = terminal(
        a,
        &call(a, "vm_stop", json!({"vm_id":stat2,"request_id":next_key()})).await,
    )
    .await;
    assert_eq!(dirty_stop["state"], "failed");
    assert_eq!(dirty_stop["reason"], "dirty_stop");
    h.sweep().await;
    assert_eq!(
        call(
            a,
            "vm_snapshot_create",
            json!({"vm_id":stat2,"request_id":next_key()})
        )
        .await["reason"],
        "snapshot_offline_required"
    );
    assert_eq!(
        terminal(
            a,
            &call(
                a,
                "vm_snapshot_restore",
                json!({"vm_id":stat2,"snapshot_id":c1,"request_id":next_key()})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    assert_dirty_restore_point_protected(h, a, stat2, stat2_id, orig2, &c1, nonce).await;
    assert_static_expired_cert_trust_refusal(h, a, stat2, stat2_id, orig2, nonce).await;
}

async fn assert_static_per_vm_snapshot_cap(a: &Client, stat1: &Value, nonce: &mut u64) {
    let mut s1_points = Vec::new();
    for _ in 0..3 {
        let r = terminal(
            a,
            &call(
                a,
                "vm_snapshot_create",
                json!({"vm_id":stat1,"request_id":key(*nonce)}),
            )
            .await,
        )
        .await;
        *nonce += 1;
        assert_eq!(r["state"], "succeeded");
        s1_points.push(r["snapshot_id"].clone());
    }
    assert_eq!(
        call(
            a,
            "vm_snapshot_create",
            json!({"vm_id":stat1,"request_id":key(*nonce)})
        )
        .await["reason"],
        "snapshot_limit"
    );
    *nonce += 1;
    assert_eq!(
        terminal(
            a,
            &call(
                a,
                "vm_snapshot_restore",
                json!({"vm_id":stat1,"snapshot_id":s1_points[0],"request_id":key(*nonce)})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    *nonce += 1;
    assert_eq!(
        call(a, "vm_snapshot_list", json!({"vm_id":stat1})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_restore",
            json!({"vm_id":stat1,"snapshot_id":s1_points[1],"request_id":key(*nonce)})
        )
        .await["reason"],
        "snapshot_limit"
    );
    *nonce += 1;
}

async fn seed_untrusted_static_point(
    h: &Harness,
    a: &Client,
    stat3: &Value,
    nonce: &mut u64,
) -> Value {
    assert_eq!(
        terminal(
            a,
            &call(
                a,
                "vm_snapshot_create",
                json!({"vm_id":stat3,"request_id":key(*nonce)})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    *nonce += 1;
    assert_eq!(
        terminal_static_start(
            a,
            &call(
                a,
                "vm_start",
                json!({"vm_id":stat3,"request_id":key(*nonce)})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    *nonce += 1;
    overwrite_fixture_cert_marker(h, stat3, b"U");
    assert_eq!(
        terminal(
            a,
            &call(
                a,
                "vm_stop",
                json!({"vm_id":stat3,"request_id":key(*nonce)})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    *nonce += 1;
    let p_untrusted = terminal(
        a,
        &call(
            a,
            "vm_snapshot_create",
            json!({"vm_id":stat3,"request_id":key(*nonce)}),
        )
        .await,
    )
    .await["snapshot_id"]
        .clone();
    *nonce += 1;
    p_untrusted
}

async fn assert_shared_host_snapshot_cap_and_untrusted_reopen(
    mut h: Harness,
    a: Client,
    ubu_tpl: &Value,
    stat3: &Value,
    nonce: &mut u64,
) {
    // 4. Prepare stat3 with untrusted CA marker 'U' (2 points: clean + untrusted).
    let p_untrusted = seed_untrusted_static_point(&h, &a, stat3, nonce).await;

    // 5. Shared 16-point host cap across static (4+3+2=9) and TEST (4+3=7) VMs.
    let make_test = async |n: u64| {
        terminal(
            &a,
            &call(
                &a,
                "vm_create",
                json!({"template_id":ubu_tpl,"request_id":key(n),"ttl_s":600}),
            )
            .await,
        )
        .await["vm_id"]
            .clone()
    };
    let t1 = make_test(*nonce).await;
    *nonce += 1;
    let t2 = make_test(*nonce).await;
    *nonce += 1;
    for (vm, count) in [(&t1, 4usize), (&t2, 3usize)] {
        for _ in 0..count {
            assert_eq!(
                terminal(
                    &a,
                    &call(
                        &a,
                        "vm_snapshot_create",
                        json!({"vm_id":vm,"request_id":key(*nonce)})
                    )
                    .await
                )
                .await["state"],
                "succeeded"
            );
            *nonce += 1;
        }
    }
    for (tool, args) in [
        (
            "vm_snapshot_create",
            json!({"vm_id":t2,"request_id":key(*nonce)}),
        ),
        (
            "vm_snapshot_create",
            json!({"vm_id":stat3,"request_id":key(*nonce + 1)}),
        ),
        (
            "vm_snapshot_restore",
            json!({"vm_id":stat3,"snapshot_id":p_untrusted,"request_id":key(*nonce + 2)}),
        ),
    ] {
        assert_eq!(call(&a, tool, args).await["reason"], "snapshot_limit");
    }
    *nonce += 3;

    // 6. Reopen retaining the exact same host-side FixtureOrigin trust root.
    drop(a);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|f| f.snapshot_test_media = true).await;
    let a = h.client(0).await;
    let untrusted_boot = terminal(
        &a,
        &call(
            &a,
            "vm_start",
            json!({"vm_id":stat3,"request_id":key(*nonce)}),
        )
        .await,
    )
    .await;
    assert_eq!(untrusted_boot["state"], "interrupted");
    assert_eq!(untrusted_boot["reason"], "boot_failed");
    h.sweep().await;
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn static_snapshot_protection_caps_dirty_displacement_and_negative_trust() {
    let h = Harness::start_configured(false, false, true, |fixture| {
        fixture.snapshot_test_media = true;
    })
    .await;
    let a = h.client(0).await;
    let web_build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(WEB_RECIPE_ID),"request_id":key(2400)}),
    )
    .await;
    h.hold_build.notify_one();
    let web_tpl = terminal(&a, &web_build).await["template_id"].clone();
    let ubu_tpl = terminal(
        &a,
        &call(
            &a,
            "vm_template_build",
            json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(2401)}),
        )
        .await,
    )
    .await["template_id"]
        .clone();

    let mut nonce = 2402u64;
    let mut make_static = async |name: &str| {
        let n = nonce;
        nonce += 1;
        terminal(
            &a,
            &call(
                &a,
                "static_vm_create",
                json!({"name":name,"template_id":web_tpl,"request_id":key(n)}),
            )
            .await,
        )
        .await["vm_id"]
            .clone()
    };
    let stat1 = make_static("cap-site-1").await;
    let stat2 = make_static("cap-site-2").await;
    let stat3 = make_static("cap-site-3").await;

    assert_static_per_vm_snapshot_cap(&a, &stat1, &mut nonce).await;
    assert_static_dirty_displacement_and_expired_cert(&h, &a, &stat2, &mut nonce).await;
    assert_shared_host_snapshot_cap_and_untrusted_reopen(h, a, &ubu_tpl, &stat3, &mut nonce).await;
}

async fn assert_pending_dns_removal_fences_snapshots_across_restart(
    mut h: Harness,
    a: Client,
    vm: &Value,
    vm_id: Id,
    p1: &Value,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    assert_eq!(
        terminal_static_start(&a, &call(&a, "vm_start", args(2516)).await).await["state"],
        "succeeded"
    );
    assert_eq!(
        terminal(&a, &call(&a, "publish_site", args(2517)).await).await["state"],
        "succeeded"
    );
    fake.credential.store(false, SeqCst);
    let unpub_fail = call(&a, "unpublish_site", args(2518)).await;
    assert_eq!(terminal(&a, &unpub_fail).await["state"], "failed");
    assert_eq!(phase(&a, vm).await["phase"], "cleanup_pending");
    assert_eq!(
        terminal(&a, &call(&a, "vm_stop", args(2519)).await).await["state"],
        "succeeded"
    );
    drop(a);
    assert_eq!(
        h.shutdown().await.unwrap_err().to_string(),
        "server-drain-unconfirmed"
    );
    h = h.reopen(|_| {}).await;
    enroll(
        &h,
        fake,
        true,
        Profile::synthetic(h.supervisor().host_id, "tunnel-site"),
    );
    let a = h.client(0).await;
    assert_eq!(
        call(&a, "vm_snapshot_create", args(2520)).await["reason"],
        "snapshot_publish_not_quiesced"
    );
    assert_eq!(
        call(
            &a,
            "vm_snapshot_restore",
            json!({"vm_id":vm,"snapshot_id":p1,"request_id":key(2521)})
        )
        .await["reason"],
        "snapshot_publish_not_quiesced"
    );
    fake.credential.store(true, SeqCst);
    settle(&h, &a, vm).await;
    let old_gen: Id = h
        .supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT id FROM vm_generations WHERE static_id=?1 AND active=1",
                [vm_id],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_snapshot_restore",
                json!({"vm_id":vm,"snapshot_id":p1,"request_id":key(2522)})
            )
            .await
        )
        .await["state"],
        "succeeded"
    );
    assert_eq!(
        terminal_static_start(&a, &call(&a, "vm_start", args(2523)).await).await["state"],
        "succeeded"
    );

    // 4. Publish intent carrying the displaced old generation is rejected.
    let mut stale_origin = h.fixture(|f| f.publish_origin(vm_id)).unwrap();
    assert_ne!(stale_origin.generation, old_gen);
    stale_origin.generation = old_gen;
    let profile = Profile::synthetic(h.supervisor().host_id, "tunnel-site");
    let stale_intent = profile.intent(vm_id, &stale_origin).unwrap();
    let stale_name = crate::vm::static_web::StaticName::parse("tunnel-site").unwrap();
    assert!(matches!(
        h.supervisor()
            .controller
            .admit_publication(
                "alpha",
                RequestId::parse(&key(2524)).unwrap(),
                vm_id,
                Some((&stale_intent, &stale_name))
            )
            .unwrap(),
        Err(Refusal::NotReady)
    ));
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn b2_snapshot_barrier_races_busy_unpublish_pending_removal_and_old_origin() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 2500).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // Create a clean baseline snapshot first.
    assert_eq!(
        terminal(&a, &call(&a, "vm_stop", args(2505)).await).await["state"],
        "succeeded"
    );
    let p1 = terminal(&a, &call(&a, "vm_snapshot_create", args(2506)).await).await["snapshot_id"]
        .clone();
    let started = terminal_static_start(&a, &call(&a, "vm_start", args(2507)).await).await;
    assert_settled_static_start(&h, &vm, &started);

    // 1. Publish-first: held DNS POST blocks snapshot create and restore.
    let (entered, in_post) = tokio::sync::oneshot::channel();
    let (release, hold) = tokio::sync::oneshot::channel();
    *fake.post_gate.lock().unwrap() = Some((entered, hold));
    let pub1 = call(&a, "publish_site", args(2508)).await;
    tokio::time::timeout(Duration::from_secs(2), in_post)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        call(&a, "vm_snapshot_create", args(2509)).await["reason"],
        "snapshot_publish_not_quiesced"
    );
    assert_eq!(
        call(
            &a,
            "vm_snapshot_restore",
            json!({"vm_id":vm,"snapshot_id":p1,"request_id":key(2510)})
        )
        .await["reason"],
        "snapshot_publish_not_quiesced"
    );
    release.send(()).unwrap();
    assert_eq!(terminal(&a, &pub1).await["state"], "succeeded");
    assert_eq!(
        call(&a, "unpublish_site", args(2508)).await["reason"],
        "key_collision"
    );
    until(|| !fake.local.load(SeqCst)).await;
    let unpub1 = call(&a, "unpublish_site", args(2511)).await;
    assert_eq!(terminal(&a, &unpub1).await["state"], "succeeded");
    assert_eq!(call(&a, "unpublish_site", args(2511)).await, unpub1);
    assert_eq!(
        terminal(&a, &call(&a, "vm_stop", args(2512)).await).await["state"],
        "succeeded"
    );

    // 2. Restore-first: held snapshot copy holds effects slot.
    let snap_entered = Arc::new(Notify::new());
    let snap_release = Arc::new(Notify::new());
    h.fixture(|f| f.snapshot_hold = Some((snap_entered.clone(), snap_release.clone())));
    let restoring = call(
        &a,
        "vm_snapshot_restore",
        json!({"vm_id":vm,"snapshot_id":p1,"request_id":key(2513)}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), snap_entered.notified())
        .await
        .unwrap();
    assert_eq!(call(&a, "publish_site", args(2514)).await["reason"], "busy");
    assert_eq!(
        call(&a, "unpublish_site", args(2515)).await["reason"],
        "busy"
    );
    assert_eq!(
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| crate::store::vm::count(
                db,
                "SELECT count(*) FROM activity WHERE vm=?1 AND status=0 AND action=16",
                [vm_id]
            ))
            .unwrap(),
        0
    );
    snap_release.notify_one();
    assert_eq!(terminal(&a, &restoring).await["state"], "succeeded");

    assert_pending_dns_removal_fences_snapshots_across_restart(h, a, &vm, vm_id, &p1, &fake).await;
}

#[tokio::test]
async fn stale_copy_cleanup_preserves_committed_static_point_and_active_media() {
    let mut h =
        Harness::start_configured(false, false, true, |f| f.snapshot_test_media = true).await;
    let a = h.client(0).await;
    let build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(WEB_RECIPE_ID),"request_id":key(2700)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(&a, &build).await["template_id"].clone();
    let vm = terminal(
        &a,
        &call(
            &a,
            "static_vm_create",
            json!({
                "template_id":template,"name":"stale-cleanup","request_id":key(2701)
            }),
        )
        .await,
    )
    .await["vm_id"]
        .clone();
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let mut point = Value::Null;
    for restore in [false, true] {
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        h.fixture(|f| f.snapshot_hold = Some((entered.clone(), resume.clone())));
        let op = if restore {
            call(
                &a,
                "vm_snapshot_restore",
                json!({"vm_id":vm,"snapshot_id":point,"request_id":key(2703)}),
            )
            .await
        } else {
            call(
                &a,
                "vm_snapshot_create",
                json!({"vm_id":vm,"request_id":key(2702)}),
            )
            .await
        };
        assert_eq!(op["ok"], true, "{op}");
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();

        // Both candidate identities exist. Suspend quiescence after this
        // sweep collected them, then publish those exact objects.
        let reaper = h.fixture(|f| f.reaper());
        let mut stall = Stall::install(&reaper.after_selection);
        let ctl = h.supervisor().controller.clone();
        let sweep = tokio::task::spawn_blocking(move || ctl.sweep_with(&reaper, &*reaper.custody));
        stall.entered().await;
        let candidate: Id = h
            .supervisor()
            .controller
            .store_for_test()
            .transact(|db| {
                Ok(db.query_row(
                    "SELECT candidate FROM vm_snapshot_work WHERE static_vm=?1",
                    [vm_id],
                    |row| row.get(0),
                )?)
            })
            .unwrap();
        resume.notify_one();
        let result = terminal(&a, &op).await;
        assert_eq!(result["state"], "succeeded", "{result}");
        if !restore {
            point = result["snapshot_id"].clone();
        }
        let paths = published_candidate_media_paths(&h, vm_id, candidate, restore);
        assert_eq!(paths.len(), 2);
        let bytes = paths
            .iter()
            .map(fs::read)
            .collect::<std::io::Result<Vec<_>>>()
            .unwrap();
        stall.release_and_join().await;
        assert!(sweep.await.unwrap().unwrap());
        for (path, original) in paths.iter().zip(bytes) {
            assert!(
                fs::read(path).is_ok_and(|bytes| bytes == original),
                "stale reaper removed committed media"
            );
        }
        h.sweep().await;
    }
    drop(a);
    h.shutdown().await.unwrap();
}

fn published_candidate_media_paths(
    h: &Harness,
    vm_id: Id,
    candidate: Id,
    restore: bool,
) -> Vec<std::path::PathBuf> {
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            let published: bool = db.query_row(
                "SELECT active FROM vm_generations WHERE id=?1 AND static_id=?2",
                rusqlite::params![candidate, vm_id],
                |row| row.get(0),
            )?;
            assert_eq!(published, restore);
            if !restore {
                let ready = crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_restore_points
                         WHERE static_vm=?1 AND generation=?2 AND state='ready'",
                    rusqlite::params![vm_id, candidate],
                )?;
                assert_eq!(ready, 1);
            }
            let mut stmt = db.prepare(
                "SELECT role,object_key FROM vm_artifacts WHERE generation_id=?1 ORDER BY role",
            )?;
            let paths = stmt.query_map([candidate], |row| {
                let role: String = row.get(0)?;
                let key: Id = row.get(1)?;
                Ok(h.media.join(format!("{role}-{}", hex::encode(key))))
            })?;
            Ok(paths.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap()
}
