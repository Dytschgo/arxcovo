async fn drive_test_backup(
    h: &Harness,
    target: &compose::Target,
    nonce: u64,
    cancel: &Shutdown,
) -> Result<()> {
    let supervisor = h.supervisor();
    supervisor
        .compose_backup
        .drive(
            &supervisor.controller,
            "alpha",
            RequestId::parse(&key(nonce)).unwrap().key,
            target,
            supervisor.compose_backup.session(target.vm).unwrap(),
            cancel,
        )
        .await
}

async fn assert_no_queued_frame(peer: &mut DuplexStream) {
    tokio::select! {
        biased;
        byte = peer.read_u8() => panic!("unexpected guest traffic or channel closure: {byte:?}"),
        () = std::future::ready(()) => (),
    }
}

#[tokio::test]
async fn compose_backup_rechecks_held_capacity_before_guest_io_and_host_staging() {
    use compose_backup::{BackupHost, BackupOpStatus};
    let h = Harness::start_with_web(false, false, true).await;
    let client = h.client(0).await;
    let (_, vm, generation, target, root, managed) =
        setup_compose_backup_project(&h, &client, 5900, 64 * 1024).await;
    let boot = 5901;
    let mut peer = backup_test_peer(&h, vm, generation, boot).await;
    let supervisor = h.supervisor();
    let controller = &supervisor.controller;
    let session = supervisor.compose_backup.session(vm).unwrap();

    let mut backup = BackupHost::default();
    let samples = Arc::new(AtomicU64::new(0));
    let counter = samples.clone();
    backup
        .install_native(controller.compose_store(), managed, move || {
            matches!(counter.fetch_add(1, Ordering::SeqCst), 1 | 2).then_some(Capacity {
                free_bytes: 150 << 30,
                managed_bytes: 0,
            })
        })
        .unwrap();

    let cancel = Shutdown::default();
    let rejected = admit_test_backup(&h, &target, 5910);
    backup
        .drive(
            controller,
            "alpha",
            RequestId::parse(&key(5910)).unwrap().key,
            &target,
            session.clone(),
            &cancel,
        )
        .await
        .unwrap();
    assert_no_queued_frame(&mut peer).await;
    assert_eq!(replay_test_backup(&h, 5910).status, BackupOpStatus::Failed);

    let releases = Arc::new(AtomicU64::new(0));
    let payload = vec![0u8; 512];
    let digest = hex::encode(Sha256::digest(&payload));
    let guest = tokio::spawn(serve_backup_payloads(
        peer,
        boot,
        [(payload, digest)].into(),
        releases.clone(),
        false,
    ));
    let lost = admit_test_backup(&h, &target, 5911);
    backup
        .drive(
            controller,
            "alpha",
            RequestId::parse(&key(5911)).unwrap().key,
            &target,
            session,
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(samples.load(Ordering::SeqCst), 4);
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    for (nonce, intent) in [(5910, rejected), (5911, lost)] {
        let settled = replay_test_backup(&h, nonce);
        assert_eq!(settled.status, BackupOpStatus::Failed);
        controller
            .compose_store()
            .transact(|tx| {
                let row: (String, u64, Option<String>) = tx.query_row(
                    "SELECT b.state,b.host_staging_charge,o.failure
                     FROM vm_compose_backups b JOIN vm_compose_backup_ops o ON o.backup_id=b.id
                     WHERE b.id=?1",
                    [intent.backup_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                assert_eq!(
                    row,
                    (
                        "cleaned".into(),
                        0,
                        Some("backup_capacity_unavailable".into())
                    )
                );
                Ok(())
            })
            .unwrap();
    }
    for leaf in ["staging", "settled"] {
        assert!(
            std::fs::read_dir(root.path().join(leaf))
                .unwrap()
                .next()
                .is_none()
        );
    }
    guest.abort();
}

#[tokio::test]
async fn compose_backup_queued_project_releases_lease_on_deadline_and_cancel() {
    use arx_guest::compose::{ComposeRequest as Req, ComposeResponse as Resp, RejectCode};
    use compose_backup::{BackupOpStatus, BackupRecordState};
    let mut h = Harness::start_with_web(false, false, true).await;
    let client = h.client(0).await;
    let cap = 256 * 1024;
    let (_, vm, generation, first, _root, _managed) =
        setup_compose_backup_project(&h, &client, 5700, cap).await;
    let (queued, _) = enroll_backup_project(&h, vm, "queued-app", [0x62; 16], cap);
    let mut peer = backup_test_peer(&h, vm, generation, 5701).await;
    let supervisor = h.supervisor();
    let disk = || {
        supervisor
            .controller
            .compose_store()
            .transact(|tx| crate::store::vm::disk_bytes(tx))
            .unwrap()
            .unwrap()
    };
    let initial_disk = disk();
    let holder = admit_test_backup(&h, &first, 5710);
    {
        let active = drive_test_backup(&h, &first, 5710, &supervisor.cancel);
        tokio::pin!(active);
        let query = tokio::select! {
            result = &mut active => panic!("first backup settled before query: {result:?}"),
            request = fake_compose_read(&mut peer) => request,
        };
        let Req::ComposeOperation { id, operation_id } = query else {
            panic!("expected holder query")
        };
        assert_eq!(operation_id, hex::encode(holder.id));

        // Keep the first driver's query unanswered while both queued operations finish.
        for (nonce, shutdown) in [(5711, false), (5712, true)] {
            supervisor.compose_backup.timeouts.lock().unwrap().absolute = if shutdown {
                Duration::from_secs(30)
            } else {
                Duration::from_millis(200)
            };
            let pending = admit_test_backup(&h, &queued, nonce);
            assert_eq!(pending.host_staging_charge, cap);
            assert_eq!(disk(), initial_disk + 2 * cap);
            let cancel = Shutdown::default();
            let waiting = drive_test_backup(&h, &queued, nonce, &cancel);
            tokio::pin!(waiting);
            tokio::select! {
                biased;
                result = &mut waiting => panic!("queued operation did not wait: {result:?}"),
                () = std::future::ready(()) => (),
            }
            if shutdown {
                cancel.cancel();
            }
            tokio::time::timeout(Duration::from_secs(3), waiting)
                .await
                .expect("queued backup held its lease")
                .unwrap();
            let done = replay_test_backup(&h, nonce);
            assert_eq!(done.status, BackupOpStatus::Interrupted);
            assert_eq!(done.backup_state, BackupRecordState::Cleaned);
            assert_eq!(done.host_staging_charge, 0);
            assert!(!done.sent);
            assert_eq!(disk(), initial_disk + cap);
            assert_no_queued_frame(&mut peer).await;
        }
        fake_compose_reply(
            &mut peer,
            Resp::ComposeRejected {
                id,
                code: RejectCode::Busy,
                rule: None,
            },
        )
        .await;
        active.await.unwrap();
    }
    assert_eq!(disk(), initial_disk);
    drop(client);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn compose_backup_postpublication_commit_failure_and_witness_retry_keep_charge() {
    use compose_backup::{BackupOpStatus, BackupRecordState};
    let mut h = Harness::start_with_web(false, false, true).await;
    let client = h.client(0).await;
    let cap = 256 * 1024;
    let (vm_value, vm, generation, target, root, managed) =
        setup_compose_backup_project(&h, &client, 5800, cap).await;
    let source = tempfile::tempdir().unwrap();
    let payload = make_wal_sqlite_bytes(source.path(), "commit", &[("entry", 1)], 0);
    let peer = backup_test_peer(&h, vm, generation, 5801).await;
    let task = tokio::spawn(serve_backup_payloads(
        peer,
        5801,
        [payload.clone(), payload].into(),
        Arc::new(AtomicU64::new(0)),
        false,
    ));
    let supervisor = h.supervisor();
    let store = supervisor.controller.compose_store();
    let disk = || {
        store
            .transact(|tx| crate::store::vm::disk_bytes(tx))
            .unwrap()
            .unwrap()
    };
    let baseline = disk();
    for (nonce, retry) in [(5810, false), (5811, true)] {
        let intent = admit_test_backup(&h, &target, nonce);
        let staging = root
            .path()
            .join("staging")
            .join(format!("{}.part", hex::encode(intent.id)));
        let settled = managed.settled_path(intent.backup_id).unwrap();
        store.transact(|tx| {
            tx.execute_batch("CREATE TEMP TRIGGER reject_commit BEFORE UPDATE OF state ON vm_compose_backups
                    WHEN NEW.state='settled' BEGIN SELECT RAISE(ABORT,'fixture commit failure'); END;")?;
            if retry {
                tx.execute_batch("CREATE TEMP TRIGGER reject_failure BEFORE UPDATE OF status ON vm_compose_backup_ops
                        WHEN NEW.status='interrupted' BEGIN SELECT RAISE(ABORT,'fixture settlement failure'); END;")?;
            }
            Ok(())
        }).unwrap();
        assert!(
            drive_test_backup(&h, &target, nonce, &supervisor.cancel)
                .await
                .is_err()
        );
        store
            .transact(|tx| {
                Ok(tx.execute_batch(
                    "DROP TRIGGER reject_commit; DROP TRIGGER IF EXISTS reject_failure",
                )?)
            })
            .unwrap();
        assert!(staging.is_file() && settled.is_file());
        if retry {
            let pending = replay_test_backup(&h, nonce);
            assert_eq!(pending.status, BackupOpStatus::Pending);
            assert!(pending.has_staging_witness);
            assert_eq!(pending.host_staging_charge, cap);
            // A retry during shutdown must honor the persisted witness before any clean exit.
            let cancel = Shutdown::default();
            cancel.cancel();
            drive_test_backup(&h, &target, nonce, &cancel)
                .await
                .unwrap();
        }
        let terminal = replay_test_backup(&h, nonce);
        assert_eq!(terminal.status, BackupOpStatus::Interrupted);
        assert_eq!(
            terminal.failure.as_deref(),
            Some("attribution_commit_failed")
        );
        assert_eq!(terminal.backup_state, BackupRecordState::PartialUncertain);
        assert_eq!(terminal.host_staging_charge, cap);
        assert_eq!(disk(), baseline + cap);
        assert!(settled.is_file() && staging.is_file());
        assert_eq!(
            supervisor.compose_backup.reconcile_partials(store).unwrap(),
            1
        );
        assert!(!settled.exists() && !staging.exists());
        assert_eq!(disk(), baseline);
        let response = call(
            &client,
            "compose_backup",
            json!({"vm_id":vm_value,"project_id":target.project,"request_id":key(nonce)}),
        )
        .await;
        assert_eq!(response["state"], "interrupted");
        assert!(response.get("backup_id").is_none());
    }
    task.abort();
    drop(client);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn compose_backup_refuses_guest_named_unknown_and_pending_owners() {
    use arx_guest::compose::{ComposeRequest as Req, ComposeResponse as Resp, RejectCode};
    let mut h = Harness::start_with_web(false, false, true).await;
    let client = h.client(0).await;
    let cap = 256 * 1024;
    let (_, vm, generation, target, _root, _managed) =
        setup_compose_backup_project(&h, &client, 5900, cap).await;
    let mut peer = backup_test_peer(&h, vm, generation, 5901).await;
    let supervisor = h.supervisor();
    supervisor.compose_backup.timeouts.lock().unwrap().idle = Duration::from_secs(1);
    for (nonce, unknown) in [(5910, true), (5911, false)] {
        let intent = admit_test_backup(&h, &target, nonce);
        let owner = if unknown { [0xA5; 16] } else { intent.id };
        let responder = async {
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("expected query")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeRejected {
                    id,
                    code: RejectCode::UnknownOperation,
                    rule: None,
                },
            )
            .await;
            let Req::ComposeBackupBegin { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("expected begin")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupOccupied {
                    id,
                    operation_id: hex::encode(owner),
                },
            )
            .await;
        };
        let (result, ()) = tokio::join!(
            drive_test_backup(&h, &target, nonce, &supervisor.cancel),
            responder
        );
        result.unwrap();
        let done = replay_test_backup(&h, nonce);
        assert_eq!(done.failure.as_deref(), Some("backup_staging_occupied"));
        assert_eq!(done.status, compose_backup::BackupOpStatus::Failed);
        assert_no_queued_frame(&mut peer).await;
    }
    drop(client);
    h.shutdown().await.unwrap();
}

fn assert_backup_portable_and_offline_restore(
    managed: &compose_backup::ManagedBackupDir,
    backup_root: &Path,
    b1_id: Id,
    digest1: &str,
    max_bytes: u64,
) {
    let settled1_path = managed.settled_path(b1_id).unwrap();
    let settled1_bytes = fs::read(&settled1_path).unwrap();
    assert_eq!(&settled1_bytes[18..20], &[1, 1]);
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !settled1_path
                .with_file_name(format!(
                    "{}{suffix}",
                    settled1_path.file_name().unwrap().to_str().unwrap()
                ))
                .exists()
        );
    }

    let restore_dir = tempfile::tempdir().unwrap();
    let mut sha1 = [0u8; 32];
    hex::decode_to_slice(digest1, &mut sha1).unwrap();
    let nested_in_backup = backup_root.join("nested-restore");
    fs::create_dir_all(&nested_in_backup).unwrap();
    assert!(
        managed
            .verify_offline_restore(b1_id, &nested_in_backup, "bad.sqlite3", sha1, max_bytes)
            .is_err()
    );
    let restored = managed
        .verify_offline_restore(
            b1_id,
            restore_dir.path(),
            "restored1.sqlite3",
            sha1,
            max_bytes,
        )
        .unwrap();
    let restored_bytes = fs::read(&restored.path).unwrap();
    assert_eq!(&restored_bytes[18..20], &[1, 1]);
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !restore_dir
                .path()
                .join(format!("restored1.sqlite3{suffix}"))
                .exists()
        );
    }
    assert!(
        managed
            .verify_offline_restore(
                b1_id,
                restore_dir.path(),
                "restored1.sqlite3",
                sha1,
                max_bytes
            )
            .is_err()
    );
    assert_eq!(fs::read(&settled1_path).unwrap(), settled1_bytes);
    let conn = rusqlite::Connection::open(&restored.path).unwrap();
    let rows: Vec<(String, i64)> = conn
        .prepare("SELECT label, val FROM events ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(rows, vec![("boot".into(), 1), ("wal_tx_one".into(), 77)]);
}

async fn assert_backup_pressure_survival(
    h: &Harness,
    a: &Client,
    vm: &Value,
    ids: (Id, Id),
    target: &compose::Target,
    managed: &compose_backup::ManagedBackupDir,
) {
    let (b1_id, b2_id) = ids;
    let store = h.supervisor().controller.compose_store();
    let template = store
        .transact(|tx| {
            Ok(
                tx.query_row("SELECT id FROM vm_templates LIMIT 1", [], |r| {
                    r.get::<_, Id>(0)
                })?,
            )
        })
        .unwrap();
    let stop = call(a, "vm_stop", json!({"vm_id": vm,"request_id":key(5141)})).await;
    assert_eq!(terminal(a, &stop).await["state"], "succeeded");
    let create = call(
        a,
        "vm_create",
        json!({"template_id":hex::encode(template), "request_id":key(5140),"ttl_s":60}),
    )
    .await;
    let victim = terminal(a, &create).await;
    assert_eq!(victim["state"], "succeeded", "{victim}");
    h.fixture(|f| {
        f.host.capacity = Some(Capacity {
            free_bytes: 0,
            managed_bytes: 0,
        });
    });
    let pressure = call(
        a,
        "static_vm_create",
        json!({"name":"pressure", "template_id":hex::encode(template), "request_id":key(5117)}),
    )
    .await;
    assert_eq!(pressure["reason"], "disk", "{pressure}");
    let test_id = parse_id(victim["vm_id"].as_str().unwrap()).unwrap();
    let proof = || {
        store
            .transact(|tx| crate::store::vm::tombstone_proof(tx, "alpha", test_id))
            .unwrap()
    };
    assert!(proof().is_none());
    h.now
        .store(create["expires_at_ms"].as_i64().unwrap(), Ordering::Relaxed);
    h.sweep().await;
    assert!(proof().is_some());
    let tombstone = call(a, "vm_get", json!({"vm_id":victim["vm_id"]})).await;
    assert_eq!(tombstone["cleanup"], "confirmed", "{tombstone}");
    assert_eq!(tombstone["state"], "expired");
    assert!(managed.settled_path(b1_id).unwrap().exists());
    assert!(managed.settled_path(b2_id).unwrap().exists());
    let records = store
        .transact(|tx| crate::store::vm::compose::list_project_backups(tx, target))
        .unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|r| r.state == compose_backup::BackupRecordState::Settled)
    );
}

async fn assert_backup_snapshot_tool_refusals(h: &Harness, a: &Client, vm: &Value, b1: &Value) {
    for tool in ["backup-retire", "backup_retire", "compose_backup_retire"] {
        let r = call(a, tool, json!({"vm_id": vm, "backup_id": b1["backup_id"]})).await;
        assert_eq!(r["reason"], "unknown_tool", "{tool}: {r}");
    }
    assert_eq!(
        call(
            a,
            "vm_snapshot_delete",
            json!({"vm_id": vm, "snapshot_id": b1["backup_id"], "request_id": key(5113)})
        )
        .await["reason"],
        "static_backup_delete_forbidden"
    );
    let b = h.client(1).await;
    assert_eq!(
        call(
            &b,
            "vm_snapshot_delete",
            json!({"vm_id": vm, "snapshot_id": b1["backup_id"], "request_id": key(5114)})
        )
        .await["reason"],
        "not_found"
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_delete",
            json!({"vm_id": vm, "snapshot_id": hex::encode([0x5a; 16]), "request_id": key(5115)})
        )
        .await["reason"],
        "not_found"
    );
    assert_eq!(
        call(
            a,
            "vm_snapshot_restore",
            json!({"vm_id": vm, "snapshot_id": b1["backup_id"], "request_id": key(5116)})
        )
        .await["reason"],
        "not_found"
    );
    drop(b);
}

async fn assert_backup_delete_authority_and_pressure_survival(
    h: &Harness,
    a: &Client,
    vm: &Value,
    backups: (&Value, Id, Id),
    target: &compose::Target,
    managed: &compose_backup::ManagedBackupDir,
    peer: &mut tokio::io::DuplexStream,
) {
    let (b1, b1_id, b2_id) = backups;
    let store = h.supervisor().controller.compose_store();
    let backup_state = || {
        let records = store
            .transact(|tx| crate::store::vm::compose::list_project_backups(tx, target))
            .unwrap();
        let files = [b1_id, b2_id].map(|id| fs::read(managed.settled_path(id).unwrap()).unwrap());
        (records, files)
    };
    let effect_counts = || {
        read_state(h)
            .query_row(
                "SELECT (SELECT count(*) FROM vm_operations),
                        (SELECT count(*) FROM vm_compose_operations),
                        (SELECT count(*) FROM vm_compose_backup_ops)",
                [],
                |row| Ok([row.get::<_, u64>(0)?, row.get(1)?, row.get(2)?]),
            )
            .unwrap()
    };
    let vm_args = json!({"vm_id": vm});
    let vm_before = call(a, "static_vm_get", vm_args.clone()).await;
    assert_eq!(vm_before["ok"], true);
    let backups_before = backup_state();
    assert_eq!(backups_before.0.len(), 2);
    let effects_before = effect_counts();
    for (names, reason, _) in PROTECTED_DELETE_NAMES {
        for name in names {
            let args = json!({
                "vm_id": vm,
                "project_id": "calm-life",
                "volume": "data",
                "backup_id": b1["backup_id"],
                "request_id": key(5150),
            });
            let reply = call(a, name, args).await;
            assert_eq!(reply, json!({"ok":false,"reason":reason}), "{name}");
            assert_no_queued_frame(peer).await;
        }
    }
    assert_eq!(call(a, "static_vm_get", vm_args).await, vm_before);
    assert_eq!(backup_state(), backups_before);
    assert_eq!(effect_counts(), effects_before);
    assert_backup_snapshot_tool_refusals(h, a, vm, b1).await;

    assert!(
        store
            .transact(|tx| {
                tx.execute("DELETE FROM vm_compose_backups WHERE id=?1", [b1_id])?;
                Ok(())
            })
            .is_err()
    );
    assert!(
        store
            .transact(|tx| {
                tx.execute(
                    "UPDATE vm_compose_backups SET state='cleaned', retained_charge=0 WHERE id=?1",
                    [b1_id],
                )?;
                Ok(())
            })
            .is_err()
    );
    assert_backup_pressure_survival(h, a, vm, (b1_id, b2_id), target, managed).await;
}

#[tokio::test]
async fn compose_backup_wal_end_to_end_restore_retention_cap_and_delete_authority() {
    use arx_guest::compose_backup::BACKUP_CHUNK_BYTES;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let max_bytes = 2 * 1024 * 1024;
    let (vm, vm_id, generation, target, backup_dir, managed) =
        setup_compose_backup_project(&h, &a, 5100, max_bytes).await;
    let fixture_src = tempfile::tempdir().unwrap();
    let (bytes1, digest1) = make_wal_sqlite_bytes(
        fixture_src.path(),
        "first",
        &[("boot", 1), ("wal_tx_one", 77)],
        24 * 1024,
    );
    let (bytes2, digest2) = make_wal_sqlite_bytes(
        fixture_src.path(),
        "second",
        &[("boot", 1), ("wal_tx_one", 77), ("wal_tx_two", 88)],
        0,
    );
    assert!(bytes1.len() > BACKUP_CHUNK_BYTES);

    let boot = 5101;
    let peer = backup_test_peer(&h, vm_id, generation, boot).await;
    let releases_seen = Arc::new(AtomicU64::new(0));
    let guest_task = tokio::spawn(serve_backup_payloads(
        peer,
        boot,
        [
            (bytes1.clone(), digest1.clone()),
            (bytes2.clone(), digest2.clone()),
        ]
        .into(),
        releases_seen.clone(),
        true,
    ));
    let store = h.supervisor().controller.compose_store();
    let disk_before = store
        .transact(|tx| crate::store::vm::disk_bytes(tx))
        .unwrap()
        .unwrap();

    // Backup #1 succeeds and returns opaque backup_id without any host path.
    let req1 = json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5110)});
    let b1 = poll_compose_backup_terminal(&a, &req1).await;
    assert_eq!(b1["state"], "succeeded", "{b1}");
    assert_eq!(b1["size_bytes"], bytes1.len() as u64);
    assert_eq!(b1["sha256"], digest1);
    let b1_id = parse_id(b1["backup_id"].as_str().unwrap()).unwrap();
    assert!(!b1.to_string().contains("settled"));
    assert!(!b1.to_string().contains(".sqlite3"));
    assert_eq!(call(&a, "compose_backup", req1.clone()).await, b1);
    assert_eq!(
        call(
            &a,
            "compose_backup",
            json!({"vm_id": vm, "project_id": "other-app", "request_id": key(5110)})
        )
        .await["reason"],
        "key_collision"
    );

    assert_backup_portable_and_offline_restore(
        &managed,
        backup_dir.path(),
        b1_id,
        &digest1,
        max_bytes,
    );

    // Backup #2 succeeds (2nd retained copy).
    let req2 = json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5111)});
    let b2 = poll_compose_backup_terminal(&a, &req2).await;
    assert_eq!(b2["state"], "succeeded", "{b2}");
    assert_eq!(b2["size_bytes"], bytes2.len() as u64);
    assert_eq!(b2["sha256"], digest2);
    let b2_id = parse_id(b2["backup_id"].as_str().unwrap()).unwrap();

    let disk_after = store
        .transact(|tx| crate::store::vm::disk_bytes(tx))
        .unwrap()
        .unwrap();
    assert_eq!(
        disk_after - disk_before,
        bytes1.len() as u64 + bytes2.len() as u64
    );
    until(|| releases_seen.load(Ordering::SeqCst) == 2).await;

    let req3 = json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5112)});
    let refused3 = call(&a, "compose_backup", req3).await;
    assert_eq!(refused3["reason"], "backup_limit", "{refused3}");

    let mut peer = tokio::time::timeout(Duration::from_secs(2), guest_task)
        .await
        .expect("backup fixture did not return its guest peer")
        .unwrap();
    assert_backup_delete_authority_and_pressure_survival(
        &h,
        &a,
        &vm,
        (&b1, b1_id, b2_id),
        &target,
        &managed,
        &mut peer,
    )
    .await;

    drop(a);
    drop(peer);
    h.shutdown().await.unwrap();
}
