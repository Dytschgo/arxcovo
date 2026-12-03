#[tokio::test]
async fn compose_backup_serial_digest_cap_sequence_query_retry_cancel_and_uncertain_partial() {
    use arx_guest::compose::{
        ComposeRequest as Req, ComposeResponse as Resp, OperationKind, OperationStage,
        OperationState, OperationView, RejectCode, encode_base64,
    };
    use arx_guest::compose_backup::{BACKUP_CHUNK_BYTES, chunk_count};

    // Helper to attach a one-shot custom fake serial handler on a given boot.
    async fn attach_peer(
        h: &Harness,
        vm_id: Id,
        generation: Id,
        boot: u64,
        peer_fn: impl FnOnce(DuplexStream) -> tokio::task::JoinHandle<()>,
    ) -> tokio::task::JoinHandle<()> {
        let (host_io, peer) = tokio::io::duplex(256 * 1024);
        let task = peer_fn(peer);
        let channel =
            crate::vm::guest::ComposeChannel::negotiate(host_io, boot, &h.supervisor().cancel)
                .await
                .unwrap();
        h.supervisor()
            .controller
            .compose_store()
            .transact(|tx| {
                // A new fake serial peer represents a new boot; retire the
                // previous active boot row first (one active boot per VM).
                tx.execute(
                    "UPDATE vm_compose_boots SET retired=1 WHERE vm=?1 AND retired=0 AND boot<>?2",
                    rusqlite::params![vm_id, boot],
                )?;
                crate::store::vm::compose::register_boot(tx, vm_id, generation, boot)
            })
            .unwrap();
        h.supervisor()
            .compose_backup
            .attach(
                vm_id,
                compose_backup::BackupSession::new(generation, channel),
            )
            .unwrap();
        task
    }

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let max_bytes = 256 * 1024;
    let (vm, vm_id, generation, target, _backup_dir, _managed) =
        setup_compose_backup_project(&h, &a, 5200, max_bytes).await;
    let fixture_src = tempfile::tempdir().unwrap();
    let (good_bytes, good_digest) = make_wal_sqlite_bytes(
        fixture_src.path(),
        "serial",
        &[("row", 1), ("row2", 2)],
        24 * 1024,
    );
    assert!(good_bytes.len() > BACKUP_CHUNK_BYTES);
    let store = h.supervisor().controller.compose_store();

    // Case 1: Digest mismatch (tampered chunk bytes) -> fails & cleans staging.
    let b1 = good_bytes.clone();
    let d1 = good_digest.clone();
    let t1 = attach_peer(&h, vm_id, generation, 5201, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5201).await;
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("query")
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
            let Req::ComposeBackupBegin {
                id, operation_id, ..
            } = fake_compose_read(&mut peer).await
            else {
                panic!("begin")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Succeeded,
                        stage: OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("meta")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReady {
                    id,
                    operation_id: operation_id.clone(),
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: b1.len() as u64,
                    chunks: chunk_count(b1.len() as u64).unwrap(),
                    digest: d1,
                },
            )
            .await;
            let mut tampered = b1.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xff;
            let n = chunk_count(b1.len() as u64).unwrap();
            for idx in 0..n {
                let Req::ComposeBackupChunk { id, index, .. } = fake_compose_read(&mut peer).await
                else {
                    panic!("chunk")
                };
                assert_eq!(index, idx);
                let start = idx as usize * BACKUP_CHUNK_BYTES;
                let end = (start + BACKUP_CHUNK_BYTES).min(tampered.len());
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeBackupData {
                        id,
                        operation_id: operation_id.clone(),
                        index,
                        data: encode_base64(&tampered[start..end]),
                    },
                )
                .await;
            }
            if let Ok(len) = tokio::io::AsyncReadExt::read_u32(&mut peer).await {
                let mut buf = vec![0; len as usize];
                let _ = tokio::io::AsyncReadExt::read_exact(&mut peer, &mut buf).await;
            }
        })
    })
    .await;
    let r_digest = poll_compose_backup_terminal(
        &a,
        &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5210)}),
    )
    .await;
    assert_eq!(r_digest["state"], "failed", "{r_digest}");
    assert_eq!(r_digest["failure"], "verification_or_flush_failed");
    assert!(r_digest.get("backup_id").is_none());
    t1.abort();

    // Case 2: Oversize cap in metadata -> fails immediately before staging.
    let d2 = good_digest.clone();
    let t2 = attach_peer(&h, vm_id, generation, 5202, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5202).await;
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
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
            let Req::ComposeBackupBegin {
                id, operation_id, ..
            } = fake_compose_read(&mut peer).await
            else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Succeeded,
                        stage: OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            let oversized = max_bytes + 4096;
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReady {
                    id,
                    operation_id,
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: oversized,
                    chunks: chunk_count(oversized).unwrap(),
                    digest: d2,
                },
            )
            .await;
        })
    })
    .await;
    let r_cap = poll_compose_backup_terminal(
        &a,
        &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5211)}),
    )
    .await;
    assert_eq!(r_cap["state"], "failed", "{r_cap}");
    assert_eq!(r_cap["failure"], "invalid_backup_metadata");
    t2.abort();

    // Case 3: Out-of-order chunk sequence -> fails & cleans staging.
    let b3 = good_bytes.clone();
    let d3 = good_digest.clone();
    let t3 = attach_peer(&h, vm_id, generation, 5203, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5203).await;
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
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
            let Req::ComposeBackupBegin {
                id, operation_id, ..
            } = fake_compose_read(&mut peer).await
            else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Succeeded,
                        stage: OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReady {
                    id,
                    operation_id: operation_id.clone(),
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: b3.len() as u64,
                    chunks: chunk_count(b3.len() as u64).unwrap(),
                    digest: d3,
                },
            )
            .await;
            let Req::ComposeBackupChunk { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            // Reply with wrong chunk index (1 instead of 0).
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupData {
                    id,
                    operation_id,
                    index: 1,
                    data: encode_base64(&b3[..b3.len().min(BACKUP_CHUNK_BYTES)]),
                },
            )
            .await;
        })
    })
    .await;
    let r_seq = poll_compose_backup_terminal(
        &a,
        &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5212)}),
    )
    .await;
    assert_eq!(r_seq["state"], "failed", "{r_seq}");
    assert_eq!(r_seq["failure"], "chunk_sequence_mismatch");
    t3.abort();

    // Case 4: Idle deadline expires on stalled chunk transfer -> interrupted cleanly.
    *h.supervisor().compose_backup.timeouts.lock().unwrap() = compose_backup::BackupTimeouts {
        idle: Duration::from_millis(80),
        absolute: Duration::from_secs(5),
        poll: Duration::from_millis(20),
        guest_deadline_s: 10,
    };
    let b4 = good_bytes.clone();
    let d4 = good_digest.clone();
    let t4 = attach_peer(&h, vm_id, generation, 5204, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5204).await;
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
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
            let Req::ComposeBackupBegin {
                id, operation_id, ..
            } = fake_compose_read(&mut peer).await
            else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Succeeded,
                        stage: OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReady {
                    id,
                    operation_id,
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: b4.len() as u64,
                    chunks: chunk_count(b4.len() as u64).unwrap(),
                    digest: d4,
                },
            )
            .await;
            // Read chunk request and stall without replying so idle deadline trips.
            let _ = fake_compose_read(&mut peer).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
    })
    .await;
    let r_idle = poll_compose_backup_terminal(
        &a,
        &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5213)}),
    )
    .await;
    assert_eq!(r_idle["state"], "interrupted", "{r_idle}");
    assert_eq!(r_idle["failure"], "idle_deadline_exceeded");
    t4.abort();

    // Reset normal timeouts.
    *h.supervisor().compose_backup.timeouts.lock().unwrap() =
        compose_backup::BackupTimeouts::default();

    // Case 5: Uncertain partial (post-publish failure) retains
    // host_staging_charge in disk_bytes until attributed reconciliation
    // proves cleanup and releases the charge.
    let flush_root = backup_fixture_root();
    let mut native =
        compose_backup::ManagedBackupDir::new(flush_root.path(), h.temp.path(), None).unwrap();
    native.fail_published_flush();
    let native = Arc::new(native);
    *h.supervisor().compose_backup.custody.lock().unwrap() = Some(native.clone());
    let disk_before_partial = store
        .transact(|tx| crate::store::vm::disk_bytes(tx))
        .unwrap()
        .unwrap();
    let b5 = good_bytes.clone();
    let d5 = good_digest.clone();
    let t5 = attach_peer(&h, vm_id, generation, 5205, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5205).await;
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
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
            let Req::ComposeBackupBegin {
                id, operation_id, ..
            } = fake_compose_read(&mut peer).await
            else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Succeeded,
                        stage: OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReady {
                    id,
                    operation_id: operation_id.clone(),
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: b5.len() as u64,
                    chunks: chunk_count(b5.len() as u64).unwrap(),
                    digest: d5,
                },
            )
            .await;
            let n = chunk_count(b5.len() as u64).unwrap();
            for idx in 0..n {
                let Req::ComposeBackupChunk { id, index, .. } = fake_compose_read(&mut peer).await
                else {
                    panic!()
                };
                let start = idx as usize * BACKUP_CHUNK_BYTES;
                let end = (start + BACKUP_CHUNK_BYTES).min(b5.len());
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeBackupData {
                        id,
                        operation_id: operation_id.clone(),
                        index,
                        data: encode_base64(&b5[start..end]),
                    },
                )
                .await;
            }
        })
    })
    .await;
    let args5 = json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5214)});
    let accepted = call(&a, "compose_backup", args5.clone()).await;
    assert_eq!(accepted["state"], "pending");
    let replay_key = RequestId::parse(&key(5214)).unwrap().key;
    until(|| {
        store
            .transact(|tx| crate::store::vm::compose::backup_replay(tx, "alpha", replay_key))
            .unwrap()
            .is_some_and(|intent| intent.status != compose_backup::BackupOpStatus::Pending)
    })
    .await;
    // Uncertain partial retains host_staging_charge in disk_bytes!
    let disk_with_partial = store
        .transact(|tx| crate::store::vm::disk_bytes(tx))
        .unwrap()
        .unwrap();
    assert_eq!(disk_with_partial - disk_before_partial, max_bytes);
    let backups = store
        .transact(|tx| crate::store::vm::compose::list_project_backups(tx, &target))
        .unwrap();
    let partial = backups
        .iter()
        .find(|b| b.state == compose_backup::BackupRecordState::PartialUncertain)
        .expect("partial_uncertain record");
    assert_eq!(partial.host_staging_charge, max_bytes);

    assert!(native.settled_path(partial.id).unwrap().is_file());
    // Missing names in a different root cannot certify cleanup.
    let other = backup_fixture_root();
    let empty =
        Arc::new(compose_backup::ManagedBackupDir::new(other.path(), h.temp.path(), None).unwrap());
    *h.supervisor().compose_backup.custody.lock().unwrap() = Some(empty);
    let r_partial = call(&a, "compose_backup", args5).await;
    assert_eq!(r_partial["state"], "failed", "{r_partial}");
    assert!(r_partial.get("backup_id").is_none());
    assert_eq!(
        h.supervisor()
            .compose_backup
            .reconcile_partials(store)
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .transact(|tx| crate::store::vm::disk_bytes(tx))
            .unwrap()
            .unwrap()
            - disk_before_partial,
        max_bytes
    );
    // Attributed reconciliation releases the charge only after confirmed removal.
    *h.supervisor().compose_backup.custody.lock().unwrap() = Some(native);
    assert_eq!(
        h.supervisor()
            .compose_backup
            .reconcile_partials(store)
            .unwrap(),
        1
    );
    let disk_reconciled = store
        .transact(|tx| crate::store::vm::disk_bytes(tx))
        .unwrap()
        .unwrap();
    assert_eq!(disk_reconciled, disk_before_partial);
    t5.abort();

    // Case 6: Query-before-submit recovery on same boot: mark sent=1 in DB
    // before driving, and prove ComposeBackupBegin is NOT re-sent!
    let (_tmp_good, good_managed) = {
        let d = backup_fixture_root();
        let m =
            Arc::new(compose_backup::ManagedBackupDir::new(d.path(), h.temp.path(), None).unwrap());
        (d, m)
    };
    *h.supervisor().compose_backup.custody.lock().unwrap() = Some(good_managed);
    let k6 = RequestId::parse(&key(5215)).unwrap();
    let now = h.supervisor().controller.compose_now().unwrap();
    let intent6 = store
        .transact(|tx| {
            let intent = crate::store::vm::compose::admit_backup(
                tx,
                "alpha",
                &target,
                k6,
                generation,
                5206,
                now,
                |_, _| Ok(Ok(())),
            )?
            .unwrap();
            crate::store::vm::compose::mark_backup_sent(tx, intent.id)?;
            Ok(intent)
        })
        .unwrap();
    let b6 = good_bytes.clone();
    let d6 = good_digest.clone();
    let op6_hex = hex::encode(intent6.id);
    let t6 = attach_peer(&h, vm_id, generation, 5206, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5206).await;
            // Must query ComposeOperation (NEVER ComposeBackupBegin) because sent=1.
            let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await
            else {
                panic!("must query operation first")
            };
            assert_eq!(operation_id, op6_hex);
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Succeeded,
                        stage: OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReady {
                    id,
                    operation_id: operation_id.clone(),
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: b6.len() as u64,
                    chunks: chunk_count(b6.len() as u64).unwrap(),
                    digest: d6,
                },
            )
            .await;
            let n = chunk_count(b6.len() as u64).unwrap();
            for idx in 0..n {
                let Req::ComposeBackupChunk { id, index, .. } = fake_compose_read(&mut peer).await
                else {
                    panic!()
                };
                let start = idx as usize * BACKUP_CHUNK_BYTES;
                let end = (start + BACKUP_CHUNK_BYTES).min(b6.len());
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeBackupData {
                        id,
                        operation_id: operation_id.clone(),
                        index,
                        data: encode_base64(&b6[start..end]),
                    },
                )
                .await;
            }
            let Req::ComposeBackupRelease { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReleased {
                    id,
                    operation_id,
                    removed: true,
                },
            )
            .await;
        })
    })
    .await;
    // Replaying the same request_id drives the already-sent backup to completion!
    let r_recovered = poll_compose_backup_terminal(
        &a,
        &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5215)}),
    )
    .await;
    assert_eq!(r_recovered["state"], "succeeded", "{r_recovered}");
    assert_eq!(r_recovered["sha256"], good_digest);
    t6.abort();

    // Case 7: Exact chunk length (short chunk, overlong final chunk) and
    // non-canonical Base64 are rejected and staging is cleaned (kills F).
    for (boot_n, req_n, mode, expected_failure) in [
        (5207u64, 5216u64, "short", "chunk_size_mismatch"),
        (5208u64, 5217u64, "overlong", "chunk_size_mismatch"),
        (5209u64, 5218u64, "bad_b64", "chunk_decode_failed"),
    ] {
        let bc = good_bytes.clone();
        let dc = good_digest.clone();
        let tc = attach_peer(&h, vm_id, generation, boot_n, move |mut peer| {
            tokio::spawn(async move {
                fake_compose_hello(&mut peer, boot_n).await;
                let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                    panic!()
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
                let Req::ComposeBackupBegin {
                    id, operation_id, ..
                } = fake_compose_read(&mut peer).await
                else {
                    panic!()
                };
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeOperationState {
                        id,
                        operation: OperationView {
                            operation_id: operation_id.clone(),
                            kind: OperationKind::Backup,
                            project_id: "calm-life".into(),
                            revision: 1,
                            state: OperationState::Succeeded,
                            stage: OperationStage::Settled,
                            failure: None,
                            restored_previous: false,
                        },
                    },
                )
                .await;
                let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                    panic!()
                };
                let n = chunk_count(bc.len() as u64).unwrap();
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeBackupReady {
                        id,
                        operation_id: operation_id.clone(),
                        project_id: "calm-life".into(),
                        revision: 1,
                        total_bytes: bc.len() as u64,
                        chunks: n,
                        digest: dc,
                    },
                )
                .await;
                for idx in 0..n {
                    let Req::ComposeBackupChunk { id, index, .. } =
                        fake_compose_read(&mut peer).await
                    else {
                        panic!()
                    };
                    assert_eq!(index, idx);
                    let start = idx as usize * BACKUP_CHUNK_BYTES;
                    let end = (start + BACKUP_CHUNK_BYTES).min(bc.len());
                    let data = match mode {
                        "short" if idx == 0 => encode_base64(&bc[start..end - 16]),
                        "overlong" if idx + 1 == n => {
                            let mut extra = bc[start..end].to_vec();
                            extra.push(0);
                            encode_base64(&extra)
                        }
                        "bad_b64" if idx == 0 => "AB==".to_owned(),
                        _ => encode_base64(&bc[start..end]),
                    };
                    fake_compose_reply(
                        &mut peer,
                        Resp::ComposeBackupData {
                            id,
                            operation_id: operation_id.clone(),
                            index,
                            data,
                        },
                    )
                    .await;
                    if (mode == "short" || mode == "bad_b64") && idx == 0 {
                        break;
                    }
                }
                if let Ok(len) = tokio::io::AsyncReadExt::read_u32(&mut peer).await {
                    let mut buf = vec![0; len as usize];
                    let _ = tokio::io::AsyncReadExt::read_exact(&mut peer, &mut buf).await;
                }
            })
        })
        .await;
        let reply = poll_compose_backup_terminal(
            &a,
            &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(req_n)}),
        )
        .await;
        assert_eq!(reply["state"], "failed", "{mode}: {reply}");
        assert_eq!(reply["failure"], expected_failure, "{mode}: {reply}");
        tc.abort();
    }

    // Case 8: sent=1 + UnknownOperation -> lost_operation_unknown (NO second Begin).
    let k8 = RequestId::parse(&key(5219)).unwrap();
    let now8 = h.supervisor().controller.compose_now().unwrap();
    let staged_owner = store
        .transact(|tx| {
            let owner = crate::store::vm::compose::admit_backup(
                tx,
                "alpha",
                &target,
                RequestId::parse(&format!("{:016x}{:016x}", now8 - 1, 5240)).unwrap(),
                generation,
                5210,
                now8 - 1,
                |_, _| Ok(Ok(())),
            )?
            .unwrap();
            crate::store::vm::compose::settle_backup_failed(
                tx,
                &owner,
                "lost_release",
                true,
                true,
                now8 - 1,
            )?;
            Ok(hex::encode(owner.id))
        })
        .unwrap();
    store
        .transact(|tx| {
            let intent = crate::store::vm::compose::admit_backup(
                tx,
                "alpha",
                &target,
                k8,
                generation,
                5210,
                now8,
                |_, _| Ok(Ok(())),
            )?
            .unwrap();
            crate::store::vm::compose::mark_backup_sent(tx, intent.id)
        })
        .unwrap();
    let t8 = attach_peer(&h, vm_id, generation, 5210, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5210).await;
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
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(80),
                    tokio::io::AsyncReadExt::read_u32(&mut peer)
                )
                .await
                .is_err()
            );
        })
    })
    .await;
    let r8 = poll_compose_backup_terminal(
        &a,
        &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5219)}),
    )
    .await;
    assert_eq!(r8["state"], "interrupted", "{r8}");
    assert_eq!(r8["failure"], "lost_operation_unknown");
    t8.abort();

    // Case 9: Stale guest staging (BackupStagingOccupied) -> host releases
    // prior terminal op on the same boot, retries Begin once, polls
    // Running -> Ambiguous -> ComposeReconcile -> Succeeded!
    *h.supervisor().compose_backup.timeouts.lock().unwrap() = compose_backup::BackupTimeouts {
        idle: Duration::from_secs(5),
        absolute: Duration::from_secs(15),
        poll: Duration::from_millis(15),
        guest_deadline_s: 30,
    };
    let b9 = good_bytes.clone();
    let d9 = good_digest.clone();
    let seen_stale_release = Arc::new(AtomicU64::new(0));
    let peer_stale = seen_stale_release.clone();
    let seen_reconcile = Arc::new(AtomicU64::new(0));
    let peer_reconcile = seen_reconcile.clone();
    let t9 = attach_peer(&h, vm_id, generation, 5210, move |mut peer| {
        tokio::spawn(async move {
            fake_compose_hello(&mut peer, 5210).await;
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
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
            let Req::ComposeBackupBegin {
                id, operation_id, ..
            } = fake_compose_read(&mut peer).await
            else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupOccupied {
                    id,
                    operation_id: staged_owner.clone(),
                },
            )
            .await;
            let Req::ComposeBackupRelease {
                id,
                operation_id: stale_op,
            } = fake_compose_read(&mut peer).await
            else {
                panic!("expected release of stale op")
            };
            assert_eq!(stale_op, staged_owner);
            peer_stale.fetch_add(1, Ordering::SeqCst);
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReleased {
                    id,
                    operation_id: stale_op,
                    removed: true,
                },
            )
            .await;
            let Req::ComposeBackupBegin { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("expected retry Begin")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Running,
                        stage: OperationStage::BackingUp,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("expected poll")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Ambiguous,
                        stage: OperationStage::BackingUp,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeReconcile { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("expected reconcile")
            };
            peer_reconcile.fetch_add(1, Ordering::SeqCst);
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: OperationView {
                        operation_id: operation_id.clone(),
                        kind: OperationKind::Backup,
                        project_id: "calm-life".into(),
                        revision: 1,
                        state: OperationState::Succeeded,
                        stage: OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            let n = chunk_count(b9.len() as u64).unwrap();
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReady {
                    id,
                    operation_id: operation_id.clone(),
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: b9.len() as u64,
                    chunks: n,
                    digest: d9,
                },
            )
            .await;
            for idx in 0..n {
                let Req::ComposeBackupChunk { id, index, .. } = fake_compose_read(&mut peer).await
                else {
                    panic!()
                };
                let start = idx as usize * BACKUP_CHUNK_BYTES;
                let end = (start + BACKUP_CHUNK_BYTES).min(b9.len());
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeBackupData {
                        id,
                        operation_id: operation_id.clone(),
                        index,
                        data: encode_base64(&b9[start..end]),
                    },
                )
                .await;
            }
            let Req::ComposeBackupRelease { id, .. } = fake_compose_read(&mut peer).await else {
                panic!()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeBackupReleased {
                    id,
                    operation_id,
                    removed: true,
                },
            )
            .await;
        })
    })
    .await;
    let r9 = poll_compose_backup_terminal(
        &a,
        &json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5220)}),
    )
    .await;
    assert_eq!(r9["state"], "succeeded", "{r9}");
    assert_eq!(seen_stale_release.load(Ordering::SeqCst), 1);
    assert_eq!(seen_reconcile.load(Ordering::SeqCst), 1);
    t9.abort();

    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn compose_backup_cancel_mid_transfer_and_shared_channel_liveness() {
    use arx_guest::compose::{
        ComposeRequest as Req, ComposeResponse as Resp, OperationKind, OperationStage,
        OperationState, OperationView, RejectCode, encode_base64,
    };
    use arx_guest::compose_backup::{BACKUP_CHUNK_BYTES, chunk_count};

    struct CancelAfterFirstChunkCustody {
        inner: Arc<compose_backup::ManagedBackupDir>,
        cancel: crate::service::Shutdown,
    }
    struct CancelAfterFirstChunkWriter {
        inner: Box<dyn compose_backup::StagingWriter>,
        cancel: crate::service::Shutdown,
        fired: bool,
    }
    impl compose_backup::StagingWriter for CancelAfterFirstChunkWriter {
        fn witness(&self) -> compose_backup::HostFileWitness {
            self.inner.witness()
        }
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<()> {
            self.inner.write_chunk(bytes)?;
            if !self.fired {
                self.fired = true;
                self.cancel.cancel();
            }
            Ok(())
        }
        fn finish_and_publish(
            self: Box<Self>,
            backup_id: Id,
            expected_size: u64,
            expected_sha256: [u8; 32],
        ) -> std::result::Result<compose_backup::PublishedBackup, compose_backup::PublishError>
        {
            self.inner
                .finish_and_publish(backup_id, expected_size, expected_sha256)
        }
        fn abort_and_cleanup(self: Box<Self>) -> Result<bool> {
            self.inner.abort_and_cleanup()
        }
    }
    impl compose_backup::BackupCustody for CancelAfterFirstChunkCustody {
        fn begin_staging(
            &self,
            operation_id: Id,
        ) -> Result<Box<dyn compose_backup::StagingWriter>> {
            Ok(Box::new(CancelAfterFirstChunkWriter {
                inner: self.inner.begin_staging(operation_id)?,
                cancel: self.cancel.clone(),
                fired: false,
            }))
        }
        fn cleanup_partial_staging(
            &self,
            operation_id: Id,
            backup_id: Id,
            expected: Option<compose_backup::HostFileWitness>,
        ) -> Result<bool> {
            self.inner
                .cleanup_partial_staging(operation_id, backup_id, expected)
        }
    }

    // 1. Mid-transfer shutdown cancels cleanly, cleans staging, and attempts
    // guest release (no backup_id returned).
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let max_bytes = 256 * 1024;
    let (vm, vm_id, generation, _target, _backup_dir, managed) =
        setup_compose_backup_project(&h, &a, 5400, max_bytes).await;
    let fixture_src = tempfile::tempdir().unwrap();
    let (good_bytes, good_digest) =
        make_wal_sqlite_bytes(fixture_src.path(), "cancel", &[("row", 1)], 24 * 1024);
    let store = h.supervisor().controller.compose_store();

    // Trigger shutdown deterministically right after chunk 0 writes to real
    // host staging so the wire channel stays open for best-effort release.
    *h.supervisor().compose_backup.custody.lock().unwrap() =
        Some(Arc::new(CancelAfterFirstChunkCustody {
            inner: managed,
            cancel: h.supervisor().cancel.clone(),
        }));

    let (host_io, mut peer) = tokio::io::duplex(256 * 1024);
    let release_seen = Arc::new(AtomicU64::new(0));
    let peer_release = release_seen.clone();
    let bc = good_bytes.clone();
    let dc = good_digest.clone();
    let peer_task = tokio::spawn(async move {
        fake_compose_hello(&mut peer, 5401).await;
        let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
            panic!()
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
        let Req::ComposeBackupBegin {
            id, operation_id, ..
        } = fake_compose_read(&mut peer).await
        else {
            panic!()
        };
        fake_compose_reply(
            &mut peer,
            Resp::ComposeOperationState {
                id,
                operation: OperationView {
                    operation_id: operation_id.clone(),
                    kind: OperationKind::Backup,
                    project_id: "calm-life".into(),
                    revision: 1,
                    state: OperationState::Succeeded,
                    stage: OperationStage::Settled,
                    failure: None,
                    restored_previous: false,
                },
            },
        )
        .await;
        let Req::ComposeBackupMeta { id, .. } = fake_compose_read(&mut peer).await else {
            panic!()
        };
        fake_compose_reply(
            &mut peer,
            Resp::ComposeBackupReady {
                id,
                operation_id: operation_id.clone(),
                project_id: "calm-life".into(),
                revision: 1,
                total_bytes: bc.len() as u64,
                chunks: chunk_count(bc.len() as u64).unwrap(),
                digest: dc,
            },
        )
        .await;
        let Req::ComposeBackupChunk { id, index, .. } = fake_compose_read(&mut peer).await else {
            panic!()
        };
        assert_eq!(index, 0);
        fake_compose_reply(
            &mut peer,
            Resp::ComposeBackupData {
                id,
                operation_id: operation_id.clone(),
                index: 0,
                data: encode_base64(&bc[..BACKUP_CHUNK_BYTES]),
            },
        )
        .await;
        let Req::ComposeBackupRelease { id, operation_id } = fake_compose_read(&mut peer).await
        else {
            panic!("expected guest release after cancel")
        };
        peer_release.fetch_add(1, Ordering::SeqCst);
        fake_compose_reply(
            &mut peer,
            Resp::ComposeBackupReleased {
                id,
                operation_id,
                removed: true,
            },
        )
        .await;
    });
    let channel =
        crate::vm::guest::ComposeChannel::negotiate(host_io, 5401, &h.supervisor().cancel)
            .await
            .unwrap();
    store
        .transact(|tx| crate::store::vm::compose::register_boot(tx, vm_id, generation, 5401))
        .unwrap();
    h.supervisor()
        .compose_backup
        .attach(
            vm_id,
            compose_backup::BackupSession::new(generation, channel),
        )
        .unwrap();

    let req_cancel = json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5410)});
    let r_cancel = poll_compose_backup_terminal(&a, &req_cancel).await;
    assert_eq!(r_cancel["state"], "interrupted", "{r_cancel}");
    assert_eq!(r_cancel["failure"], "cancelled");
    assert!(r_cancel.get("backup_id").is_none());
    until(|| release_seen.load(Ordering::SeqCst) == 1).await;
    drop(a);
    peer_task.abort();
    h.shutdown().await.unwrap();

    // 2. Shared ComposeChannel stays open during an in-flight exchange, and
    // a backup hitting its absolute deadline (< MIN_EXCHANGE_BUDGET) settles
    // deadline_exceeded without closing the shared channel so compose_stop on
    // another project still works (M1).
    let mut h2 = Harness::start_with_web(false, false, true).await;
    let a2 = h2.client(0).await;
    let (vm2, second_vm_id, gen2, _target2, _bdir2, _m2) =
        setup_compose_backup_project(&h2, &a2, 5500, max_bytes).await;
    let store2 = h2.supervisor().controller.compose_store();
    let other_rel = [0x62u8; 16];
    let other_enroll: compose::ReleaseInput = serde_json::from_value(json!({
        "vm_id": vm2,
        "release_id": hex::encode(other_rel),
        "manifest": {
            "schema": arx_guest::compose::MANIFEST_SCHEMA,
            "project_id": "other-app",
            "volumes": [],
            "secrets": [],
            "services": [{
                "name": "web",
                "image": format!("example.invalid/other@sha256:{}", "d".repeat(64)),
                "platform": arx_guest::compose::PLATFORM,
                "uid": 10002,
                "gid": 10002,
                "read_only_rootfs": true,
                "http_port": 8080,
                "health_path": "/health",
                "environment": [],
                "mounts": [],
                "secrets": [],
                "limits": {"cpu_millis": 500, "memory_mib": 512, "pids": 64}
            }]
        }
    }))
    .unwrap();
    crate::store::vm::compose::enroll(store2, &[other_enroll.enroll().unwrap()]).unwrap();
    store2
        .transact(|tx| {
            tx.execute(
                "UPDATE vm_compose_projects SET desired='started', last_revision=1, committed=1,
                     committed_release=?3, rendered_revision=1, rendered_release=?3, settled_generation=?4
                     WHERE vm=?1 AND project='other-app'",
                rusqlite::params![second_vm_id, "other-app", other_rel, gen2],
            )?;
            Ok(())
        })
        .unwrap();

    let (host_io2, mut peer2) = tokio::io::duplex(256 * 1024);
    let in_flight_gate = Arc::new(tokio::sync::Notify::new());
    let gate_peer = in_flight_gate.clone();
    let second_peer = tokio::spawn(async move {
        fake_compose_hello(&mut peer2, 5501).await;
        let Req::ComposeStatus { id, project_id } = fake_compose_read(&mut peer2).await else {
            panic!("expected status probe")
        };
        gate_peer.notified().await;
        fake_compose_reply(
            &mut peer2,
            Resp::ComposeProjectStatus {
                id,
                project: arx_guest::compose::ProjectView {
                    project_id,
                    desired: arx_guest::compose::Desired::Started,
                    committed_revision: Some(1),
                    previous_revision: None,
                    recovery_required: false,
                    running_operation: None,
                    observation: arx_guest::compose::Observation::Live,
                    services: Vec::new(),
                },
            },
        )
        .await;
        let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer2).await else {
            panic!("expected stop query")
        };
        fake_compose_reply(
            &mut peer2,
            Resp::ComposeRejected {
                id,
                code: RejectCode::UnknownOperation,
                rule: None,
            },
        )
        .await;
        // compose_stop observes current project status before issuing ComposeStop.
        let Req::ComposeStatus { id, project_id } = fake_compose_read(&mut peer2).await else {
            panic!("expected pre-stop status")
        };
        fake_compose_reply(
            &mut peer2,
            Resp::ComposeProjectStatus {
                id,
                project: arx_guest::compose::ProjectView {
                    project_id,
                    desired: arx_guest::compose::Desired::Started,
                    committed_revision: Some(1),
                    previous_revision: None,
                    recovery_required: false,
                    running_operation: None,
                    observation: arx_guest::compose::Observation::Live,
                    services: Vec::new(),
                },
            },
        )
        .await;
        let Req::ComposeStop {
            id,
            operation_id,
            project_id,
            ..
        } = fake_compose_read(&mut peer2).await
        else {
            panic!("expected compose_stop")
        };
        fake_compose_reply(
            &mut peer2,
            Resp::ComposeOperationState {
                id,
                operation: OperationView {
                    operation_id,
                    kind: OperationKind::Stop,
                    project_id,
                    revision: 1,
                    state: OperationState::Succeeded,
                    stage: OperationStage::Settled,
                    failure: None,
                    restored_previous: false,
                },
            },
        )
        .await;
        // compose_stop observes post-stop live status before settling.
        let Req::ComposeStatus { id, project_id } = fake_compose_read(&mut peer2).await else {
            panic!("expected post-stop status")
        };
        fake_compose_reply(
            &mut peer2,
            Resp::ComposeProjectStatus {
                id,
                project: arx_guest::compose::ProjectView {
                    project_id,
                    desired: arx_guest::compose::Desired::Stopped,
                    committed_revision: Some(1),
                    previous_revision: None,
                    recovery_required: false,
                    running_operation: None,
                    observation: arx_guest::compose::Observation::Live,
                    services: Vec::new(),
                },
            },
        )
        .await;
    });

    let mut ch_probe =
        crate::vm::guest::ComposeChannel::negotiate(host_io2, 5501, &h2.supervisor().cancel)
            .await
            .unwrap();
    let ch_backup = ch_probe.shared();
    let ch_lifecycle = ch_probe.shared();
    let cancel2 = h2.supervisor().cancel.clone();
    let probe_task = tokio::spawn(async move {
        ch_probe
            .exchange(&cancel2, |id| Req::ComposeStatus {
                id,
                project_id: "other-app".into(),
            })
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        ch_backup.is_open(),
        "shared ComposeChannel::is_open must stay true during an in-flight exchange"
    );

    store2
        .transact(|tx| crate::store::vm::compose::register_boot(tx, second_vm_id, gen2, 5501))
        .unwrap();
    h2.supervisor()
        .compose_backup
        .attach(
            second_vm_id,
            compose_backup::BackupSession::new(gen2, ch_backup.shared()),
        )
        .unwrap();
    h2.supervisor()
        .compose
        .attach(
            store2,
            second_vm_id,
            compose::Session::new(gen2, ch_lifecycle),
        )
        .unwrap();

    *h2.supervisor().compose_backup.timeouts.lock().unwrap() = compose_backup::BackupTimeouts {
        idle: Duration::from_secs(5),
        absolute: Duration::from_millis(200),
        poll: Duration::from_millis(5),
        guest_deadline_s: 10,
    };
    store2
        .transact(|tx| {
            Ok(tx.execute_batch(
                "CREATE TRIGGER reject_settlement BEFORE UPDATE OF status ON vm_compose_backup_ops
             BEGIN SELECT RAISE(ABORT,'fixture settlement failure'); END",
            )?)
        })
        .unwrap();
    let replay_args = json!({"vm_id": vm2, "project_id": "calm-life", "request_id": key(5510)});
    let refused = poll_compose_backup_terminal(&a2, &replay_args).await;
    assert_eq!(refused["reason"], "state_unavailable", "{refused}");
    let pending = store2
        .transact(|tx| {
            crate::store::vm::compose::backup_replay(
                tx,
                "alpha",
                RequestId::parse(&key(5510)).unwrap().key,
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(pending.status, compose_backup::BackupOpStatus::Pending);
    assert_eq!(pending.host_staging_charge, max_bytes);
    // Shadow the replay table on this fixture connection. The pending row
    // on disk survives a failed SELECT and the subsequent retry uses it.
    store2
        .transact(|tx| {
            Ok(tx.execute_batch("CREATE TEMP TABLE vm_compose_backup_ops(missing INTEGER)")?)
        })
        .unwrap();
    let host = &h2.supervisor().compose_backup;
    let replay_failure = host
        .drive(
            &h2.supervisor().controller,
            "alpha",
            RequestId::parse(&key(5510)).unwrap().key,
            &pending.target,
            host.session(second_vm_id).unwrap(),
            &h2.supervisor().cancel,
        )
        .await;
    store2
        .transact(|tx| Ok(tx.execute_batch("DROP TABLE temp.vm_compose_backup_ops")?))
        .unwrap();
    assert!(replay_failure.is_err());
    store2
        .transact(|tx| Ok(tx.execute_batch("DROP TRIGGER reject_settlement")?))
        .unwrap();
    let r_dl = poll_compose_backup_terminal(
        &a2,
        &json!({"vm_id": vm2, "project_id": "calm-life", "request_id": key(5510)}),
    )
    .await;
    assert_eq!(r_dl["state"], "interrupted", "{r_dl}");
    assert_eq!(r_dl["failure"], "guest_channel_error");
    in_flight_gate.notify_one();
    let _ = probe_task.await.unwrap();
    assert!(ch_backup.is_open(), "shared channel must remain open");

    let stop_req = json!({"vm_id": vm2, "project_id": "other-app", "request_id": key(5511)});
    let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let reply = call(&a2, "compose_stop", stop_req.clone()).await;
        if reply["state"] == "succeeded" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < stop_deadline,
            "compose_stop did not settle: {reply}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    drop(a2);
    second_peer.abort();
    h2.shutdown().await.unwrap();
}

#[tokio::test]
async fn compose_backup_path_isolation_disk_cap_and_project_lease_serialization() {
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let max_bytes = 64 * 1024 * 1024;
    let (vm, vm_id, generation, target, _backup_dir, _managed) =
        setup_compose_backup_project(&h, &a, 5300, max_bytes).await;

    // 1. Path isolation: backup root overlapping VM state root is refused.
    assert!(compose_backup::ManagedBackupDir::new(h.temp.path(), h.temp.path(), None).is_err());
    let sub = h.temp.path().join("nested-backup");
    fs::create_dir_all(&sub).unwrap();
    assert!(compose_backup::ManagedBackupDir::new(&sub, h.temp.path(), None).is_err());
    let root = crate::vm::paths::LocalPath::parse("D:\\ArxcovoData\\backups").unwrap();
    let art = compose_backup::backup_artifact(
        &root,
        crate::vm::paths::ArtifactRole::ComposeBackup,
        [0xab; 16],
    )
    .unwrap();
    assert!(
        art.path_for(crate::vm::paths::ArtifactRole::ComposeBackup)
            .unwrap()
            .as_str()
            .ends_with(&format!("\\settled\\{}.sqlite3", "ab".repeat(16)))
    );
    assert!(
        compose_backup::backup_artifact(
            &root,
            crate::vm::paths::ArtifactRole::StaticDisk,
            [0xab; 16],
        )
        .is_err()
    );

    // Attach a live session on boot 5301.
    let (host_io, mut peer) = tokio::io::duplex(64 * 1024);
    let peer_task = tokio::spawn(async move {
        fake_compose_hello(&mut peer, 5301).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let channel =
        crate::vm::guest::ComposeChannel::negotiate(host_io, 5301, &h.supervisor().cancel)
            .await
            .unwrap();
    let store = h.supervisor().controller.compose_store();
    store
        .transact(|tx| crate::store::vm::compose::register_boot(tx, vm_id, generation, 5301))
        .unwrap();
    h.supervisor()
        .compose_backup
        .attach(
            vm_id,
            compose_backup::BackupSession::new(generation, channel.shared()),
        )
        .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();

    // 2. Insufficient host disk capacity refuses compose_backup with "disk".
    *h.supervisor().compose_backup.capacity.lock().unwrap() = Some(Capacity {
        free_bytes: 1024, // below 50 GiB free floor
        managed_bytes: 0,
    });
    let r_disk = call(
        &a,
        "compose_backup",
        json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5310)}),
    )
    .await;
    assert_eq!(r_disk["reason"], "disk", "{r_disk}");

    // Restore capacity and verify project lease serialization:
    // a pending backup blocks compose_stop/compose_deploy with "busy".
    *h.supervisor().compose_backup.capacity.lock().unwrap() = Some(Capacity {
        free_bytes: 150 * 1024 * 1024 * 1024,
        managed_bytes: 0,
    });
    let pending = call(
        &a,
        "compose_backup",
        json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5311)}),
    )
    .await;
    assert_eq!(pending["state"], "pending", "{pending}");
    // Second concurrent backup on same project refused as "busy".
    let busy_backup = call(
        &a,
        "compose_backup",
        json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5312)}),
    )
    .await;
    assert_eq!(busy_backup["reason"], "busy", "{busy_backup}");
    // Lifecycle op (compose_stop) on same project also refused as "busy".
    let busy_stop = call(
        &a,
        "compose_stop",
        json!({"vm_id": vm, "project_id": "calm-life", "request_id": key(5313)}),
    )
    .await;
    assert_eq!(busy_stop["reason"], "busy", "{busy_stop}");

    // Shutdown cancels the stalled peer cleanly.
    let _ = target;
    drop(a);
    peer_task.abort();
    h.shutdown().await.unwrap();
}
