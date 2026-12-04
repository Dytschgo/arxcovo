use super::*;

// =========================================================================
// Contract Row B: Epoch immutability & busy-work pinning
// =========================================================================

fn contract_b_busy_deploy_and_recreate(h: &Harness, recreates_after_e2: usize) {
    // 4. While a Deploy is paused, new mutating SecretPut is rejected Busy,
    // identical settled replay has 0 effects, conflicting replay fails OperationConflict,
    // and the in-flight Deploy finishes with its pinned file intact.
    let mut rev2 = manifest();
    rev2["services"][0]["environment"][0]["value"] = json!("8082");
    let digest2 = h.stage(&bytes(&rev2));
    assert!(matches!(
        h.put_secret(110, &digest2, 1, b"rev2 pinned"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));
    let instance_rev2 = secret_instance(SLOT, &digest2, 1, GENERATION);
    let witness_rev2 =
        h.disk.lock().unwrap().secrets[&(PROJECT.to_owned(), instance_rev2.clone())].1;
    let writes_before_deploy = h.disk.lock().unwrap().secret_writes;

    let (release, rx) = mpsc::channel();
    h.docker.lock().unwrap().block = Some((" up --detach", rx));
    h.deploy(111, PROJECT, 2, &digest2);
    let mut waited = 0;
    while h.operation(111).stage != OperationStage::Applying {
        assert!(waited < 500, "deploy worker did not reach apply");
        std::thread::sleep(Duration::from_millis(10));
        waited += 1;
    }

    // New mutating SecretPut while Deploy runs -> Busy!
    assert_eq!(
        rejected(&h.put_secret(112, &digest2, 2, b"sneaky overwrite")),
        Some(RejectCode::Busy)
    );
    // Identical settled replay of op 110 -> accepted with 0 writes.
    assert!(matches!(
        h.put_secret(110, &digest2, 1, b"rev2 pinned"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));
    // Conflicting replay of op 110 -> OperationConflict with 0 writes.
    assert_eq!(
        rejected(&h.put_secret(110, &digest2, 1, b"tampered")),
        Some(RejectCode::OperationConflict)
    );
    assert_eq!(h.disk.lock().unwrap().secret_writes, writes_before_deploy);
    assert_eq!(
        h.disk.lock().unwrap().secrets[&(PROJECT.to_owned(), instance_rev2.clone())],
        (b"rev2 pinned".to_vec(), witness_rev2)
    );

    release.send(()).unwrap();
    h.settle();
    assert_eq!(h.operation(111).state, OperationState::Succeeded);
    assert_eq!(
        h.docker.lock().unwrap().containers[PROJECT][0].mounts[0].source,
        secret_file(PROJECT, &instance_rev2)
    );

    // 5. While a Recreate is paused, new mutating SecretPut is rejected Busy and
    // conflicting replay fails OperationConflict while in-flight recreate keeps its pinned file.
    let (release_rot, rx_rot) = mpsc::channel();
    h.docker.lock().unwrap().block = Some(("--force-recreate", rx_rot));
    assert!(matches!(
        h.put_secret(120, &digest2, 2, b"rev2 rotated"),
        ComposeResponse::ComposeSecretAccepted {
            epoch: 2,
            recreate: Some(_),
            ..
        }
    ));
    let instance_rev2_e2 = secret_instance(SLOT, &digest2, 2, GENERATION);
    let mut waited = 0;
    while h.count("--force-recreate") <= recreates_after_e2 {
        assert!(
            waited < 500,
            "recreate worker did not reach --force-recreate"
        );
        std::thread::sleep(Duration::from_millis(10));
        waited += 1;
    }
    assert_eq!(
        rejected(&h.put_secret(121, &digest2, 3, b"concurrent third")),
        Some(RejectCode::Busy)
    );
    assert_eq!(
        rejected(&h.put_secret(120, &digest2, 2, b"wrong bytes")),
        Some(RejectCode::OperationConflict)
    );
    release_rot.send(()).unwrap();
    h.settle();
    assert_eq!(h.operation(120).state, OperationState::Succeeded);
    assert_eq!(
        h.docker.lock().unwrap().containers[PROJECT][0].mounts[0].source,
        secret_file(PROJECT, &instance_rev2_e2)
    );
}

#[test]
fn contract_b_epoch_immutability() {
    let h = Harness::new();
    let digest = h.deployed();
    let instance_e1 = secret_instance(SLOT, &digest, 1, GENERATION);
    let witness_before =
        h.disk.lock().unwrap().secrets[&(PROJECT.to_owned(), instance_e1.clone())].1;
    let writes_before = h.disk.lock().unwrap().secret_writes;
    assert_eq!(writes_before, 1);

    // 1. Fresh ID with identical data at same epoch -> accepted, 0 writes, 0 recreates, same inode.
    assert!(matches!(
        h.put_secret(101, &digest, 1, b"first value"),
        ComposeResponse::ComposeSecretAccepted {
            epoch: 1,
            recreate: None,
            ..
        }
    ));
    assert_eq!(h.disk.lock().unwrap().secret_writes, writes_before);
    assert_eq!(h.count("--force-recreate"), 0);
    assert_eq!(
        h.disk.lock().unwrap().secrets[&(PROJECT.to_owned(), instance_e1.clone())].1,
        witness_before
    );

    // 2. Fresh ID with DIFFERENT data at same epoch -> SecretConflict, 0 writes, 0 recreates, same inode.
    assert_eq!(
        rejected(&h.put_secret(102, &digest, 1, b"mutated value")),
        Some(RejectCode::SecretConflict)
    );
    assert_eq!(h.disk.lock().unwrap().secret_writes, writes_before);
    assert_eq!(h.count("--force-recreate"), 0);
    assert_eq!(
        h.disk.lock().unwrap().secrets[&(PROJECT.to_owned(), instance_e1.clone())],
        (b"first value".to_vec(), witness_before)
    );

    // 3. Lower epoch after rotation -> StaleEpoch, 0 writes, 0 recreates.
    assert!(matches!(
        h.put_secret(103, &digest, 2, b"second value"),
        ComposeResponse::ComposeSecretAccepted {
            epoch: 2,
            recreate: Some(_),
            ..
        }
    ));
    h.settle();
    assert_eq!(h.operation(103).state, OperationState::Succeeded);
    let writes_after_e2 = h.disk.lock().unwrap().secret_writes;
    let recreates_after_e2 = h.count("--force-recreate");
    assert_eq!(
        rejected(&h.put_secret(104, &digest, 1, b"first value")),
        Some(RejectCode::StaleEpoch)
    );
    assert_eq!(
        rejected(&h.put_secret_as(105, GENERATION + 1, PROJECT, &digest, SLOT, 3, b"v")),
        Some(RejectCode::GenerationMismatch)
    );
    assert_eq!(
        rejected(&h.put_secret_as(106, GENERATION, PROJECT, &digest, "other", 3, b"v")),
        Some(RejectCode::UnknownSlot)
    );
    assert_eq!(
        rejected(&h.put_secret(107, &digest, 3, &[7; MAX_SECRET + 1])),
        Some(RejectCode::SecretSize)
    );
    assert_eq!(h.disk.lock().unwrap().secret_writes, writes_after_e2);
    assert_eq!(h.count("--force-recreate"), recreates_after_e2);

    contract_b_busy_deploy_and_recreate(&h, recreates_after_e2);
}

// =========================================================================
// Contract Row C: Rotation evidence (fresh baseline + exact mount witness)
// =========================================================================

fn setup_multi_service_rotation() -> (Harness, String) {
    let h = Harness::new();
    h.docker.lock().unwrap().services.insert(
        PROJECT.to_owned(),
        vec!["web".to_owned(), "api".to_owned(), "worker".to_owned()],
    );
    h.hello();
    let digest = h.stage(&bytes(&multi_service_secret_manifest()));
    assert!(matches!(
        h.put_secret(1, &digest, 1, b"epoch-1"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));
    h.deploy(2, PROJECT, 1, &digest);
    h.settle();
    assert_eq!(h.operation(2).state, OperationState::Succeeded);
    (h, digest)
}

fn contract_c_stale_mount_and_valid_reconcile() {
    // (c) All affected IDs replaced with fresh IDs, BUT stale-mount witness (old e1 source,
    // and independently RW: true) -> BOTH normal execution AND read-only reconcile MUST fail!
    let stale_e1 = secret_file(
        PROJECT,
        &secret_instance(
            SLOT,
            &sha256_hex(&bytes(&multi_service_secret_manifest())),
            1,
            GENERATION,
        ),
    );
    for rw_case in [false, true] {
        let (h, digest) = setup_multi_service_rotation();
        let new_e2 = secret_file(PROJECT, &secret_instance(SLOT, &digest, 2, GENERATION));
        let bad_mount = FakeMount {
            mount_type: "bind".to_owned(),
            source: if rw_case { new_e2 } else { stale_e1.clone() },
            destination: format!("/run/secrets/{SLOT}"),
            rw: rw_case,
        };
        {
            let mut docker = h.docker.lock().unwrap();
            docker
                .override_mounts_once
                .insert("web".to_owned(), vec![bad_mount.clone()]);
            docker
                .override_mounts_once
                .insert("api".to_owned(), vec![bad_mount]);
            // Timeout after applying so we verify read-only reconcile also rejects stale mounts.
            docker.faults.push(Fault {
                needle: "--force-recreate",
                result: RunResult::TimedOut,
                apply: true,
            });
        }
        h.put_secret(12, &digest, 2, b"epoch-2");
        h.settle();
        assert_eq!(h.operation(12).state, OperationState::Ambiguous);
        let rec = h.reconcile(12);
        assert!(
            matches!(
                rec,
                ComposeResponse::ComposeOperationState {
                    operation: OperationView {
                        state: OperationState::Failed,
                        failure: Some(FailureCode::NotApplied),
                        ..
                    },
                    ..
                }
            ),
            "reconcile must reject stale/rw mount (rw={rw_case}): {rec:?}"
        );
        assert!(h.status(PROJECT).recovery_required);
    }

    // Also normal exit-0 recreate with stale mount fails prove_health_recreate.
    {
        let (h, digest) = setup_multi_service_rotation();
        let bad_mount = FakeMount {
            mount_type: "bind".to_owned(),
            source: stale_e1,
            destination: format!("/run/secrets/{SLOT}"),
            rw: false,
        };
        h.docker
            .lock()
            .unwrap()
            .override_mounts_once
            .insert("api".to_owned(), vec![bad_mount]);
        h.put_secret(13, &digest, 2, b"epoch-2");
        h.settle();
        assert_eq!(h.operation(13).state, OperationState::Failed);
        assert_eq!(h.operation(13).failure, Some(FailureCode::HealthFailed));
        assert!(h.status(PROJECT).recovery_required);
    }

    // (d) Timeout after full valid effect: affected `web` & `api` replaced with exact e2 mount,
    // unaffected `worker` keeps its exact original container ID -> read-only reconcile succeeds
    // exactly once and replay returns Succeeded with 0 extra mutations.
    {
        let (h, digest) = setup_multi_service_rotation();
        let worker_id_before = h.docker.lock().unwrap().containers[PROJECT]
            .iter()
            .find(|c| c.service == "worker")
            .unwrap()
            .id
            .clone();
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "--force-recreate",
            result: RunResult::TimedOut,
            apply: true,
        });
        h.put_secret(14, &digest, 2, b"epoch-2");
        h.settle();
        assert_eq!(h.operation(14).state, OperationState::Ambiguous);
        let before_rec = h.calls().len();
        let rec = h.reconcile(14);
        assert!(matches!(
            rec,
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Succeeded,
                    ..
                },
                ..
            }
        ));
        let rec_calls = &h.calls()[before_rec..];
        assert!(
            rec_calls.iter().all(|argv| {
                let j = argv.join(" ");
                j.contains("ps --all") || j.contains("container inspect")
            }),
            "reconcile issued non-query call: {rec_calls:?}"
        );
        assert_eq!(rejected(&h.reconcile(14)), Some(RejectCode::NotAmbiguous));
        let worker_id_after = h.docker.lock().unwrap().containers[PROJECT]
            .iter()
            .find(|c| c.service == "worker")
            .unwrap()
            .id
            .clone();
        assert_eq!(
            worker_id_after, worker_id_before,
            "unaffected service must not be recreated"
        );
        let replay = h.put_secret(14, &digest, 2, b"epoch-2");
        assert!(matches!(
            replay,
            ComposeResponse::ComposeSecretAccepted {
                epoch: 2,
                recreate: Some(OperationView {
                    state: OperationState::Succeeded,
                    ..
                }),
                ..
            }
        ));
        assert_eq!(h.count("--force-recreate"), 1);
    }
}

#[test]
fn contract_c_rotation_evidence() {
    // 1. Failed Start changes container IDs (leaving cached observed_ids stale),
    // then fail the fresh baseline `ps` -> MUST fail with 0 secret writes & 0 recreates.
    {
        let (h, digest) = setup_multi_service_rotation();
        h.docker.lock().unwrap().unhealthy.insert(1);
        h.lifecycle(3, PROJECT, OperationKind::Start);
        h.settle();
        assert_eq!(h.operation(3).state, OperationState::Failed);
        h.docker.lock().unwrap().unhealthy.remove(&1);

        let writes_before = h.disk.lock().unwrap().secret_writes;
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "ps --all",
            result: exited(1, ""),
            apply: false,
        });
        assert!(matches!(
            h.put_secret(4, &digest, 2, b"epoch-2"),
            ComposeResponse::ComposeSecretAccepted {
                recreate: Some(_),
                ..
            }
        ));
        h.settle();
        assert_eq!(h.operation(4).state, OperationState::Failed);
        assert_eq!(
            h.count("--force-recreate"),
            0,
            "must not recreate without fresh baseline"
        );
        assert_eq!(h.disk.lock().unwrap().secret_writes, writes_before);
    }

    // 2. Fail saving the fresh baseline -> 0 writes, 0 recreates, Failed.
    {
        let (h, digest) = setup_multi_service_rotation();
        let writes_before = h.disk.lock().unwrap().secret_writes;
        // Intent save succeeds, then baseline save fails (use fail_save_state via pause/fault).
        // Let's block at `ps --all`, then enable `fail_save_state` before releasing so Intent succeeds
        // and baseline save fails deterministically.
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("ps --all", rx));
        h.put_secret(4, &digest, 2, b"epoch-2");
        let mut waited = 0;
        while h.operation(4).stage != OperationStage::Recreating {
            assert!(waited < 500);
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        h.disk
            .lock()
            .unwrap()
            .save_faults
            .push_back(Some(StoreFault::BeforeRename));
        rel.send(()).unwrap();
        h.settle();
        assert_eq!(h.operation(4).state, OperationState::Failed);
        assert_eq!(h.operation(4).failure, Some(FailureCode::StoreFailed));
        assert_eq!(h.count("--force-recreate"), 0);
        assert_eq!(h.disk.lock().unwrap().secret_writes, writes_before);
    }

    // 3. Cut file publication and rotation YAML publication -> 0 recreates.
    {
        let (h, digest) = setup_multi_service_rotation();
        h.disk.lock().unwrap().fail_write_secret = true;
        h.put_secret(4, &digest, 2, b"epoch-2");
        h.settle();
        assert_eq!(h.operation(4).state, OperationState::Failed);
        assert_eq!(h.count("--force-recreate"), 0);
    }
    {
        let (h, digest) = setup_multi_service_rotation();
        h.disk.lock().unwrap().fail_write_rotation = true;
        h.put_secret(5, &digest, 2, b"epoch-2");
        h.settle();
        assert_eq!(h.operation(5).state, OperationState::Failed);
        assert_eq!(h.count("--force-recreate"), 0);
    }

    // 4. Cut --force-recreate with: (a) no effect, (b) subset of users replaced,
    // (c) all IDs replaced with a stale-mount witness (old e1 path or RW: true),
    // (d) all affected users correctly replaced while unaffected `worker` keeps its exact ID.
    // (a) No effect (exit 0 without replacing containers) -> Failed + recovery_required.
    {
        let (h, digest) = setup_multi_service_rotation();
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "--force-recreate",
            result: exited(0, ""),
            apply: false,
        });
        h.put_secret(10, &digest, 2, b"epoch-2");
        h.settle();
        assert_eq!(h.operation(10).state, OperationState::Failed);
        assert!(h.status(PROJECT).recovery_required);
    }

    // (b) Subset of users replaced (only `web`, `api` untouched) -> Failed + recovery_required.
    {
        let (h, digest) = setup_multi_service_rotation();
        h.docker.lock().unwrap().recreate_subset_once = Some(BTreeSet::from(["web".to_owned()]));
        h.put_secret(11, &digest, 2, b"epoch-2");
        h.settle();
        assert_eq!(h.operation(11).state, OperationState::Failed);
        assert!(h.status(PROJECT).recovery_required);
    }

    contract_c_stale_mount_and_valid_reconcile();
}

// =========================================================================
// Contract Row D: Release isolation (explicit digest, reverse stage order, rollback)
// =========================================================================

#[test]
fn contract_d_release_isolation() {
    let h = Harness::new();
    h.hello();

    // Release A: uid/gid 1000:1000, slot `admin_password`.
    let rev_a = manifest();
    let digest_a = h.stage(&bytes(&rev_a));

    // Release B: uid/gid 2000:2000, SAME slot `admin_password`, staged AFTER A.
    let mut rev_b = manifest();
    rev_b["services"][0]["uid"] = json!(2000);
    rev_b["services"][0]["gid"] = json!(2000);
    rev_b["services"][0]["mounts"] = json!([]);
    rev_b["volumes"] = json!([]);
    let digest_b = h.stage(&bytes(&rev_b));

    // Release C: SAME owner 1000:1000 as A, different env -> different digest, staged LAST.
    let mut rev_c = manifest();
    rev_c["services"][0]["environment"][0]["value"] = json!("8099");
    let digest_c = h.stage(&bytes(&rev_c));

    // Deliver to A (earliest staged, NOT most recent!), B, and C in reverse/mixed order
    // with distinct payloads.
    assert!(matches!(
        h.put_secret(201, &digest_a, 1, b"secret-for-A"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));
    assert!(matches!(
        h.put_secret(202, &digest_b, 1, b"secret-for-B"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));
    assert!(matches!(
        h.put_secret(203, &digest_c, 1, b"secret-for-C"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));

    // Verify each release got its own isolated immutable file with its own derived owner & payload.
    let inst_a = secret_instance(SLOT, &digest_a, 1, GENERATION);
    let inst_b = secret_instance(SLOT, &digest_b, 1, GENERATION);
    let inst_c = secret_instance(SLOT, &digest_c, 1, GENERATION);
    {
        let disk = h.disk.lock().unwrap();
        let (bytes_a, wit_a) = &disk.secrets[&(PROJECT.to_owned(), inst_a.clone())];
        let (bytes_b, wit_b) = &disk.secrets[&(PROJECT.to_owned(), inst_b.clone())];
        let (bytes_c, wit_c) = &disk.secrets[&(PROJECT.to_owned(), inst_c.clone())];
        assert_eq!(
            (bytes_a.as_slice(), wit_a.uid, wit_a.gid),
            (&b"secret-for-A"[..], 1000, 1000)
        );
        assert_eq!(
            (bytes_b.as_slice(), wit_b.uid, wit_b.gid),
            (&b"secret-for-B"[..], 2000, 2000)
        );
        assert_eq!(
            (bytes_c.as_slice(), wit_c.uid, wit_c.gid),
            (&b"secret-for-C"[..], 1000, 1000)
        );
    }

    // Replaying op 201 against a DIFFERENT digest must fail OperationConflict.
    assert_eq!(
        rejected(&h.put_secret(201, &digest_c, 1, b"secret-for-A")),
        Some(RejectCode::OperationConflict)
    );

    // Evict A from the staging cache by staging MAX_STAGED unrelated releases, then restage A.
    for i in 0..MAX_STAGED {
        let mut filler = manifest();
        filler["services"][0]["environment"][0]["value"] = json!(format!("900{i}"));
        h.stage(&bytes(&filler));
    }
    assert_eq!(
        rejected(&h.deploy(204, PROJECT, 1, &digest_a)),
        Some(RejectCode::UnknownRelease)
    );
    assert_eq!(h.stage(&bytes(&rev_a)), digest_a);

    // Deploy explicitly supplied A -> succeeds and mounts A's exact immutable file!
    h.deploy(205, PROJECT, 1, &digest_a);
    h.settle();
    assert_eq!(h.operation(205).state, OperationState::Succeeded);
    assert_eq!(
        h.docker.lock().unwrap().containers[PROJECT][0].mounts[0].source,
        secret_file(PROJECT, &inst_a)
    );

    // Now restage C (compatible layout with A, different secret) and fail apply/health ->
    // rollback restores A with A's OWN untouched binding and tmpfs file!
    assert_eq!(h.stage(&bytes(&rev_c)), digest_c);
    h.docker.lock().unwrap().unhealthy.insert(2);
    h.deploy(206, PROJECT, 2, &digest_c);
    h.settle();
    let failed = h.operation(206);
    assert_eq!(
        (failed.state, failed.failure, failed.restored_previous),
        (
            OperationState::Failed,
            Some(FailureCode::HealthFailed),
            true
        )
    );
    assert_eq!(
        h.docker.lock().unwrap().containers[PROJECT][0].mounts[0].source,
        secret_file(PROJECT, &inst_a),
        "rollback must mount prior release A's exact binding"
    );
    assert_eq!(
        h.disk.lock().unwrap().secrets[&(PROJECT.to_owned(), inst_a)].0,
        b"secret-for-A",
        "prior release tmpfs file must not be overwritten or reclaimed"
    );
}

#[test]
fn contract_b_failed_rotation_cannot_reassign_its_epoch_instance() {
    let h = Harness::new();
    let digest = h.deployed();
    let instance = secret_instance(SLOT, &digest, 2, GENERATION);
    let key = (PROJECT.to_owned(), instance);
    h.disk.lock().unwrap().fail_write_rotation = true;
    h.put_secret(91, &digest, 2, b"fixture A");
    h.settle();
    assert_eq!(h.operation(91).failure, Some(FailureCode::StoreFailed));
    assert_eq!(h.count("--force-recreate"), 0);
    let first = h.disk.lock().unwrap().secrets[&key].1;
    h.disk.lock().unwrap().fail_write_rotation = false;
    let calls_before = h.count("--force-recreate");
    let h = Harness::on_shared(Arc::clone(&h.disk), Arc::clone(&h.docker));
    h.hello();
    assert_eq!(
        rejected(&h.put_secret(92, &digest, 2, b"fixture B")),
        Some(RejectCode::SecretConflict)
    );
    h.settle();
    let second = h.disk.lock().unwrap().secrets[&key].1;
    assert_eq!(
        second.ino, first.ino,
        "a new ID replaced the already published epoch-2 inode"
    );
    assert_eq!(h.count("--force-recreate"), calls_before);

    let writes_before = h.disk.lock().unwrap().secret_writes;
    h.put_secret(93, &digest, 2, b"fixture A");
    h.settle();
    assert_eq!(h.operation(93).state, OperationState::Succeeded);
    assert_eq!(h.count("--force-recreate"), calls_before + 1);
    let disk = h.disk.lock().unwrap();
    assert_eq!(disk.secret_writes, writes_before);
    assert_eq!(disk.secrets[&key].1, first);
}

#[test]
fn contract_d_rollback_must_mount_reconciled_epoch() {
    let h = Harness::new();
    let digest = h.deployed();
    let epoch2 = secret_file(PROJECT, &secret_instance(SLOT, &digest, 2, GENERATION));
    h.docker.lock().unwrap().faults.push(Fault {
        needle: "--force-recreate",
        result: RunResult::TimedOut,
        apply: true,
    });
    h.put_secret(91, &digest, 2, b"rotated fixture");
    h.settle();
    assert_eq!(h.operation(91).state, OperationState::Ambiguous);
    h.reconcile(91);
    assert_eq!(h.operation(91).state, OperationState::Succeeded);
    assert_eq!(
        h.docker.lock().unwrap().containers[PROJECT][0].mounts[0].source,
        epoch2
    );

    let mut other = manifest();
    other["services"][0]["environment"][0]["value"] = json!("8099");
    let other_digest = h.stage(&bytes(&other));
    h.put_secret(92, &other_digest, 1, b"fixture for next revision");
    h.docker.lock().unwrap().unhealthy.insert(2);
    h.deploy(2, PROJECT, 2, &other_digest);
    h.settle();
    assert_eq!(h.operation(2).failure, Some(FailureCode::HealthFailed));
    assert_eq!(h.docker.lock().unwrap().containers[PROJECT][0].revision, 1);
    assert_eq!(
        h.docker.lock().unwrap().containers[PROJECT][0].mounts[0].source,
        epoch2,
        "rollback relaunched the prior revision on a superseded secret epoch"
    );
    assert!(h.operation(2).restored_previous);
}
