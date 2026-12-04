use super::*;

#[test]
fn operation_ids_never_repeat_an_effect() {
    let h = Harness::new();
    let digest = h.deployed();
    let before = h.calls().len();
    assert_eq!(
        h.deploy(1, PROJECT, 1, &digest),
        ComposeResponse::ComposeOperationState {
            id: 5,
            operation: h.operation(1),
        }
    );
    assert_eq!(
        h.calls().len(),
        before,
        "a known operation ID re-ran an effect"
    );
    assert_eq!(
        rejected(&h.deploy(1, PROJECT, 2, &digest)),
        Some(RejectCode::OperationConflict)
    );
    assert_eq!(
        rejected(&h.lifecycle(1, PROJECT, OperationKind::Stop)),
        Some(RejectCode::OperationConflict)
    );
    assert_eq!(
        rejected(&h.deploy(2, PROJECT, 1, &digest)),
        Some(RejectCode::RevisionNotNewer)
    );
    assert_eq!(
        rejected(&h.deploy(2, PROJECT, 2, &"0".repeat(64))),
        Some(RejectCode::UnknownRelease)
    );
    assert_eq!(
        rejected(&h.deploy(2, "other", 2, &digest)),
        Some(RejectCode::ProjectMismatch)
    );
}

#[test]
fn ambiguous_apply_is_reconciled_from_observed_state_never_rerun() {
    for applied in [true, false] {
        let h = Harness::new();
        h.hello();
        let digest = h.stage(&bytes(&manifest()));
        h.put_secret(90, &digest, 1, b"first value");
        h.docker.lock().unwrap().faults.push(Fault {
            needle: " up --detach",
            result: RunResult::TimedOut,
            apply: applied,
        });
        h.deploy(1, PROJECT, 1, &digest);
        h.settle();
        assert_eq!(h.operation(1).state, OperationState::Ambiguous);
        assert_eq!(
            rejected(&h.deploy(2, PROJECT, 2, &digest)),
            Some(RejectCode::ReconcileRequired)
        );
        assert_eq!(
            rejected(&h.lifecycle(3, PROJECT, OperationKind::Down)),
            Some(RejectCode::ReconcileRequired)
        );
        assert_eq!(h.count(" up --detach"), 1);

        let before = h.calls().len();
        let reply = h.reconcile(1);
        let ComposeResponse::ComposeOperationState { operation, .. } = reply else {
            panic!("{reply:?}");
        };
        let after = h.calls();
        assert_eq!(
            after[before],
            compose_argv(1, &["ps", "--all", "--format", "json"])
        );
        assert!(
            after[before..].iter().all(|argv| {
                let joined = argv.join(" ");
                joined.contains("ps --all") || joined.contains("container inspect")
            }),
            "reconcile must issue only read-only queries: {:?}",
            &after[before..]
        );
        assert_eq!(h.count(" up --detach"), 1, "reconcile re-ran apply");
        let status = h.status(PROJECT);
        if applied {
            assert_eq!(operation.state, OperationState::Succeeded);
            assert_eq!(status.committed_revision, Some(1));
            assert_eq!(status.desired, Desired::Started);
        } else {
            assert_eq!(
                (operation.state, operation.failure),
                (OperationState::Failed, Some(FailureCode::NotApplied))
            );
            assert_eq!(status.committed_revision, None);
            assert!(!status.recovery_required);
        }
        assert_eq!(rejected(&h.reconcile(1)), Some(RejectCode::NotAmbiguous));
    }
}

#[test]
fn running_journal_is_persisted_before_effects_and_becomes_ambiguous_after_restart() {
    let h = Harness::new();
    h.hello();
    let digest = h.stage(&bytes(&manifest()));
    h.put_secret(90, &digest, 1, b"first value");
    let (release, receiver) = mpsc::channel();
    h.docker.lock().unwrap().block = Some((" up --detach", receiver));
    h.deploy(1, PROJECT, 1, &digest);
    let mut waited = 0;
    while h.operation(1).stage != OperationStage::Applying {
        assert!(waited < 500, "worker never reached apply");
        std::thread::sleep(Duration::from_millis(10));
        waited += 1;
    }
    let status = h.status(PROJECT);
    assert_eq!(status.running_operation, Some(op(1)));
    assert_eq!(status.observation, Observation::Recorded);
    assert_eq!(
        rejected(&h.lifecycle(2, PROJECT, OperationKind::Stop)),
        Some(RejectCode::Busy)
    );
    let snapshot = h.disk.lock().unwrap().state.clone();

    let restarted = Harness::on(Arc::new(Mutex::new(Disk {
        state: snapshot,
        ..Disk::default()
    })));
    assert!(matches!(
        restarted.hello(),
        ComposeResponse::ComposeHelloAck {
            ambiguous_operations: 1,
            ..
        }
    ));
    assert_eq!(restarted.operation(1).state, OperationState::Ambiguous);

    release.send(()).unwrap();
    h.settle();
    assert_eq!(h.operation(1).state, OperationState::Succeeded);
}

// =========================================================================
// Contract Row A: Durable delivery receipt
// =========================================================================

#[test]
fn contract_a_durable_delivery_receipt() {
    // 1. Cut intent/effect-started save BeforeRename: no tmpfs write, no acceptance.
    let h = Harness::new();
    h.hello();
    let digest = h.stage(&bytes(&manifest()));
    h.disk
        .lock()
        .unwrap()
        .save_faults
        .push_back(Some(StoreFault::BeforeRename));
    assert_eq!(
        rejected(&h.put_secret(10, &digest, 1, b"alpha")),
        Some(RejectCode::StoreFailure)
    );
    assert_eq!(h.disk.lock().unwrap().secret_writes, 0);
    assert!(h.disk.lock().unwrap().secrets.is_empty());

    // 2. Cut intent/effect-started save AfterRename: disk has EffectStarted (no file);
    // reload marks it Ambiguous; exact-ID retry & reconcile settle Failed(NotApplied)
    // with zero writes, never returning ComposeSecretAccepted.
    let h = Harness::new();
    h.hello();
    let digest = h.stage(&bytes(&manifest()));
    h.disk
        .lock()
        .unwrap()
        .save_faults
        .push_back(Some(StoreFault::AfterRename));
    assert_eq!(
        rejected(&h.put_secret(11, &digest, 1, b"alpha")),
        Some(RejectCode::StoreFailure)
    );
    assert_eq!(h.disk.lock().unwrap().secret_writes, 0);
    let reloaded = Harness::on(Arc::clone(&h.disk));
    assert!(matches!(
        reloaded.hello(),
        ComposeResponse::ComposeHelloAck {
            ambiguous_operations: 1,
            ..
        }
    ));
    assert_eq!(reloaded.operation(11).state, OperationState::Ambiguous);
    // Exact-ID retry sees missing file -> settles Failed(NotApplied), 0 writes.
    let retry = reloaded.put_secret(11, &digest, 1, b"alpha");
    assert!(
        matches!(
            retry,
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Failed,
                    failure: Some(FailureCode::NotApplied),
                    ..
                },
                ..
            }
        ),
        "missing file must never return ComposeSecretAccepted: {retry:?}"
    );
    assert_eq!(reloaded.disk.lock().unwrap().secret_writes, 0);

    // 3. Cut tmpfs publish BeforeRename vs AfterRename, then reload with missing,
    // matching, and wrong file on tmpfs.
    let instance = secret_instance(SLOT, &digest, 1, GENERATION);
    for fault in [StoreFault::BeforeRename, StoreFault::AfterRename] {
        let h = Harness::new();
        h.hello();
        let d = h.stage(&bytes(&manifest()));
        h.disk.lock().unwrap().write_secret_faults.push_back(fault);
        let reply = h.put_secret(12, &d, 1, b"alpha");
        assert!(
            matches!(
                reply,
                ComposeResponse::ComposeOperationState {
                    operation: OperationView {
                        state: OperationState::Ambiguous,
                        ..
                    },
                    ..
                }
            ),
            "write_secret fault {fault:?} must return Ambiguous, not Accepted: {reply:?}"
        );
        let state_snap = h.disk.lock().unwrap().state.clone();

        // Reload A: missing file -> reconcile settles Failed(NotApplied) with 0 writes.
        let disk_missing = Arc::new(Mutex::new(Disk {
            state: state_snap.clone(),
            ..Disk::default()
        }));
        let r_missing = Harness::on(Arc::clone(&disk_missing));
        r_missing.hello();
        let rec = r_missing.reconcile(12);
        assert!(matches!(
            rec,
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Failed,
                    failure: Some(FailureCode::NotApplied),
                    ..
                },
                ..
            }
        ));
        assert_eq!(disk_missing.lock().unwrap().secret_writes, 0);

        // Reload B: wrong file at bound path -> reconcile keeps Ambiguous (no data),
        // exact-ID retry sees Mismatch -> settles Failed(NotApplied) with 0 writes.
        let mut wrong_disk = Disk {
            state: state_snap.clone(),
            ..Disk::default()
        };
        let w = wrong_disk.next_witness((1000, 1000));
        wrong_disk.secrets.insert(
            (PROJECT.to_owned(), instance.clone()),
            (b"WRONG".to_vec(), w),
        );
        let disk_wrong = Arc::new(Mutex::new(wrong_disk));
        let r_wrong = Harness::on(Arc::clone(&disk_wrong));
        r_wrong.hello();
        let rec_wrong = r_wrong.reconcile(12);
        assert!(matches!(
            rec_wrong,
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Ambiguous,
                    ..
                },
                ..
            }
        ));
        let retry_wrong = r_wrong.put_secret(12, &d, 1, b"alpha");
        assert!(matches!(
            retry_wrong,
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Failed,
                    failure: Some(FailureCode::NotApplied),
                    ..
                },
                ..
            }
        ));
        assert_eq!(disk_wrong.lock().unwrap().secret_writes, 0);

        // Reload C: matching file at bound path -> exact-ID retry settles once with
        // zero additional writes, and subsequent replay adds zero writes.
        let mut match_disk = Disk {
            state: state_snap,
            ..Disk::default()
        };
        let w = match_disk.next_witness((1000, 1000));
        match_disk.secrets.insert(
            (PROJECT.to_owned(), instance.clone()),
            (b"alpha".to_vec(), w),
        );
        let disk_match = Arc::new(Mutex::new(match_disk));
        let r_match = Harness::on(Arc::clone(&disk_match));
        r_match.hello();
        let accepted = r_match.put_secret(12, &d, 1, b"alpha");
        assert!(matches!(
            accepted,
            ComposeResponse::ComposeSecretAccepted {
                epoch: 1,
                recreate: None,
                ..
            }
        ));
        assert_eq!(disk_match.lock().unwrap().secret_writes, 0);
        assert_eq!(r_match.operation(12).state, OperationState::Succeeded);
        // Replay adds zero writes; tampering conflicts.
        assert!(matches!(
            r_match.put_secret(12, &d, 1, b"alpha"),
            ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
        ));
        assert_eq!(
            rejected(&r_match.put_secret(12, &d, 1, b"tampered")),
            Some(RejectCode::OperationConflict)
        );
        assert_eq!(disk_match.lock().unwrap().secret_writes, 0);
    }

    // 4. Cut final settlement save BeforeRename and AfterRename + lost-reply replay.
    for fault in [StoreFault::BeforeRename, StoreFault::AfterRename] {
        let h = Harness::new();
        h.hello();
        let d = h.stage(&bytes(&manifest()));
        {
            let mut disk = h.disk.lock().unwrap();
            // Save #1 (EffectStarted) succeeds; Save #2 (final Settled) fails.
            disk.save_faults.push_back(None);
            disk.save_faults.push_back(Some(fault));
        }
        let reply = h.put_secret(15, &d, 1, b"alpha");
        assert!(
            matches!(
                reply,
                ComposeResponse::ComposeOperationState {
                    operation: OperationView {
                        state: OperationState::Ambiguous,
                        ..
                    },
                    ..
                }
            ),
            "final save failure ({fault:?}) must never return ComposeSecretAccepted: {reply:?}"
        );
        assert_eq!(h.disk.lock().unwrap().secret_writes, 1);
        // Dependent deploy must stay blocked while final save outcome is uncertain.
        assert_eq!(
            rejected(&h.deploy(16, PROJECT, 1, &d)),
            Some(RejectCode::ReconcileRequired)
        );
        // Reload from exact persisted state + tmpfs:
        let reloaded = Harness::on(Arc::clone(&h.disk));
        reloaded.hello();
        if fault == StoreFault::AfterRename {
            assert_eq!(reloaded.operation(15).state, OperationState::Succeeded);
        } else {
            assert_eq!(reloaded.operation(15).state, OperationState::Ambiguous);
        }
        // Exact-ID replay returns Accepted with zero extra tmpfs writes in both cases.
        assert!(matches!(
            reloaded.put_secret(15, &d, 1, b"alpha"),
            ComposeResponse::ComposeSecretAccepted {
                epoch: 1,
                recreate: None,
                ..
            }
        ));
        assert_eq!(reloaded.disk.lock().unwrap().secret_writes, 1);
    }

    // 5. Tmpfs reset (reboot): historical success cannot satisfy Start;
    // current-generation redelivery restores readiness and Start mounts the new path.
    let h = Harness::new();
    let digest = h.deployed();
    h.lifecycle(20, PROJECT, OperationKind::Stop);
    h.settle();
    assert_eq!(h.operation(20).state, OperationState::Succeeded);
    // Simulate reboot: tmpfs wiped, durable disk state intact.
    h.disk.lock().unwrap().secrets.clear();
    let rebooted = Harness::on_shared(Arc::clone(&h.disk), Arc::clone(&h.docker));
    rebooted.hello_gen(GENERATION + 1);
    assert_eq!(
        rejected(&rebooted.lifecycle(21, PROJECT, OperationKind::Start)),
        Some(RejectCode::SecretMissing),
        "historical delivery must not satisfy Start after tmpfs reset"
    );
    // Current-generation redelivery of epoch 1 with fresh op ID restores readiness.
    let redelivered = rebooted.put_secret_as(
        22,
        GENERATION + 1,
        PROJECT,
        &digest,
        SLOT,
        1,
        b"first value",
    );
    assert!(matches!(
        redelivered,
        ComposeResponse::ComposeSecretAccepted {
            epoch: 1,
            recreate: None,
            ..
        }
    ));
    rebooted.lifecycle(23, PROJECT, OperationKind::Start);
    rebooted.settle();
    assert_eq!(rebooted.operation(23).state, OperationState::Succeeded);
    let expected_new_src = secret_file(PROJECT, &secret_instance(SLOT, &digest, 1, GENERATION + 1));
    let mounted_src = rebooted.docker.lock().unwrap().containers[PROJECT][0].mounts[0]
        .source
        .clone();
    assert_eq!(mounted_src, expected_new_src);
}

// =========================================================================
// Contract Row G: Durable settlement, exact attribution, & OutputIncomplete
// =========================================================================

#[test]
fn contract_g_durable_settlement_and_exact_attribution() {
    // 1. Cut terminal state save after observed success for Deploy:
    // live status shows unpromoted revision + op is Ambiguous + dependent work rejected
    // ReconcileRequired; reload keeps Ambiguous; different target with same ID conflicts;
    // once storage recovers, read-only reconcile promotes and settles cleanly!
    {
        let h = Harness::new();
        h.hello();
        let digest = h.stage(&bytes(&manifest()));
        h.put_secret(90, &digest, 1, b"first value");
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("container inspect", rx));
        h.deploy(1, PROJECT, 1, &digest);
        let mut waited = 0;
        while h.operation(1).stage != OperationStage::HealthCheck {
            assert!(waited < 500);
            std::thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        // Fail the terminal settlement save BeforeRename!
        h.disk
            .lock()
            .unwrap()
            .save_faults
            .push_back(Some(StoreFault::BeforeRename));
        rel.send(()).unwrap();
        h.settle();

        assert_eq!(
            h.operation(1).state,
            OperationState::Ambiguous,
            "failed terminal save must leave Deploy Ambiguous, never Succeeded"
        );
        assert_eq!(
            h.status(PROJECT).committed_revision,
            None,
            "unpersisted promotion must not be exposed in memory"
        );
        // Subsequent admitted work cannot consume the unpersisted promotion.
        assert_eq!(
            rejected(&h.lifecycle(2, PROJECT, OperationKind::Start)),
            Some(RejectCode::ReconcileRequired)
        );
        assert_eq!(
            rejected(&h.deploy(1, PROJECT, 2, &digest)),
            Some(RejectCode::OperationConflict)
        );

        // Reload over exact disk snapshot keeps Ambiguous; reconcile settles Succeeded.
        let reloaded = Harness::on_shared(Arc::clone(&h.disk), Arc::clone(&h.docker));
        reloaded.hello();
        assert_eq!(reloaded.operation(1).state, OperationState::Ambiguous);
        assert_eq!(reloaded.status(PROJECT).committed_revision, None);
        let rec = reloaded.reconcile(1);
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
        assert_eq!(reloaded.status(PROJECT).committed_revision, Some(1));
    }

    // 2. Cut terminal save for Stop, Start, Down, and Recreate -> all become Ambiguous
    // without exposing unpersisted desired/binding transitions!
    {
        let h = Harness::new();
        let digest = h.deployed();

        // Stop terminal save cut:
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("ps --all", rx));
        h.lifecycle(10, PROJECT, OperationKind::Stop);
        let mut waited = 0;
        while h.operation(10).stage != OperationStage::Stopping {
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
        assert_eq!(h.operation(10).state, OperationState::Ambiguous);
        assert_eq!(h.status(PROJECT).desired, Desired::Started);
        assert!(matches!(
            h.reconcile(10),
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Succeeded,
                    ..
                },
                ..
            }
        ));
        assert_eq!(h.status(PROJECT).desired, Desired::Stopped);

        // Start terminal save cut:
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("container inspect", rx));
        h.lifecycle(11, PROJECT, OperationKind::Start);
        let mut waited = 0;
        while h.operation(11).stage != OperationStage::HealthCheck {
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
        assert_eq!(h.operation(11).state, OperationState::Ambiguous);
        assert_eq!(h.status(PROJECT).desired, Desired::Stopped);
        assert!(matches!(
            h.reconcile(11),
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Succeeded,
                    ..
                },
                ..
            }
        ));
        assert_eq!(h.status(PROJECT).desired, Desired::Started);

        // Recreate terminal save cut:
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("container inspect", rx));
        h.put_secret(12, &digest, 2, b"rotated");
        let mut waited = 0;
        while h.operation(12).stage != OperationStage::HealthCheck {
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
        assert_eq!(h.operation(12).state, OperationState::Ambiguous);
        assert!(matches!(
            h.reconcile(12),
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Succeeded,
                    ..
                },
                ..
            }
        ));

        // Down terminal save cut:
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("network ls", rx));
        h.lifecycle(13, PROJECT, OperationKind::Down);
        let mut waited = 0;
        while h.operation(13).stage != OperationStage::Removing {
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
        assert_eq!(h.operation(13).state, OperationState::Ambiguous);
        assert_eq!(h.status(PROJECT).desired, Desired::Started);
        assert!(matches!(
            h.reconcile(13),
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Succeeded,
                    ..
                },
                ..
            }
        ));
        assert_eq!(h.status(PROJECT).desired, Desired::Down);
    }

    // 3. Rollback from Stopped and Down preserves lifecycle states, and cutting terminal
    // save on rollback from Started keeps op Ambiguous without exposing unpersisted state.
    for target_desired in [Desired::Stopped, Desired::Down] {
        let h = Harness::new();
        let digest = h.deployed();
        let kind = if target_desired == Desired::Stopped {
            OperationKind::Stop
        } else {
            OperationKind::Down
        };
        h.lifecycle(10, PROJECT, kind);
        h.settle();
        assert_eq!(h.operation(10).state, OperationState::Succeeded);
        h.docker.lock().unwrap().unhealthy.insert(2);
        let before = h.calls().len();
        h.deploy(11, PROJECT, 2, &digest);
        h.settle();
        assert_eq!(h.operation(11).state, OperationState::Failed);
        assert_eq!(h.operation(11).failure, Some(FailureCode::HealthFailed));
        let up1 = compose_argv(1, &["up", "--detach", "--no-build", "--pull", "never"]);
        assert!(!h.calls()[before..].contains(&up1));
        let status = h.status(PROJECT);
        assert_eq!(status.desired, target_desired);
        assert_eq!(status.committed_revision, Some(1));
        assert!(!status.recovery_required);
    }
    {
        let h = Harness::new();
        let digest = h.deployed();
        h.docker.lock().unwrap().unhealthy.insert(2);
        // Deploy rev 2 fails health -> restores rev 1 -> block on rev 1's `container inspect`
        // and cut the terminal rollback settlement save!
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("r1/compose.yaml --env-file /dev/null up", rx));
        h.deploy(12, PROJECT, 2, &digest);
        let mut waited = 0;
        while h.operation(12).stage != OperationStage::Restoring {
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
        assert_eq!(h.operation(12).state, OperationState::Ambiguous);
        assert_eq!(
            rejected(&h.lifecycle(13, PROJECT, OperationKind::Stop)),
            Some(RejectCode::ReconcileRequired)
        );
        // Reconcile resolves op 12 cleanly (rev 2 is not running -> Failed(NotApplied))
        // while preserving committed revision 1!
        assert!(matches!(
            h.reconcile(12),
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Failed,
                    failure: Some(FailureCode::NotApplied),
                    ..
                },
                ..
            }
        ));
        assert_eq!(h.status(PROJECT).committed_revision, Some(1));
    }

    // 4. Same-ID replay after journal trim + restart + tombstones.
    {
        let h = Harness::new();
        let digest1 = h.deployed();
        for i in 0..u32::try_from(MAX_JOURNAL).expect("journal limit fits in u32") {
            let kind = if i % 2 == 0 {
                OperationKind::Stop
            } else {
                OperationKind::Start
            };
            h.lifecycle(100 + i, PROJECT, kind);
            h.settle();
            assert_eq!(h.operation(100 + i).state, OperationState::Succeeded);
        }
        let before = h.calls().len();
        assert_eq!(
            rejected(&h.deploy(1, PROJECT, 1, &digest1)),
            Some(RejectCode::OperationConflict)
        );
        assert_eq!(h.calls().len(), before);
        let restarted = Harness::on(Arc::clone(&h.disk));
        restarted.hello();
        assert_eq!(
            rejected(&restarted.lifecycle(1, PROJECT, OperationKind::Stop)),
            Some(RejectCode::OperationConflict)
        );
    }

    // 5. Missing exact requested reconcile manifest -> rejected UnknownRelease (no fallback!).
    {
        let h = Harness::new();
        let digest = h.deployed();
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "/dev/null stop",
            result: RunResult::TimedOut,
            apply: false,
        });
        h.lifecycle(20, PROJECT, OperationKind::Stop);
        h.settle();
        assert_eq!(h.operation(20).state, OperationState::Ambiguous);
        // Tamper persisted state so the operation requests revision 99 (no matching manifest).
        let mut val: Value =
            serde_json::from_slice(h.disk.lock().unwrap().state.as_ref().unwrap()).unwrap();
        val["operations"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|o| o["operation_id"] == op(20))
            .unwrap()["revision"] = json!(99);
        let tampered_disk = Arc::new(Mutex::new(Disk {
            state: Some(serde_json::to_vec(&val).unwrap()),
            ..Disk::default()
        }));
        let reloaded = Harness::on_shared(tampered_disk, Arc::clone(&h.docker));
        reloaded.hello();
        assert_eq!(
            rejected(&reloaded.reconcile(20)),
            Some(RejectCode::UnknownRelease),
            "reconcile must never fall back to a different revision manifest"
        );
        let _ = digest;
    }

    // 6. OutputIncomplete on `ps --all` is NEVER treated as an empty complete inventory.
    {
        let h = Harness::new();
        h.deployed();
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "ps --all",
            result: RunResult::OutputIncomplete { code: 0 },
            apply: false,
        });
        h.lifecycle(30, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(
            h.operation(30).state,
            OperationState::Failed,
            "OutputIncomplete on ps must never be treated as empty/complete Down proof"
        );
        assert_eq!(h.operation(30).failure, Some(FailureCode::DownFailed));
    }
}

#[test]
fn contract_g_uncertain_receipt_cannot_rebind_operation_id() {
    for fault in [StoreFault::AfterRename, StoreFault::BeforeRename] {
        let h = Harness::new();
        h.hello();
        let digest_a = h.stage(&bytes(&manifest()));
        let mut other = manifest();
        other["services"][0]["environment"][0]["value"] = json!("8099");
        let digest_b = h.stage(&bytes(&other));
        assert!(matches!(
            h.put_secret(90, &digest_a, 1, b"fixture A"),
            ComposeResponse::ComposeSecretAccepted { .. }
        ));

        h.disk.lock().unwrap().save_faults.push_back(Some(fault));
        assert_eq!(
            rejected(&h.put_secret(91, &digest_a, 1, b"fixture A")),
            Some(RejectCode::StoreFailure)
        );
        let persisted = Harness::on(Arc::new(Mutex::new(Disk {
            state: h.disk.lock().unwrap().state.clone(),
            ..Disk::default()
        })));
        persisted.hello();
        if fault == StoreFault::AfterRename {
            assert_eq!(persisted.operation(91).state, OperationState::Succeeded);
        }
        let writes_before = h.disk.lock().unwrap().secret_writes;
        let reply = h.put_secret(91, &digest_b, 1, b"fixture B");
        let disk = h.disk.lock().unwrap();
        let state: Value = serde_json::from_slice(disk.state.as_ref().unwrap()).unwrap();
        let record = state["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["operation_id"] == op(91));
        let reaccepted = matches!(reply, ComposeResponse::ComposeSecretAccepted { digest, .. }
        if digest == digest_b);
        let rebound = record.is_some_and(|op| op["digest"] == digest_b);
        let new_writes = disk.secret_writes - writes_before;
        assert_eq!(
            (reaccepted, rebound, new_writes),
            (false, false, 0),
            "live broker re-accepted the same ID for B, rebound its durable digest, and wrote a file"
        );
    }
}

#[test]
fn contract_g_reconcile_must_checkpoint_visible_rename_before_success() {
    let h = Harness::new();
    h.hello();
    let digest_a = h.stage(&bytes(&manifest()));
    let mut other = manifest();
    other["services"][0]["environment"][0]["value"] = json!("8099");
    let other_input = bytes(&other);
    let digest_b = h.stage(&other_input);
    assert!(matches!(
        h.put_secret(90, &digest_a, 1, b"synthetic A"),
        ComposeResponse::ComposeSecretAccepted { .. }
    ));

    let stable = h.disk.lock().unwrap().save_snapshots.last().cloned();
    h.disk
        .lock()
        .unwrap()
        .save_faults
        .push_back(Some(StoreFault::AfterRename));
    assert_eq!(
        rejected(&h.put_secret(91, &digest_a, 1, b"synthetic A")),
        Some(RejectCode::StoreFailure)
    );
    assert_ne!(
        h.disk.lock().unwrap().state,
        stable,
        "renamed state must be visible"
    );
    {
        let mut disk = h.disk.lock().unwrap();
        // Model a rename visible to readers with the directory sync still failing.
        disk.fail_save_state = true;
    }
    let probe = || rejected(&h.put_secret(92, &"0".repeat(64), 1, b"probe"));
    let before = probe();
    assert_eq!(before, Some(RejectCode::StoreFailure));
    let saves_before = h.disk.lock().unwrap().save_snapshots.len();
    let premature_success = matches!(
        h.reconcile(91),
        ComposeResponse::ComposeOperationState {
            operation: OperationView {
                state: OperationState::Succeeded,
                ..
            },
            ..
        }
    );
    let new_saves = h.disk.lock().unwrap().save_snapshots.len() - saves_before;

    let after = probe();
    // A crash before directory sync may leave the previously durable name.
    let crashed = Harness::on(Arc::new(Mutex::new(Disk {
        state: stable.clone(),
        ..Disk::default()
    })));
    crashed.hello_gen(GENERATION + 1);
    assert_eq!(crashed.stage(&other_input), digest_b);
    assert_eq!(
        rejected(&crashed.put_secret_as(
            90,
            GENERATION + 1,
            PROJECT,
            &digest_b,
            SLOT,
            1,
            b"synthetic B"
        )),
        Some(RejectCode::OperationConflict)
    );
    let accepted_for_b_after_crash = matches!(
        crashed.put_secret_as(91, GENERATION + 1, PROJECT, &digest_b, SLOT, 1, b"synthetic B"),
        ComposeResponse::ComposeSecretAccepted { digest, .. } if digest == digest_b
    );
    assert!(
        !(premature_success && accepted_for_b_after_crash),
        "gate probe before={before:?} after={after:?}; reconcile reported success after {new_saves} successful saves, then a crash losing the unsynced rename let the same ID settle for another digest"
    );

    assert!(!premature_success);
    assert_eq!(after, Some(RejectCode::StoreFailure));
    assert_eq!(new_saves, 0);

    // A process-only restart sees the unsynced rename too. It must stay frozen.
    let restarted = Harness::on(Arc::clone(&h.disk));
    restarted.hello();
    assert_eq!(
        rejected(&restarted.reconcile(91)),
        Some(RejectCode::StoreFailure)
    );
    assert_eq!(
        rejected(&restarted.put_secret(91, &digest_b, 1, b"synthetic B")),
        Some(RejectCode::StoreFailure)
    );

    // Allow the recovery save. A stale, valid read-back still cannot release the gate.
    {
        let mut disk = h.disk.lock().unwrap();
        disk.fail_save_state = false;
        let visible = disk.state.clone();
        disk.load_overrides.extend([visible, stable]);
    }
    assert_eq!(rejected(&h.reconcile(91)), Some(RejectCode::StoreFailure));
    assert_eq!(probe(), Some(RejectCode::StoreFailure));
    assert!(h.disk.lock().unwrap().load_overrides.is_empty());

    // This time the re-read matches. A crash after the success reply must keep ID 91.
    assert!(matches!(
        h.reconcile(91),
        ComposeResponse::ComposeOperationState {
            operation: OperationView {
                state: OperationState::Succeeded,
                ..
            },
            ..
        }
    ));
    assert_eq!(probe(), Some(RejectCode::UnknownRelease));
    let durable = h.disk.lock().unwrap().save_snapshots.last().cloned();
    let crashed = Harness::on(Arc::new(Mutex::new(Disk {
        state: durable,
        ..Disk::default()
    })));
    crashed.hello_gen(GENERATION + 1);
    assert_eq!(crashed.stage(&other_input), digest_b);
    assert_eq!(crashed.operation(91).state, OperationState::Succeeded);
    assert_eq!(
        rejected(&crashed.put_secret_as(
            91,
            GENERATION + 1,
            PROJECT,
            &digest_b,
            SLOT,
            1,
            b"synthetic B"
        )),
        Some(RejectCode::OperationConflict)
    );
}
