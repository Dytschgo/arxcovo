#[tokio::test]
async fn compose_sdk_lost_reply_is_queried_and_settled_once() {
    use crate::store::vm::compose as db;
    use arx_guest::compose::{self as guest, ComposeRequest as Req, ComposeResponse as Resp};

    struct FakeDpapi;
    const CANARY: &[u8] = b"fixture-compose-custody-canary";
    impl crate::vm::compose_secrets::SecretSource for FakeDpapi {
        fn open(&self, reference: Id) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            anyhow::ensure!(reference == [0x44; 16]);
            Ok(zeroize::Zeroizing::new(CANARY.to_vec()))
        }
    }

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let (vm, _) = enrolled(&h, &a, 120).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let project = "fixture-compose";
    let release_id = hex::encode([0x42; 16]);
    let mut second_release = json!({
        "vm_id":vm, "release_id":release_id,
        "manifest":{
            "schema":guest::MANIFEST_SCHEMA,"project_id":project,
            "volumes":[{"name":"data","uid":10001,"gid":10001}],"secrets":["password"],
            "services":[{"name":"api","image":format!("example.invalid/api@sha256:{}", "a".repeat(64)),
                "platform":guest::PLATFORM,"uid":10001,"gid":10001,"read_only_rootfs":true,"http_port":8080,"health_path":"/health",
                "environment":[],"mounts":[{"volume":"data","target":"/data","read_only":false}],
                "secrets":["password"],"limits":{"cpu_millis":500,"memory_mib":512,"pids":32}}]
        },
        "secrets":[{"slot":"password","epoch":7,"reference":hex::encode([0x44;16])}]
    });
    let enrollment: compose::ReleaseInput = serde_json::from_value(second_release.clone()).unwrap();
    second_release["release_id"] = json!(hex::encode([0x43; 16]));
    second_release["secrets"][0]["epoch"] = json!(8);
    second_release["secrets"][0]["reference"] = json!(hex::encode([0x45; 16]));
    second_release["manifest"]["services"][0]["gid"] = json!(10002);
    second_release["manifest"]["services"][0]["mounts"] = json!([]);
    second_release["manifest"]["volumes"] = json!([]);
    let other: compose::ReleaseInput = serde_json::from_value(second_release).unwrap();
    let enrollment = enrollment.enroll().unwrap();
    let digest = enrollment.digest.clone();
    let target = enrollment.target.clone();
    let store = h.supervisor().controller.compose_store();
    db::enroll(store, &[enrollment, other.enroll().unwrap()]).unwrap();
    let generation = store
        .transact(|tx| db::boot(tx, "alpha", &target))
        .unwrap()
        .unwrap();
    *h.supervisor().compose.secrets.lock().unwrap() = Some(Arc::new(FakeDpapi));
    let boot = 19;
    let args =
        json!({"vm_id":vm,"project_id":project,"release_id":release_id,"request_id":key(125)});
    assert_eq!(
        call(&a, "compose_deploy", args.clone()).await["reason"],
        "not_ready"
    );
    let (host, mut peer) = tokio::io::duplex(64 * 1024);
    let (effect, effect_seen) = tokio::sync::oneshot::channel();
    let (close, allow_close) = tokio::sync::oneshot::channel();
    let expected_digest = digest.clone();
    let first = tokio::spawn(async move {
        fake_compose_hello(&mut peer, boot).await;
        let Req::ComposeOperation { id, .. } = fake_compose_read(&mut peer).await else {
            panic!("operation query must precede submission")
        };
        fake_compose_reply(
            &mut peer,
            Resp::ComposeRejected {
                id,
                code: guest::RejectCode::UnknownOperation,
                rule: None,
            },
        )
        .await;
        let Req::ComposeStatus { id, project_id } = fake_compose_read(&mut peer).await else {
            panic!("status query before submission")
        };
        assert_eq!(project_id, project);
        fake_compose_reply(
            &mut peer,
            Resp::ComposeRejected {
                id,
                code: guest::RejectCode::UnknownProject,
                rule: None,
            },
        )
        .await;
        let Req::ComposeStageBegin {
            id,
            digest,
            total_bytes,
            chunks,
        } = fake_compose_read(&mut peer).await
        else {
            panic!("stage begin")
        };
        assert_eq!(digest, expected_digest);
        assert_eq!(chunks, 1);
        fake_compose_reply(
            &mut peer,
            Resp::ComposeStageProgress {
                id,
                digest: digest.clone(),
                received_bytes: 0,
                next_index: 0,
            },
        )
        .await;
        let Req::ComposeStageChunk {
            id,
            index: 0,
            digest: chunk_digest,
            ..
        } = fake_compose_read(&mut peer).await
        else {
            panic!("stage chunk")
        };
        assert_eq!(chunk_digest, digest);
        fake_compose_reply(
            &mut peer,
            Resp::ComposeStageProgress {
                id,
                digest: digest.clone(),
                received_bytes: total_bytes,
                next_index: 1,
            },
        )
        .await;
        let Req::ComposeStageCommit {
            id,
            digest: commit_digest,
        } = fake_compose_read(&mut peer).await
        else {
            panic!("stage commit")
        };
        assert_eq!(commit_digest, digest);
        fake_compose_reply(
            &mut peer,
            Resp::ComposeReleaseStaged {
                id,
                digest: digest.clone(),
                project_id: project.into(),
            },
        )
        .await;
        let Req::ComposeSecretPut {
            id,
            generation,
            project_id,
            digest: bound_digest,
            slot,
            epoch,
            data,
            ..
        } = fake_compose_read(&mut peer).await
        else {
            panic!("private secret delivery")
        };
        let reference = guest::SecretText::new(guest::encode_base64(CANARY));
        assert!(data == reference);
        assert_eq!(
            (
                generation,
                project_id.as_str(),
                bound_digest.as_str(),
                slot.as_str(),
                epoch
            ),
            (boot, project, digest.as_str(), "password", 7)
        );
        fake_compose_reply(
            &mut peer,
            Resp::ComposeSecretAccepted {
                id,
                project_id,
                digest: digest.clone(),
                slot,
                epoch,
                recreate: None,
            },
        )
        .await;
        let Req::ComposeDeploy {
            operation_id,
            project_id,
            revision,
            digest: released,
            ..
        } = fake_compose_read(&mut peer).await
        else {
            panic!("one deploy")
        };
        assert_eq!(
            (project_id.as_str(), revision, released.as_str()),
            (project, 1, digest.as_str())
        );
        effect.send(operation_id).unwrap();
        allow_close.await.unwrap();
        // The fake effect is durable. Drop the reply and close the stream.
    });
    let channel = crate::vm::guest::ComposeChannel::negotiate(host, boot, &h.supervisor().cancel)
        .await
        .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();
    let mut extras = args.clone();
    extras["extra"] = json!(true);
    let invalid = call(&a, "compose_deploy", extras).await;
    assert!(invalid["operation_id"].is_null());
    let mut legacy_key = args.clone();
    legacy_key["request_id"] = json!(key(122));
    assert_eq!(
        call(&a, "compose_deploy", legacy_key).await["reason"],
        "key_collision"
    );
    let accepted = call(&a, "compose_deploy", args.clone()).await;
    assert_eq!(accepted["state"], "pending");
    for (field, value) in [
        ("vm_id", json!(key(141))),
        ("project_id", json!("another")),
        ("release_id", json!(hex::encode([0x43; 16]))),
    ] {
        let mut changed = args.clone();
        changed[field] = value;
        assert_eq!(
            call(&a, "compose_deploy", changed).await["reason"],
            "key_collision"
        );
    }
    assert_eq!(
        call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(125)})).await["reason"],
        "key_collision"
    );
    let pinned = store
        .transact(|tx| db::replay(tx, "alpha", parse_id(key(125).as_str()).unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(pinned.secrets.len(), 1);
    assert_eq!(pinned.secrets[0].reference, [0x44; 16]);
    assert_eq!(pinned.secrets[0].epoch, 7);
    let operation_id = effect_seen.await.unwrap();
    assert_eq!(accepted["operation_id"], operation_id);
    assert_eq!(
        call(&b, "compose_deploy", args.clone()).await["reason"],
        "not_found"
    );
    assert_eq!(
        call(
            &a,
            "compose_start",
            json!({
                "vm_id":vm,"project_id":project,"request_id":key(125)
            })
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(
        call(
            &a,
            "compose_down",
            json!({
                "vm_id":vm,"project_id":project,"request_id":key(126)
            })
        )
        .await["reason"],
        "busy"
    );
    a.cancel().await.unwrap();
    close.send(()).unwrap();
    first.await.unwrap();
    until(|| {
        h.supervisor()
            .gate
            .lock()
            .unwrap()
            .compose_active
            .lock()
            .unwrap()
            .is_empty()
    })
    .await;
    let a = h.client(0).await;
    assert_eq!(
        call(
            &a,
            "compose_status",
            json!({"vm_id":vm,"project_id":project})
        )
        .await["desired"],
        "none"
    );

    let (host, mut peer) = tokio::io::duplex(64 * 1024);
    let recovered_operation = operation_id.clone();
    let revision = accepted["revision"].as_u64().unwrap();
    let second = tokio::spawn(async move {
        fake_compose_hello(&mut peer, boot).await;
        for case in [
            "unknown",
            "wrong_operation",
            "wrong_stage",
            "wrong_revision",
            "recorded",
            "unhealthy",
            "proved",
        ] {
            let committed_revision = Some(if case == "wrong_revision" {
                revision + 1
            } else {
                revision
            });
            let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await
            else {
                panic!("replay must query")
            };
            assert_eq!(operation_id, recovered_operation);
            if case == "unknown" {
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeRejected {
                        id,
                        code: guest::RejectCode::UnknownOperation,
                        rule: None,
                    },
                )
                .await;
                continue;
            }
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: guest::OperationView {
                        operation_id: if case == "wrong_operation" {
                            hex::encode([0xff; 16])
                        } else {
                            operation_id
                        },
                        kind: guest::OperationKind::Deploy,
                        project_id: project.into(),
                        revision: 1,
                        state: guest::OperationState::Succeeded,
                        stage: if case == "wrong_stage" {
                            guest::OperationStage::Applying
                        } else {
                            guest::OperationStage::Settled
                        },
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            if matches!(case, "wrong_operation" | "wrong_stage") {
                continue;
            }
            let Req::ComposeStatus { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("attributed state required")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeProjectStatus {
                    id,
                    project: guest::ProjectView {
                        project_id: project.into(),
                        desired: guest::Desired::Started,
                        committed_revision,
                        previous_revision: None,
                        recovery_required: false,
                        running_operation: None,
                        observation: if case == "recorded" {
                            guest::Observation::Recorded
                        } else {
                            guest::Observation::Live
                        },
                        services: vec![guest::ServiceView {
                            name: "api".into(),
                            state: guest::ServiceState::Running,
                            health: if case == "unhealthy" {
                                guest::HealthState::Unhealthy
                            } else {
                                guest::HealthState::None
                            },
                            revision: Some(1),
                        }],
                    },
                },
            )
            .await;
        }
        let Req::ComposeLogs {
            id,
            cursor: 0,
            limit: 1,
            ..
        } = fake_compose_read(&mut peer).await
        else {
            panic!("bounded log read")
        };
        fake_compose_reply(
            &mut peer,
            Resp::ComposeLogPage {
                id,
                next_cursor: 2,
                entries: vec![guest::LogEntry {
                    seq: 1,
                    unix_s: 4,
                    project_id: project.into(),
                    event: guest::LogEvent::Promoted,
                    service: Some("canary".into()),
                    failure: None,
                }],
            },
        )
        .await;
        let mut desired = guest::Desired::Started;
        let mut partial_down = false;
        let mut rejected_secret = false;
        for (kind, refusal) in [
            (guest::OperationKind::Stop, true),
            (guest::OperationKind::Down, true),
            (guest::OperationKind::Stop, false),
            (guest::OperationKind::Start, true),
            (guest::OperationKind::Start, true),
            (guest::OperationKind::Start, false),
            (guest::OperationKind::Down, true),
            (guest::OperationKind::Down, false),
            (guest::OperationKind::Stop, true),
        ] {
            let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await
            else {
                panic!("initial lookup")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeRejected {
                    id,
                    code: guest::RejectCode::UnknownOperation,
                    rule: None,
                },
            )
            .await;
            let status = |desired| guest::ProjectView {
                project_id: project.into(),
                desired,
                committed_revision: Some(revision),
                previous_revision: None,
                recovery_required: false,
                running_operation: None,
                observation: guest::Observation::Live,
                services: if desired == guest::Desired::Down {
                    vec![]
                } else {
                    vec![guest::ServiceView {
                        name: "api".into(),
                        revision: Some(revision),
                        state: if desired == guest::Desired::Started {
                            guest::ServiceState::Running
                        } else {
                            guest::ServiceState::Exited
                        },
                        health: guest::HealthState::None,
                    }]
                },
            };
            let Req::ComposeStatus { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("preflight")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeProjectStatus {
                    id,
                    project: {
                        let mut view = status(desired);
                        view.recovery_required = partial_down;
                        view
                    },
                },
            )
            .await;
            if kind == guest::OperationKind::Start {
                let Req::ComposeSecretPut {
                    operation_id: secret_operation,
                    id,
                    project_id,
                    digest,
                    slot,
                    epoch,
                    ..
                } = fake_compose_read(&mut peer).await
                else {
                    panic!("start redelivery")
                };
                if refusal && rejected_secret {
                    fake_compose_reply(
                        &mut peer,
                        Resp::ComposeRejected {
                            id,
                            code: guest::RejectCode::StaleEpoch,
                            rule: None,
                        },
                    )
                    .await;
                    continue;
                }
                if refusal {
                    rejected_secret = true;
                    fake_compose_reply(
                        &mut peer,
                        Resp::ComposeOperationState {
                            id,
                            operation: guest::OperationView {
                                project_id,
                                kind: guest::OperationKind::SecretPut,
                                operation_id: secret_operation,
                                revision,
                                stage: guest::OperationStage::Settled,
                                state: guest::OperationState::Failed,
                                failure: Some(guest::FailureCode::NotApplied),
                                restored_previous: false,
                            },
                        },
                    )
                    .await;
                    continue;
                }
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeSecretAccepted {
                        id,
                        project_id,
                        digest,
                        slot,
                        epoch,
                        recreate: None,
                    },
                )
                .await;
            }
            let (id, echo, next) = match fake_compose_read(&mut peer).await {
                Req::ComposeStart {
                    id, operation_id, ..
                } if kind == guest::OperationKind::Start => {
                    (id, operation_id, guest::Desired::Started)
                }
                Req::ComposeStop {
                    id, operation_id, ..
                } if kind == guest::OperationKind::Stop => {
                    (id, operation_id, guest::Desired::Stopped)
                }
                Req::ComposeDown {
                    id, operation_id, ..
                } if kind == guest::OperationKind::Down => (id, operation_id, guest::Desired::Down),
                _ => panic!("lifecycle attribution"),
            };
            assert_eq!(echo, operation_id);
            if refusal && kind == guest::OperationKind::Down {
                partial_down = true;
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeOperationState {
                        id,
                        operation: guest::OperationView {
                            operation_id,
                            kind,
                            project_id: project.into(),
                            revision,
                            state: guest::OperationState::Failed,
                            stage: guest::OperationStage::Settled,
                            failure: Some(guest::FailureCode::DownFailed),
                            restored_previous: false,
                        },
                    },
                )
                .await;
                continue;
            }
            if refusal {
                fake_compose_reply(
                    &mut peer,
                    Resp::ComposeRejected {
                        id,
                        code: if desired == guest::Desired::Down {
                            guest::RejectCode::StoreFailure
                        } else {
                            guest::RejectCode::JournalFull
                        },
                        rule: None,
                    },
                )
                .await;
                continue;
            }
            let mut id = id;
            if kind == guest::OperationKind::Down {
                // The container view may already be empty while the generated network
                // still exists. Only the guest can verify both inventories.
                for state in [
                    guest::OperationState::Running,
                    guest::OperationState::Ambiguous,
                ] {
                    fake_compose_reply(
                        &mut peer,
                        Resp::ComposeOperationState {
                            id,
                            operation: guest::OperationView {
                                operation_id: operation_id.clone(),
                                project_id: project.into(),
                                revision,
                                kind,
                                stage: guest::OperationStage::Removing,
                                state,
                                failure: None,
                                restored_previous: false,
                            },
                        },
                    )
                    .await;
                    let (next_id, lookup) = match fake_compose_read(&mut peer).await {
                        Req::ComposeOperation { id, operation_id }
                            if state == guest::OperationState::Running =>
                        {
                            (id, operation_id)
                        }
                        Req::ComposeReconcile { id, operation_id }
                            if state == guest::OperationState::Ambiguous =>
                        {
                            (id, operation_id)
                        }
                        _ => panic!("Down requires durable network and container absence"),
                    };
                    assert_eq!(lookup, operation_id);
                    id = next_id;
                }
            }
            partial_down = false;
            desired = next;
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: guest::OperationView {
                        operation_id,
                        kind,
                        project_id: project.into(),
                        revision,
                        state: guest::OperationState::Succeeded,
                        stage: guest::OperationStage::Settled,
                        failure: None,
                        restored_previous: false,
                    },
                },
            )
            .await;
            let Req::ComposeStatus { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("settlement observation")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeProjectStatus {
                    id,
                    project: status(desired),
                },
            )
            .await;
        }
    });
    let channel = crate::vm::guest::ComposeChannel::negotiate(host, boot, &h.supervisor().cancel)
        .await
        .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();
    for _ in 0..7 {
        let replay = call(&a, "compose_deploy", args.clone()).await;
        assert_eq!(replay["operation_id"], accepted["operation_id"]);
        assert_eq!(replay["state"], "unresolved");
        until(|| {
            h.supervisor()
                .gate
                .lock()
                .unwrap()
                .compose_active
                .lock()
                .unwrap()
                .is_empty()
        })
        .await;
    }
    // Fill the normal admission budget with retained terminal receipts. Roll back
    // this pressure fixture after checking the Stop reserve and expiry maintenance.
    store.transact(|tx| {
        tx.execute_batch("SAVEPOINT pressure")?;
        tx.execute("WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<239)
                INSERT INTO vm_compose_operations(id,principal,request,vm,project,generation,boot,kind,release,revision,valid_through_ms,secret_refs,closed)
                SELECT randomblob(16),principal,randomblob(16),vm,project,generation,boot,kind,release,revision,valid_through_ms,secret_refs,'refused'
                FROM vm_compose_operations,seq WHERE id=?1",[pinned.id])?;
        let key=RequestId::parse(&key(181)).unwrap();
        let mut request=compose::Mutation {key,kind:compose::Kind::Start,release:None,target:target.clone()};
        assert!(matches!(db::admit(tx,"alpha",&request,generation,boot,UTC)?,Err(compose::Fault::ReplayFull)));
        request.kind=compose::Kind::Stop;
        // Consume every ordinary cleanup slot, including repeated terminal refusals.
        for nonce in 181..197 {
            request.key=RequestId::parse(&format!("{UTC:016x}{nonce:016x}")).unwrap();
            let cleanup=db::admit(tx,"alpha",&request,generation,boot,UTC)?.unwrap();
            assert!(!tx.query_row("SELECT emergency FROM vm_compose_operations WHERE id=?1",[cleanup.id],|r|r.get::<_,bool>(0))?);
            db::close(tx,&cleanup,"refused",UTC)?;
        }
        let rollback=RequestId::parse(&format!("{:016x}{:016x}",UTC-1,900)).unwrap();
        let legacy=crate::store::vm::Binding {principal:"alpha",key:rollback,subject:crate::vm::Subject::Vm(vm_id),action:crate::vm::Action::Stop as i64};
        assert!(matches!(legacy.replay(tx,UTC-1,false)?,Ok(None)));
        let first_spare=RequestId::parse(&format!("{UTC:016x}{:016x}",197)).unwrap();
        request.key=first_spare;
        let emergency=db::admit(tx,"alpha",&request,generation,boot,UTC)?.unwrap();
        assert_eq!(db::replay(tx,"alpha",first_spare.key)?.unwrap().id,emergency.id);
        db::close(tx,&emergency,"refused",UTC)?;
        request.key=RequestId::parse(&format!("{:016x}{:016x}",UTC-1,198)).unwrap();
        let replacement=db::admit(tx,"alpha",&request,generation,boot,UTC-1)?.unwrap();
        assert!(matches!(legacy.replay(tx,UTC-1,false)?,Ok(None)));
        assert_ne!(replacement.id,emergency.id);
        assert!(db::replay(tx,"alpha",key.key)?.is_some());
        assert_eq!(tx.query_row("SELECT count(*) FROM vm_compose_operations WHERE emergency=1",[],|r|r.get::<_,i64>(0))?,1);
        assert!(db::replay(tx,"alpha",first_spare.key)?.is_none());
        db::close(tx,&replacement,"refused",UTC)?;
        request.key=first_spare;
        assert!(matches!(db::admit(tx,"alpha",&request,generation,boot,UTC)?,Err(compose::Fault::StaleKey)));
        let later=UTC+crate::vm::RETRY_WINDOW_MS+1;
        let fresh=RequestId::parse(&format!("{later:016x}{:016x}",182)).unwrap();
        // Positive boot retirement releases the lease; simulate completed stop/start.
        tx.execute("UPDATE vm_static_instances SET state=1 WHERE id=?1",[vm_id])?;
        tx.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1",[vm_id])?;
        db::register_boot(tx,vm_id,generation,boot+1)?;
        request.key=fresh;
        request.kind=compose::Kind::Deploy;
        request.release=Some(pinned.release);
        let next=db::admit(tx,"alpha",&request,generation,boot+1,later)?.unwrap();
        assert_eq!(next.revision,pinned.revision+1);
        db::close(tx,&next,"refused",later)?;
        request.key=key;
        assert!(matches!(db::admit(tx,"alpha",&request,generation,boot+1,UTC)?,Err(compose::Fault::StaleKey)));
        tx.execute_batch("ROLLBACK TO pressure; RELEASE pressure")?;
        Ok(())
    }).unwrap();
    let settled = call(&a, "compose_deploy", args.clone()).await;
    assert_eq!(settled["operation_id"], operation_id);
    assert_eq!(settled["state"], "succeeded");
    let logs = call(
        &a,
        "compose_logs",
        json!({"vm_id":vm,"project_id":project,"limit":1}),
    )
    .await;
    assert_eq!(logs["reason"], "not_ready");
    assert!(!logs.to_string().contains("canary"));
    for (index, (tool, state)) in [
        ("compose_stop", "refused"),
        ("compose_down", "failed"),
        ("compose_stop", "succeeded"),
        ("compose_start", "secret_failed"),
        ("compose_start", "secret_failed"),
        ("compose_start", "succeeded"),
        ("compose_down", "failed"),
        ("compose_down", "succeeded"),
        ("compose_stop", "unresolved"),
    ]
    .into_iter()
    .enumerate()
    {
        let args = json!({"vm_id":vm,"project_id":project,"request_id":key(130+index as u64)});
        let begun = call(&a, tool, args.clone()).await;
        assert_eq!(begun["state"], "pending");
        until(|| {
            h.supervisor()
                .gate
                .lock()
                .unwrap()
                .compose_active
                .lock()
                .unwrap()
                .is_empty()
        })
        .await;
        let outcome = call(&a, tool, args).await;
        assert_eq!(outcome["operation_id"], begun["operation_id"]);
        assert_eq!(outcome["state"], state);
    }
    second.await.unwrap();
    let stopped = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(199)})).await;
    assert_eq!(terminal(&a, &stopped).await["state"], "succeeded");
    let retired = call(
        &a,
        "compose_stop",
        json!({"vm_id":vm,"project_id":project,"request_id":key(138)}),
    )
    .await;
    let audit = call(&a, "list_activity", json!({"limit":50})).await;
    let rows = audit["activities"].as_array().unwrap();
    let matching = rows
        .iter()
        .filter(|row| row["operation_id"] == accepted["operation_id"])
        .collect::<Vec<_>>();
    assert_eq!(matching.len(), 1);
    assert_eq!(matching[0]["action"], "compose_deploy");
    assert_eq!(matching[0]["state"], "succeeded");
    assert!(
        rows.iter()
            .any(|r| r["action"] == "compose_deploy" && r["reason"] == "invalid")
    );
    assert!(
        rows.iter()
            .any(|r| r["operation_id"] == retired["operation_id"] && r["state"] == "interrupted")
    );
    let foreign = call(&b, "list_activity", json!({"limit":50})).await;
    assert!(
        foreign["activities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "compose_deploy"
                && r["reason"] == "not_found"
                && r["vm_id"].is_null())
    );
    assert_eq!(retired["state"], "retired_boot");
    assert!(retired["receipt"].is_null());
    let restarted = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(200)})).await;
    assert_eq!(
        terminal_static_start(&a, &restarted).await["state"],
        "succeeded"
    );
    store
        .transact(|tx| {
            assert!(db::register_boot(tx, vm_id, generation, boot).is_err());
            db::register_boot(tx, vm_id, generation, boot + 1)?;
            assert!(db::register_boot(tx, vm_id, generation, boot + 2).is_err());
            let old = db::replay(tx, "alpha", parse_id(key(138).as_str()).unwrap())?.unwrap();
            assert!(db::mark_sent(tx, &old).is_err());
            Ok(())
        })
        .unwrap();
    let status = call(
        &a,
        "compose_status",
        json!({"vm_id":vm,"project_id":project}),
    )
    .await;
    assert_eq!(status["desired"], "down");
    assert_eq!(status["current_boot"], false);
    assert_eq!(status["observed"]["observation"], "recorded");
    assert!(status["operation_id"].is_null());
    store
        .transact(|tx| {
            assert_eq!(
                crate::store::vm::count(tx, "SELECT sum(charge) FROM vm_compose_volumes", [])?,
                1
            );
            assert_eq!(
                crate::store::vm::count(tx, "SELECT count(*) FROM vm_compose_operations", [])?,
                10
            );
            Ok(())
        })
        .unwrap();
    drop(a);
    drop(b);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|_| {}).await;
    let a = h.client(0).await;
    assert_eq!(call(&a, "compose_deploy", args).await, settled);
    drop(a);
    h.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    for entry in fs::read_dir(h.temp.path()).unwrap().flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("activity.sqlite3")
            && entry.path().is_file()
        {
            bytes.extend(fs::read(entry.path()).unwrap());
        }
    }
    for projection in [&accepted, &settled, &status, &logs] {
        bytes.extend(serde_json::to_vec(projection).unwrap());
    }
    let encoded = guest::encode_base64(CANARY);
    assert!(!bytes.windows(CANARY.len()).any(|window| window == CANARY));
    assert!(
        !bytes
            .windows(encoded.len())
            .any(|window| window == encoded.as_bytes())
    );
}
