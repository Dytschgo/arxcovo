use crate::store::vm::compose as journey_store;
use arx_guest::compose::{
    self as journey_guest, ComposeRequest as JourneyReq, ComposeResponse as JourneyResp,
};

struct FakeDpapi;
const COMPOSE_JOURNEY_CANARY: &[u8] = b"fixture-compose-custody-canary";
impl crate::vm::compose_secrets::SecretSource for FakeDpapi {
    fn open(&self, reference: Id) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        anyhow::ensure!(reference == [0x44; 16]);
        Ok(zeroize::Zeroizing::new(COMPOSE_JOURNEY_CANARY.to_vec()))
    }
}

fn enroll_compose_journey(
    store: &crate::store::vm::VmStore,
    vm: &Value,
    project: &str,
    release_id: &str,
) -> (Id, compose::Target, String) {
    let mut second_release = json!({
        "vm_id":vm, "release_id":release_id,
        "manifest":{
            "schema":journey_guest::MANIFEST_SCHEMA,"project_id":project,
            "volumes":[{"name":"data","uid":10001,"gid":10001}],"secrets":["password"],
            "services":[{"name":"api","image":format!("example.invalid/api@sha256:{}", "a".repeat(64)),
                "platform":journey_guest::PLATFORM,"uid":10001,"gid":10001,"read_only_rootfs":true,"http_port":8080,"health_path":"/health",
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
    journey_store::enroll(store, &[enrollment, other.enroll().unwrap()]).unwrap();
    let generation = store
        .transact(|tx| journey_store::boot(tx, "alpha", &target))
        .unwrap()
        .unwrap();
    (generation, target, digest)
}

async fn stage_initial_deploy(
    peer: &mut DuplexStream,
    boot: u64,
    project: &str,
    expected_digest: &str,
) -> String {
    fake_compose_hello(peer, boot).await;
    let JourneyReq::ComposeOperation { id, .. } = fake_compose_read(peer).await else {
        panic!("operation query must precede submission")
    };
    fake_compose_reply(
        peer,
        JourneyResp::ComposeRejected {
            id,
            code: journey_guest::RejectCode::UnknownOperation,
            rule: None,
        },
    )
    .await;
    let JourneyReq::ComposeStatus { id, project_id } = fake_compose_read(peer).await else {
        panic!("status query before submission")
    };
    assert_eq!(project_id, project);
    fake_compose_reply(
        peer,
        JourneyResp::ComposeRejected {
            id,
            code: journey_guest::RejectCode::UnknownProject,
            rule: None,
        },
    )
    .await;
    let JourneyReq::ComposeStageBegin {
        id,
        digest,
        total_bytes,
        chunks,
    } = fake_compose_read(peer).await
    else {
        panic!("stage begin")
    };
    assert_eq!(digest, expected_digest);
    assert_eq!(chunks, 1);
    fake_compose_reply(
        peer,
        JourneyResp::ComposeStageProgress {
            id,
            digest: digest.clone(),
            received_bytes: 0,
            next_index: 0,
        },
    )
    .await;
    let JourneyReq::ComposeStageChunk {
        id,
        index: 0,
        digest: chunk_digest,
        ..
    } = fake_compose_read(peer).await
    else {
        panic!("stage chunk")
    };
    assert_eq!(chunk_digest, digest);
    fake_compose_reply(
        peer,
        JourneyResp::ComposeStageProgress {
            id,
            digest: digest.clone(),
            received_bytes: total_bytes,
            next_index: 1,
        },
    )
    .await;
    let JourneyReq::ComposeStageCommit {
        id,
        digest: commit_digest,
    } = fake_compose_read(peer).await
    else {
        panic!("stage commit")
    };
    assert_eq!(commit_digest, digest);
    fake_compose_reply(
        peer,
        JourneyResp::ComposeReleaseStaged {
            id,
            digest: digest.clone(),
            project_id: project.into(),
        },
    )
    .await;
    digest
}

async fn accept_initial_deploy(
    peer: &mut DuplexStream,
    boot: u64,
    project: &str,
    digest: String,
) -> String {
    let JourneyReq::ComposeSecretPut {
        id,
        generation,
        project_id,
        digest: bound_digest,
        slot,
        epoch,
        data,
        ..
    } = fake_compose_read(peer).await
    else {
        panic!("private secret delivery")
    };
    let reference =
        journey_guest::SecretText::new(journey_guest::encode_base64(COMPOSE_JOURNEY_CANARY));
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
        peer,
        JourneyResp::ComposeSecretAccepted {
            id,
            project_id,
            digest: digest.clone(),
            slot,
            epoch,
            recreate: None,
        },
    )
    .await;
    let JourneyReq::ComposeDeploy {
        operation_id,
        project_id,
        revision,
        digest: released,
        ..
    } = fake_compose_read(peer).await
    else {
        panic!("one deploy")
    };
    assert_eq!(
        (project_id.as_str(), revision, released.as_str()),
        (project, 1, digest.as_str())
    );
    operation_id
}

async fn assert_deploy_pending(
    a: &Client,
    b: &Client,
    vm: &Value,
    project: &str,
    args: &Value,
    store: &crate::store::vm::VmStore,
    effect_seen: tokio::sync::oneshot::Receiver<String>,
) -> (Value, compose::Intent, String) {
    let mut extras = args.clone();
    extras["extra"] = json!(true);
    let invalid = call(a, "compose_deploy", extras).await;
    assert!(invalid["operation_id"].is_null());
    let mut legacy_key = args.clone();
    legacy_key["request_id"] = json!(key(122));
    assert_eq!(
        call(a, "compose_deploy", legacy_key).await["reason"],
        "key_collision"
    );
    let accepted = call(a, "compose_deploy", args.clone()).await;
    assert_eq!(accepted["state"], "pending");
    for (field, value) in [
        ("vm_id", json!(key(141))),
        ("project_id", json!("another")),
        ("release_id", json!(hex::encode([0x43; 16]))),
    ] {
        let mut changed = args.clone();
        changed[field] = value;
        assert_eq!(
            call(a, "compose_deploy", changed).await["reason"],
            "key_collision"
        );
    }
    assert_eq!(
        call(a, "vm_start", json!({"vm_id":vm,"request_id":key(125)})).await["reason"],
        "key_collision"
    );
    let pinned = store
        .transact(|tx| journey_store::replay(tx, "alpha", parse_id(key(125).as_str()).unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(pinned.secrets.len(), 1);
    assert_eq!(pinned.secrets[0].reference, [0x44; 16]);
    assert_eq!(pinned.secrets[0].epoch, 7);
    let operation_id = effect_seen.await.unwrap();
    assert_eq!(accepted["operation_id"], operation_id);
    assert_eq!(
        call(b, "compose_deploy", args.clone()).await["reason"],
        "not_found"
    );
    assert_eq!(
        call(
            a,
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
            a,
            "compose_down",
            json!({
                "vm_id":vm,"project_id":project,"request_id":key(126)
            })
        )
        .await["reason"],
        "busy"
    );
    (accepted, pinned, operation_id)
}

async fn answer_deploy_replays(
    peer: &mut DuplexStream,
    project: &str,
    recovered_operation: &str,
    revision: u64,
) {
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
        let JourneyReq::ComposeOperation { id, operation_id } = fake_compose_read(peer).await
        else {
            panic!("replay must query")
        };
        assert_eq!(operation_id, recovered_operation);
        if case == "unknown" {
            fake_compose_reply(
                peer,
                JourneyResp::ComposeRejected {
                    id,
                    code: journey_guest::RejectCode::UnknownOperation,
                    rule: None,
                },
            )
            .await;
            continue;
        }
        fake_compose_reply(
            peer,
            JourneyResp::ComposeOperationState {
                id,
                operation: journey_guest::OperationView {
                    operation_id: if case == "wrong_operation" {
                        hex::encode([0xff; 16])
                    } else {
                        operation_id
                    },
                    kind: journey_guest::OperationKind::Deploy,
                    project_id: project.into(),
                    revision: 1,
                    state: journey_guest::OperationState::Succeeded,
                    stage: if case == "wrong_stage" {
                        journey_guest::OperationStage::Applying
                    } else {
                        journey_guest::OperationStage::Settled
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
        let JourneyReq::ComposeStatus { id, .. } = fake_compose_read(peer).await else {
            panic!("attributed state required")
        };
        fake_compose_reply(
            peer,
            JourneyResp::ComposeProjectStatus {
                id,
                project: journey_guest::ProjectView {
                    project_id: project.into(),
                    desired: journey_guest::Desired::Started,
                    committed_revision,
                    previous_revision: None,
                    recovery_required: false,
                    running_operation: None,
                    observation: if case == "recorded" {
                        journey_guest::Observation::Recorded
                    } else {
                        journey_guest::Observation::Live
                    },
                    services: vec![journey_guest::ServiceView {
                        name: "api".into(),
                        state: journey_guest::ServiceState::Running,
                        health: if case == "unhealthy" {
                            journey_guest::HealthState::Unhealthy
                        } else {
                            journey_guest::HealthState::None
                        },
                        revision: Some(1),
                    }],
                },
            },
        )
        .await;
    }
}

async fn answer_compose_log_read(peer: &mut DuplexStream, project: &str) {
    let JourneyReq::ComposeLogs {
        id,
        cursor: 0,
        limit: 1,
        ..
    } = fake_compose_read(peer).await
    else {
        panic!("bounded log read")
    };
    fake_compose_reply(
        peer,
        JourneyResp::ComposeLogPage {
            id,
            next_cursor: 2,
            entries: vec![journey_guest::LogEntry {
                seq: 1,
                unix_s: 4,
                project_id: project.into(),
                event: journey_guest::LogEvent::Promoted,
                service: Some("canary".into()),
                failure: None,
            }],
        },
    )
    .await;
}

fn journey_project_status(
    project: &str,
    revision: u64,
    desired: journey_guest::Desired,
) -> journey_guest::ProjectView {
    journey_guest::ProjectView {
        project_id: project.into(),
        desired,
        committed_revision: Some(revision),
        previous_revision: None,
        recovery_required: false,
        running_operation: None,
        observation: journey_guest::Observation::Live,
        services: if desired == journey_guest::Desired::Down {
            vec![]
        } else {
            vec![journey_guest::ServiceView {
                name: "api".into(),
                revision: Some(revision),
                state: if desired == journey_guest::Desired::Started {
                    journey_guest::ServiceState::Running
                } else {
                    journey_guest::ServiceState::Exited
                },
                health: journey_guest::HealthState::None,
            }]
        },
    }
}

async fn answer_lifecycle_preflight(
    peer: &mut DuplexStream,
    project: &str,
    revision: u64,
    desired: journey_guest::Desired,
    partial_down: bool,
) -> String {
    let JourneyReq::ComposeOperation { id, operation_id } = fake_compose_read(peer).await else {
        panic!("initial lookup")
    };
    fake_compose_reply(
        peer,
        JourneyResp::ComposeRejected {
            id,
            code: journey_guest::RejectCode::UnknownOperation,
            rule: None,
        },
    )
    .await;
    let JourneyReq::ComposeStatus { id, .. } = fake_compose_read(peer).await else {
        panic!("preflight")
    };
    fake_compose_reply(
        peer,
        JourneyResp::ComposeProjectStatus {
            id,
            project: {
                let mut view = journey_project_status(project, revision, desired);
                view.recovery_required = partial_down;
                view
            },
        },
    )
    .await;
    operation_id
}

async fn answer_start_secret(
    peer: &mut DuplexStream,
    refusal: bool,
    rejected_secret: &mut bool,
    revision: u64,
) -> bool {
    let JourneyReq::ComposeSecretPut {
        operation_id: secret_operation,
        id,
        project_id,
        digest,
        slot,
        epoch,
        ..
    } = fake_compose_read(peer).await
    else {
        panic!("start redelivery")
    };
    if refusal && *rejected_secret {
        fake_compose_reply(
            peer,
            JourneyResp::ComposeRejected {
                id,
                code: journey_guest::RejectCode::StaleEpoch,
                rule: None,
            },
        )
        .await;
        return false;
    }
    if refusal {
        *rejected_secret = true;
        fake_compose_reply(
            peer,
            JourneyResp::ComposeOperationState {
                id,
                operation: journey_guest::OperationView {
                    project_id,
                    kind: journey_guest::OperationKind::SecretPut,
                    operation_id: secret_operation,
                    revision,
                    stage: journey_guest::OperationStage::Settled,
                    state: journey_guest::OperationState::Failed,
                    failure: Some(journey_guest::FailureCode::NotApplied),
                    restored_previous: false,
                },
            },
        )
        .await;
        return false;
    }
    fake_compose_reply(
        peer,
        JourneyResp::ComposeSecretAccepted {
            id,
            project_id,
            digest,
            slot,
            epoch,
            recreate: None,
        },
    )
    .await;
    true
}

async fn prove_compose_down(
    peer: &mut DuplexStream,
    mut id: u32,
    operation_id: &str,
    project: &str,
    revision: u64,
    kind: journey_guest::OperationKind,
) -> u32 {
    // The container view may already be empty while the generated network
    // still exists. Only the guest can verify both inventories.
    for state in [
        journey_guest::OperationState::Running,
        journey_guest::OperationState::Ambiguous,
    ] {
        fake_compose_reply(
            peer,
            JourneyResp::ComposeOperationState {
                id,
                operation: journey_guest::OperationView {
                    operation_id: operation_id.to_owned(),
                    project_id: project.into(),
                    revision,
                    kind,
                    stage: journey_guest::OperationStage::Removing,
                    state,
                    failure: None,
                    restored_previous: false,
                },
            },
        )
        .await;
        let (next_id, lookup) = match fake_compose_read(peer).await {
            JourneyReq::ComposeOperation { id, operation_id }
                if state == journey_guest::OperationState::Running =>
            {
                (id, operation_id)
            }
            JourneyReq::ComposeReconcile { id, operation_id }
                if state == journey_guest::OperationState::Ambiguous =>
            {
                (id, operation_id)
            }
            _ => panic!("Down requires durable network and container absence"),
        };
        assert_eq!(lookup, operation_id);
        id = next_id;
    }
    id
}

async fn read_journey_lifecycle_command(
    peer: &mut DuplexStream,
    kind: journey_guest::OperationKind,
) -> (u32, String, journey_guest::Desired) {
    match fake_compose_read(peer).await {
        JourneyReq::ComposeStart {
            id, operation_id, ..
        } if kind == journey_guest::OperationKind::Start => {
            (id, operation_id, journey_guest::Desired::Started)
        }
        JourneyReq::ComposeStop {
            id, operation_id, ..
        } if kind == journey_guest::OperationKind::Stop => {
            (id, operation_id, journey_guest::Desired::Stopped)
        }
        JourneyReq::ComposeDown {
            id, operation_id, ..
        } if kind == journey_guest::OperationKind::Down => {
            (id, operation_id, journey_guest::Desired::Down)
        }
        _ => panic!("lifecycle attribution"),
    }
}

async fn answer_compose_lifecycle(peer: &mut DuplexStream, project: &str, revision: u64) {
    let mut desired = journey_guest::Desired::Started;
    let mut partial_down = false;
    let mut rejected_secret = false;
    for (kind, refusal) in [
        (journey_guest::OperationKind::Stop, true),
        (journey_guest::OperationKind::Down, true),
        (journey_guest::OperationKind::Stop, false),
        (journey_guest::OperationKind::Start, true),
        (journey_guest::OperationKind::Start, true),
        (journey_guest::OperationKind::Start, false),
        (journey_guest::OperationKind::Down, true),
        (journey_guest::OperationKind::Down, false),
        (journey_guest::OperationKind::Stop, true),
    ] {
        let operation_id =
            answer_lifecycle_preflight(peer, project, revision, desired, partial_down).await;
        if kind == journey_guest::OperationKind::Start
            && !answer_start_secret(peer, refusal, &mut rejected_secret, revision).await
        {
            continue;
        }
        let (id, echo, next) = read_journey_lifecycle_command(peer, kind).await;
        assert_eq!(echo, operation_id);
        if refusal && kind == journey_guest::OperationKind::Down {
            partial_down = true;
            fake_compose_reply(
                peer,
                JourneyResp::ComposeOperationState {
                    id,
                    operation: journey_guest::OperationView {
                        operation_id,
                        kind,
                        project_id: project.into(),
                        revision,
                        state: journey_guest::OperationState::Failed,
                        stage: journey_guest::OperationStage::Settled,
                        failure: Some(journey_guest::FailureCode::DownFailed),
                        restored_previous: false,
                    },
                },
            )
            .await;
            continue;
        }
        if refusal {
            fake_compose_reply(
                peer,
                JourneyResp::ComposeRejected {
                    id,
                    code: if desired == journey_guest::Desired::Down {
                        journey_guest::RejectCode::StoreFailure
                    } else {
                        journey_guest::RejectCode::JournalFull
                    },
                    rule: None,
                },
            )
            .await;
            continue;
        }
        let mut id = id;
        if kind == journey_guest::OperationKind::Down {
            id = prove_compose_down(peer, id, &operation_id, project, revision, kind).await;
        }
        partial_down = false;
        desired = next;
        fake_compose_reply(
            peer,
            JourneyResp::ComposeOperationState {
                id,
                operation: journey_guest::OperationView {
                    operation_id,
                    kind,
                    project_id: project.into(),
                    revision,
                    state: journey_guest::OperationState::Succeeded,
                    stage: journey_guest::OperationStage::Settled,
                    failure: None,
                    restored_previous: false,
                },
            },
        )
        .await;
        let JourneyReq::ComposeStatus { id, .. } = fake_compose_read(peer).await else {
            panic!("settlement observation")
        };
        fake_compose_reply(
            peer,
            JourneyResp::ComposeProjectStatus {
                id,
                project: journey_project_status(project, revision, desired),
            },
        )
        .await;
    }
}

fn assert_compose_cleanup_reserve(
    store: &crate::store::vm::VmStore,
    vm_id: Id,
    target: &compose::Target,
    generation: Id,
    boot: u64,
    pinned: &compose::Intent,
) {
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
        assert!(matches!(journey_store::admit(tx,"alpha",&request,generation,boot,UTC)?,Err(compose::Fault::ReplayFull)));
        request.kind=compose::Kind::Stop;
        // Consume every ordinary cleanup slot, including repeated terminal refusals.
        for nonce in 181..197 {
            request.key=RequestId::parse(&format!("{UTC:016x}{nonce:016x}")).unwrap();
            let cleanup=journey_store::admit(tx,"alpha",&request,generation,boot,UTC)?.unwrap();
            assert!(!tx.query_row("SELECT emergency FROM vm_compose_operations WHERE id=?1",[cleanup.id],|r|r.get::<_,bool>(0))?);
            journey_store::close(tx,&cleanup,"refused",UTC)?;
        }
        let rollback=RequestId::parse(&format!("{:016x}{:016x}",UTC-1,900)).unwrap();
        let legacy=crate::store::vm::Binding {principal:"alpha",key:rollback,subject:crate::vm::Subject::Vm(vm_id),action:crate::vm::Action::Stop as i64};
        assert!(matches!(legacy.replay(tx,UTC-1,false)?,Ok(None)));
        let first_spare=RequestId::parse(&format!("{UTC:016x}{:016x}",197)).unwrap();
        request.key=first_spare;
        let emergency=journey_store::admit(tx,"alpha",&request,generation,boot,UTC)?.unwrap();
        assert_eq!(journey_store::replay(tx,"alpha",first_spare.key)?.unwrap().id,emergency.id);
        journey_store::close(tx,&emergency,"refused",UTC)?;
        request.key=RequestId::parse(&format!("{:016x}{:016x}",UTC-1,198)).unwrap();
        let replacement=journey_store::admit(tx,"alpha",&request,generation,boot,UTC-1)?.unwrap();
        assert!(matches!(legacy.replay(tx,UTC-1,false)?,Ok(None)));
        assert_ne!(replacement.id,emergency.id);
        assert!(journey_store::replay(tx,"alpha",key.key)?.is_some());
        assert_eq!(tx.query_row("SELECT count(*) FROM vm_compose_operations WHERE emergency=1",[],|r|r.get::<_,i64>(0))?,1);
        assert!(journey_store::replay(tx,"alpha",first_spare.key)?.is_none());
        journey_store::close(tx,&replacement,"refused",UTC)?;
        request.key=first_spare;
        assert!(matches!(journey_store::admit(tx,"alpha",&request,generation,boot,UTC)?,Err(compose::Fault::StaleKey)));
        let later=UTC+crate::vm::RETRY_WINDOW_MS+1;
        let fresh=RequestId::parse(&format!("{later:016x}{:016x}",182)).unwrap();
        // Positive boot retirement releases the lease; simulate completed stop/start.
        tx.execute("UPDATE vm_static_instances SET state=1 WHERE id=?1",[vm_id])?;
        tx.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1",[vm_id])?;
        journey_store::register_boot(tx,vm_id,generation,boot+1)?;
        request.key=fresh;
        request.kind=compose::Kind::Deploy;
        request.release=Some(pinned.release);
        let next=journey_store::admit(tx,"alpha",&request,generation,boot+1,later)?.unwrap();
        assert_eq!(next.revision,pinned.revision+1);
        journey_store::close(tx,&next,"refused",later)?;
        request.key=key;
        assert!(matches!(journey_store::admit(tx,"alpha",&request,generation,boot+1,UTC)?,Err(compose::Fault::StaleKey)));
        tx.execute_batch("ROLLBACK TO pressure; RELEASE pressure")?;
        Ok(())
    }).unwrap();
}

async fn drive_compose_lifecycle(h: &Harness, a: &Client, vm: &Value, project: &str) -> Value {
    let logs = call(
        a,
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
        let begun = call(a, tool, args.clone()).await;
        assert_eq!(begun["state"], "pending");
        wait_for_compose_driver(h).await;
        let outcome = call(a, tool, args).await;
        assert_eq!(outcome["operation_id"], begun["operation_id"]);
        assert_eq!(outcome["state"], state);
    }
    logs
}

async fn assert_retired_compose_boot(
    a: &Client,
    b: &Client,
    vm: &Value,
    project: &str,
    accepted: &Value,
    store: &crate::store::vm::VmStore,
    (vm_id, generation, boot): (Id, Id, u64),
) -> Value {
    let stopped = call(a, "vm_stop", json!({"vm_id":vm,"request_id":key(199)})).await;
    assert_eq!(terminal(a, &stopped).await["state"], "succeeded");
    let retired = call(
        a,
        "compose_stop",
        json!({"vm_id":vm,"project_id":project,"request_id":key(138)}),
    )
    .await;
    let audit = call(a, "list_activity", json!({"limit":50})).await;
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
    let foreign = call(b, "list_activity", json!({"limit":50})).await;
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
    let restarted = call(a, "vm_start", json!({"vm_id":vm,"request_id":key(200)})).await;
    assert_eq!(
        terminal_static_start(a, &restarted).await["state"],
        "succeeded"
    );
    store
        .transact(|tx| {
            assert!(journey_store::register_boot(tx, vm_id, generation, boot).is_err());
            journey_store::register_boot(tx, vm_id, generation, boot + 1)?;
            assert!(journey_store::register_boot(tx, vm_id, generation, boot + 2).is_err());
            let old =
                journey_store::replay(tx, "alpha", parse_id(key(138).as_str()).unwrap())?.unwrap();
            assert!(journey_store::mark_sent(tx, &old).is_err());
            Ok(())
        })
        .unwrap();
    let status = call(
        a,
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
    status
}

fn assert_journey_secrets_absent(h: &Harness, projections: [&Value; 4]) {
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
    for projection in projections {
        bytes.extend(serde_json::to_vec(projection).unwrap());
    }
    let encoded = journey_guest::encode_base64(COMPOSE_JOURNEY_CANARY);
    assert!(
        !bytes
            .windows(COMPOSE_JOURNEY_CANARY.len())
            .any(|window| window == COMPOSE_JOURNEY_CANARY)
    );
    assert!(
        !bytes
            .windows(encoded.len())
            .any(|window| window == encoded.as_bytes())
    );
}

async fn assert_unproved_deploy_replays(h: &Harness, a: &Client, args: &Value, accepted: &Value) {
    for _ in 0..7 {
        let replay = call(a, "compose_deploy", args.clone()).await;
        assert_eq!(replay["operation_id"], accepted["operation_id"]);
        assert_eq!(replay["state"], "unresolved");
        wait_for_compose_driver(h).await;
    }
}

async fn wait_for_compose_driver(h: &Harness) {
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

#[tokio::test]
async fn compose_sdk_lost_reply_is_queried_and_settled_once() {
    let mut h = Harness::start_with_web(false, false, true);
    let a = h.client(0).await;
    let b = h.client(1).await;
    let (vm, _) = enrolled(&h, &a, 120).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let project = "fixture-compose";
    let release_id = hex::encode([0x42; 16]);
    let store = h.supervisor().controller.compose_store();
    let (generation, target, digest) = enroll_compose_journey(store, &vm, project, &release_id);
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
        let digest = stage_initial_deploy(&mut peer, boot, project, &expected_digest).await;
        let operation_id = accept_initial_deploy(&mut peer, boot, project, digest).await;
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
    let (accepted, pinned, operation_id) =
        assert_deploy_pending(&a, &b, &vm, project, &args, store, effect_seen).await;
    a.cancel().await.unwrap();
    close.send(()).unwrap();
    first.await.unwrap();
    wait_for_compose_driver(&h).await;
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
        answer_deploy_replays(&mut peer, project, &recovered_operation, revision).await;
        answer_compose_log_read(&mut peer, project).await;
        answer_compose_lifecycle(&mut peer, project, revision).await;
    });
    let channel = crate::vm::guest::ComposeChannel::negotiate(host, boot, &h.supervisor().cancel)
        .await
        .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();
    assert_unproved_deploy_replays(&h, &a, &args, &accepted).await;
    assert_compose_cleanup_reserve(store, vm_id, &target, generation, boot, &pinned);
    let settled = call(&a, "compose_deploy", args.clone()).await;
    assert_eq!(settled["operation_id"], operation_id);
    assert_eq!(settled["state"], "succeeded");
    let logs = drive_compose_lifecycle(&h, &a, &vm, project).await;
    second.await.unwrap();
    let status = assert_retired_compose_boot(
        &a,
        &b,
        &vm,
        project,
        &accepted,
        store,
        (vm_id, generation, boot),
    )
    .await;
    drop(a);
    drop(b);
    h.shutdown().await.unwrap();
    let mut h = h.reopen(|_| {});
    let a = h.client(0).await;
    assert_eq!(call(&a, "compose_deploy", args).await, settled);
    drop(a);
    h.shutdown().await.unwrap();
    assert_journey_secrets_absent(&h, [&accepted, &settled, &status, &logs]);
}
