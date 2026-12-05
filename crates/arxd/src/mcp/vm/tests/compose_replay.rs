#[tokio::test]
async fn compose_lost_deploy_reconciles_after_verified_restart() {
    compose_retirement(None).await;
}

#[tokio::test]
async fn compose_missing_retired_deploy_allows_stop_and_down_after_reopen() {
    for down in [false, true] {
        compose_retirement(Some((false, down))).await;
    }
}

#[tokio::test]
async fn compose_ambiguous_retired_deploy_allows_stop_and_down_after_reopen() {
    for down in [false, true] {
        compose_retirement(Some((true, down))).await;
    }
}

async fn compose_idle(h: &Harness) {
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

async fn compose_expect_unknown(peer: &mut tokio::io::DuplexStream) -> String {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    let Req::ComposeOperation { id, operation_id } = fake_compose_read(peer).await else {
        panic!("operation lookup")
    };
    fake_compose_reply(
        peer,
        Resp::ComposeRejected {
            id,
            code: g::RejectCode::UnknownOperation,
            rule: None,
        },
    )
    .await;
    operation_id
}

async fn compose_expect_status(
    peer: &mut tokio::io::DuplexStream,
    expected_project: &str,
    view: Option<arx_guest::compose::ProjectView>,
) {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    let Req::ComposeStatus { id, project_id } = fake_compose_read(peer).await else {
        panic!("project observation required")
    };
    assert_eq!(project_id, expected_project);
    fake_compose_reply(
        peer,
        match view {
            Some(project) => Resp::ComposeProjectStatus { id, project },
            None => Resp::ComposeRejected {
                id,
                code: g::RejectCode::UnknownProject,
                rule: None,
            },
        },
    )
    .await;
}

async fn compose_stage_and_deploy(
    peer: &mut tokio::io::DuplexStream,
    expected_project: &str,
) -> (u32, String, arx_guest::compose::OperationView) {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    let Req::ComposeStageBegin {
        id,
        digest,
        total_bytes,
        chunks,
    } = fake_compose_read(peer).await
    else {
        panic!("stage begin")
    };
    fake_compose_reply(
        peer,
        Resp::ComposeStageProgress {
            id,
            digest: digest.clone(),
            received_bytes: total_bytes,
            next_index: chunks,
        },
    )
    .await;
    let Req::ComposeStageCommit {
        id,
        digest: committed,
    } = fake_compose_read(peer).await
    else {
        panic!("stage commit")
    };
    assert_eq!(committed, digest);
    fake_compose_reply(
        peer,
        Resp::ComposeReleaseStaged {
            id,
            digest: digest.clone(),
            project_id: expected_project.into(),
        },
    )
    .await;
    let Req::ComposeDeploy {
        id,
        operation_id,
        project_id,
        revision,
        digest: applied,
    } = fake_compose_read(peer).await
    else {
        panic!("deploy")
    };
    assert_eq!(applied, digest);
    (
        id,
        applied,
        g::OperationView {
            operation_id,
            kind: g::OperationKind::Deploy,
            project_id,
            revision,
            state: g::OperationState::Succeeded,
            stage: g::OperationStage::Settled,
            failure: None,
            restored_previous: false,
        },
    )
}

fn retirement_project_view(project: &str, revision: u64) -> arx_guest::compose::ProjectView {
    use arx_guest::compose as g;
    g::ProjectView {
        project_id: project.into(),
        desired: g::Desired::Started,
        committed_revision: Some(revision),
        previous_revision: revision.checked_sub(1).filter(|r| *r > 0),
        recovery_required: false,
        running_operation: None,
        observation: g::Observation::Live,
        services: vec![g::ServiceView {
            name: "api".into(),
            state: g::ServiceState::Running,
            health: g::HealthState::None,
            revision: Some(revision),
        }],
    }
}

async fn compose_retirement_cleanup_peer(
    mut peer: tokio::io::DuplexStream,
    project: &'static str,
    journal: arx_guest::compose::OperationView,
    ambiguous: bool,
    down: bool,
) {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await else {
        panic!("retired operation lookup")
    };
    assert_eq!(operation_id, journal.operation_id);
    if ambiguous {
        let mut queued = journal.clone();
        queued.stage = g::OperationStage::Queued;
        queued.state = g::OperationState::Ambiguous;
        fake_compose_reply(
            &mut peer,
            Resp::ComposeOperationState {
                id,
                operation: queued,
            },
        )
        .await;
        let Req::ComposeReconcile { id, operation_id } = fake_compose_read(&mut peer).await else {
            panic!("exact retired intent reconciliation")
        };
        assert_eq!(operation_id, journal.operation_id);
        let mut failed = journal.clone();
        failed.state = g::OperationState::Failed;
        failed.failure = Some(g::FailureCode::NotApplied);
        fake_compose_reply(
            &mut peer,
            Resp::ComposeOperationState {
                id,
                operation: failed,
            },
        )
        .await;
    } else {
        fake_compose_reply(
            &mut peer,
            Resp::ComposeRejected {
                id,
                code: g::RejectCode::UnknownOperation,
                rule: None,
            },
        )
        .await;
    }
    compose_expect_status(
        &mut peer,
        project,
        Some(retirement_project_view(project, 1)),
    )
    .await;
    let queried = compose_expect_unknown(&mut peer).await;
    compose_expect_status(
        &mut peer,
        project,
        Some(retirement_project_view(project, 1)),
    )
    .await;
    let (id, op, kind, desired) = match fake_compose_read(&mut peer).await {
        Req::ComposeDown {
            id, operation_id, ..
        } if down => (id, operation_id, g::OperationKind::Down, g::Desired::Down),
        Req::ComposeStop {
            id, operation_id, ..
        } if !down => (
            id,
            operation_id,
            g::OperationKind::Stop,
            g::Desired::Stopped,
        ),
        _ => panic!("fresh cleanup"),
    };
    assert_eq!(op, queried);
    fake_compose_reply(
        &mut peer,
        Resp::ComposeOperationState {
            id,
            operation: g::OperationView {
                operation_id: op,
                kind,
                revision: 1,
                ..journal
            },
        },
    )
    .await;
    compose_expect_status(
        &mut peer,
        project,
        Some(g::ProjectView {
            desired,
            services: Vec::new(),
            ..retirement_project_view(project, 1)
        }),
    )
    .await;
}

async fn compose_retirement_repair_peer(
    mut peer: tokio::io::DuplexStream,
    project: &'static str,
    journal: arx_guest::compose::OperationView,
    revision: u64,
) {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    for proof in [false, true] {
        let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await else {
            panic!("retired deploy lookup")
        };
        assert_eq!(operation_id, journal.operation_id);
        let reply = if proof {
            Resp::ComposeOperationState {
                id,
                operation: journal.clone(),
            }
        } else {
            Resp::ComposeRejected {
                id,
                code: g::RejectCode::StoreFailure,
                rule: None,
            }
        };
        fake_compose_reply(&mut peer, reply).await;
        if proof {
            compose_expect_status(
                &mut peer,
                project,
                Some(retirement_project_view(project, revision)),
            )
            .await;
        }
    }
    let queried = compose_expect_unknown(&mut peer).await;
    compose_expect_status(
        &mut peer,
        project,
        Some(retirement_project_view(project, revision)),
    )
    .await;
    let Req::ComposeStart {
        id,
        operation_id,
        project_id,
    } = fake_compose_read(&mut peer).await
    else {
        panic!("fresh Start after repair")
    };
    assert_eq!(operation_id, queried);
    fake_compose_reply(
        &mut peer,
        Resp::ComposeOperationState {
            id,
            operation: g::OperationView {
                operation_id,
                project_id,
                kind: g::OperationKind::Start,
                revision,
                ..journal
            },
        },
    )
    .await;
    compose_expect_status(
        &mut peer,
        project,
        Some(retirement_project_view(project, revision)),
    )
    .await;
}

fn enrolled_simple_compose_release(vm: &Value, project: &str, tag: u8) -> compose::Enrollment {
    use arx_guest::compose as g;
    let release: compose::ReleaseInput = serde_json::from_value(json!({
        "vm_id": vm,
        "release_id": hex::encode([tag; 16]),
        "manifest": {
            "schema": g::MANIFEST_SCHEMA,
            "project_id": project,
            "volumes": [],
            "secrets": [],
            "services": [{
                "name": "api",
                "image": format!("example.invalid/api@sha256:{}", hex::encode([tag; 32])),
                "platform": g::PLATFORM,
                "uid": 10001, "gid": 10001, "read_only_rootfs": true,
                "environment": [], "mounts": [], "secrets": [],
                "limits": {"cpu_millis": 500, "memory_mib": 512, "pids": 32}
            }]
        }
    }))
    .unwrap();
    release.enroll().unwrap()
}

async fn assert_compose_retirement_second_boot(
    h: Harness,
    vm: &Value,
    project: &'static str,
    target: &compose::Target,
    journal: arx_guest::compose::OperationView,
    ids: (Id, Id, u64),
    cleanup: Option<(bool, bool)>,
) {
    use crate::store::vm::compose as db;
    let (vm_id, generation, boot) = ids;
    let revision = journal.revision;
    let mut h = h.reopen(|_| {}).await;
    let a = h.client(0).await;
    let store = h.supervisor().controller.compose_store();
    let started = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(3022)})).await;
    assert_eq!(
        terminal_static_start(&a, &started).await["state"],
        "succeeded"
    );
    let (host, mut peer) = tokio::io::duplex(65536);
    let second = tokio::spawn(async move {
        fake_compose_hello(&mut peer, boot + 1).await;
        if let Some((ambiguous, down)) = cleanup {
            compose_retirement_cleanup_peer(peer, project, journal, ambiguous, down).await;
        } else {
            compose_retirement_repair_peer(peer, project, journal, revision).await;
        }
    });
    let channel =
        crate::vm::guest::ComposeChannel::negotiate(host, boot + 1, &h.supervisor().cancel)
            .await
            .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();
    let args2 = json!({"vm_id":vm,"project_id":project,"release_id":hex::encode([2_u8;16]),"request_id":key(3012)});
    let fresh = json!({"vm_id":vm,"project_id":project,"request_id":key(3030)});
    if let Some((ambiguous, down)) = cleanup {
        let tool = if down { "compose_down" } else { "compose_stop" };
        assert_eq!(call(&a, tool, fresh.clone()).await["state"], "pending");
        compose_idle(&h).await;
        assert_eq!(call(&a, tool, fresh).await["state"], "succeeded");
        let retired = call(&a, "compose_deploy", args2).await;
        assert_eq!(
            retired["state"],
            if ambiguous {
                "retired_boot"
            } else {
                "not_applied"
            }
        );
    } else {
        for expected in [1, revision] {
            assert_eq!(
                call(&a, "compose_start", fresh.clone()).await["reason"],
                "compose_recovery_required"
            );
            compose_idle(&h).await;
            assert_eq!(
                store
                    .transact(|tx| db::status(tx, "alpha", target))
                    .unwrap()
                    .unwrap()
                    .revision,
                Some(expected)
            );
        }
        assert_eq!(
            call(&a, "compose_deploy", args2).await["state"],
            "retired_boot"
        );
        assert_eq!(
            call(&a, "compose_start", fresh.clone()).await["state"],
            "pending"
        );
        compose_idle(&h).await;
        assert_eq!(call(&a, "compose_start", fresh).await["state"], "succeeded");
    }
    second.await.unwrap();
    drop(a);
    h.shutdown().await.unwrap();
}

async fn compose_retirement(cleanup: Option<(bool, bool)>) {
    use crate::store::vm::compose as db;
    use arx_guest::compose::ComposeResponse as Resp;
    const PROJECT: &str = "reboot-test";

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, _) = enrolled(&h, &a, 3000).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let store = h.supervisor().controller.compose_store();
    let releases = [1_u8, 2].map(|tag| enrolled_simple_compose_release(&vm, PROJECT, tag));
    let target = releases[0].target.clone();
    db::enroll(store, &releases).unwrap();
    let generation = store
        .transact(|tx| db::boot(tx, "alpha", &target))
        .unwrap()
        .unwrap();
    let boot = 41;
    let (host, mut peer) = tokio::io::duplex(65536);
    let first = tokio::spawn(async move {
        fake_compose_hello(&mut peer, boot).await;
        for revision in [1, 2] {
            let queried = compose_expect_unknown(&mut peer).await;
            let current = (revision != 1).then(|| retirement_project_view(PROJECT, 1));
            compose_expect_status(&mut peer, PROJECT, current).await;
            let (id, _, receipt) = compose_stage_and_deploy(&mut peer, PROJECT).await;
            assert_eq!(
                (receipt.revision, receipt.operation_id.as_str()),
                (revision, queried.as_str())
            );
            if revision == 2 {
                return receipt;
            }
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: receipt,
                },
            )
            .await;
            compose_expect_status(
                &mut peer,
                PROJECT,
                Some(retirement_project_view(PROJECT, revision)),
            )
            .await;
        }
        unreachable!()
    });
    let channel = crate::vm::guest::ComposeChannel::negotiate(host, boot, &h.supervisor().cancel)
        .await
        .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();
    let args = |i: u8| json!({"vm_id":vm,"project_id":PROJECT,"release_id":hex::encode([i;16]),"request_id":key(3010+u64::from(i))});
    for i in [1, 2] {
        assert_eq!(
            call(&a, "compose_deploy", args(i)).await["state"],
            "pending"
        );
        compose_idle(&h).await;
    }
    let journal = first.await.unwrap();
    assert_eq!(
        store
            .transact(|tx| db::status(tx, "alpha", &target))
            .unwrap()
            .unwrap()
            .revision,
        Some(1)
    );
    let stopped = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(3021)})).await;
    assert_eq!(terminal(&a, &stopped).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
    assert_compose_retirement_second_boot(
        h,
        &vm,
        PROJECT,
        &target,
        journal,
        (vm_id, generation, boot),
        cleanup,
    )
    .await;
}

#[tokio::test]
async fn compose_first_deploy_residue_cleanup() {
    for restart in [None, Some(false), Some(true)] {
        for down in [false, true] {
            first_deploy_residue(restart, down).await;
        }
    }
}

fn residue_project_view(
    project: &str,
    desired: arx_guest::compose::Desired,
    residue: bool,
    revision: Option<u64>,
) -> arx_guest::compose::ProjectView {
    use arx_guest::compose as g;
    g::ProjectView {
        project_id: project.into(),
        desired,
        committed_revision: revision,
        previous_revision: None,
        observation: g::Observation::Live,
        recovery_required: residue,
        running_operation: None,
        services: if residue || revision.is_some() {
            vec![g::ServiceView {
                name: "api".into(),
                revision: revision.or(Some(1)),
                state: g::ServiceState::Running,
                health: g::HealthState::None,
            }]
        } else {
            vec![]
        },
    }
}

async fn restart_first_deploy_residue_harness(
    mut h: Harness,
    a: Client,
    vm: (&Value, Id, Id, u64),
    project: &'static str,
    op: arx_guest::compose::OperationView,
    ambiguous: bool,
) -> (
    Harness,
    Client,
    tokio::task::JoinHandle<tokio::io::DuplexStream>,
) {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    let (vm, vm_id, generation, boot) = vm;
    let stopped = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(4011)})).await;
    assert_eq!(terminal(&a, &stopped).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
    h = h.reopen(|_| {}).await;
    let a = h.client(0).await;
    let started = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(4012)})).await;
    assert_eq!(
        terminal_static_start(&a, &started).await["state"],
        "succeeded"
    );
    let (host, mut peer) = tokio::io::duplex(65536);
    let hello = tokio::spawn(async move {
        fake_compose_hello(&mut peer, boot + 1).await;
        peer
    });
    let channel =
        crate::vm::guest::ComposeChannel::negotiate(host, boot + 1, &h.supervisor().cancel)
            .await
            .unwrap();
    h.supervisor()
        .compose
        .attach(
            h.supervisor().controller.compose_store(),
            vm_id,
            compose::Session::new(generation, channel),
        )
        .unwrap();
    let mut peer = hello.await.unwrap();
    let recovery = tokio::spawn(async move {
        if ambiguous {
            let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await
            else {
                panic!("retired lookup")
            };
            assert_eq!(operation_id, op.operation_id);
            let queued = g::OperationView {
                state: g::OperationState::Ambiguous,
                stage: g::OperationStage::Queued,
                failure: None,
                ..op.clone()
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: queued,
                },
            )
            .await;
            let Req::ComposeReconcile { id, operation_id } = fake_compose_read(&mut peer).await
            else {
                panic!("retired reconcile")
            };
            assert_eq!(operation_id, op.operation_id);
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: g::OperationView {
                        failure: Some(g::FailureCode::NotApplied),
                        ..op
                    },
                },
            )
            .await;
        } else {
            assert_eq!(compose_expect_unknown(&mut peer).await, op.operation_id);
        }
        compose_expect_status(
            &mut peer,
            project,
            Some(residue_project_view(project, g::Desired::None, true, None)),
        )
        .await;
        peer
    });
    (h, a, recovery)
}

fn assert_first_deploy_expiry_admit(
    store: &crate::store::vm::VmStore,
    target: &compose::Target,
    rel_id: Id,
    generation: Id,
    boot: u64,
) {
    use crate::store::vm::compose as db;
    store
        .transact(|tx| {
            tx.execute_batch("SAVEPOINT after_expiry")?;
            let later = UTC + crate::vm::RETRY_WINDOW_MS + 1;
            let request = compose::Mutation {
                kind: compose::Kind::Down,
                release: None,
                target: target.clone(),
                key: RequestId::parse(&format!("{later:016x}{:016x}", 4020)).unwrap(),
            };
            let cleanup = db::admit(tx, "alpha", &request, generation, boot, later)?.unwrap();
            assert_eq!((cleanup.release, cleanup.revision), (rel_id, 1));
            assert!(db::replay(tx, "alpha", RequestId::parse(&key(4010)).unwrap().key)?.is_none());
            db::mark_sent(tx, &cleanup)?;
            tx.execute(
                "UPDATE vm_compose_operations SET revision=revision+1 WHERE id=?1",
                [cleanup.id],
            )?;
            assert!(db::bind_previous_render(tx, &cleanup, cleanup.revision + 1).is_err());
            db::bind_previous_render(tx, &cleanup, cleanup.revision)?;
            assert_eq!(
                db::replay(tx, "alpha", request.key.key)?.unwrap().revision,
                cleanup.revision
            );
            tx.execute_batch("ROLLBACK TO after_expiry; RELEASE after_expiry")?;
            Ok(())
        })
        .unwrap();
}

async fn assert_first_deploy_cleanup_and_redeploy(
    h: &Harness,
    a: &Client,
    vm: &Value,
    project: &'static str,
    mut peer_task: tokio::task::JoinHandle<tokio::io::DuplexStream>,
    down: bool,
) -> (tokio::io::DuplexStream, arx_guest::compose::Desired) {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    let cleanup = if down { "compose_down" } else { "compose_stop" };
    let args = json!({"vm_id":vm,"project_id":project,"request_id":key(4013)});
    assert_eq!(call(a, cleanup, args.clone()).await["state"], "pending");
    let mut peer = (&mut peer_task).await.unwrap();
    let cleanup_id = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        compose_expect_unknown(&mut peer),
    )
    .await
    .expect("cleanup lookup");
    compose_expect_status(
        &mut peer,
        project,
        Some(residue_project_view(project, g::Desired::None, true, None)),
    )
    .await;
    let (id, operation_id, kind, desired) = match fake_compose_read(&mut peer).await {
        Req::ComposeDown {
            id, operation_id, ..
        } if down => (id, operation_id, g::OperationKind::Down, g::Desired::Down),
        Req::ComposeStop {
            id, operation_id, ..
        } if !down => (
            id,
            operation_id,
            g::OperationKind::Stop,
            g::Desired::Stopped,
        ),
        _ => panic!("uncommitted cleanup"),
    };
    assert_eq!(operation_id, cleanup_id);
    let projection = json!({"vm_id":vm,"project_id":project});
    let pending = call(a, "compose_status", projection.clone()).await;
    assert!(pending["recovery"]["operation_id"].is_string());
    fake_compose_reply(
        &mut peer,
        Resp::ComposeOperationState {
            id,
            operation: g::OperationView {
                operation_id,
                kind,
                project_id: project.into(),
                revision: 1,
                state: g::OperationState::Succeeded,
                stage: g::OperationStage::Settled,
                failure: None,
                restored_previous: false,
            },
        },
    )
    .await;
    compose_expect_status(
        &mut peer,
        project,
        Some(residue_project_view(project, desired, false, None)),
    )
    .await;
    compose_idle(h).await;
    assert_eq!(call(a, cleanup, args).await["state"], "succeeded");
    let clean = call(a, "compose_status", projection).await;
    assert!(clean["revision"].is_null() && clean["recovery"].is_null());
    (peer, desired)
}

async fn assert_first_deploy_redeploy_succeeds(
    h: &Harness,
    a: &Client,
    project: &str,
    peer: &mut tokio::io::DuplexStream,
    desired: arx_guest::compose::Desired,
    deploy_args: &Value,
) {
    use arx_guest::compose::{self as g, ComposeResponse as Resp};
    assert_eq!(
        call(a, "compose_deploy", deploy_args.clone()).await["state"],
        "pending"
    );
    let fresh = compose_expect_unknown(peer).await;
    compose_expect_status(
        peer,
        project,
        Some(residue_project_view(project, desired, false, None)),
    )
    .await;
    let (id, _, receipt) = compose_stage_and_deploy(peer, project).await;
    assert_eq!(
        (receipt.operation_id.as_str(), receipt.revision),
        (fresh.as_str(), 2)
    );
    fake_compose_reply(
        peer,
        Resp::ComposeOperationState {
            id,
            operation: receipt,
        },
    )
    .await;
    compose_expect_status(
        peer,
        project,
        Some(residue_project_view(
            project,
            g::Desired::Started,
            false,
            Some(2),
        )),
    )
    .await;
    compose_idle(h).await;
    assert_eq!(
        call(a, "compose_deploy", deploy_args.clone()).await["state"],
        "succeeded"
    );
}

// None is a same-boot terminal failure. After restart a journal may be
// trimmed (false) or ambiguous (true). Each cleanup is a fresh SDK call.
async fn first_deploy_residue(restart: Option<bool>, down: bool) {
    use crate::store::vm::compose as db;
    use arx_guest::compose::{self as g, ComposeResponse as Resp};
    const PROJECT: &str = "first-same-boot";

    let h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, _) = enrolled(&h, &a, 4000).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let store = h.supervisor().controller.compose_store();
    let rel_id = [0x61_u8; 16];
    let enrolled_rel = enrolled_simple_compose_release(&vm, PROJECT, 0x61);
    let target = enrolled_rel.target.clone();
    db::enroll(store, &[enrolled_rel]).unwrap();
    let generation = store
        .transact(|tx| db::boot(tx, "alpha", &target))
        .unwrap()
        .unwrap();
    let boot = 11_u64;
    let (host, mut peer) = tokio::io::duplex(65536);

    let first = tokio::spawn(async move {
        fake_compose_hello(&mut peer, boot).await;
        let key = compose_expect_unknown(&mut peer).await;
        compose_expect_status(&mut peer, PROJECT, None).await;
        let (id, _, mut op) = compose_stage_and_deploy(&mut peer, PROJECT).await;
        assert_eq!((op.operation_id.as_str(), op.revision), (key.as_str(), 1));
        op.state = g::OperationState::Failed;
        op.failure = Some(g::FailureCode::UpFailed);
        if restart.is_some() {
            return (None, op);
        }
        fake_compose_reply(
            &mut peer,
            Resp::ComposeOperationState {
                id,
                operation: op.clone(),
            },
        )
        .await;
        (Some(peer), op)
    });
    let channel = crate::vm::guest::ComposeChannel::negotiate(host, boot, &h.supervisor().cancel)
        .await
        .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();
    let deploy_args = |n| json!({"vm_id":vm,"project_id":PROJECT,"release_id":hex::encode(rel_id),"request_id":key(n)});
    assert_eq!(
        call(&a, "compose_deploy", deploy_args(4010)).await["state"],
        "pending"
    );
    let (peer, op) = first.await.unwrap();
    compose_idle(&h).await;
    let (mut h, a, peer) = if let Some(ambiguous) = restart {
        restart_first_deploy_residue_harness(
            h,
            a,
            (&vm, vm_id, generation, boot),
            PROJECT,
            op,
            ambiguous,
        )
        .await
    } else {
        (h, a, tokio::spawn(async move { peer.unwrap() }))
    };
    let (mut peer, desired) =
        assert_first_deploy_cleanup_and_redeploy(&h, &a, &vm, PROJECT, peer, down).await;
    assert_first_deploy_expiry_admit(
        h.supervisor().controller.compose_store(),
        &target,
        rel_id,
        generation,
        if restart.is_some() { boot + 1 } else { boot },
    );
    assert_eq!(
        call(&a, "compose_deploy", deploy_args(4010)).await["state"],
        if restart.is_some() {
            "retired_boot"
        } else {
            "failed"
        }
    );
    assert_first_deploy_redeploy_succeeds(&h, &a, PROJECT, &mut peer, desired, &deploy_args(4014))
        .await;
    drop(a);
    h.shutdown().await.unwrap();
}

async fn run_secret_replay_peer(mut peer: tokio::io::DuplexStream, boot: u64, case: &'static str) {
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    fake_compose_hello(&mut peer, boot).await;
    let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await else {
        panic!("lookup first")
    };
    let mut operation = g::OperationView {
        operation_id: operation_id.clone(),
        project_id: if case == "wrong_project" {
            "another"
        } else {
            "api"
        }
        .into(),
        kind: g::OperationKind::SecretPut,
        revision: 0,
        stage: g::OperationStage::Applying,
        state: g::OperationState::Ambiguous,
        failure: None,
        restored_previous: false,
    };
    if matches!(case, "failed" | "after_settle") {
        operation.stage = g::OperationStage::Settled;
        operation.state = if case == "failed" {
            operation.failure = Some(g::FailureCode::NotApplied);
            g::OperationState::Failed
        } else {
            g::OperationState::Succeeded
        };
    }
    let reply = if case == "unknown" {
        Resp::ComposeRejected {
            id,
            code: g::RejectCode::UnknownOperation,
            rule: None,
        }
    } else {
        Resp::ComposeOperationState {
            id,
            operation: operation.clone(),
        }
    };
    fake_compose_reply(&mut peer, reply).await;
    if matches!(case, "after_write" | "after_settle" | "missing_file") {
        let Req::ComposeSecretPut {
            id,
            operation_id: echo,
            project_id,
            digest,
            generation,
            slot,
            epoch,
            data,
        } = fake_compose_read(&mut peer).await
        else {
            panic!("exact compare")
        };
        assert_eq!(echo, operation_id);
        assert_eq!(
            (
                project_id.as_str(),
                digest.as_str(),
                generation,
                slot.as_str(),
                epoch
            ),
            ("api", "a".repeat(64).as_str(), boot, "password", 7)
        );
        assert!(data == g::SecretText::new(g::encode_base64(&[42])));
        let response = if case == "missing_file" {
            operation.stage = g::OperationStage::Settled;
            operation.state = g::OperationState::Failed;
            operation.failure = Some(g::FailureCode::NotApplied);
            Resp::ComposeOperationState { id, operation }
        } else {
            Resp::ComposeSecretAccepted {
                id,
                project_id,
                digest,
                slot,
                epoch,
                recreate: None,
            }
        };
        fake_compose_reply(&mut peer, response).await;
    }
}

#[tokio::test]
async fn compose_secret_replay_proves_only_known_exact_delivery() {
    use crate::vm::compose_secrets::{Delivery, FailedDelivery, SecretSource};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Source(AtomicUsize);
    impl SecretSource for Source {
        fn open(&self, reference: Id) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            assert_eq!(reference, [8; 16]);
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(zeroize::Zeroizing::new(vec![42]))
        }
    }
    let boot = 19;
    let intent = compose::Intent {
        id: [1; 16],
        target: compose::Target {
            vm: [2; 16],
            project: "api".into(),
        },
        generation: [3; 16],
        boot,
        kind: compose::Kind::Deploy,
        release: [4; 16],
        revision: 1,
        sent: false,
        closed: None,
        receipt: None,
        secrets: vec![],
        secret_sent: 1,
        digest: "a".repeat(64),
        bytes: vec![],
    };
    let secret = compose::SecretRef {
        slot: "password".into(),
        epoch: 7,
        reference: [8; 16],
    };
    let delivery = Delivery::new(&intent, &secret, None);
    for case in [
        "unknown",
        "wrong_project",
        "failed",
        "after_write",
        "after_settle",
        "missing_file",
    ] {
        let (host, peer) = tokio::io::duplex(65536);
        let cancel = crate::service::Shutdown::default();
        let task = tokio::spawn(run_secret_replay_peer(peer, boot, case));
        let mut channel = crate::vm::guest::ComposeChannel::negotiate(host, boot, &cancel)
            .await
            .unwrap();
        let source = Source(AtomicUsize::new(0));
        let result = delivery
            .deliver(&source, &mut channel, &cancel, true, || {
                panic!("no new submission")
            })
            .await;
        task.await.unwrap();
        assert_eq!(
            result.is_ok(),
            matches!(case, "after_write" | "after_settle"),
            "{case}"
        );
        assert_eq!(
            result.err().is_some_and(|e| e.is::<FailedDelivery>()),
            matches!(case, "failed" | "missing_file")
        );
        assert_eq!(
            source.0.load(Ordering::SeqCst),
            usize::from(matches!(
                case,
                "after_write" | "after_settle" | "missing_file"
            ))
        );
    }
}

pub(crate) async fn fake_compose_hello(peer: &mut tokio::io::DuplexStream, boot: u64) {
    use arx_guest::compose::{ComposeRequest as Req, ComposeResponse as Resp};
    let Req::ComposeHello {
        version,
        challenge,
        generation,
        capabilities,
    } = fake_compose_read(peer).await
    else {
        panic!("Compose handshake required")
    };
    assert_eq!(generation, boot);
    fake_compose_reply(
        peer,
        Resp::ComposeHelloAck {
            version,
            challenge,
            generation,
            capabilities,
            cleared_staging: 0,
            ambiguous_operations: 0,
        },
    )
    .await;
}

pub(crate) async fn fake_compose_read(
    peer: &mut tokio::io::DuplexStream,
) -> arx_guest::compose::ComposeRequest {
    use tokio::io::AsyncReadExt;
    let raw_size = peer.read_u32().await.unwrap();
    let size = raw_size as usize;
    assert!((1..=arx_guest::protocol::MAX_FRAME).contains(&size));
    let mut frame = zeroize::Zeroizing::new(vec![0; 4 + size]);
    frame[..4].copy_from_slice(&raw_size.to_be_bytes());
    peer.read_exact(&mut frame[4..]).await.unwrap();
    arx_guest::protocol::read_frame(&mut frame.as_slice())
        .unwrap()
        .unwrap()
}

pub(crate) async fn fake_compose_reply(
    peer: &mut tokio::io::DuplexStream,
    reply: arx_guest::compose::ComposeResponse,
) {
    use tokio::io::AsyncWriteExt;
    let mut bytes = Vec::new();
    arx_guest::protocol::write_frame(&mut bytes, &reply).unwrap();
    peer.write_all(&bytes).await.unwrap();
}
