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

async fn compose_retirement(cleanup: Option<(bool, bool)>) {
    use crate::store::vm::compose as db;
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    const PROJECT: &str = "reboot-test";
    fn view(revision: u64) -> g::ProjectView {
        g::ProjectView {
            project_id: PROJECT.into(),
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
    async fn status(peer: &mut tokio::io::DuplexStream, revision: Option<u64>) {
        let Req::ComposeStatus { id, project_id } = fake_compose_read(peer).await else {
            panic!("project observation required")
        };
        assert_eq!(project_id, PROJECT);
        let reply = match revision {
            None => Resp::ComposeRejected {
                id,
                code: g::RejectCode::UnknownProject,
                rule: None,
            },
            Some(r) => Resp::ComposeProjectStatus {
                id,
                project: view(r),
            },
        };
        fake_compose_reply(peer, reply).await;
    }
    async fn unknown(peer: &mut tokio::io::DuplexStream) -> String {
        let Req::ComposeOperation { id, operation_id } = fake_compose_read(peer).await else {
            panic!("query before effect")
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
    async fn idle(h: &Harness) {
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
    fn db_status_revision(
        store: &crate::store::vm::VmStore,
        target: &compose::Target,
    ) -> Option<u64> {
        store
            .transact(|db| db::status(db, "alpha", target))
            .unwrap()
            .unwrap()
            .revision
    }

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, _) = enrolled(&h, &a, 3000).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let store = h.supervisor().controller.compose_store();
    let mut releases = Vec::new();
    for tag in [1_u8, 2] {
        let release:compose::ReleaseInput=serde_json::from_value(json!({"vm_id":vm,"release_id":hex::encode([tag;16]),
            "manifest":{"schema":g::MANIFEST_SCHEMA,"project_id":PROJECT,"volumes":[],"secrets":[],
                "services":[{"name":"api","image":format!("example.invalid/api@sha256:{}",hex::encode([tag;32])),
                    "platform":g::PLATFORM,"uid":10001,"gid":10001,"read_only_rootfs":true,"environment":[],"mounts":[],
                    "secrets":[],"limits":{"cpu_millis":500,"memory_mib":512,"pids":32}}]}})).unwrap();
        releases.push(release.enroll().unwrap());
    }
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
            let queried = unknown(&mut peer).await;
            status(&mut peer, if revision == 1 { None } else { Some(1) }).await;
            let Req::ComposeStageBegin {
                id,
                digest,
                total_bytes,
                chunks,
            } = fake_compose_read(&mut peer).await
            else {
                panic!("stage")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeStageProgress {
                    id,
                    digest: digest.clone(),
                    received_bytes: total_bytes,
                    next_index: chunks,
                },
            )
            .await;
            let Req::ComposeStageCommit { id, .. } = fake_compose_read(&mut peer).await else {
                panic!("stage commit")
            };
            fake_compose_reply(
                &mut peer,
                Resp::ComposeReleaseStaged {
                    id,
                    digest: digest.clone(),
                    project_id: PROJECT.into(),
                },
            )
            .await;
            let Req::ComposeDeploy {
                id,
                operation_id,
                project_id,
                revision: actual,
                digest: applied,
            } = fake_compose_read(&mut peer).await
            else {
                panic!("deploy")
            };
            assert_eq!(
                (actual, applied, operation_id.as_str()),
                (revision, digest, queried.as_str())
            );
            let receipt = g::OperationView {
                operation_id,
                kind: g::OperationKind::Deploy,
                project_id,
                revision,
                state: g::OperationState::Succeeded,
                stage: g::OperationStage::Settled,
                failure: None,
                restored_previous: false,
            };
            if revision == 2 {
                return receipt;
            } // Guest journal survives the dropped transport.
            fake_compose_reply(
                &mut peer,
                Resp::ComposeOperationState {
                    id,
                    operation: receipt,
                },
            )
            .await;
            status(&mut peer, Some(revision)).await;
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
        idle(&h).await;
    }
    let journal = first.await.unwrap();
    let revision = journal.revision;
    assert_eq!(db_status_revision(store, &target), Some(1));
    let stopped = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(3021)})).await;
    assert_eq!(terminal(&a, &stopped).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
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
            let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await
            else {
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
                let Req::ComposeReconcile { id, operation_id } = fake_compose_read(&mut peer).await
                else {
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
            status(&mut peer, Some(1)).await;
            let queried = unknown(&mut peer).await;
            status(&mut peer, Some(1)).await;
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
            let Req::ComposeStatus { id, project_id } = fake_compose_read(&mut peer).await else {
                panic!("cleanup settlement")
            };
            assert_eq!(project_id, PROJECT);
            fake_compose_reply(
                &mut peer,
                Resp::ComposeProjectStatus {
                    id,
                    project: g::ProjectView {
                        desired,
                        services: Vec::new(),
                        ..view(1)
                    },
                },
            )
            .await;
            return;
        }
        for proof in [false, true] {
            let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await
            else {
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
                status(&mut peer, Some(revision)).await;
            }
        }
        let queried = unknown(&mut peer).await;
        status(&mut peer, Some(revision)).await;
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
        status(&mut peer, Some(revision)).await;
    });
    let channel =
        crate::vm::guest::ComposeChannel::negotiate(host, boot + 1, &h.supervisor().cancel)
            .await
            .unwrap();
    h.supervisor()
        .compose
        .attach(store, vm_id, compose::Session::new(generation, channel))
        .unwrap();
    let fresh = json!({"vm_id":vm,"project_id":PROJECT,"request_id":key(3030)});
    if let Some((ambiguous, down)) = cleanup {
        let tool = if down { "compose_down" } else { "compose_stop" };
        assert_eq!(call(&a, tool, fresh.clone()).await["state"], "pending");
        idle(&h).await;
        assert_eq!(call(&a, tool, fresh).await["state"], "succeeded");
        let retired = call(&a, "compose_deploy", args(2)).await;
        assert_eq!(
            retired["state"],
            if ambiguous {
                "retired_boot"
            } else {
                "not_applied"
            }
        );
        second.await.unwrap();
        drop(a);
        h.shutdown().await.unwrap();
        return;
    }
    for expected in [1, revision] {
        assert_eq!(
            call(&a, "compose_start", fresh.clone()).await["reason"],
            "compose_recovery_required"
        );
        idle(&h).await;
        assert_eq!(db_status_revision(store, &target), Some(expected));
    }
    assert_eq!(
        call(&a, "compose_deploy", args(2)).await["state"],
        "retired_boot"
    );
    assert_eq!(
        call(&a, "compose_start", fresh.clone()).await["state"],
        "pending"
    );
    idle(&h).await;
    assert_eq!(call(&a, "compose_start", fresh).await["state"], "succeeded");
    second.await.unwrap();
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn compose_first_deploy_residue_cleanup() {
    for restart in [None, Some(false), Some(true)] {
        for down in [false, true] {
            first_deploy_residue(restart, down).await;
        }
    }
}

// None is a same-boot terminal failure. After restart a journal may be
// trimmed (false) or ambiguous (true). Each cleanup is a fresh SDK call.
async fn first_deploy_residue(restart: Option<bool>, down: bool) {
    use crate::store::vm::compose as db;
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
    use tokio::io::DuplexStream;
    const PROJECT: &str = "first-same-boot";
    async fn idle(h: &Harness) {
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
    fn project(desired: g::Desired, residue: bool, revision: Option<u64>) -> g::ProjectView {
        g::ProjectView {
            project_id: PROJECT.into(),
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
    async fn status(peer: &mut DuplexStream, view: Option<g::ProjectView>) {
        let Req::ComposeStatus { id, project_id } = fake_compose_read(peer).await else {
            panic!("status")
        };
        assert_eq!(project_id, PROJECT);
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
    async fn unknown(peer: &mut DuplexStream) -> String {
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
    async fn deploy(peer: &mut DuplexStream) -> (u32, g::OperationView) {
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
        let Req::ComposeStageCommit { id, digest } = fake_compose_read(peer).await else {
            panic!("stage commit")
        };
        fake_compose_reply(
            peer,
            Resp::ComposeReleaseStaged {
                id,
                digest,
                project_id: PROJECT.into(),
            },
        )
        .await;
        let Req::ComposeDeploy {
            id,
            operation_id,
            revision,
            ..
        } = fake_compose_read(peer).await
        else {
            panic!("deploy")
        };

        (
            id,
            g::OperationView {
                operation_id,
                kind: g::OperationKind::Deploy,
                project_id: PROJECT.into(),
                revision,
                state: g::OperationState::Succeeded,
                stage: g::OperationStage::Settled,
                failure: None,
                restored_previous: false,
            },
        )
    }

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, _) = enrolled(&h, &a, 4000).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let store = h.supervisor().controller.compose_store();
    let rel_id = [0x61_u8; 16];
    let release: compose::ReleaseInput = serde_json::from_value(json!({
        "vm_id": vm,
        "release_id": hex::encode(rel_id),
        "manifest": {
            "schema": g::MANIFEST_SCHEMA,
            "project_id": PROJECT,
            "volumes": [],
            "secrets": [],
            "services": [{
                "name": "api",
                "image": format!("example.invalid/api@sha256:{}", hex::encode([0x61_u8; 32])),
                "platform": g::PLATFORM,
                "uid": 10001,
                "gid": 10001,
                "read_only_rootfs": true,
                "environment": [],
                "mounts": [],
                "secrets": [],
                "limits": {"cpu_millis": 500, "memory_mib": 512, "pids": 32}
            }]
        }
    }))
    .unwrap();
    let enrolled_rel = release.enroll().unwrap();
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
        let key = unknown(&mut peer).await;
        status(&mut peer, None).await;
        let (id, mut op) = deploy(&mut peer).await;
        assert_eq!(op.operation_id, key);
        assert_eq!(op.revision, 1);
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
    idle(&h).await;
    let (a, mut peer) = if let Some(ambiguous) = restart {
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
                assert_eq!(unknown(&mut peer).await, op.operation_id);
            }
            status(&mut peer, Some(project(g::Desired::None, true, None))).await;
            peer
        });
        (a, recovery)
    } else {
        (a, tokio::spawn(async move { peer.unwrap() }))
    };
    let cleanup = if down { "compose_down" } else { "compose_stop" };
    let args = json!({"vm_id":vm,"project_id":PROJECT,"request_id":key(4013)});
    assert_eq!(call(&a, cleanup, args.clone()).await["state"], "pending");
    let mut peer = (&mut peer).await.unwrap();
    let cleanup_id = tokio::time::timeout(std::time::Duration::from_secs(8), unknown(&mut peer))
        .await
        .expect("cleanup lookup");
    status(&mut peer, Some(project(g::Desired::None, true, None))).await;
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
    let projection = json!({"vm_id":vm,"project_id":PROJECT});
    let pending = call(&a, "compose_status", projection.clone()).await;
    assert!(pending["recovery"]["operation_id"].is_string());
    fake_compose_reply(
        &mut peer,
        Resp::ComposeOperationState {
            id,
            operation: g::OperationView {
                operation_id,
                kind,
                project_id: PROJECT.into(),
                revision: 1,
                state: g::OperationState::Succeeded,
                stage: g::OperationStage::Settled,
                failure: None,
                restored_previous: false,
            },
        },
    )
    .await;
    status(&mut peer, Some(project(desired, false, None))).await;
    idle(&h).await;
    assert_eq!(call(&a, cleanup, args).await["state"], "succeeded");
    let clean = call(&a, "compose_status", projection).await;
    assert!(clean["revision"].is_null() && clean["recovery"].is_null());
    // Exercise admission after the failed Deploy and its cleanup have both
    // aged out. The project retains the rendered binding independently.
    h.supervisor()
        .controller
        .compose_store()
        .transact(|tx| {
            tx.execute_batch("SAVEPOINT after_expiry")?;
            let later = UTC + crate::vm::RETRY_WINDOW_MS + 1;
            let request = compose::Mutation {
                kind: compose::Kind::Down,
                release: None,
                target: target.clone(),
                key: RequestId::parse(&format!("{later:016x}{:016x}", 4020)).unwrap(),
            };
            let cleanup = db::admit(
                tx,
                "alpha",
                &request,
                generation,
                if restart.is_some() { boot + 1 } else { boot },
                later,
            )?
            .unwrap();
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
    assert_eq!(
        call(&a, "compose_deploy", deploy_args(4010)).await["state"],
        if restart.is_some() {
            "retired_boot"
        } else {
            "failed"
        }
    );
    assert_eq!(
        call(&a, "compose_deploy", deploy_args(4014)).await["state"],
        "pending"
    );
    let fresh = unknown(&mut peer).await;
    status(&mut peer, Some(project(desired, false, None))).await;
    let (id, receipt) = deploy(&mut peer).await;
    assert_eq!(receipt.operation_id, fresh);
    assert_eq!(receipt.revision, 2);
    fake_compose_reply(
        &mut peer,
        Resp::ComposeOperationState {
            id,
            operation: receipt,
        },
    )
    .await;
    status(
        &mut peer,
        Some(project(g::Desired::Started, false, Some(2))),
    )
    .await;
    idle(&h).await;
    assert_eq!(
        call(&a, "compose_deploy", deploy_args(4014)).await["state"],
        "succeeded"
    );
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn compose_secret_replay_proves_only_known_exact_delivery() {
    use crate::vm::compose_secrets::{Delivery, FailedDelivery, SecretSource};
    use arx_guest::compose::{self as g, ComposeRequest as Req, ComposeResponse as Resp};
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
        let (host, mut peer) = tokio::io::duplex(65536);
        let cancel = crate::service::Shutdown::default();
        let task = tokio::spawn(async move {
            fake_compose_hello(&mut peer, boot).await;
            let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await
            else {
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
        });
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
