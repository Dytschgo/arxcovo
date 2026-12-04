use super::*;

fn assert_deploy_expected_calls(h: &Harness, volume: &str) {
    let global = |tail: &[&str]| -> Vec<String> {
        ["--config", "/var/lib/arx-compose/docker-config"]
            .iter()
            .chain(tail)
            .map(|arg| (*arg).to_owned())
            .collect()
    };
    let img = image();
    let cid = h.docker.lock().unwrap().containers[PROJECT][0].id.clone();
    assert_eq!(
        h.calls(),
        vec![
            global(&[
                "image",
                "inspect",
                "--format",
                "{{.Os}}/{{.Architecture}}",
                img.as_str()
            ]),
            global(&[
                "image",
                "pull",
                "--platform",
                "linux/amd64",
                "--quiet",
                img.as_str()
            ]),
            global(&[
                "image",
                "inspect",
                "--format",
                "{{.Os}}/{{.Architecture}}",
                img.as_str()
            ]),
            global(&["volume", "ls", "--format", "json"]),
            global(&[
                "volume",
                "create",
                "--driver",
                "local",
                "--label",
                "org.arxcovo.volume=calm-life/data/1000:1000",
                volume,
            ]),
            global(&["volume", "ls", "--format", "json"]),
            global(&["volume", "inspect", "--format", "{{.Mountpoint}}", volume]),
            compose_argv(1, &["up", "--detach", "--no-build", "--pull", "never"]),
            compose_argv(1, &["ps", "--all", "--format", "json"]),
            global(&[
                "container",
                "inspect",
                "--format",
                "{{.Id}}\n{{json .Mounts}}",
                cid.as_str(),
            ]),
        ]
    );
}

#[test]
fn deploy_pulls_by_digest_creates_volumes_then_up_and_health_before_promotion() {
    let h = Harness::new();
    h.hello();
    let digest = h.stage(&bytes(&manifest()));
    assert_eq!(
        rejected(&h.deploy(1, PROJECT, 1, &digest)),
        Some(RejectCode::SecretMissing),
        "missing secret delivery blocks deploy"
    );
    assert!(matches!(
        h.put_secret(90, &digest, 1, b"first value"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));
    let reply = h.deploy(1, PROJECT, 1, &digest);
    let ComposeResponse::ComposeOperationState { id: 5, operation } = reply else {
        panic!("{reply:?}");
    };
    assert_eq!(operation.state, OperationState::Running);
    assert_eq!(operation.stage, OperationStage::Queued);
    h.settle();
    let done = h.operation(1);
    assert_eq!(
        (done.state, done.stage, done.failure),
        (OperationState::Succeeded, OperationStage::Settled, None)
    );

    let volume = "arx-v_calm-life_data";
    assert_deploy_expected_calls(&h, volume);
    assert_eq!(
        h.docker.lock().unwrap().probes,
        vec![(20000, "/healthz".to_owned())]
    );
    let expected_instance = secret_instance(SLOT, &digest, 1, GENERATION);
    {
        let disk = h.disk.lock().unwrap();
        assert_eq!(
            disk.revisions[&(PROJECT.to_owned(), 1)],
            golden_yaml_for(&expected_instance)
        );
        assert_eq!(disk.prepared[volume], (1000, 1000));
    }
    let status = h.status(PROJECT);
    assert_eq!(status.desired, Desired::Started);
    assert_eq!(status.committed_revision, Some(1));
    assert_eq!(status.observation, Observation::Live);
    assert_eq!(
        status.services,
        vec![ServiceView {
            name: "web".to_owned(),
            state: ServiceState::Running,
            health: HealthState::None,
            revision: Some(1),
        }]
    );
    let restarted = Harness::on(Arc::clone(&h.disk));
    let status = restarted.status(PROJECT);
    assert_eq!(
        (status.desired, status.committed_revision),
        (Desired::Started, Some(1))
    );
}

#[test]
fn engine_argv_is_fixed_and_environment_is_closed() {
    assert_eq!(
        ENGINE_ENV.map(|(name, _)| name),
        ["HOME", "LANG", "PATH"],
        "the engine environment is exactly these names"
    );
    assert_eq!(ENGINE_CWD, "/var/lib/arx-compose/empty");
    assert_eq!(DOCKER, "/usr/bin/docker");
    assert_eq!(
        compose_down(PROJECT, 3).argv,
        compose_argv(3, &["down"]),
        "down carries no volume, image or orphan flags"
    );
    assert_eq!(compose_stop(PROJECT, 3).argv, compose_argv(3, &["stop"]));
    let images = [image()];
    let rot_file = rotation_compose_file(PROJECT, 3, &op(91));
    for invocation in [
        image_inspect(&images[0]),
        image_pull(&images[0]),
        volume_list(),
        volume_label("arx-v_calm-life_data"),
        volume_mountpoint("arx-v_calm-life_data"),
        volume_create("arx-v_calm-life_data", "calm-life/data/1000:1000"),
        compose_up(PROJECT, 3),
        compose_recreate(PROJECT, 3, &["web".to_owned()]),
        compose_recreate_file(PROJECT, 3, &rot_file, &["web".to_owned()]),
        compose_stop(PROJECT, 3),
        compose_down(PROJECT, 3),
        container_stop("000000000001"),
        container_rm("000000000001"),
        container_inspect_mounts("000000000001"),
        network_list(),
        network_rm("a00000000001"),
        compose_ps(PROJECT, 3),
    ] {
        assert_eq!(&invocation.argv[..2], ["--config", DOCKER_CONFIG]);
        for flag in [
            "--volumes",
            "-v",
            "--rmi",
            "--remove-orphans",
            "--build",
            "--host",
            "-H",
            "--context",
            "--privileged",
            "--force",
            "-f",
        ] {
            assert!(!invocation.argv.iter().any(|arg| arg == flag), "{flag}");
        }
        if invocation.argv[2] == "compose" {
            assert!(
                invocation
                    .argv
                    .windows(2)
                    .any(|pair| pair == ["--env-file", "/dev/null"]),
                "dotenv is disabled"
            );
        }
    }
}

#[test]
fn failed_health_restores_a_compatible_previous_revision() {
    let h = Harness::new();
    h.deployed();
    let mut next = manifest();
    next["services"][0]["environment"][0]["value"] = json!("8081");
    let digest = h.stage(&bytes(&next));
    assert!(matches!(
        h.put_secret(91, &digest, 1, b"second release secret"),
        ComposeResponse::ComposeSecretAccepted { recreate: None, .. }
    ));
    h.docker.lock().unwrap().unhealthy.insert(2);
    h.deploy(2, PROJECT, 2, &digest);
    h.settle();
    let failed = h.operation(2);
    assert_eq!(
        (failed.state, failed.failure, failed.restored_previous),
        (
            OperationState::Failed,
            Some(FailureCode::HealthFailed),
            true
        )
    );
    let calls = h.calls();
    let up2 = compose_argv(2, &["up", "--detach", "--no-build", "--pull", "never"]);
    let up1 = compose_argv(1, &["up", "--detach", "--no-build", "--pull", "never"]);
    let second = calls.iter().position(|argv| *argv == up2).unwrap();
    assert!(
        calls[second..].contains(&up1),
        "previous revision not restored"
    );
    let status = h.status(PROJECT);
    assert_eq!(status.committed_revision, Some(1));
    assert!(!status.recovery_required);
    assert_eq!(status.services[0].revision, Some(1));

    // Without a previous revision the failed one is stopped instead.
    let fresh = Harness::new();
    fresh.docker.lock().unwrap().unhealthy.insert(1);
    fresh.hello();
    let digest = fresh.stage(&bytes(&manifest()));
    fresh.put_secret(90, &digest, 1, b"first value");
    fresh.deploy(1, PROJECT, 1, &digest);
    fresh.settle();
    let failed = fresh.operation(1);
    assert_eq!(
        (failed.failure, failed.restored_previous),
        (Some(FailureCode::HealthFailed), false)
    );
    assert_eq!(fresh.count("/dev/null stop"), 1);
    assert_eq!(fresh.status(PROJECT).committed_revision, None);
}

#[test]
fn engine_failures_settle_without_apply() {
    type Setup = fn(&mut Docker);
    let cases: [(Setup, FailureCode); 3] = [
        (|docker| docker.pull_fails = true, FailureCode::PullFailed),
        (
            |docker| {
                docker.images.insert(image());
                docker.arch = Some("linux/arm64");
            },
            FailureCode::ImageIdentity,
        ),
        (
            |docker| {
                docker
                    .volumes
                    .insert("arx-v_calm-life_data".to_owned(), String::new());
            },
            FailureCode::VolumeCollision,
        ),
    ];
    for (setup, failure) in cases {
        let h = Harness::new();
        setup(&mut h.docker.lock().unwrap());
        h.hello();
        let digest = h.stage(&bytes(&manifest()));
        h.put_secret(90, &digest, 1, b"first value");
        h.deploy(1, PROJECT, 1, &digest);
        h.settle();
        assert_eq!(h.operation(1).failure, Some(failure));
        assert_eq!(h.count(" up --detach"), 0);
        assert_eq!(h.count("volume create"), 0);
    }
}

#[test]
fn per_vm_project_and_volume_limits() {
    let h = Harness::new();
    h.hello();
    for n in 0..u32::try_from(MAX_PROJECTS).expect("project count fits in u32") {
        let id = format!("p{n}");
        h.docker
            .lock()
            .unwrap()
            .services
            .insert(id.clone(), vec!["app".to_owned()]);
        let digest = h.stage(&bytes(&plain(&id, &["data"])));
        h.deploy(100 + n, &id, 1, &digest);
        h.settle();
        assert_eq!(
            h.operation(100 + n).state,
            OperationState::Succeeded,
            "{id}"
        );
    }
    let digest = h.stage(&bytes(&plain("p8", &["data"])));
    assert_eq!(
        rejected(&h.deploy(200, "p8", 1, &digest)),
        Some(RejectCode::ProjectLimit)
    );
    let digest = h.stage(&bytes(&plain("p0", &["data", "extra"])));
    assert_eq!(
        rejected(&h.deploy(201, "p0", 2, &digest)),
        Some(RejectCode::VolumeLimit)
    );
}

// =========================================================================
// Contract Row E: Down is a joint observation (containers + generated network)
// =========================================================================

fn contract_e_mixed_states_and_targeted_cleanup() {
    // (a) containers gone, owned network STILL present -> reconcile fails NotApplied (0 mutations).
    {
        let h = Harness::new();
        h.deployed();
        h.docker.lock().unwrap().keep_network_on_down = true;
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "/dev/null down",
            result: RunResult::TimedOut,
            apply: true,
        });
        h.lifecycle(2, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(2).state, OperationState::Ambiguous);
        assert!(h.docker.lock().unwrap().containers[PROJECT].is_empty());
        assert!(!h.docker.lock().unwrap().networks.is_empty());

        let before_rec = h.calls().len();
        let rec = h.reconcile(2);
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
            "reconcile must fail when owned network still exists: {rec:?}"
        );
        let rec_calls = &h.calls()[before_rec..];
        assert!(rec_calls.iter().all(|argv| {
            let j = argv.join(" ");
            j.contains("ps --all") || j.contains("network ls")
        }));
        assert!(h.status(PROJECT).recovery_required);
        assert_eq!(h.count("network rm"), 0);

        // Explicit new Down removes the lingering owned network via `network rm <id>` and succeeds.
        h.lifecycle(3, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(3).state, OperationState::Succeeded);
        assert_eq!(h.count("network rm"), 1);
        assert!(h.docker.lock().unwrap().networks.is_empty());
        assert_eq!(h.status(PROJECT).desired, Desired::Down);
        assert_eq!(h.status(PROJECT).committed_revision, Some(1));
        assert!(
            !h.docker.lock().unwrap().volumes.is_empty(),
            "Down keeps volumes"
        );
    }

    // (b) network gone, retired STOPPED container STILL present -> reconcile fails NotApplied.
    {
        let h = Harness::new();
        h.deployed();
        h.docker.lock().unwrap().networks.clear();
        h.docker
            .lock()
            .unwrap()
            .containers
            .entry(PROJECT.to_owned())
            .or_default()
            .push(Container {
                id: "00000000beef".to_owned(),
                service: "retired".to_owned(),
                state: "exited",
                revision: 1,
                mounts: Vec::new(),
            });
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "/dev/null down",
            result: RunResult::TimedOut,
            apply: true,
        });
        h.lifecycle(4, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(4).state, OperationState::Ambiguous);
        let rec = h.reconcile(4);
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
        assert!(h.status(PROJECT).recovery_required);
    }
}

fn contract_e_targeted_rm_and_foreign_networks() {
    // 2. Cut targeted container cleanup (`container rm`) and owned `network rm` individually.
    {
        let h = Harness::new();
        h.deployed();
        h.docker
            .lock()
            .unwrap()
            .containers
            .entry(PROJECT.to_owned())
            .or_default()
            .push(Container {
                id: "00000000cafe".to_owned(),
                service: "retired".to_owned(),
                state: "running",
                revision: 1,
                mounts: Vec::new(),
            });
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "container rm",
            result: exited(1, ""),
            apply: false,
        });
        h.lifecycle(5, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(5).state, OperationState::Failed);
        assert_eq!(h.operation(5).failure, Some(FailureCode::DownFailed));
        assert!(h.status(PROJECT).recovery_required);

        // Now let container cleanup finish, keep owned network on down, and timeout `network rm`
        // AFTER it applies -> reconcile sees both absent and succeeds!
        h.docker.lock().unwrap().keep_network_on_down = true;
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "network rm",
            result: RunResult::TimedOut,
            apply: true,
        });
        h.lifecycle(6, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(6).state, OperationState::Ambiguous);
        let rec = h.reconcile(6);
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
        assert_eq!(h.status(PROJECT).desired, Desired::Down);
        // Replay after lost reply returns Succeeded with 0 extra mutations.
        let calls_before = h.calls().len();
        assert!(matches!(
            h.lifecycle(6, PROJECT, OperationKind::Down),
            ComposeResponse::ComposeOperationState {
                operation: OperationView {
                    state: OperationState::Succeeded,
                    ..
                },
                ..
            }
        ));
        assert_eq!(h.calls().len(), calls_before);
    }

    // 3. Exact-name FOREIGN network (unlabelled or other project) -> NEVER calls `network rm`,
    // NEVER yields false success on Down or Reconcile.
    {
        let h = Harness::new();
        h.deployed();
        {
            let mut docker = h.docker.lock().unwrap();
            docker.networks.clear();
            docker.networks.insert(
                "f".repeat(64),
                FakeNetwork {
                    id: "f".repeat(64),
                    name: network_name(PROJECT),
                    project_label: None,
                },
            );
        }
        h.lifecycle(7, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(7).state, OperationState::Failed);
        assert_eq!(h.operation(7).failure, Some(FailureCode::DownFailed));
        assert_eq!(
            h.count("network rm"),
            0,
            "foreign network must never be removed"
        );
        assert!(
            h.docker
                .lock()
                .unwrap()
                .networks
                .contains_key(&"f".repeat(64))
        );
    }
}

#[test]
fn contract_e_down_joint_observation() {
    contract_e_mixed_states_and_targeted_cleanup();
    contract_e_targeted_rm_and_foreign_networks();

    // 4. Malformed, over-bound (>64), or truncated (`OutputIncomplete`) `network ls` ->
    // never yields false success on Down.
    for bad_result in [
        exited(0, "not-json\n"),
        exited(
            0,
            (0..65)
                .map(|i| format!(r#"{{"ID":"{i:012x}","Name":"n{i}","Labels":""}}"#))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        RunResult::OutputIncomplete { code: 0 },
    ] {
        let h = Harness::new();
        h.deployed();
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "network ls",
            result: bad_result,
            apply: false,
        });
        h.lifecycle(8, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(8).state, OperationState::Failed);
        assert_eq!(h.operation(8).failure, Some(FailureCode::DownFailed));
    }

    // 5. Rollback to Desired::Down uses the exact same joint Down proof:
    // if owned network remains and `network rm` fails, rollback sets recovery_required = true.
    {
        let h = Harness::new();
        let digest = h.deployed();
        h.lifecycle(10, PROJECT, OperationKind::Down);
        h.settle();
        assert_eq!(h.operation(10).state, OperationState::Succeeded);
        h.docker.lock().unwrap().unhealthy.insert(2);
        h.docker.lock().unwrap().keep_network_on_down = true;
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "network rm",
            result: exited(1, ""),
            apply: false,
        });
        h.deploy(11, PROJECT, 2, &digest);
        h.settle();
        assert_eq!(h.operation(11).state, OperationState::Failed);
        assert!(!h.operation(11).restored_previous);
        assert!(h.status(PROJECT).recovery_required);
    }
}

// =========================================================================
// Contract Row F: Volume reservation is conservative
// =========================================================================

fn contract_f_charge_cap_across_reloads() {
    let disk = Arc::new(Mutex::new(Disk::default()));
    let docker = Arc::new(Mutex::new(Docker::new(Arc::clone(&disk))));
    docker
        .lock()
        .unwrap()
        .services
        .insert(PROJECT.to_owned(), vec!["app".to_owned()]);

    for rev in 1..=9u64 {
        let h = Harness::on_shared(Arc::clone(&disk), Arc::clone(&docker));
        h.hello();
        let slot = format!("v{rev}");
        let digest = h.stage(&bytes(&plain(PROJECT, &[&slot])));
        if rev <= MAX_VOLUMES as u64 {
            match rev % 4 {
                1 => docker.lock().unwrap().faults.push(Fault {
                    needle: "volume create",
                    result: RunResult::TimedOut,
                    apply: true,
                }),
                2 => docker.lock().unwrap().faults.push(Fault {
                    needle: "volume create",
                    result: exited(1, ""),
                    apply: true,
                }),
                3 => docker.lock().unwrap().faults.push(Fault {
                    needle: "{{.Mountpoint}}",
                    result: exited(1, ""),
                    apply: false,
                }),
                _ => {
                    // Fail prepare_volume after successful create & verify.
                    disk.lock().unwrap().fail_prepare_volume = true;
                }
            }
        }
        let op_id = 100 + u32::try_from(rev).expect("rev fits in u32");
        let reply = h.deploy(op_id, PROJECT, rev, &digest);
        if rev <= MAX_VOLUMES as u64 {
            assert!(matches!(
                reply,
                ComposeResponse::ComposeOperationState { .. }
            ));
            h.settle();
            assert_eq!(
                h.operation(op_id).failure,
                Some(FailureCode::VolumeFailed),
                "rev {rev}"
            );
            disk.lock().unwrap().fail_prepare_volume = false;
        } else {
            assert_eq!(
                rejected(&reply),
                Some(RejectCode::VolumeLimit),
                "9th volume must be rejected at admission"
            );
        }
    }
    assert_eq!(docker.lock().unwrap().volumes.len(), MAX_VOLUMES);
    assert!(docker.lock().unwrap().faults.is_empty());

    // Same-name matching retry reuses its existing charge and succeeds without exceeding cap.
    let h = Harness::on_shared(Arc::clone(&disk), Arc::clone(&docker));
    h.hello();
    let digest = h.stage(&bytes(&plain(PROJECT, &["v1"])));
    h.deploy(200, PROJECT, 10, &digest);
    h.settle();
    assert_eq!(h.operation(200).state, OperationState::Succeeded);
    assert_eq!(docker.lock().unwrap().volumes.len(), MAX_VOLUMES);
}

#[test]
fn contract_f_volume_reservation_conservative() {
    // 1. Cut charge save BeforeRename -> zero `volume create` calls, Failed(StoreFailed).
    {
        let h = Harness::new();
        h.docker
            .lock()
            .unwrap()
            .services
            .insert(PROJECT.to_owned(), vec!["app".to_owned()]);
        h.hello();
        let digest = h.stage(&bytes(&plain(PROJECT, &["data1"])));
        let (rel, rx) = mpsc::channel();
        h.docker.lock().unwrap().block = Some(("volume ls", rx));
        h.deploy(1, PROJECT, 1, &digest);
        let mut waited = 0;
        while h.operation(1).stage != OperationStage::Volumes {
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
        assert_eq!(h.operation(1).state, OperationState::Failed);
        assert_eq!(h.operation(1).failure, Some(FailureCode::StoreFailed));
        assert_eq!(
            h.count("volume create"),
            0,
            "must not create volume if charge save failed"
        );
    }

    // 2. Apply `volume create` then fail/timeout `volume create`, OR succeed create then
    // fail/truncate post-create `volume ls` or mountpoint or `prepare_volume`, reloading a
    // fresh broker between EVERY distinct request -> after 8 distinct volumes, the 9th is
    // rejected VolumeLimit and cannot create (>8 impossible)!
    contract_f_charge_cap_across_reloads();

    // 3. Failed/truncated initial `volume ls` never authorizes create, reuse, prepare, or uncharging.
    {
        let h = Harness::new();
        h.docker
            .lock()
            .unwrap()
            .services
            .insert(PROJECT.to_owned(), vec!["app".to_owned()]);
        h.hello();
        let digest = h.stage(&bytes(&plain(PROJECT, &["v1"])));
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "volume ls",
            result: RunResult::OutputIncomplete { code: 0 },
            apply: false,
        });
        h.deploy(1, PROJECT, 1, &digest);
        h.settle();
        assert_eq!(h.operation(1).failure, Some(FailureCode::VolumeFailed));
        assert_eq!(h.count("volume create"), 0);
        assert!(h.disk.lock().unwrap().prepared.is_empty());
    }

    // 4. Verified LaunchFailed + fresh complete Absent permits durable release of the new charge;
    // cutting that release save keeps the charge durably.
    {
        let h = Harness::new();
        h.docker
            .lock()
            .unwrap()
            .services
            .insert(PROJECT.to_owned(), vec!["app".to_owned()]);
        h.hello();
        let digest = h.stage(&bytes(&plain(PROJECT, &["v1"])));
        h.docker.lock().unwrap().faults.push(Fault {
            needle: "volume create",
            result: RunResult::LaunchFailed,
            apply: false,
        });
        h.deploy(1, PROJECT, 1, &digest);
        h.settle();
        assert_eq!(
            h.operation(1).failure,
            Some(FailureCode::EngineLaunchFailed)
        );
        // Charge was durably released, so 8 fresh volumes can still be created!
        let state_str = String::from_utf8(h.disk.lock().unwrap().state.clone().unwrap()).unwrap();
        assert!(
            !state_str.contains("arx-v_calm-life_v1"),
            "LaunchFailed + Absent must release new charge"
        );
    }

    // 5. Collision cannot prepare another volume.
    {
        let h = Harness::new();
        h.docker
            .lock()
            .unwrap()
            .services
            .insert(PROJECT.to_owned(), vec!["app".to_owned()]);
        h.docker.lock().unwrap().volumes.insert(
            "arx-v_calm-life_v1".to_owned(),
            "other/v1/999:999".to_owned(),
        );
        h.hello();
        let digest = h.stage(&bytes(&plain(PROJECT, &["v1"])));
        h.deploy(1, PROJECT, 1, &digest);
        h.settle();
        assert_eq!(h.operation(1).failure, Some(FailureCode::VolumeCollision));
        assert!(h.disk.lock().unwrap().prepared.is_empty());
    }
}

#[test]
fn deploy_retires_removed_attributed_services() {
    let h = Harness::new();
    h.hello();
    let mut rev1 = manifest();
    rev1["services"].as_array_mut().unwrap().push(json!({
        "name": "worker",
        "image": image(),
        "platform": "linux/amd64",
        "uid": 1000,
        "gid": 1000,
        "http_port": null,
        "health_path": null,
        "read_only_rootfs": true,
        "environment": [],
        "mounts": [],
        "secrets": [],
        "limits": {"cpu_millis": 100, "memory_mib": 64, "pids": 32}
    }));
    {
        let mut docker = h.docker.lock().unwrap();
        docker.revision_services.insert(
            (PROJECT.to_owned(), 1),
            vec!["web".to_owned(), "worker".to_owned()],
        );
        docker
            .revision_services
            .insert((PROJECT.to_owned(), 2), vec!["web".to_owned()]);
    }
    let digest1 = h.stage(&bytes(&rev1));
    h.put_secret(90, &digest1, 1, b"first value");
    h.deploy(1, PROJECT, 1, &digest1);
    h.settle();
    assert_eq!(h.operation(1).state, OperationState::Succeeded);
    assert_eq!(h.docker.lock().unwrap().containers[PROJECT].len(), 2);

    let digest2 = h.stage(&bytes(&manifest()));
    h.put_secret(91, &digest2, 1, b"second value");
    h.deploy(2, PROJECT, 2, &digest2);
    h.settle();
    assert_eq!(h.operation(2).state, OperationState::Succeeded);
    {
        let docker = h.docker.lock().unwrap();
        let names: Vec<&str> = docker.containers[PROJECT]
            .iter()
            .map(|c| c.service.as_str())
            .collect();
        assert_eq!(names, vec!["web"], "retired service remained after deploy");
    }
    assert!(h.count("container stop") >= 1);
    assert!(h.count("container rm") >= 1);
    assert_eq!(h.count("--remove-orphans"), 0);
}
