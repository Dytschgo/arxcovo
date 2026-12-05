fn assert_retired_static_selection_refusals(
    supervisor: &Arc<Supervisor>,
    vm: Id,
    compose_id: &str,
) {
    let dispatch = |tool, args: Value| {
        supervisor
            .connection("alice".into())
            .inventory()
            .dispatch(request(tool, &args), || false)
    };
    let refused = |tool, args| {
        assert_eq!(
            dispatch(tool, args).unwrap_err().0,
            "network_fence_unverified",
            "{tool}",
        );
    };
    let build = |n| json!({"recipe_id":compose_id,"request_id":key(n)});
    let args = |n| json!({"vm_id":hex::encode(vm),"request_id":key(n)});

    supervisor
        .static_selection()
        .unwrap()
        .retire_fixture_network();
    let catalog = dispatch("vm_catalog", json!({})).unwrap();
    assert_eq!(
        catalog["capability"]["static_compose"]["reason"],
        "network_fence_unverified"
    );
    assert!(
        catalog["capability"]
            .get("selected_static_qualification")
            .is_none()
    );
    assert!(
        catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["recipe_id"] != compose_id)
    );
    assert!(catalog["entries"].as_array().unwrap().iter().any(|entry| {
        entry["recipe_id"] == hex::encode(WEB_RECIPE_ID) && entry["state"] == "unqualified"
    }));
    refused("vm_template_build", build(7));
    refused("publish_site", args(8));
    let compose_args =
        |n| json!({"vm_id":hex::encode(vm),"project_id":"fixture","request_id":key(n)});
    refused("compose_start", compose_args(9));
    refused("compose_backup", compose_args(10));
    let foreign = supervisor
        .connection("bob".into())
        .inventory()
        .dispatch(request("compose_start", &compose_args(11)), || false);
    assert_eq!(foreign.unwrap_err().0, "not_found");
    supervisor
        .controller
        .store_for_test()
        .read_only(|db| {
            for table in ["vm_operations", "vm_publication", "vm_publication_hosts"] {
                assert_eq!(
                    crate::store::vm::count(db, &format!("SELECT count(*) FROM {table}"), [])?,
                    0,
                    "{table}",
                );
            }
            Ok(())
        })
        .unwrap();
}

fn seed_static_fence_fixture(supervisor: &Arc<Supervisor>, vm: Id, template: Id) {
    use rusqlite::params;
    supervisor
        .controller
        .store_for_test()
        .transact(|db| {
            db.execute(
                "INSERT INTO vm_templates VALUES(?1,1,?2,zeroblob(32),zeroblob(32),4096)",
                params![template, WEB_DIGEST],
            )?;
            db.execute(
                "INSERT INTO vm_static_instances(id,name,principal,host,template,
                        source_generation,recipe_digest,disk_digest,vars_digest,state,persistent,staging)
                     VALUES(?1,'web-site','alice',?2,?3,zeroblob(16),?4,zeroblob(32),zeroblob(32),1,4096,0)",
                params![vm, supervisor.host_id, template, WEB_DIGEST],
            )?;
            db.execute("INSERT INTO vm_compose_projects(vm,project) VALUES(?1,'fixture')", [vm])?;
            Ok(())
        })
        .unwrap();
    let mut gate = supervisor.lock().unwrap();
    gate.allow_agent_public_sites = true;
    gate.publish_profile = Some(Arc::new(Profile::synthetic(supervisor.host_id, "web-site")));
}

#[test]
fn static_compose_network_fence_unverified_closes_foreground_admission() {
    let temp = crate::service::application::tests::private_temp();
    let mut supervisor = Supervisor::new(
        temp.path(),
        VmPolicy::default(),
        ForegroundClock {
            utc: Some(Arc::new(AtomicI64::new(UTC))),
        },
        Some(RECIPE),
        NativeRefusal::QualificationMissing,
        None,
    )
    .unwrap();
    let state = Arc::get_mut(&mut supervisor).unwrap();
    state.recipes[1] = Some((WEB_RECIPE_ID, Some(WEB_DIGEST)));
    state
        .install_static_selection(Err(NativeRefusal::NetworkFenceUnverified))
        .unwrap();

    let vm = [2_u8; 16];
    let template = [3_u8; 16];
    seed_static_fence_fixture(&supervisor, vm, template);

    let dispatch = |supervisor: &Arc<Supervisor>, tool, args: Value| {
        supervisor
            .connection("alice".into())
            .inventory()
            .dispatch(request(tool, &args), || false)
    };
    let refused = |supervisor: &Arc<Supervisor>, tool, args| {
        assert_eq!(
            dispatch(supervisor, tool, args).unwrap_err().0,
            "network_fence_unverified",
            "{tool}",
        );
    };
    let compose = selected_static::FixtureStaticQualification::select().recipe();
    let catalog = dispatch(&supervisor, "vm_catalog", json!({})).unwrap();
    assert_eq!(
        catalog["capability"]["static_compose"],
        json!({"available":false,"reason":"network_fence_unverified"}),
    );
    assert!(
        catalog["capability"]
            .get("selected_static_qualification")
            .is_none()
    );
    let compose_id = hex::encode(compose.recipe_id);
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|entry| entry["recipe_id"] != compose_id));
    assert_eq!(
        dispatch(
            &supervisor,
            "vm_template_build",
            json!({"recipe_id":compose_id,"request_id":key(1)})
        )
        .unwrap_err()
        .0,
        "not_found",
    );

    let args = |n| json!({"vm_id":hex::encode(vm),"request_id":key(n)});
    refused(
        &supervisor,
        "static_vm_create",
        json!({"template_id":hex::encode(template),"name":"another-site","request_id":key(2)}),
    );
    refused(&supervisor, "vm_start", args(3));
    supervisor
        .controller
        .store_for_test()
        .transact(|db| {
            db.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1", [vm])?;
            Ok(())
        })
        .unwrap();
    refused(&supervisor, "vm_stop", args(4));
    let mut script = args(5);
    script["script"] = json!("exit 0");
    refused(&supervisor, "vm_run_script", script);
    refused(&supervisor, "publish_site", args(6));

    Arc::get_mut(&mut supervisor)
        .unwrap()
        .install_static_selection(Ok(selected_static::FixtureStaticQualification::select()))
        .unwrap();
    let catalog = dispatch(&supervisor, "vm_catalog", json!({})).unwrap();
    assert_eq!(catalog["capability"]["static_compose"]["available"], true);
    assert_eq!(
        catalog["capability"]["selected_static_qualification"]["compose_recipe"]["recipe_id"],
        compose_id,
    );
    assert!(
        catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["recipe_id"] == compose_id && entry["state"] == "buildable")
    );

    assert_retired_static_selection_refusals(&supervisor, vm, &compose_id);
}

#[test]
fn static_vm_extend_without_selected_test_is_not_found() {
    let temp = crate::service::application::tests::private_temp();
    let supervisor = Supervisor::new(
        temp.path(),
        VmPolicy::default(),
        ForegroundClock {
            utc: Some(Arc::new(AtomicI64::new(UTC))),
        },
        None,
        NativeRefusal::Disabled,
        None,
    )
    .unwrap();
    assert!(supervisor.lock().unwrap().fixture.is_none());
    assert!(!supervisor.has_selected_test());

    let vm: Id = [2; 16];
    let generation: Id = [3; 16];
    let store = supervisor.controller.store_for_test();
    store
        .transact(|db| {
            db.execute(
                "INSERT INTO vm_static_instances(id,name,principal,host,template,
                        source_generation,recipe_digest,disk_digest,vars_digest,state,
                        persistent,staging,origin_generation)
                     VALUES(?1,'web-site','alice',?2,zeroblob(16),?3,
                        zeroblob(32),zeroblob(32),zeroblob(32),1,4096,0,?3)",
                rusqlite::params![vm, supervisor.host_id, generation],
            )?;
            db.execute(
                "INSERT INTO vm_generations(id,static_id,generation,active) VALUES(?1,?2,1,1)",
                rusqlite::params![generation, vm],
            )?;
            Ok(())
        })
        .unwrap();

    let connection = supervisor.connection("alice".into());
    let refused = connection.inventory().dispatch(
        request(
            "vm_extend",
            &json!({"vm_id":hex::encode(vm),"ttl_s":600,"request_id":key(1)}),
        ),
        || false,
    );
    assert_eq!(refused.unwrap_err().0, "not_found");
    store
        .read_only(|db| {
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM activity WHERE principal='alice' AND vm=?1
                            AND action=?2 AND status=4 AND reason=?3",
                    rusqlite::params![vm, Action::Extend as i64, Refusal::NotFound as i64],
                )?,
                1
            );
            assert_eq!(
                crate::store::vm::count(db, "SELECT count(*) FROM vm_operations", [])?,
                0
            );
            Ok(())
        })
        .unwrap();
}

fn static_media_files(media: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    state_bytes(media)
        .into_iter()
        .filter(|(path, _)| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("static_")
        })
        .collect()
}

fn static_site_charges(temp: &Path) -> (u64, u64) {
    let db = rusqlite::Connection::open_with_flags(
        temp.join("activity.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT persistent,staging FROM vm_static_instances WHERE name='first-site'",
        [],
        |row| Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?)),
    )
    .unwrap()
}

async fn assert_static_reopen_preserves_state(
    mut h: Harness,
    a: Client,
    b: Client,
    vm: &Value,
    stopped: Value,
    files: &std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
) {
    let get = json!({"vm_id":vm});
    let start = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(111)})).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let stop = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(112)})).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    assert_eq!(&static_media_files(&h.media), files);
    drop((a, b));
    h.interrupt.take().unwrap().send(()).unwrap();
    h.server.take().unwrap().await.unwrap().unwrap();
    let host = h.supervisor().host_id;
    h.supervisor = None;
    let reopened = Supervisor::new(
        h.temp.path(),
        VmPolicy::default(),
        ForegroundClock {
            utc: Some(h.now.clone()),
        },
        None,
        NativeRefusal::QualificationMissing,
        None,
    )
    .unwrap();
    assert_eq!(reopened.host_id, host);
    let connection = reopened.connection("alpha".into());
    let inventory = connection.inventory();
    let mut expected = stopped;
    expected.as_object_mut().unwrap().remove("ok");
    assert_eq!(
        inventory
            .dispatch(request("static_vm_get", &get), || false)
            .unwrap(),
        expected
    );
    assert_eq!(&static_media_files(&h.media), files);
}

async fn assert_static_storage_survives_expiry_tamper_and_reopen(
    h: Harness,
    clients: (Client, Client),
    ids: (&Value, &Value, &Value),
    stopped: Value,
    persistent: u64,
    files: &std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
) {
    let (a, b) = clients;
    let (template, test, vm) = ids;
    let get = json!({"vm_id":vm});
    h.now.store(UTC + 60_000, Ordering::Relaxed);
    h.tick();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if call(&a, "vm_get", json!({"vm_id":test})).await["state"] == "expired" {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let tombstone = call(&a, "vm_get", json!({"vm_id":test})).await;
    assert_eq!(tombstone["cleanup"], "confirmed");
    let cleanup_id = tombstone["cleanup_activity_id"].as_i64().unwrap();
    let db = rusqlite::Connection::open(h.temp.path().join("activity.sqlite3")).unwrap();
    db.execute(
        "UPDATE activity SET cleanup_confirmed=0 WHERE id=?1",
        [cleanup_id],
    )
    .unwrap();
    drop(db);
    let tombstone = call(&a, "vm_get", json!({"vm_id":test})).await;
    assert_eq!(tombstone["cleanup"], "cleanup_unconfirmed");
    assert_eq!(tombstone["cleanup_activity_id"], cleanup_id);
    assert_eq!(
        call(&a, "list_activity", json!({"activity_id":cleanup_id})).await["activities"],
        json!([])
    );
    assert_eq!(call(&a, "static_vm_get", get).await, stopped);
    assert_eq!(&static_media_files(&h.media), files);
    assert_eq!(static_site_charges(h.temp.path()), (persistent, 0));

    h.supervisor()
        .gate
        .lock()
        .unwrap()
        .fixture
        .as_mut()
        .unwrap()
        .host = HOST;
    let golden = {
        let gate = h.supervisor().gate.lock().unwrap();
        let fixture = gate.fixture.as_ref().unwrap();
        let live = fixture.live.lock().unwrap();
        let (slots, _) = live.templates[&parse_id(template.as_str().unwrap()).unwrap()];
        fixture.artifacts.0.path(slots.disk.role, slots.disk.key)
    };
    fs::write(golden, b"changed fixture source").unwrap();
    let failed = call(
        &a,
        "static_vm_create",
        json!({"name":"failed-copy","template_id":template,"request_id":key(109)}),
    )
    .await;
    let failed = terminal(&a, &failed).await;
    assert_eq!(failed["reason"], "clone_failed");
    assert_eq!(failed["cleanup"], "confirmed");
    assert_eq!(&static_media_files(&h.media), files);
    let db = rusqlite::Connection::open(h.temp.path().join("activity.sqlite3")).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM vm_static_instances WHERE name='failed-copy'",
            [],
            |r| r.get::<_, u64>(0)
        )
        .unwrap(),
        0
    );
    drop(db);
    assert_eq!(static_site_charges(h.temp.path()), (persistent, 0));
    assert_static_reopen_preserves_state(h, a, b, vm, stopped, files).await;
}

async fn assert_static_vm_create_and_guards(
    h: &Harness,
    a: &Client,
    b: &Client,
    template: &Value,
) -> (Value, Value, u64) {
    {
        let mut gate = h.supervisor().gate.lock().unwrap();
        gate.fixture.as_mut().unwrap().host.capacity = Some(Capacity {
            free_bytes: 0,
            managed_bytes: 0,
        });
    }
    assert_eq!(
        call(
            a,
            "static_vm_create",
            json!({"name":"no-capacity","template_id":template,"request_id":key(110)})
        )
        .await["reason"],
        "disk"
    );
    assert_eq!(
        call(a, "static_vm_list", json!({})).await["entries"],
        json!([])
    );
    let hold = Arc::new(Notify::new());
    {
        let mut gate = h.supervisor().gate.lock().unwrap();
        let fixture = gate.fixture.as_mut().unwrap();
        fixture.host = HOST;
        fixture.static_hold = Some(hold.clone());
    }
    let args = json!({"name":"First-Site","template_id":template,"request_id":key(103)});
    let create = call(a, "static_vm_create", args).await;
    let pending = call(a, "static_vm_list", json!({})).await;
    assert_eq!(pending["entries"][0]["state"], "creating");
    let (persistent, staging) = static_site_charges(h.temp.path());
    assert_eq!(
        (persistent, staging),
        (65_536 + b"vars".len() as u64 + (1 << 20) + 4096, 65_536)
    );
    assert_eq!(
        call(
            b,
            "static_vm_create",
            json!({"name":"first-site","template_id":template,"request_id":key(104)})
        )
        .await["reason"],
        "name_unavailable"
    );
    hold.notify_one();
    let settled = terminal(a, &create).await;
    assert_eq!(settled["state"], "succeeded", "{settled}");
    assert_eq!(static_site_charges(h.temp.path()), (persistent, 0));
    let vm = settled["vm_id"].clone();
    let get = json!({"vm_id":vm});
    let stopped = call(a, "static_vm_get", get.clone()).await;
    assert_eq!(stopped["name"], "first-site");
    assert_eq!(stopped["state"], "stopped");
    assert!(stopped.get("expires_at_ms").is_none());
    assert_eq!(
        call(
            a,
            "static_vm_create",
            json!({"name":"first-site","template_id":template,"request_id":key(103)})
        )
        .await,
        create
    );
    assert_eq!(
        call(
            a,
            "static_vm_create",
            json!({"name":"second-site","template_id":template,"request_id":key(103)})
        )
        .await["reason"],
        "key_collision"
    );
    assert_eq!(call(b, "static_vm_get", get).await["reason"], "not_found");
    assert_eq!(
        call(b, "static_vm_list", json!({})).await["entries"],
        json!([])
    );
    (vm, stopped, persistent)
}

#[tokio::test]
async fn static_web_vm_local_sdk_keeps_independent_storage_through_expiry_and_restart() {
    let h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let template = web_template(&h, &a, 101).await;
    let clone = call(
        &a,
        "vm_create",
        json!({"template_id":template,"request_id":key(102),"ttl_s":60}),
    )
    .await;
    assert_eq!(clone["expires_at_ms"], UTC + 60_000);
    let test = terminal(&a, &clone).await["vm_id"].clone();
    let (vm, stopped, persistent) = assert_static_vm_create_and_guards(&h, &a, &b, &template).await;
    let get = json!({"vm_id":vm});
    assert_eq!(
        call(
            &a,
            "vm_extend",
            json!({"vm_id":vm,"request_id":key(105),"ttl_s":600})
        )
        .await["reason"],
        "not_found"
    );
    for tool in ["static_vm_delete", "backup_delete"] {
        assert_eq!(
            call(&a, tool, get.clone()).await["reason"],
            "static_delete_forbidden"
        );
    }
    let files = static_media_files(&h.media);
    assert_eq!(files.len(), 2);
    let start = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(106)})).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let running = call(&a, "static_vm_get", get.clone()).await;
    assert_eq!(running["state"], "running");
    assert_eq!(running["web_health"], "healthy");
    assert_eq!(running["ready"], true);
    let script = call(
        &a,
        "vm_run_script",
        json!({"vm_id":vm,"request_id":key(107),"script":"exit 7"}),
    )
    .await;
    h.hold_script.notify_one();
    assert_eq!(terminal(&a, &script).await["exit_code"], 7);
    h.supervisor()
        .gate
        .lock()
        .unwrap()
        .fixture
        .as_mut()
        .unwrap()
        .host = HostObservation {
        owner_idle: Some(false),
        logical_cpus: Some(1),
        available_ram: Some(0),
        capacity: None,
    };
    let stop = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(108)})).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");

    assert_static_storage_survives_expiry_tamper_and_reopen(
        h,
        (a, b),
        (&template, &test, &vm),
        stopped,
        persistent,
        &files,
    )
    .await;
}

async fn web_template(h: &Harness, client: &Client, number: u64) -> Value {
    let web = call(
        client,
        "vm_template_build",
        json!({"recipe_id":hex::encode(WEB_RECIPE_ID),"request_id":key(number)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(client, &web).await["template_id"].clone();
    assert!(template.is_string());
    template
}

fn static_paths(media: &Path) -> std::collections::BTreeSet<std::path::PathBuf> {
    state_bytes(media)
        .into_iter()
        .map(|(path, _)| path)
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("static_")
        })
        .collect()
}

fn read_state(h: &Harness) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(
        h.temp.path().join("activity.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
}

/// (state, persistent, staging) for a named static row, if present.
fn static_charge(h: &Harness, name: &str) -> Option<(i64, u64, u64)> {
    use rusqlite::OptionalExtension;
    read_state(h)
        .query_row(
            "SELECT state,persistent,staging FROM vm_static_instances WHERE name=?1",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .unwrap()
}

#[tokio::test]
async fn static_failed_copies_release_only_proven_untouched_candidates() {
    let h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let template = web_template(&h, &a, 201).await;
    let create =
        |name: &str, number| json!({"name":name,"template_id":template,"request_id":key(number)});

    // The disk leaf is written, the VARS copy fails, and the worker
    // disposes of the exact disk it identified: nothing stays charged.
    h.fixture(|f| f.static_fault = Some(StaticFault::AfterDisk { dispose: true }));
    let failed = call(&a, "static_vm_create", create("site-one", 202)).await;
    let failed = terminal(&a, &failed).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (
            &json!("failed"),
            &json!("clone_failed"),
            &json!("confirmed")
        )
    );
    assert_eq!(static_charge(&h, "site-one"), None);
    assert!(static_paths(&h.media).is_empty());

    // Disposal unproven: the identified leaf is quarantined and charged
    // and the candidate keeps its name.
    h.fixture(|f| f.static_fault = Some(StaticFault::AfterDisk { dispose: false }));
    let failed = call(&a, "static_vm_create", create("site-two", 203)).await;
    let failed = terminal(&a, &failed).await;
    assert_eq!(
        (&failed["reason"], &failed["cleanup"]),
        (&json!("clone_failed"), &json!("cleanup_unconfirmed"))
    );
    let (state, persistent, staging) = static_charge(&h, "site-two").unwrap();
    assert_eq!((state, staging), (4, 65_536));
    assert!(persistent > 0);
    assert_eq!(static_paths(&h.media).len(), 1);
    interrupted_and_cancelled_creates_release_their_candidates(h, a, template).await;
}

async fn interrupted_and_cancelled_creates_release_their_candidates(
    mut h: Harness,
    a: Client,
    template: Value,
) {
    let create = |name: &str, number| json!({"name": name, "template_id": template, "request_id": key(number)});
    {
        let db = read_state(&h);
        let mut stmt = db
            .prepare(
                "SELECT a.role,a.state,a.file_id IS NOT NULL FROM vm_artifacts a
                     JOIN vm_generations g ON g.id=a.generation_id
                     JOIN vm_static_instances s ON s.id=g.static_id
                     WHERE s.name='site-two' ORDER BY a.role",
            )
            .unwrap();
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("static_disk".into(), "quarantined".into(), true),
                ("static_vars".into(), "quarantined".into(), false)
            ]
        );
    }
    assert_eq!(
        call(&a, "static_vm_create", create("site-two", 204)).await["reason"],
        "name_unavailable"
    );

    // An interrupted VARS write has unknown effects: quarantined too.
    h.fixture(|f| f.static_fault = Some(StaticFault::Interrupted));
    let failed = call(&a, "static_vm_create", create("site-three", 205)).await;
    assert_eq!(
        terminal(&a, &failed).await["cleanup"],
        "cleanup_unconfirmed"
    );
    assert_eq!(static_charge(&h, "site-three").unwrap().0, 4);
    assert_eq!(static_paths(&h.media).len(), 3);

    // The released name and instance slot are reusable.
    let created = call(&a, "static_vm_create", create("site-one", 206)).await;
    assert_eq!(terminal(&a, &created).await["state"], "succeeded");
    assert_eq!(static_charge(&h, "site-one").unwrap().0, 1);
    let states = call(&a, "static_vm_list", json!({})).await["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["name"].as_str().unwrap().to_owned(),
                row["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        states,
        [
            ("site-one".to_owned(), "stopped".to_owned()),
            ("site-three".to_owned(), "failed".to_owned()),
            ("site-two".to_owned(), "failed".to_owned()),
        ]
        .into()
    );

    // Cancellation before any copy effect releases the candidate too.
    let hold = Arc::new(Notify::new());
    h.fixture(|f| f.static_hold = Some(hold.clone()));
    let cancelled = call(&a, "static_vm_create", create("site-four", 207)).await;
    assert_eq!(cancelled["ok"], true);
    drop(a);
    h.shutdown().await.unwrap();
    assert_eq!(static_charge(&h, "site-four"), None);
    let h = h.reopen(|_| {}).await;
    let a = h.client(0).await;
    let cancelled = call(
        &a,
        "vm_operation",
        json!({"operation_id":cancelled["operation_id"]}),
    )
    .await;
    assert_eq!(
        (&cancelled["reason"], &cancelled["cleanup"]),
        (&json!("cancelled"), &json!("confirmed"))
    );
}

#[tokio::test]
async fn static_vm_recovers_after_clean_and_dirty_shutdown() {
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let template = web_template(&h, &a, 301).await;
    let mut ids = vec![];
    for (name, number) in [("site-a", 302), ("site-b", 303)] {
        let created = call(
            &a,
            "static_vm_create",
            json!({"name":name,"template_id":template,"request_id":key(number)}),
        )
        .await;
        let created = terminal(&a, &created).await;
        assert_eq!(created["state"], "succeeded");
        ids.push(created["vm_id"].clone());
    }
    let [site_a, site_b] = [ids[0].clone(), ids[1].clone()];
    let vm_b = parse_id(site_b.as_str().unwrap()).unwrap();
    let lifecycle = |tool: &'static str, vm: &Value, number| {
        (tool, json!({"vm_id":vm,"request_id":key(number)}))
    };
    let start = lifecycle("vm_start", &site_a, 304);
    let started = call(&a, start.0, start.1).await;
    assert_eq!(
        terminal_static_start(&a, &started).await["state"],
        "succeeded"
    );
    let recovery = |h: &Harness, name: &str| -> (i64, i64, Option<bool>) {
        read_state(h)
            .query_row(
                "SELECT s.state,a.status,a.cleanup_confirmed FROM vm_static_instances s
                     JOIN activity a ON a.vm=s.id AND a.action=10
                     WHERE s.name=?1 ORDER BY a.id DESC LIMIT 1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    };

    // A clean drain while running releases the boot, then settles the
    // same generation as stopped without touching its files.
    let files = static_paths(&h.media);
    drop(a);
    h.shutdown().await.unwrap();
    assert_eq!(recovery(&h, "site-a"), (1, 1, Some(true)));
    assert_eq!(static_paths(&h.media), files);

    // The reopened process rehydrates committed custody, restarts the
    // same VM and admits a later unrelated launch.
    let h = h.reopen(|_| {}).await;
    let a = h.client(0).await;
    let get = |vm: &Value| json!({"vm_id":vm});
    assert_eq!(
        call(&a, "static_vm_get", get(&site_a)).await["state"],
        "stopped"
    );
    for (tool, vm, number) in [
        ("vm_start", &site_a, 305),
        ("vm_stop", &site_a, 306),
        ("vm_start", &site_b, 307),
    ] {
        let (tool, args) = lifecycle(tool, vm, number);
        let operation = call(&a, tool, args).await;
        let settled = if tool == "vm_start" {
            terminal_static_start(&a, &operation).await
        } else {
            terminal(&a, &operation).await
        };
        assert_eq!(settled["state"], "succeeded", "{tool}");
    }
    let running = call(&a, "static_vm_get", get(&site_b)).await;
    assert_eq!(
        (&running["state"], &running["ready"]),
        (&json!("running"), &json!(true))
    );
    dirty_shutdown_keeps_the_vm_fenced_until_release_is_proven(h, a, site_a, site_b, vm_b, files)
        .await;
}

async fn dirty_shutdown_keeps_the_vm_fenced_until_release_is_proven(
    mut h: Harness,
    a: Client,
    site_a: Value,
    site_b: Value,
    vm_b: Id,
    files: std::collections::BTreeSet<std::path::PathBuf>,
) {
    let get = |vm: &Value| json!({"vm_id": vm});
    let lifecycle = |tool: &'static str, vm: &Value, number| {
        (tool, json!({"vm_id": vm, "request_id": key(number)}))
    };
    let recovery = |h: &Harness, name: &str| -> (i64, i64, Option<bool>) {
        read_state(h)
            .query_row(
                "SELECT s.state,a.status,a.cleanup_confirmed FROM vm_static_instances s
                     JOIN activity a ON a.vm=s.id AND a.action=10
                     WHERE s.name=?1 ORDER BY a.id DESC LIMIT 1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    };

    // Dirty: the runtime cannot prove release, so the drain is
    // unconfirmed and the VM stays fenced in recovery across reopen.
    h.fixture(|f| f.live.lock().unwrap().stuck.insert(vm_b));
    drop(a);
    assert!(h.shutdown().await.is_err());
    assert_eq!(recovery(&h, "site-b"), (3, 0, Some(false)));
    let h = h
        .reopen(|f| {
            f.live.lock().unwrap().stuck.insert(vm_b);
        })
        .await;
    let a = h.client(0).await;
    assert_eq!(
        call(&a, "static_vm_get", get(&site_b)).await["state"],
        "recovering"
    );
    let (tool, args) = lifecycle("vm_start", &site_a, 308);
    assert_eq!(call(&a, tool, args).await["reason"], "busy");
    let (tool, args) = lifecycle("vm_start", &site_b, 309);
    assert_eq!(call(&a, tool, args).await["reason"], "busy");

    // Once release is proven the same generation returns to stopped.
    // The admission fence clears only when the blocking sweep returns.
    h.fixture(|f| f.live.lock().unwrap().stuck.clear());
    h.tick_and_wait().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while call(&a, "static_vm_get", get(&site_b)).await["state"] != "stopped" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(recovery(&h, "site-b"), (1, 1, Some(true)));
    for (tool, vm, number) in [
        ("vm_start", &site_b, 310),
        ("vm_stop", &site_b, 311),
        ("vm_start", &site_a, 312),
        ("vm_stop", &site_a, 313),
    ] {
        let (tool, args) = lifecycle(tool, vm, number);
        let operation = call(&a, tool, args).await;
        let settled = if tool == "vm_start" {
            terminal_static_start(&a, &operation).await
        } else {
            terminal(&a, &operation).await
        };
        assert_eq!(settled["state"], "succeeded", "{tool}");
    }
    assert_eq!(static_paths(&h.media), files);
}

#[test]
fn candidate_disposal_and_boot_require_the_recorded_object_not_its_content() {
    let temp = crate::service::application::tests::private_temp();
    let media = temp.path().join("fixture-media");
    fs::create_dir(&media).unwrap();
    protect_fixture(&media, true).unwrap();
    let artifacts = Artifacts(Arc::new(FixtureCustody::open(&media).unwrap()));
    let slot = |key: u8| ArtifactSlot {
        generation: [9; 16],
        role: "static_disk",
        key: [key; 16],
    };
    let staged = artifacts.stage(slot(1), b"static leaf").unwrap();
    let path = artifacts.0.path(slot(1).role, slot(1).key);
    // The original moves aside and an identical replacement takes the slot.
    let moved = media.join("moved-original");
    fs::rename(&path, &moved).unwrap();
    let replacement = artifacts.stage(slot(1), b"static leaf").unwrap();
    assert_eq!(replacement.pin, staged.pin);
    assert_ne!(replacement.identity, staged.identity);
    assert!(artifacts.verify(slot(1), staged).is_err());
    assert!(artifacts.remove(slot(1), staged).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"static leaf");
    assert_eq!(fs::read(&moved).unwrap(), b"static leaf");
    // The genuine object is disposed of and proven gone.
    artifacts.verify(slot(1), replacement).unwrap();
    artifacts.remove(slot(1), replacement).unwrap();
    assert!(!path.exists());
    assert!(moved.exists());
    // A recorded directory that differs refuses before any unlink.
    let other = artifacts.stage(slot(2), b"static leaf").unwrap();
    let wrong = ArtifactEvidence {
        directory: [0xee; 16],
        ..other
    };
    assert!(artifacts.remove(slot(2), wrong).is_err());
    assert!(artifacts.0.path(slot(2).role, slot(2).key).exists());
}

/// A change after verification and before disposal never removes the
/// other entry. POSIX moves only a proven name; Windows holds the leaf
/// exclusively, so the slot cannot change at all.
#[test]
fn candidate_disposal_survives_a_replacement_after_verification() {
    let temp = crate::service::application::tests::private_temp();
    let media = temp.path().join("fixture-media");
    fs::create_dir(&media).unwrap();
    protect_fixture(&media, true).unwrap();
    let artifacts = Artifacts(Arc::new(FixtureCustody::open(&media).unwrap()));
    let slot = ArtifactSlot {
        generation: [9; 16],
        role: "static_disk",
        key: [3; 16],
    };
    let staged = artifacts.stage(slot, b"static leaf").unwrap();
    let path = artifacts.0.path(slot.role, slot.key);
    let moved = media.join("moved-original");
    #[cfg_attr(windows, allow(unused_mut))]
    let mut replacement = None;
    let result = artifacts.remove_with(slot, staged, || {
        #[cfg(unix)]
        {
            fs::rename(&path, &moved).unwrap();
            replacement = Some(artifacts.stage(slot, b"static leaf").unwrap());
        }
        #[cfg(windows)]
        {
            assert!(fs::rename(&path, &moved).is_err());
            assert!(fs::remove_file(&path).is_err());
        }
    });
    let names = || {
        fs::read_dir(&media)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    if let Some(replacement) = replacement {
        assert!(result.is_err());
        // The replacement is back in its slot and the original kept.
        artifacts.verify(slot, replacement).unwrap();
        assert_eq!(fs::read(&moved).unwrap(), b"static leaf");
        assert!(!names().iter().any(|name| name.starts_with(".arx-dispose-")));
    } else {
        result.unwrap();
        assert!(!path.exists());
    }
}

#[tokio::test]
async fn static_first_boot_requires_the_recorded_pair() {
    let h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let template = web_template(&h, &a, 401).await;
    h.fixture(|f| f.static_fault = Some(StaticFault::ReplaceBeforeBoot));
    let failed = call(
        &a,
        "static_vm_create",
        json!({"name":"replaced-site","template_id":template,"request_id":key(402)}),
    )
    .await;
    let failed = terminal(&a, &failed).await;
    assert_eq!(
        (&failed["reason"], &failed["cleanup"]),
        (&json!("clone_failed"), &json!("cleanup_unconfirmed"))
    );
    let (state, persistent, staging) = static_charge(&h, "replaced-site").unwrap();
    assert_eq!((state, staging), (4, 65_536));
    assert!(persistent > 0);
    // Both recorded objects and the replacement survive, quarantined.
    assert!(h.media.join("moved-original").exists());
    assert_eq!(static_paths(&h.media).len(), 2);
    let db = read_state(&h);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM vm_artifacts a JOIN vm_generations g ON g.id=a.generation_id
                 JOIN vm_static_instances s ON s.id=g.static_id
                 WHERE s.name='replaced-site' AND a.state='quarantined' AND a.file_id IS NOT NULL",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        2
    );
}

#[tokio::test]
async fn static_origin_probe_refuses_a_different_generation_name() {
    use crate::vm::static_web::{OriginPortLease, StaticOriginIdentity};
    tokio::time::timeout(FIXTURE_START_GUARD, async {
        let identity = FixtureOrigin::new([0x33; 16]).unwrap();
        let lease = OriginPortLease::acquire().unwrap();
        let other = StaticOriginIdentity::for_generation([0x44; 16]).provisioning();
        let refused = identity.probe(&lease, other.server_name().into()).await;
        assert_eq!(
            refused.err().and_then(|fault| fault.stage),
            Some(FixtureBootStage::TlsIo)
        );
        identity.probe(&lease, identity.name.clone()).await.unwrap();
    })
    .await
    .expect("origin probe exceeded its hang guard");
}

/// A valid exchange that outlasts the former one-second cutoff still
/// reaches a successful static start. The delay sits inside the probe.
#[tokio::test]
async fn static_fixture_start_accepts_a_tls_probe_past_the_former_one_second_cutoff() {
    const FORMER_CUTOFF: Duration = Duration::from_secs(1);
    const PROBE_DELAY: Duration = Duration::from_millis(1_100);
    assert!(PROBE_DELAY > FORMER_CUTOFF);
    assert!(FIXTURE_TLS_DEADLINE > PROBE_DELAY);
    assert!(FIXTURE_START_GUARD > FIXTURE_TLS_DEADLINE);

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let template = web_template(&h, &a, 450).await;
    let created = call(
        &a,
        "static_vm_create",
        json!({"name":"slow-probe","template_id":template,"request_id":key(451)}),
    )
    .await;
    let created = terminal(&a, &created).await;
    assert_eq!(created["state"], "succeeded", "{created}");
    let vm = created["vm_id"].clone();
    h.fixture(|fixture| {
        let delay_ms = u64::try_from(PROBE_DELAY.as_millis()).expect("probe delay fits u64");
        fixture
            .probe_delay_ms
            .store(delay_ms, std::sync::atomic::Ordering::Relaxed);
    });
    let began = Instant::now();
    let start = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(452)})).await;
    let started = terminal_static_start(&a, &start).await;
    assert!(
        began.elapsed() >= PROBE_DELAY,
        "the fixture probe did not apply its delay"
    );
    assert_settled_static_start(&h, &vm, &started);
    drop(a);
    h.shutdown().await.unwrap();
}
