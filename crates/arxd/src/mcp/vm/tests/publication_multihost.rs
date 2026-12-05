// -------------------------------------------------------------------------
// Docker E3 multi-hostname publication tests
// -------------------------------------------------------------------------

fn spawn_fake_multi_route_peer(
    mut peer: tokio::io::DuplexStream,
    boot: u64,
    witness: Arc<crate::vm::runtime::publication::Fake>,
) {
    use std::sync::atomic::Ordering::SeqCst;
    tokio::spawn(async move {
        use arx_guest::compose::{ComposeRequest, ComposeResponse};
        fake_compose_hello(&mut peer, boot).await;
        loop {
            use tokio::io::AsyncReadExt;
            let Ok(len) = peer.read_u32().await else {
                break;
            };
            assert!(len as usize <= arx_guest::MAX_FRAME);
            let mut payload = vec![0; len as usize];
            peer.read_exact(&mut payload).await.unwrap();
            let ComposeRequest::ComposeInstallRoutes {
                id,
                generation,
                readiness_host,
                zone,
                routes,
                private,
            } = serde_json::from_slice(&payload).unwrap()
            else {
                panic!("expected install")
            };
            assert_eq!(boot, generation);
            assert!(!private);
            assert!(!witness.local.load(SeqCst));
            let names: Vec<_> = routes.iter().map(|route| route.hostname.clone()).collect();
            assert!(witness.preflight_order.lock().unwrap().ends_with(&names));
            witness
                .starts_at_route_install
                .lock()
                .unwrap()
                .push(witness.starts.load(SeqCst));
            assert!(
                arx_guest::compose::routing::RoutingTable::new(
                    readiness_host,
                    Some(zone),
                    arx_guest::compose::routing::SLIRP_FORWARD_PEER,
                    routes
                )
                .is_ok()
            );
            fake_compose_reply(
                &mut peer,
                ComposeResponse::ComposeRoutesInstalled { id, generation },
            )
            .await;
        }
    });
}

async fn attach_fake_multi_compose_session(
    h: &Harness,
    vm_id: &Value,
    boot: u64,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
) {
    let id = parse_id(vm_id.as_str().unwrap()).unwrap();
    let supervisor = h.supervisor();
    let origin = supervisor
        .gate
        .lock()
        .unwrap()
        .fixture
        .as_ref()
        .unwrap()
        .publish_origin(id)
        .unwrap();
    let (host, peer) = tokio::io::duplex(64 * 1024);
    spawn_fake_multi_route_peer(peer, boot, fake.clone());
    let channel = crate::vm::guest::ComposeChannel::negotiate(host, boot, &supervisor.cancel)
        .await
        .unwrap();
    supervisor
        .compose
        .attach(
            supervisor.controller.compose_store(),
            id,
            compose::Session::for_origin(&origin, channel),
        )
        .unwrap();
}

async fn enrolled_multi(
    h: &Harness,
    client: &Client,
    key_base: u64,
    policy: bool,
    profile: Profile,
) -> (Value, Arc<crate::vm::runtime::publication::Fake>) {
    use std::sync::atomic::Ordering::SeqCst;
    let fake = Arc::new(crate::vm::runtime::publication::Fake::default());
    fake.credential.store(true, SeqCst);
    fake.multi_host.store(true, SeqCst);
    let compose_recipe = h
        .supervisor()
        .static_selection()
        .map(super::selected_static::SelectedStatic::recipe);
    let recipe = compose_recipe.map_or(WEB_RECIPE_ID, |recipe| recipe.recipe_id);
    if let Some(selected) = compose_recipe {
        let catalog = call(client, "vm_catalog", json!({})).await;
        let id = hex::encode(recipe);
        assert!(
            catalog["entries"]
                .as_array()
                .unwrap()
                .contains(&json!({"recipe_id":id,"guest":"ubuntu","state":"buildable"}))
        );
        assert_eq!(
            catalog["capability"]["static_compose"],
            json!({"available":true}),
        );
        assert_eq!(
            catalog["capability"]["selected_static_qualification"]["compose_recipe"],
            json!({"recipe_id":id,"recipe_sha256":hex::encode(selected.recipe_sha256)}),
        );
    }
    let build = call(
        client,
        "vm_template_build",
        json!({"recipe_id":hex::encode(recipe), "request_id":key(key_base)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(client, &build).await["template_id"].clone();
    if compose_recipe.is_some() {
        let reply = call(
            client,
            "vm_create",
            json!({
                "template_id":template,"request_id":key(key_base + 3)
            }),
        )
        .await;
        assert_eq!(reply["reason"], "not_found", "{reply}");
        h.supervisor()
            .controller
            .compose_store()
            .read_only(|db| {
                assert_eq!(
                    crate::store::vm::count(db, "SELECT count(*) FROM vm_instances", [])?,
                    0
                );
                Ok(())
            })
            .unwrap();
    }
    let created = call(
        client,
        "static_vm_create",
        json!({"template_id":template,"name":profile.static_name(),"request_id":key(key_base + 2)}),
    )
    .await;
    let vm_id = terminal(client, &created).await["vm_id"].clone();
    let start = call(
        client,
        "vm_start",
        json!({"vm_id":vm_id,"request_id":key(key_base + 1)}),
    )
    .await;
    assert_eq!(
        terminal_static_start(client, &start).await["state"],
        "succeeded"
    );
    attach_fake_multi_compose_session(h, &vm_id, key_base, &fake).await;
    enroll(h, &fake, policy, profile);
    (vm_id, fake)
}

#[tokio::test]
async fn publication_route_watch_fences_activation_cleanup_and_restart() {
    use std::sync::atomic::Ordering::SeqCst;

    let mut h = Harness::start_configured(false, false, true, |fixture| {
        fixture.static_compose = true;
    })
    .await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 4500).await;
    let id = parse_id(vm.as_str().unwrap()).unwrap();
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let supervisor = h.supervisor();
    let watched = || {
        supervisor
            .lock()
            .unwrap()
            .fixture
            .as_ref()
            .unwrap()
            .watch_publication_origin(id)
    };
    let (first, watch) = watched();
    let (hold, at_start, _release) = gate();
    *fake.start_gate.lock().unwrap() = Some(hold);
    let publish = call(&a, "publish_site", args(4503)).await;
    entered(at_start).await;
    watch.cancel();
    assert_eq!(terminal(&a, &publish).await["state"], "failed");
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert!(!fake.local.load(SeqCst));
    assert!(
        supervisor
            .controller
            .publication_intent()
            .unwrap()
            .is_none()
    );

    let stop = call(&a, "vm_stop", args(4504)).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    let start = call(&a, "vm_start", args(4505)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let (next, watch) = watched();
    assert_ne!(first.boot, next.boot);
    assert_eq!(first.generation, next.generation);
    assert_eq!(fake.starts.load(SeqCst), 1);
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    let publish = call(&a, "publish_site", args(4506)).await;
    assert_eq!(terminal(&a, &publish).await["state"], "succeeded");

    let (hold, at_remove, _release) = gate();
    *fake.remove_gate.lock().unwrap() = Some(hold);
    let remove = call(&a, "unpublish_site", args(4507)).await;
    entered(at_remove).await;
    watch.cancel();
    assert_ne!(terminal(&a, &remove).await["state"], "succeeded");
    assert!(!fake.local.load(SeqCst));
    assert!(fake.record.load(SeqCst));
    assert_eq!(phase(&a, &vm).await["phase"], "cleanup_pending");
    h.tick();
    until(|| {
        supervisor
            .controller
            .publication_intent()
            .unwrap()
            .is_none()
    })
    .await;
    assert_eq!(fake.deletes.load(SeqCst), 1);

    let stop = call(&a, "vm_stop", args(4508)).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    let start = call(&a, "vm_start", args(4509)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let (third, _) = watched();
    let publish = call(&a, "publish_site", args(4510)).await;
    assert_eq!(terminal(&a, &publish).await["state"], "succeeded");
    let stop = call(&a, "vm_stop", args(4511)).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    assert!(!fake.local.load(SeqCst));
    assert!(
        supervisor
            .controller
            .publication_intent()
            .unwrap()
            .is_none()
    );
    assert_eq!(fake.deletes.load(SeqCst), 2);
    let start = call(&a, "vm_start", args(4512)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let (fourth, _) = watched();
    assert_ne!(third.boot, fourth.boot);
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(fake.starts.load(SeqCst), 3);
    drop(a);
    h.shutdown().await.unwrap();
}

fn assert_multihost_ingress_and_route_preservation(
    h: &Harness,
    fake: &crate::vm::runtime::publication::Fake,
    status: &Value,
) {
    let ingress = fake.ingress.lock().unwrap().clone().expect("ingress yaml");
    for needle in [
        "hostname: 'api.example.invalid'",
        "httpHostHeader: 'api.example.invalid'",
        "hostname: 'app.example.invalid'",
        "httpHostHeader: 'app.example.invalid'",
        "noTLSVerify: false",
        "warp-routing:\n  enabled: false",
        "- service: http_status:404",
    ] {
        assert!(ingress.contains(needle), "{ingress}");
    }

    let status_text = status.to_string();
    assert_eq!(status["phase"], "published", "{status}");
    assert_eq!(status["host_count"], 2, "{status}");
    assert_eq!(status["hosts"][0]["position"], 0);
    assert_eq!(status["hosts"][0]["state"], "verified");
    assert_eq!(status["hosts"][0]["route_slot"], 0);
    assert_eq!(status["hosts"][0]["project_id"], "proj-a");
    assert_eq!(status["hosts"][0]["service"], "api");
    assert_eq!(status["hosts"][1]["position"], 1);
    assert_eq!(status["hosts"][1]["state"], "verified");
    assert_eq!(status["hosts"][1]["route_slot"], 1);
    assert!(
        !status_text.contains("api.example.invalid"),
        "leaked hostname: {status}"
    );
    assert!(
        !status_text.contains("app.example.invalid"),
        "leaked hostname: {status}"
    );

    let active = h
        .supervisor()
        .controller
        .publication_intent()
        .unwrap()
        .unwrap();
    let release = [0x33u8; 16];
    h.supervisor().controller.compose_store().transact(|tx| {
        tx.execute("INSERT INTO vm_compose_projects(vm,project) VALUES(?1,'proj-a')",[active.vm])?;
        let request = compose::Mutation {
            target:compose::Target {vm:active.vm,project:"proj-a".into()}, kind:compose::Kind::Deploy,
            key:RequestId::parse(&key(4140)).unwrap(),release:Some(release),
        };
        for (names,allowed) in [(["api","web"],true),(["web","api"],false)] {
            let manifest = serde_json::to_vec(&json!({"services":names.map(|name|json!({"name":name,"http_port":8080}))}))?;
            tx.execute("INSERT INTO vm_compose_releases(vm,project,id,digest,manifest) VALUES(?1,'proj-a',?2,?3,?4)
                            ON CONFLICT(vm,project,id) DO UPDATE SET manifest=excluded.manifest,digest=excluded.digest",
                        rusqlite::params![active.vm,release,arx_guest::compose::sha256_hex(&manifest),manifest])?;
            assert_eq!(compose::deployment_preserves_routes(tx,&request)?,allowed);
        }
        Ok(())
    }).unwrap();
    assert_eq!(active.hosts.len(), 2);
    assert_ne!(active.hosts[0].marker, active.hosts[1].marker);
}

async fn assert_multihost_eight_host_cycle(
    h: &Harness,
    a: &Client,
    vm: &Value,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
    host: Id,
    zone: &str,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let eight = [
        "h0.example.invalid",
        "h1.example.invalid",
        "h2.example.invalid",
        "h3.example.invalid",
        "h4.example.invalid",
        "h5.example.invalid",
        "h6.example.invalid",
        "h7.example.invalid",
    ];
    enroll(
        h,
        fake,
        true,
        Profile::synthetic_multi(host, "docker-multi", &eight, Some("example.invalid"), zone),
    );
    let pub8 = call(a, "publish_site", args(4113)).await;
    assert_eq!(terminal(a, &pub8).await["state"], "succeeded");
    assert_eq!(
        fake.starts.load(SeqCst),
        2,
        "one connector start for all 8 hosts"
    );
    assert_eq!(fake.posts.load(SeqCst), 10);
    assert_eq!(phase(a, vm).await["host_count"], 8);
    let rev8 = call(a, "unpublish_site", args(4114)).await;
    assert_eq!(terminal(a, &rev8).await["state"], "succeeded");
    assert_eq!(fake.deletes.load(SeqCst), 10);
    assert!(fake.host_records.lock().unwrap().is_empty());
}

async fn assert_multihost_policy_off_refusals(
    h: &Harness,
    a: &Client,
    vm: &Value,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let mut script = args(4109);
    script["script"] = json!("exit 0");
    let refused = call(a, "vm_run_script", script).await;
    assert_eq!(refused["reason"], "disabled", "{refused}");

    // Policy off refuses with zero connector starts and zero DNS effects.
    let refused = call(a, "publish_site", args(4110)).await;
    assert_eq!(refused["reason"], "public_sites_disabled", "{refused}");
    assert_eq!(fake.starts.load(SeqCst), 0);
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert_eq!(fake.credential_reads.load(SeqCst), 0);
    assert!(fake.preflight_order.lock().unwrap().is_empty());
    assert!(
        h.supervisor()
            .controller
            .publication_intent()
            .unwrap()
            .is_none()
    );
    for (tool, reason) in [
        ("static_vm_delete", "static_delete_forbidden"),
        ("compose_project_delete", "static_backup_delete_forbidden"),
        ("compose_volume_delete", "static_backup_delete_forbidden"),
        ("compose_backup_delete", "static_backup_delete_forbidden"),
    ] {
        let reply = call(a, tool, json!({"vm_id":vm})).await;
        assert_eq!(reply["reason"], reason, "{tool}: {reply}");
    }
}

#[tokio::test]
async fn multihost_policy_off_and_happy_path_single_connector_with_per_host_status() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_configured(false, false, false, |fixture| {
        fixture.static_compose = true;
    })
    .await;
    let a = h.client(0).await;
    let host = h.supervisor().host_id;
    let zone = "b".repeat(32);
    let profile = Profile::synthetic_multi(
        host,
        "docker-multi",
        &["api.example.invalid", "app.example.invalid"],
        Some("example.invalid"),
        &zone,
    )
    .with_routes(vec![
        crate::vm::runtime::publication::RouteBinding {
            hostname: crate::vm::publish::Hostname::parse("api.example.invalid").unwrap(),
            project_id: "proj-a".into(),
            service: "api".into(),
            project_slot: 0,
            service_index: 0,
            route_slot: 0,
        },
        crate::vm::runtime::publication::RouteBinding {
            hostname: crate::vm::publish::Hostname::parse("app.example.invalid").unwrap(),
            project_id: "proj-a".into(),
            service: "web".into(),
            project_slot: 0,
            service_index: 1,
            route_slot: 1,
        },
    ]);
    let (vm, fake) = enrolled_multi(&h, &a, 4100, false, profile.clone()).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    assert_multihost_policy_off_refusals(&h, &a, &vm, &fake).await;

    // Turn policy on and publish 2 hostnames on one connector Job.
    h.supervisor().gate.lock().unwrap().allow_agent_public_sites = true;
    let published = call(&a, "publish_site", args(4111)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!(*fake.starts_at_route_install.lock().unwrap(), [0]);
    assert_eq!(fake.starts.load(SeqCst), 1, "must use one connector Job");
    assert_eq!(fake.posts.load(SeqCst), 2);
    assert!(fake.local.load(SeqCst));
    assert_eq!(
        *fake.preflight_order.lock().unwrap(),
        vec!["api.example.invalid", "app.example.invalid"]
    );
    assert_eq!(
        *fake.create_order.lock().unwrap(),
        vec!["api.example.invalid", "app.example.invalid"]
    );
    assert_eq!(
        *fake.origin_probed.lock().unwrap(),
        vec!["api.example.invalid", "app.example.invalid"]
    );

    fake.upstream_unavailable.store(true, SeqCst);
    let supervisor = h.supervisor();
    drop(supervisor.publisher.slot().await);
    assert_eq!(
        supervisor
            .publisher
            .turn(&supervisor.controller, &supervisor.cancel)
            .await
            .unwrap(),
        crate::vm::runtime::publication::Turn::Healthy,
    );
    assert!(fake.local.load(SeqCst));
    assert_eq!(fake.host_records.lock().unwrap().len(), 2);
    fake.upstream_unavailable.store(false, SeqCst);

    let status = phase(&a, &vm).await;
    assert_multihost_ingress_and_route_preservation(&h, &fake, &status);

    // Unpublish stops ingress first (asserted inside Fake::remove) and removes both records.
    let revoke = call(&a, "unpublish_site", args(4112)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert!(!fake.local.load(SeqCst));
    assert_eq!(fake.deletes.load(SeqCst), 2);
    assert!(fake.host_records.lock().unwrap().is_empty());

    // Publish max bound (8 hostnames) on the same single connector Job.
    assert_multihost_eight_host_cycle(&h, &a, &vm, &fake, host, &zone).await;
    assert!(
        h.supervisor()
            .controller
            .publication_intent()
            .unwrap()
            .is_none()
    );

    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn multihost_origin_mismatch_blocks_before_dns_post() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let host = h.supervisor().host_id;
    let zone = "b".repeat(32);
    let profile = Profile::synthetic_multi(
        host,
        "docker-origin-mismatch",
        &["a.example.invalid", "b.example.invalid"],
        Some("example.invalid"),
        &zone,
    );
    let (vm, fake) = enrolled_multi(&h, &a, 4200, true, profile).await;
    fake.host_origin_mismatch
        .lock()
        .unwrap()
        .insert("b.example.invalid".into());

    let result = call(
        &a,
        "publish_site",
        json!({"vm_id":vm,"request_id":key(4210)}),
    )
    .await;
    let term = terminal(&a, &result).await;
    assert_eq!(term["state"], "failed", "{term}");
    assert_eq!(term["reason"], "origin_unavailable", "{term}");
    assert_eq!(
        fake.posts.load(SeqCst),
        0,
        "origin mismatch must prevent any DNS POST"
    );
    assert!(!fake.local.load(SeqCst), "connector must not remain live");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");

    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn multihost_ambiguous_middle_row_cleans_other_rows_and_preserves_binding_across_restart_and_drift()
 {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let host = h.supervisor().host_id;
    let zone = "b".repeat(32);
    let original = Profile::synthetic_multi(
        host,
        "docker-ambiguous",
        &[
            "a.example.invalid",
            "b.example.invalid",
            "c.example.invalid",
        ],
        Some("example.invalid"),
        &zone,
    );
    let (vm, fake) = enrolled_multi(&h, &a, 4300, true, original).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // Row 0 succeeds; row 1 parks in late_commit (post_possible=1, record=None);
    // row 2 is never posted.
    let (late_tx, late_rx) = tokio::sync::oneshot::channel();
    fake.host_late_commit
        .lock()
        .unwrap()
        .insert("b.example.invalid".into(), late_rx);
    let pending = call(&a, "publish_site", args(4310)).await;
    until(|| fake.posts.load(SeqCst) == 2).await;

    let before = h
        .supervisor()
        .controller
        .publication_intent()
        .unwrap()
        .unwrap();
    assert!(before.hosts[0].record.is_some());
    assert!(before.hosts[1].post_possible && before.hosts[1].record.is_none());
    assert!(!before.hosts[2].post_possible && before.hosts[2].record.is_none());

    // Shutdown stops ingress, cleans row 0's owned DNS and row 2 (zero DNS),
    // and leaves row 1 ambiguous + cleanup_pending (unconfirmed drain).
    drop(a);
    assert!(
        h.shutdown().await.is_err(),
        "ambiguous middle row must make drain unconfirmed"
    );
    assert!(!fake.local.load(SeqCst));
    assert!(
        !fake
            .host_records
            .lock()
            .unwrap()
            .contains_key("a.example.invalid"),
        "row 0 owned DNS must be cleaned even while row 1 is ambiguous"
    );
    assert_eq!(fake.deletes.load(SeqCst), 1);

    // Reopen with drifted owner config: original middle-row binding and marker
    // stay pinned, and replacement publish is refused.
    let mut h = h.reopen(|_| {}).await;
    let drifted = Profile::synthetic_multi(
        host,
        "docker-ambiguous",
        &["x.other.invalid", "y.other.invalid"],
        Some("other.invalid"),
        &"d".repeat(32),
    );
    enroll(&h, &fake, true, drifted);
    let a = h.client(0).await;
    let start = call(&a, "vm_start", args(4311)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    assert_drifted_middle_row_pinned(&h, &a, &vm, &before, &args).await;

    // Absence cannot discharge row 1.
    fake.routes.lock().unwrap().clear();
    h.tick();
    until(|| !fake.routes.lock().unwrap().is_empty()).await;
    assert_eq!(phase(&a, &vm).await["phase"], "cleanup_pending");

    // Once the late commit materializes, reconciliation finds row 1 by its
    // original pinned marker, deletes it, and releases the intent.
    late_tx.send(()).unwrap();
    until(|| {
        fake.host_records
            .lock()
            .unwrap()
            .contains_key("b.example.invalid")
    })
    .await;
    settle(&h, &a, &vm).await;
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(fake.deletes.load(SeqCst), 2);
    assert!(fake.host_records.lock().unwrap().is_empty());
    assert_ne!(terminal(&a, &pending).await["state"], "succeeded");

    drop(a);
    h.shutdown().await.unwrap();
}

async fn assert_drifted_middle_row_pinned(
    h: &Harness,
    a: &Client,
    vm: &Value,
    before: &crate::store::vm::publish::Intent,
    args: &impl Fn(u64) -> Value,
) {
    let after = h
        .supervisor()
        .controller
        .publication_intent()
        .unwrap()
        .unwrap();
    assert_eq!(after.hosts.len(), 3);
    assert_eq!(
        after.hosts[0].state,
        crate::store::vm::publish::HostState::Cleaned
    );
    assert_eq!(after.hosts[1].hostname.as_str(), "b.example.invalid");
    assert_eq!(after.hosts[1].marker, before.hosts[1].marker);
    assert!(after.hosts[1].ambiguous);
    assert_eq!(
        after.hosts[2].state,
        crate::store::vm::publish::HostState::Cleaned
    );
    let status = phase(a, vm).await;
    assert_eq!(status["phase"], "cleanup_pending", "{status}");
    assert_eq!(status["hosts"][0]["state"], "cleaned");
    assert_eq!(status["hosts"][1]["state"], "cleanup_pending");
    assert_eq!(status["hosts"][1]["ambiguous"], true);
    assert_eq!(status["hosts"][2]["state"], "cleaned");
    assert_eq!(
        call(a, "publish_site", args(4312)).await["reason"],
        "publish_cleanup_pending"
    );
}

#[tokio::test]
async fn multihost_partial_ownership_foreign_records_and_unpublish_under_failure() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let host = h.supervisor().host_id;
    let zone = "b".repeat(32);
    let profile = Profile::synthetic_multi(
        host,
        "docker-partial",
        &["a.example.invalid", "b.example.invalid"],
        Some("example.invalid"),
        &zone,
    );
    let (vm, fake) = enrolled_multi(&h, &a, 4400, true, profile).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // Foreign record on 2nd host blocks preflight before any connector start or POST.
    fake.host_foreign
        .lock()
        .unwrap()
        .insert("b.example.invalid".into());
    let conflict = call(&a, "publish_site", args(4410)).await;
    let term = terminal(&a, &conflict).await;
    assert_eq!(term["state"], "failed", "{term}");
    assert_eq!(term["reason"], "dns_conflict", "{term}");
    assert_eq!(fake.starts.load(SeqCst), 0);
    assert_eq!(fake.posts.load(SeqCst), 0);

    assert!(fake.starts_at_route_install.lock().unwrap().is_empty());

    // Clear foreign record and publish both hosts.
    fake.host_foreign.lock().unwrap().clear();
    let published = call(&a, "publish_site", args(4411)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!(fake.posts.load(SeqCst), 2);

    // During unpublish, row 0 encounters a transient delete failure AND row 1
    // is healthy: ingress stops first, row 1 is STILL cleaned independently,
    // and row 0 remains cleanup_pending.
    fake.host_fail_remove
        .lock()
        .unwrap()
        .insert("a.example.invalid".into());
    let revoke = call(&a, "unpublish_site", args(4412)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "failed");
    assert!(!fake.local.load(SeqCst), "ingress must stop first");
    assert_eq!(
        fake.deletes.load(SeqCst),
        1,
        "row 1 must be cleaned despite row 0 failure"
    );
    assert!(
        !fake
            .host_records
            .lock()
            .unwrap()
            .contains_key("b.example.invalid"),
        "row 1 DNS must already be removed"
    );
    assert!(
        fake.host_records
            .lock()
            .unwrap()
            .contains_key("a.example.invalid"),
        "row 0 DNS still pending"
    );
    let status = phase(&a, &vm).await;
    assert_eq!(status["phase"], "cleanup_pending", "{status}");
    assert_eq!(status["hosts"][0]["state"], "cleanup_pending");
    assert_eq!(status["hosts"][1]["state"], "cleaned");

    // Now clear the transient failure on row 0, inject a foreign record on row 0:
    // owned record on row 0 is deleted, but foreign record keeps it pending
    // (preserving foreign ownership) until foreign record is cleared.
    fake.host_fail_remove.lock().unwrap().clear();
    fake.host_foreign
        .lock()
        .unwrap()
        .insert("a.example.invalid".into());
    let revoke2 = call(&a, "unpublish_site", args(4413)).await;
    assert_eq!(terminal(&a, &revoke2).await["state"], "failed");
    assert_eq!(
        fake.deletes.load(SeqCst),
        2,
        "owned record removed while foreign stays"
    );
    assert_eq!(phase(&a, &vm).await["phase"], "cleanup_pending");

    // Removing the foreign record lets final reconciliation release cleanly.
    fake.host_foreign.lock().unwrap().clear();
    settle(&h, &a, &vm).await;
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert!(fake.host_records.lock().unwrap().is_empty());

    let republish = call(&a, "publish_site", args(4414)).await;
    assert_eq!(terminal(&a, &republish).await["state"], "succeeded");
    trigger(
        &h,
        "CREATE TRIGGER refuse_row BEFORE UPDATE OF state ON vm_publication_hosts
                     WHEN NEW.position=0 AND NEW.state='cleaned'
                     BEGIN SELECT RAISE(ABORT, 'synthetic row write'); END;",
    );
    let revoke = call(&a, "unpublish_site", args(4415)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "failed");
    assert!(fake.host_records.lock().unwrap().is_empty());
    let status = phase(&a, &vm).await;
    assert_eq!(status["phase"], "cleanup_pending");
    assert_eq!(status["hosts"][1]["state"], "cleaned");
    trigger(&h, "DROP TRIGGER refuse_row");
    settle(&h, &a, &vm).await;

    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn multihost_config_drift_requires_explicit_unpublish_before_new_set() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let host = h.supervisor().host_id;
    let zone = "b".repeat(32);
    let initial = Profile::synthetic_multi(
        host,
        "docker-drift",
        &["a.example.invalid", "b.example.invalid"],
        Some("example.invalid"),
        &zone,
    );
    let (vm, fake) = enrolled_multi(&h, &a, 4500, true, initial).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    let pub1 = call(&a, "publish_site", args(4510)).await;
    assert_eq!(terminal(&a, &pub1).await["state"], "succeeded");
    assert_eq!(fake.posts.load(SeqCst), 2);

    // Drift the owner config to a 3-host set while published: no silent
    // expansion occurs while the original intent holds the publication slot.
    let expanded = Profile::synthetic_multi(
        host,
        "docker-drift",
        &[
            "a.example.invalid",
            "b.example.invalid",
            "c.example.invalid",
        ],
        Some("example.invalid"),
        &zone,
    );
    enroll(&h, &fake, true, expanded);
    let second = call(&a, "publish_site", args(4511)).await;
    assert_eq!(second["reason"], "publish_cleanup_pending", "{second}");
    assert_eq!(fake.posts.load(SeqCst), 2, "must not silently expand");
    assert!(
        !fake
            .host_records
            .lock()
            .unwrap()
            .contains_key("c.example.invalid"),
        "new host must not be published without explicit unpublish"
    );

    // Explicit unpublish tears down the original 2 pinned hosts.
    fake.remove_order.lock().unwrap().clear();
    let rev = call(&a, "unpublish_site", args(4512)).await;
    assert_eq!(terminal(&a, &rev).await["state"], "succeeded");
    assert_eq!(
        *fake.remove_order.lock().unwrap(),
        vec!["a.example.invalid", "b.example.invalid"]
    );

    // Explicit publish now applies the new 3-host set.
    let pub2 = call(&a, "publish_site", args(4513)).await;
    assert_eq!(terminal(&a, &pub2).await["state"], "succeeded");
    assert_eq!(fake.posts.load(SeqCst), 5);
    assert_eq!(phase(&a, &vm).await["host_count"], 3);
    let rev2 = call(&a, "unpublish_site", args(4514)).await;
    assert_eq!(terminal(&a, &rev2).await["state"], "succeeded");

    drop(a);
    h.shutdown().await.unwrap();
}
