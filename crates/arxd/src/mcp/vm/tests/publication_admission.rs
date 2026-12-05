/// Every file under the state root, including `SQLite` journal files.
fn state_bytes(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut files = vec![];
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                directories.push(entry.path());
            } else if let Ok(bytes) = fs::read(entry.path()) {
                files.push((entry.path(), bytes));
            }
        }
    }
    files
}

async fn assert_cloudflare_publish_revoke_and_stop(
    h: &Harness,
    a: &Client,
    vm: &Value,
    fake: &crate::vm::runtime::publication::Fake,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let status = json!({"vm_id":vm});

    let published = call(a, "publish_site", args(612)).await;
    assert_eq!(terminal(a, &published).await["state"], "succeeded");
    assert_eq!(
        call(a, "publish_status", status.clone()).await["phase"],
        "published"
    );
    assert_eq!(call(a, "publish_site", args(612)).await, published);
    assert_eq!(
        call(a, "unpublish_site", args(612)).await["reason"],
        "key_collision"
    );
    assert_eq!(fake.posts.load(SeqCst), 1);
    until(|| !fake.local.load(SeqCst)).await;
    let ingress = fake.ingress.lock().unwrap().clone().unwrap();
    assert!(ingress.contains("hostname: 'publish.example.invalid'"));
    assert!(ingress.contains("noTLSVerify: false"));
    assert!(ingress.ends_with("  - service: http_status:404\n"));

    fake.credential.store(false, SeqCst);
    let revoke = call(a, "unpublish_site", args(613)).await;
    let result = terminal(a, &revoke).await;
    assert_eq!(result["state"], "failed");
    assert!(!fake.local.load(SeqCst));
    assert!(fake.record.load(SeqCst));
    assert_eq!(
        call(a, "publish_status", status.clone()).await["phase"],
        "cleanup_pending"
    );

    fake.credential.store(true, SeqCst);
    let revoke = call(a, "unpublish_site", args(614)).await;
    assert_eq!(terminal(a, &revoke).await["state"], "succeeded");
    assert_eq!(fake.deletes.load(SeqCst), 1);
    assert_eq!(
        call(a, "publish_status", status.clone()).await["phase"],
        "unpublished"
    );
    let repeated = call(a, "unpublish_site", args(615)).await;
    assert_eq!(terminal(a, &repeated).await["state"], "succeeded");
    assert_eq!(fake.deletes.load(SeqCst), 1);

    // Stop must terminate the local connector even if the Cloudflare
    // POST cannot return. An observed owned record is reconciled once.
    let (entered, in_post) = tokio::sync::oneshot::channel();
    let (_release, hold) = tokio::sync::oneshot::channel();
    *fake.post_gate.lock().unwrap() = Some((entered, hold));
    let pending = call(a, "publish_site", args(616)).await;
    tokio::time::timeout(Duration::from_secs(2), in_post)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        call(a, "publish_status", status.clone()).await["phase"],
        "publishing"
    );
    let stop = call(a, "vm_stop", args(617)).await;
    assert_eq!(terminal(a, &stop).await["state"], "succeeded");
    assert_eq!(terminal(a, &pending).await["state"], "failed");
    assert!(!fake.local.load(SeqCst));
    assert_eq!(fake.deletes.load(SeqCst), 2);
    assert_eq!(
        call(a, "publish_status", status.clone()).await["phase"],
        "unpublished"
    );

    let start = call(a, "vm_start", args(618)).await;
    assert_eq!(terminal_static_start(a, &start).await["state"], "succeeded");
    let published = call(a, "publish_site", args(619)).await;
    assert_eq!(terminal(a, &published).await["state"], "succeeded");
    fake.health.store(1, SeqCst);
    h.tick();
    let exited = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let row = call(a, "publish_status", status.clone()).await;
            if row["phase"] == "unpublished" {
                break row;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(exited["reason"], "connector_exited");
    assert_eq!(fake.deletes.load(SeqCst), 3);
    assert!(!fake.local.load(SeqCst));
}

async fn assert_cloudflare_publish_preflight_refusals(
    h: &Harness,
    a: &Client,
    b: &Client,
    vm: &Value,
    test: &Value,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
) {
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let status = json!({"vm_id":vm});
    assert_eq!(
        call(a, "publish_site", args(604)).await["reason"],
        "public_sites_disabled"
    );
    {
        let supervisor = h.supervisor();
        *supervisor.publisher.fake.lock().unwrap() = Some(fake.clone());
        let mut gate = supervisor.gate.lock().unwrap();
        gate.allow_agent_public_sites = true;
        gate.publish_profile = Some(Arc::new(Profile::synthetic(
            supervisor.host_id,
            "wrong-site",
        )));
    }
    assert_eq!(
        call(a, "publish_site", args(605)).await["reason"],
        "publish_target_mismatch"
    );
    assert_eq!(
        call(b, "publish_status", status).await["reason"],
        "not_found"
    );
    assert_eq!(
        call(
            a,
            "publish_site",
            json!({"vm_id":test,"request_id":key(606)})
        )
        .await["reason"],
        "not_found"
    );
    assert_eq!(
        call(
            a,
            "publish_site",
            json!({"vm_id":vm,"request_id":key(607),"hostname":"injection.invalid"})
        )
        .await["reason"],
        "invalid"
    );
    {
        let supervisor = h.supervisor();
        supervisor.gate.lock().unwrap().publish_profile = Some(Arc::new(Profile::synthetic(
            supervisor.host_id,
            "tunnel-site",
        )));
    }
    assert_eq!(
        call(a, "publish_site", args(608)).await["reason"],
        "not_ready"
    );
}

#[tokio::test]
async fn cloudflare_publication_follows_foreground_policy_origin_and_dns() {
    use crate::vm::runtime::publication::Fake;
    use std::sync::atomic::Ordering::SeqCst;

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(WEB_RECIPE_ID), "request_id":key(601)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(&a, &build).await["template_id"].clone();
    let site = call(
        &a,
        "static_vm_create",
        json!({"name":"tunnel-site","template_id":template,"request_id":key(602)}),
    )
    .await;
    let vm = terminal(&a, &site).await["vm_id"].clone();
    let clone = call(
        &a,
        "vm_create",
        json!({"template_id":template,"request_id":key(603)}),
    )
    .await;
    let test = terminal(&a, &clone).await["vm_id"].clone();
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let status = json!({"vm_id":vm});
    let fake = Arc::new(Fake::default());
    assert_cloudflare_publish_preflight_refusals(&h, &a, &b, &vm, &test, &fake).await;
    let start = call(&a, "vm_start", args(609)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    assert_eq!(
        call(&a, "publish_site", args(610)).await["reason"],
        "publish_credential_missing"
    );
    fake.credential.store(true, SeqCst);
    fake.foreign.store(true, SeqCst);
    let conflict = call(&a, "publish_site", args(611)).await;
    let result = terminal(&a, &conflict).await;
    assert_eq!(result["reason"], "dns_conflict", "{result}");
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert!(!fake.local.load(SeqCst));
    fake.foreign.store(false, SeqCst);

    assert_cloudflare_publish_revoke_and_stop(&h, &a, &vm, &fake).await;

    let audit = call(&a, "list_activity", json!({"limit":50}))
        .await
        .to_string();
    for secret in [
        "publish.example.invalid",
        "dns.dpapi",
        &"b".repeat(32),
        &"e".repeat(32),
    ] {
        assert!(!audit.contains(secret));
    }
    for tool in ["static_vm_delete", "backup_delete"] {
        assert_eq!(
            call(&a, tool, status.clone()).await["reason"],
            "static_delete_forbidden"
        );
    }
    h.shutdown().await.unwrap();
}

/// A running static VM enrolled for publication with a fake connector and
/// DNS API holding valid synthetic credentials. Keys `base..base+3`.
async fn enrolled(
    h: &Harness,
    a: &Client,
    base: u64,
) -> (Value, Arc<crate::vm::runtime::publication::Fake>) {
    use std::sync::atomic::Ordering::SeqCst;
    let build = call(
        a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(WEB_RECIPE_ID), "request_id":key(base)}),
    )
    .await;
    h.hold_build.notify_one();
    let template = terminal(a, &build).await["template_id"].clone();
    let site = call(
        a,
        "static_vm_create",
        json!({"name":"tunnel-site","template_id":template,"request_id":key(base + 1)}),
    )
    .await;
    let vm = terminal(a, &site).await["vm_id"].clone();
    let start = call(
        a,
        "vm_start",
        json!({"vm_id":vm,"request_id":key(base + 2)}),
    )
    .await;
    assert_eq!(terminal_static_start(a, &start).await["state"], "succeeded");
    let fake = Arc::new(crate::vm::runtime::publication::Fake::default());
    fake.credential.store(true, SeqCst);
    enroll(
        h,
        &fake,
        true,
        Profile::synthetic(h.supervisor().host_id, "tunnel-site"),
    );
    (vm, fake)
}

fn enroll(
    h: &Harness,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
    allow: bool,
    profile: Profile,
) {
    let supervisor = h.supervisor();
    *supervisor.publisher.fake.lock().unwrap() = Some(fake.clone());
    let mut gate = supervisor.gate.lock().unwrap();
    gate.allow_agent_public_sites = allow;
    gate.publish_profile = Some(Arc::new(profile));
}

async fn until(mut done: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("condition not reached");
}

async fn phase(a: &Client, vm: &Value) -> Value {
    call(a, "publish_status", json!({"vm_id":vm})).await
}

async fn settle(h: &Harness, a: &Client, vm: &Value) -> Value {
    // Publication can report unpublished before the same turn finishes
    // fencing and reconciling VM custody.
    h.tick_and_wait().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let row = phase(a, vm).await;
            if row["phase"] == "unpublished" {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("publication did not settle")
}

#[tokio::test]
async fn owner_unpublish_stops_local_ingress_before_dns_slot_and_store_pressure() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let (vm, fake) = enrolled(&h, &a, 700).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // A held DNS POST keeps the effects slot. Owner revocation still wins.
    let (entered, in_post) = tokio::sync::oneshot::channel();
    let (release, hold) = tokio::sync::oneshot::channel();
    *fake.post_gate.lock().unwrap() = Some((entered, hold));
    let pending = call(&a, "publish_site", args(710)).await;
    tokio::time::timeout(Duration::from_secs(2), in_post)
        .await
        .unwrap()
        .unwrap();
    assert!(fake.local.load(SeqCst));
    // A foreign caller can neither see nor revoke the publication.
    assert_eq!(
        call(&b, "unpublish_site", args(711)).await["reason"],
        "not_found"
    );
    assert!(fake.local.load(SeqCst));
    let revoke = call(&a, "unpublish_site", args(712)).await;
    assert_eq!(revoke["ok"], true, "{revoke}");
    until(|| !fake.local.load(SeqCst)).await;
    assert_eq!(fake.posts.load(SeqCst), 1);
    assert_eq!(phase(&a, &vm).await["phase"], "revoking");
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["reason"], "cancelled", "{failed}");
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));
    assert!(!fake.record.load(SeqCst));

    // Exhausted store headroom refuses the unpublish after stopping ingress.
    let published = call(&a, "publish_site", args(713)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    let store = h.supervisor().controller.store_for_test();
    store
        .transact(|db| {
            db.execute_batch("CREATE TABLE pressure(filler BLOB) STRICT")?;
            while crate::store::vm::headroom(db)? {
                db.execute("INSERT INTO pressure VALUES(zeroblob(2048))", [])?;
            }
            Ok(())
        })
        .unwrap();
    let refused = call(&a, "unpublish_site", args(714)).await;
    assert_eq!(refused["reason"], "state_headroom", "{refused}");
    until(|| !fake.local.load(SeqCst)).await;
    assert!(fake.record.load(SeqCst));
    store
        .transact(|db| Ok(db.execute_batch("DROP TABLE pressure")?))
        .unwrap();
    // The reaper completes the owner's revocation from the durable intent.
    assert_eq!(settle(&h, &a, &vm).await["reason"], "cancelled");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (2, 2));

    // A saturated pending limit refuses after stopping ingress.
    let published = call(&a, "publish_site", args(715)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    let store = h.supervisor().controller.store_for_test();
    store
        .transact(|db| {
            for _ in 0..crate::store::vm::MAX_CALLER_PENDING {
                db.execute(
                    "INSERT INTO activity(principal,actor,vm,action,started_ms)
                         VALUES('alpha','agent',randomblob(16),2,0)",
                    [],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let refused = call(&a, "unpublish_site", args(716)).await;
    assert_eq!(refused["reason"], "pending_full", "{refused}");
    until(|| !fake.local.load(SeqCst)).await;
    store
        .transact(|db| {
            db.execute(
                "DELETE FROM activity WHERE status=0 AND action=2 AND principal='alpha'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    settle(&h, &a, &vm).await;
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (3, 3));

    // An acknowledged record ID survives a failed verification lookup, so
    // cleanup settles even though the record vanished before reconciliation.
    fake.lose_after_post.store(true, SeqCst);
    let lost = call(&a, "publish_site", args(717)).await;
    let lost = terminal(&a, &lost).await;
    assert_eq!(lost["reason"], "dns_unavailable", "{lost}");
    assert_eq!(lost["cleanup"], "confirmed", "{lost}");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert!(!fake.local.load(SeqCst));
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (4, 3));
    drop((a, b));
    h.shutdown().await.unwrap();
}

async fn assert_late_post_survives_restart_and_drift(
    mut h: Harness,
    a: Client,
    vm: &Value,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
    host: Id,
    original: Profile,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let intent = |h: &Harness| h.supervisor().controller.publication_intent().unwrap();

    enroll(&h, fake, true, original);
    let (late, committed) = tokio::sync::oneshot::channel();
    *fake.late_commit.lock().unwrap() = Some(committed);
    let pending = call(&a, "publish_site", args(816)).await;
    until(|| fake.posts.load(SeqCst) == 2).await;
    let before = intent(&h).unwrap();
    assert!(before.hosts[0].post_possible && before.hosts[0].record.is_none());
    let starts = fake.starts.load(SeqCst);
    drop(a);
    // The possible POST stays ambiguous: no clean drain.
    assert!(
        h.shutdown().await.is_err(),
        "a drain with an ambiguous POST reported clean"
    );
    assert!(!fake.record.load(SeqCst));
    assert!(!fake.local.load(SeqCst));
    // Policy on and a drifted owner binding: the possible POST keeps the
    // whole original route pinned and blocks any fresh publication.
    h = h.reopen(|_| {}).await;
    enroll(
        &h,
        fake,
        true,
        Profile::drifted(
            host,
            "tunnel-site",
            "drift.example.invalid",
            &"d".repeat(32),
        ),
    );
    let a = h.client(0).await;
    assert_ne!(terminal(&a, &pending).await["state"], "succeeded");
    let pinned = |intent: &crate::store::vm::publish::Intent| {
        (
            intent.nonce.clone(),
            intent.generation,
            intent.boot,
            intent.revision,
            intent.zone.clone(),
            intent.hosts[0].hostname.as_str().to_owned(),
            intent.tunnel.clone(),
            intent.credential_ref.clone(),
            intent.hosts[0].record.clone(),
            intent.hosts[0].post_possible,
        )
    };
    assert_eq!(pinned(&intent(&h).unwrap()), pinned(&before));
    let start = call(&a, "vm_start", args(817)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    assert_eq!(
        call(&a, "publish_site", args(818)).await["reason"],
        "publish_cleanup_pending"
    );
    // An observed absence cannot discharge the possible POST.
    fake.routes.lock().unwrap().clear();
    h.tick();
    until(|| !fake.routes.lock().unwrap().is_empty()).await;
    assert_eq!(pinned(&intent(&h).unwrap()), pinned(&before));
    assert_eq!(phase(&a, vm).await["phase"], "cleanup_pending");
    late.send(()).unwrap();
    until(|| fake.record.load(SeqCst)).await;
    settle(&h, &a, vm).await;
    let routes = fake.routes.lock().unwrap().clone();
    let original = format!("{} publish.example.invalid ", "b".repeat(32));
    assert!(
        routes.iter().all(|route| route.starts_with(&original)),
        "{routes:?}"
    );
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (2, 2));
    assert_eq!(fake.starts.load(SeqCst), starts);
    assert!(!fake.local.load(SeqCst));
    drop(a);
    h.shutdown().await.unwrap();
}

async fn assert_shutdown_before_external_effect(
    mut h: Harness,
    a: Client,
    vm: &Value,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
    host: Id,
) -> (Harness, Client) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let (entered, in_preflight) = tokio::sync::oneshot::channel();
    let (_release, hold) = tokio::sync::oneshot::channel();
    *fake.preflight_gate.lock().unwrap() = Some((entered, hold));
    let pending = call(&a, "publish_site", args(810)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    tokio::time::timeout(Duration::from_secs(2), in_preflight)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(phase(&a, vm).await["phase"], "publishing");
    drop(a);
    h.shutdown().await.unwrap();
    h = h.reopen(|_| {}).await;
    enroll(&h, fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    assert!(
        h.supervisor()
            .controller
            .publication_intent()
            .unwrap()
            .is_none()
    );
    assert_eq!(phase(&a, vm).await["phase"], "unpublished");
    assert_ne!(terminal(&a, &pending).await["state"], "succeeded");
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert!(!fake.local.load(SeqCst));
    (h, a)
}

#[tokio::test]
async fn publication_ledger_survives_restart_drift_and_a_late_post() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 800).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let host = h.supervisor().host_id;
    let original = Profile::synthetic(host, "tunnel-site");
    let intent = |h: &Harness| h.supervisor().controller.publication_intent().unwrap();

    // Shutdown after durable admission and before any external effect.
    let (mut h, a) = assert_shutdown_before_external_effect(h, a, &vm, &fake, host).await;

    // Restart after DNS acknowledgement while cleanup credentials are gone.
    let start = call(&a, "vm_start", args(811)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let published = call(&a, "publish_site", args(812)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let before = intent(&h).unwrap();
    assert!(before.hosts[0].record.is_some());
    fake.credential.store(false, SeqCst);
    drop(a);
    assert!(
        h.shutdown().await.is_err(),
        "a drain with DNS cleanup pending reported clean"
    );
    assert!(!fake.local.load(SeqCst));
    assert!(fake.record.load(SeqCst));

    // A drifted owner binding with policy off: nothing republishes and
    // the original route stays pinned.
    h = h.reopen(|_| {}).await;
    enroll(
        &h,
        &fake,
        false,
        Profile::drifted(
            host,
            "tunnel-site",
            "drift.example.invalid",
            &"d".repeat(32),
        ),
    );
    let a = h.client(0).await;
    let after = intent(&h).unwrap();
    assert_eq!(
        (
            &after.nonce,
            after.generation,
            after.boot,
            after.revision,
            &after.zone,
            after.hosts[0].hostname.as_str(),
            &after.credential_ref,
            &after.hosts[0].record,
        ),
        (
            &before.nonce,
            before.generation,
            before.boot,
            before.revision,
            &before.zone,
            before.hosts[0].hostname.as_str(),
            &before.credential_ref,
            &before.hosts[0].record,
        )
    );
    assert_eq!(phase(&a, &vm).await["phase"], "cleanup_pending");
    let revoke = call(&a, "unpublish_site", args(813)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "failed");
    assert_eq!(phase(&a, &vm).await["phase"], "cleanup_pending");
    let start = call(&a, "vm_start", args(814)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    fake.credential.store(true, SeqCst);
    h.supervisor().gate.lock().unwrap().allow_agent_public_sites = true;
    assert_eq!(
        call(&a, "publish_site", args(815)).await["reason"],
        "publish_cleanup_pending"
    );
    fake.routes.lock().unwrap().clear();
    settle(&h, &a, &vm).await;
    let routes = fake.routes.lock().unwrap().clone();
    assert!(!routes.is_empty());
    let pinned = format!("{} publish.example.invalid ", "b".repeat(32));
    assert!(
        routes.iter().all(|route| route.starts_with(&pinned)),
        "{routes:?}"
    );
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));
    assert!(!fake.local.load(SeqCst));

    assert_late_post_survives_restart_and_drift(h, a, &vm, &fake, host, original).await;
}

/// Joins every settled deferred revocation stop; true once none remain.
fn revocations_settled(supervisor: &Supervisor) -> bool {
    let mut stops = supervisor.stops.lock().unwrap();
    stops.reap(&supervisor.publisher);
    stops.set.is_empty() && supervisor.publisher.stop_obligations() == 0
}

fn stops_spawned(supervisor: &Supervisor) -> usize {
    supervisor.stops_spawned.load(Ordering::SeqCst)
}

fn gate() -> (
    crate::vm::runtime::publication::FakeGate,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (entered, in_gate) = tokio::sync::oneshot::channel();
    let (release, hold) = tokio::sync::oneshot::channel();
    ((entered, hold), in_gate, release)
}

async fn entered(in_gate: tokio::sync::oneshot::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(2), in_gate)
        .await
        .expect("gate not entered")
        .unwrap();
}

/// Calls a tool from its own connection, so the test can observe effects
/// while the call is blocked.
fn spawn_call(client: Client, name: &'static str, args: Value) -> tokio::task::JoinHandle<Value> {
    tokio::spawn(async move {
        let row = call(&client, name, args).await;
        drop(client);
        row
    })
}

#[tokio::test]
async fn owner_revocation_does_not_wait_on_the_dispatch_gate_or_the_store() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 900).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // Another dispatch holds the foreground gate.
    let published = call(&a, "publish_site", args(910)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    let (reader, revoker) = (h.client(0).await, h.client(0).await);
    let mut stall = Stall::install(&h.supervisor().stall_dispatch);
    let blocked = spawn_call(reader, "publish_status", json!({"vm_id":vm}));
    stall.entered().await;
    let revoke = spawn_call(revoker, "unpublish_site", args(911));
    until(|| !fake.local.load(SeqCst)).await;
    assert!(!revoke.is_finished(), "unpublish passed a held gate");
    stall.release_and_join().await;
    assert_eq!(blocked.await.unwrap()["ok"], true);
    let revoke = revoke.await.unwrap();
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));

    // Another writer holds the SQLite write transaction.
    let published = call(&a, "publish_site", args(912)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    let revoker = h.client(0).await;
    let (in_store, store_entered) = std::sync::mpsc::channel();
    let (release_store, held) = std::sync::mpsc::channel::<()>();
    let supervisor = h.supervisor().clone();
    let writer = std::thread::spawn(move || {
        supervisor
            .controller
            .store_for_test()
            .transact(|_| {
                in_store.send(()).unwrap();
                held.recv().unwrap();
                Ok(())
            })
            .unwrap();
    });
    store_entered.recv().unwrap();
    let revoke = spawn_call(revoker, "unpublish_site", args(913));
    until(|| !fake.local.load(SeqCst)).await;
    until(|| revocations_settled(h.supervisor())).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!revoke.is_finished(), "unpublish passed a held store");
    release_store.send(()).unwrap();
    writer.join().unwrap();
    let revoke = revoke.await.unwrap();
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (2, 2));
    drop(a);
    h.shutdown().await.unwrap();
}

fn install_published_witness(store: &crate::store::vm::VmStore) {
    store
        .transact(|db| {
            Ok(db.execute_batch(
                "CREATE TABLE published_witness(n INTEGER) STRICT;
                 CREATE TRIGGER published_witness AFTER UPDATE OF phase ON vm_publication
                 WHEN NEW.phase='published' BEGIN INSERT INTO published_witness VALUES(1); END;",
            )?)
        })
        .unwrap();
}

fn published_witness_count(store: &crate::store::vm::VmStore) -> i64 {
    store
        .transact(|db| {
            Ok(
                db.query_row("SELECT count(*) FROM published_witness", [], |row| {
                    row.get::<_, i64>(0)
                })?,
            )
        })
        .unwrap()
}

#[tokio::test]
async fn publish_commit_never_overwrites_a_revocation() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 920).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let store = h.supervisor().controller.store_for_test();
    // Records every durable `published` transition.
    install_published_witness(store);
    let written = || published_witness_count(store);
    let pause = |h: &Harness| {
        let (commit, in_gate, release) = gate();
        *h.supervisor().publisher.commit_gate.lock().unwrap() = Some(commit);
        (in_gate, release)
    };

    // The owner unpublish commits `revoking` while the worker is paused
    // after its token check.
    let (in_gate, release) = pause(&h);
    let pending = call(&a, "publish_site", args(930)).await;
    entered(in_gate).await;
    let revoke = call(&a, "unpublish_site", args(931)).await;
    assert_eq!(revoke["ok"], true, "{revoke}");
    assert_eq!(phase(&a, &vm).await["phase"], "revoking");
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"]),
        (&json!("failed"), &json!("cancelled")),
        "{failed}"
    );
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(written(), 0);
    assert!(!fake.local.load(SeqCst));

    // A durable revocation by another writer, with no in-memory token:
    // the compare-and-set on the intent phase alone refuses the commit.
    let (in_gate, release) = pause(&h);
    let pending = call(&a, "publish_site", args(932)).await;
    entered(in_gate).await;
    let nonce = h
        .supervisor()
        .controller
        .publication_intent()
        .unwrap()
        .unwrap()
        .nonce;
    h.supervisor()
        .controller
        .update_publication(
            &nonce,
            crate::store::vm::publish::Update::Phase(
                crate::store::vm::publish::Phase::Revoking,
                None,
            ),
        )
        .unwrap();
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    assert_eq!(failed["state"], "failed", "{failed}");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(written(), 0);
    assert!(!fake.local.load(SeqCst));

    // An owner revocation whose durable unpublish is refused: the token
    // check inside the commit transaction alone refuses the commit.
    let (in_gate, release) = pause(&h);
    let pending = call(&a, "publish_site", args(933)).await;
    entered(in_gate).await;
    store
        .transact(|db| {
            db.execute_batch("CREATE TABLE pressure(filler BLOB) STRICT")?;
            while crate::store::vm::headroom(db)? {
                db.execute("INSERT INTO pressure VALUES(zeroblob(2048))", [])?;
            }
            Ok(())
        })
        .unwrap();
    let refused = call(&a, "unpublish_site", args(934)).await;
    assert_eq!(refused["reason"], "state_headroom", "{refused}");
    assert_eq!(phase(&a, &vm).await["phase"], "publishing");
    store
        .transact(|db| Ok(db.execute_batch("DROP TABLE pressure")?))
        .unwrap();
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"]),
        (&json!("failed"), &json!("cancelled")),
        "{failed}"
    );
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(written(), 0);
    assert!(!fake.local.load(SeqCst));
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (3, 3));

    // Unpaused, the same path does commit.
    let published = call(&a, "publish_site", args(935)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!(written(), 1);
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn deferred_revocation_work_never_touches_a_later_activation() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 940).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // A revocation stop delayed across republication.
    let published = call(&a, "publish_site", args(950)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let (stop, in_gate, release) = gate();
    *h.supervisor().publisher.stop_gate.lock().unwrap() = Some(stop);
    let revoke = call(&a, "unpublish_site", args(951)).await;
    entered(in_gate).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert!(!fake.local.load(SeqCst));
    let published = call(&a, "publish_site", args(952)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    assert!(!revocations_settled(h.supervisor()));
    release.send(()).unwrap();
    until(|| revocations_settled(h.supervisor())).await;
    assert!(
        fake.local.load(SeqCst),
        "a stale stop ended a later activation"
    );
    h.tick();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(phase(&a, &vm).await["phase"], "published");
    assert!(fake.local.load(SeqCst));

    // An unpublish worker cannot outlive its receipt into a later
    // activation: its pending receipt keeps publish admission closed.
    let revoke = call(&a, "unpublish_site", args(953)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    let deletes = fake.deletes.load(SeqCst);
    let (worker, in_gate, release) = gate();
    *h.supervisor().publisher.unpublish_gate.lock().unwrap() = Some(worker);
    let stale = call(&a, "unpublish_site", args(954)).await;
    entered(in_gate).await;
    assert_eq!(
        call(&a, "publish_site", args(955)).await["reason"],
        "not_ready"
    );
    release.send(()).unwrap();
    assert_eq!(terminal(&a, &stale).await["state"], "succeeded");
    until(|| revocations_settled(h.supervisor())).await;
    let published = call(&a, "publish_site", args(956)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    assert_eq!(fake.deletes.load(SeqCst), deletes);
    let revoke = call(&a, "unpublish_site", args(957)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert!(!fake.local.load(SeqCst));
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn publication_audit_write_failure_closes_ingress_and_the_reaper_retries() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 960).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let store = h.supervisor().controller.store_for_test();
    let fail_audit = |when: &str| {
        store
            .transact(|db| {
                Ok(db.execute_batch(&format!(
                    "CREATE TRIGGER audit_failure BEFORE INSERT ON activity WHEN {when}
                         BEGIN SELECT RAISE(ABORT, 'synthetic audit write failure'); END;"
                ))?)
            })
            .unwrap();
    };
    let resume_audit = || {
        store
            .transact(|db| Ok(db.execute_batch("DROP TRIGGER audit_failure")?))
            .unwrap();
    };
    let releases = || {
        store
            .transact(|db| {
                Ok(db.query_row(
                    "SELECT count(*) FROM activity WHERE actor='daemon' AND action=17",
                    [],
                    |row| row.get::<_, i64>(0),
                )?)
            })
            .unwrap()
    };

    // Every audit write fails: the owner unpublish still closes ingress,
    // and its admission fails without a receipt.
    let published = call(&a, "publish_site", args(970)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    fail_audit("1");
    let refused = call(&a, "unpublish_site", args(971)).await;
    assert_eq!(refused["ok"], false, "{refused}");
    until(|| !fake.local.load(SeqCst)).await;
    assert_eq!(phase(&a, &vm).await["phase"], "published");
    resume_audit();
    assert_eq!(settle(&h, &a, &vm).await["reason"], "cancelled");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));
    assert_eq!(releases(), 1);

    // The reconciliation audit shares the intent release. Its failure
    // leaves the intent for the next reaper turn instead of ending the
    // reaper, and the retry neither deletes twice nor audits twice.
    let published = call(&a, "publish_site", args(972)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    fail_audit("NEW.actor='daemon' AND NEW.action=17");
    fake.health.store(1, SeqCst);
    h.tick();
    until(|| fake.deletes.load(SeqCst) == 2 && !fake.local.load(SeqCst)).await;
    h.tick();
    h.tick();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(phase(&a, &vm).await["phase"], "revoking");
    assert_eq!(releases(), 1);
    resume_audit();
    assert_eq!(settle(&h, &a, &vm).await["reason"], "connector_exited");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (2, 2));
    assert_eq!(releases(), 2);

    // The admitted unpublish's terminal receipt write fails after it
    // released the intent. The reaper settles the receipt once writes
    // resume, which reopens publish admission.
    fake.health.store(0, SeqCst);
    let published = call(&a, "publish_site", args(973)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    store
        .transact(|db| {
            Ok(db.execute_batch(
                "CREATE TRIGGER terminal_failure BEFORE UPDATE OF status ON activity
                     WHEN OLD.action=16 AND OLD.status=0 AND NEW.status<>0
                     BEGIN SELECT RAISE(ABORT, 'synthetic terminal write failure'); END;",
            )?)
        })
        .unwrap();
    let revoke = call(&a, "unpublish_site", args(974)).await;
    assert_eq!(revoke["ok"], true, "{revoke}");
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert!(!fake.local.load(SeqCst));
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(operation(&a, &revoke).await["state"], "pending");
    assert_eq!(
        call(&a, "publish_site", args(975)).await["reason"],
        "not_ready"
    );
    store
        .transact(|db| Ok(db.execute_batch("DROP TRIGGER terminal_failure")?))
        .unwrap();
    h.tick();
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    let published = call(&a, "publish_site", args(976)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (4, 3));
    drop(a);
    h.shutdown().await.unwrap();
}

async fn operation(a: &Client, reference: &Value) -> Value {
    call(
        a,
        "vm_operation",
        json!({"operation_id":reference["operation_id"]}),
    )
    .await
}

/// Waits for `unpublished` without driving a reaper turn.
async fn converged(a: &Client, vm: &Value) -> Value {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let row = phase(a, vm).await;
            if row["phase"] == "unpublished" {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("publication did not converge without the reaper")
}

fn trigger(h: &Harness, sql: &str) {
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| Ok(db.execute_batch(sql)?))
        .unwrap();
}
