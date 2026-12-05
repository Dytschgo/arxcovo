#[tokio::test]
async fn every_owner_unpublish_revokes_at_once_whatever_its_key() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let (vm, fake) = enrolled(&h, &a, 1000).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // A foreign principal never revokes.
    let published = call(&a, "publish_site", args(1010)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!(
        call(&b, "unpublish_site", args(1011)).await["reason"],
        "not_found"
    );
    assert!(revocations_settled(h.supervisor()));
    assert!(fake.local.load(SeqCst));

    // A distinct owner key minted before the publish key, with the
    // dispatch gate held by another call.
    let early = json!({"vm_id":vm,"request_id":format!("{:016x}{:016x}", UTC - 1_000, 1012)});
    let (reader, revoker) = (h.client(0).await, h.client(0).await);
    let mut stall = Stall::install(&h.supervisor().stall_dispatch);
    let blocked = spawn_call(reader, "publish_status", json!({"vm_id":vm}));
    stall.entered().await;
    let revoke = spawn_call(revoker, "unpublish_site", early);
    until(|| !fake.local.load(SeqCst)).await;
    assert!(!revoke.is_finished(), "unpublish passed a held gate");
    stall.release_and_join().await;
    assert_eq!(blocked.await.unwrap()["ok"], true);
    let revoke = revoke.await.unwrap();
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    until(|| revocations_settled(h.supervisor())).await;

    // An owner unpublish racing the publish admission transaction, whose
    // own durable admission then fails: the registered activation is
    // revoked before its worker can start the connector.
    let starts = fake.starts.load(SeqCst);
    let spawned = stops_spawned(h.supervisor());
    let (caller, revoker) = (h.client(0).await, h.client(0).await);
    let mut stall = Stall::install(&h.supervisor().stall_admission);
    let pending = spawn_call(caller, "publish_site", args(1013));
    stall.entered().await;
    let revoke = spawn_call(revoker, "unpublish_site", args(1014));
    until(|| stops_spawned(h.supervisor()) > spawned).await;
    trigger(
        &h,
        "CREATE TRIGGER refuse_unpublish BEFORE INSERT ON activity WHEN NEW.action=16
             BEGIN SELECT RAISE(ABORT, 'synthetic unpublish admission failure'); END;",
    );
    stall.release_and_join().await;
    let pending = pending.await.unwrap();
    assert_eq!(revoke.await.unwrap()["ok"], false);
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"]),
        (&json!("failed"), &json!("cancelled")),
        "{failed}"
    );
    trigger(&h, "DROP TRIGGER refuse_unpublish");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(fake.starts.load(SeqCst), starts);
    assert!(!fake.local.load(SeqCst));
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));
    until(|| revocations_settled(h.supervisor())).await;
    drop((a, b));
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_cancel_inside_the_publish_commit_converges_to_unpublished() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1020).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    // The owner's durable unpublish is refused, so only the publish
    // worker itself can converge, with no reaper turn.
    trigger(
        &h,
        "CREATE TRIGGER refuse_unpublish BEFORE INSERT ON activity WHEN NEW.action=16
             BEGIN SELECT RAISE(ABORT, 'synthetic unpublish admission failure'); END;",
    );
    let (entered, in_commit) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel();
    *h.supervisor().publisher.commit_hook.lock().unwrap() = Some((entered, held));
    let revoker = h.client(0).await;
    let pending = call(&a, "publish_site", args(1030)).await;
    // Inside the commit transaction, after its authorization.
    tokio::time::timeout(Duration::from_secs(2), in_commit)
        .await
        .unwrap()
        .unwrap();
    assert!(fake.local.load(SeqCst));
    let revoke = spawn_call(revoker, "unpublish_site", args(1031));
    until(|| !fake.local.load(SeqCst)).await;
    release.send(()).unwrap();
    assert_eq!(revoke.await.unwrap()["ok"], false);
    // The commit stands, and the worker drives the activation back.
    assert_eq!(terminal(&a, &pending).await["state"], "succeeded");
    assert_eq!(converged(&a, &vm).await["reason"], "cancelled");
    assert!(!fake.local.load(SeqCst));
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));
    trigger(&h, "DROP TRIGGER refuse_unpublish");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_cancelled_publish_never_pins_a_post_it_did_not_submit() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1040).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let pause = |h: &Harness| {
        let (marker, in_gate, release) = gate();
        *h.supervisor().publisher.marker_gate.lock().unwrap() = Some(marker);
        (in_gate, release)
    };

    // An owner unpublish commits `revoking` between the durable marker
    // and the pre-submission check.
    let (in_gate, release) = pause(&h);
    let pending = call(&a, "publish_site", args(1050)).await;
    entered(in_gate).await;
    let revoke = call(&a, "unpublish_site", args(1051)).await;
    assert_eq!(revoke["ok"], true, "{revoke}");
    assert_eq!(phase(&a, &vm).await["phase"], "revoking");
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (&json!("failed"), &json!("cancelled"), &json!("confirmed")),
        "{failed}"
    );
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (0, 0));
    let published = call(&a, "publish_site", args(1052)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1053)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");

    // The withdrawal write itself fails: the worker's no-submission
    // evidence still releases the intent without consulting DNS.
    trigger(
        &h,
        "CREATE TRIGGER withdrawal_failure BEFORE UPDATE OF post_possible ON vm_publication_hosts
             WHEN OLD.post_possible=1 AND NEW.post_possible=0
             BEGIN SELECT RAISE(ABORT, 'synthetic withdrawal failure'); END;",
    );
    let (in_gate, release) = pause(&h);
    let pending = call(&a, "publish_site", args(1054)).await;
    entered(in_gate).await;
    let revoke = call(&a, "unpublish_site", args(1055)).await;
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    // A failed withdrawal keeps the owner cause.
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (&json!("failed"), &json!("cancelled"), &json!("confirmed")),
        "{failed}"
    );
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    trigger(&h, "DROP TRIGGER withdrawal_failure");
    cancelled_publish_survives_release_and_withdrawal_outages(&mut h, a, &vm, &fake).await;
}

async fn cancelled_publish_survives_release_and_withdrawal_outages(
    h: &mut Harness,
    a: Client,
    vm: &Value,
    fake: &crate::vm::runtime::publication::Fake,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id": vm, "request_id": key(n)});
    let pause = |h: &Harness| {
        let (marker, in_gate, release) = gate();
        *h.supervisor().publisher.marker_gate.lock().unwrap() = Some(marker);
        (in_gate, release)
    };

    // The withdrawal commits in `revoking`, then every release fails
    // until writes resume. Both workers exit with pending receipts; the
    // reaper releases the intent from its withdrawn marker and settles
    // both receipts, and publication reopens.
    trigger(
        h,
        "CREATE TRIGGER release_failure BEFORE DELETE ON vm_publication
             BEGIN SELECT RAISE(ABORT, 'synthetic release failure'); END;",
    );
    let (in_gate, release) = pause(h);
    let pending = call(&a, "publish_site", args(1056)).await;
    entered(in_gate).await;
    let revoke = call(&a, "unpublish_site", args(1057)).await;
    release.send(()).unwrap();
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(operation(&a, &pending).await["state"], "pending");
    assert_eq!(operation(&a, &revoke).await["state"], "pending");
    assert_eq!(phase(&a, vm).await["phase"], "revoking");
    assert_eq!(
        call(&a, "publish_site", args(1058)).await["reason"],
        "publish_cleanup_pending"
    );
    trigger(h, "DROP TRIGGER release_failure");
    settle(h, &a, vm).await;
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"]),
        (&json!("failed"), &json!("cancelled")),
        "{failed}"
    );
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    let published = call(&a, "publish_site", args(1059)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    // Only the two completed publications ever posted.
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (2, 1));
    let revoke = call(&a, "unpublish_site", args(1060)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");

    // The withdrawal and every release fail in one outage. The proof
    // stays in memory for the reaper, which releases the intent without
    // DNS once writes resume.
    trigger(
        h,
        "CREATE TRIGGER withdrawal_failure BEFORE UPDATE OF post_possible ON vm_publication_hosts
             WHEN OLD.post_possible=1 AND NEW.post_possible=0
             BEGIN SELECT RAISE(ABORT, 'synthetic withdrawal failure'); END;
             CREATE TRIGGER release_failure BEFORE DELETE ON vm_publication
             BEGIN SELECT RAISE(ABORT, 'synthetic release failure'); END;",
    );
    let (in_gate, release) = pause(h);
    let pending = call(&a, "publish_site", args(1061)).await;
    entered(in_gate).await;
    let revoke = call(&a, "unpublish_site", args(1062)).await;
    release.send(()).unwrap();
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(operation(&a, &pending).await["state"], "pending");
    assert_eq!(phase(&a, vm).await["phase"], "revoking");
    trigger(
        h,
        "DROP TRIGGER withdrawal_failure; DROP TRIGGER release_failure;",
    );
    fake.routes.lock().unwrap().clear();
    settle(h, &a, vm).await;
    assert!(fake.routes.lock().unwrap().is_empty(), "DNS consulted");
    assert_eq!(terminal(&a, &pending).await["state"], "failed");
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    let published = call(&a, "publish_site", args(1063)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (3, 2));
    let revoke = call(&a, "unpublish_site", args(1064)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn publication_registry_and_stop_jobs_drain_on_every_terminal_path() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1100).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let empty = |h: &Harness| {
        h.supervisor().publisher.registry_len() == 0 && revocations_settled(h.supervisor())
    };
    assert!(empty(&h));

    // Refused in the admission transaction after registration.
    trigger(
        &h,
        "CREATE TRIGGER refuse_publish BEFORE INSERT ON activity WHEN NEW.action=15
             BEGIN SELECT RAISE(ABORT, 'synthetic publish admission failure'); END;",
    );
    assert_eq!(call(&a, "publish_site", args(1110)).await["ok"], false);
    trigger(&h, "DROP TRIGGER refuse_publish");
    assert!(empty(&h));

    // A failed publish releases its publication.
    fake.foreign.store(true, SeqCst);
    let failed = call(&a, "publish_site", args(1111)).await;
    assert_eq!(terminal(&a, &failed).await["reason"], "dns_conflict");
    fake.foreign.store(false, SeqCst);
    assert!(empty(&h));

    // Confirmed cleanup by an owner unpublish. The ended publication no
    // longer matches a later owner unpublish.
    let published = call(&a, "publish_site", args(1112)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!(h.supervisor().publisher.registry_len(), 1);
    let revoke = call(&a, "unpublish_site", args(1113)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    until(|| empty(&h)).await;
    let spawned = stops_spawned(h.supervisor());
    let repeated = call(&a, "unpublish_site", args(1114)).await;
    assert_eq!(terminal(&a, &repeated).await["state"], "succeeded");
    assert_eq!(stops_spawned(h.supervisor()), spawned);

    // DNS cleanup stays pending, but ingress is confirmed down.
    let published = call(&a, "publish_site", args(1115)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    fake.credential.store(false, SeqCst);
    let revoke = call(&a, "unpublish_site", args(1116)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "failed");
    assert_eq!(phase(&a, &vm).await["phase"], "cleanup_pending");
    until(|| empty(&h)).await;
    fake.credential.store(true, SeqCst);
    settle(&h, &a, &vm).await;

    // Reconciliation of a lost connector.
    let published = call(&a, "publish_site", args(1117)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    fake.health.store(1, SeqCst);
    settle(&h, &a, &vm).await;
    fake.health.store(0, SeqCst);
    until(|| empty(&h)).await;

    // Bound: twenty owner unpublishes while the first stop is held queue
    // one job, and the job set drains once it completes.
    let published = call(&a, "publish_site", args(1118)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let (stop, in_gate, release) = gate();
    *h.supervisor().publisher.stop_gate.lock().unwrap() = Some(stop);
    let spawned = stops_spawned(h.supervisor());
    for _ in 0..20 {
        // The publish key collides, so no durable unpublish is admitted.
        assert_eq!(
            call(&a, "unpublish_site", args(1118)).await["reason"],
            "key_collision"
        );
    }
    entered(in_gate).await;
    assert_eq!(stops_spawned(h.supervisor()), spawned + 1);
    assert_eq!(h.supervisor().publisher.stop_obligations(), 1);
    release.send(()).unwrap();
    until(|| revocations_settled(h.supervisor())).await;
    assert!(!fake.local.load(SeqCst));
    // The confirmed deferred stop retired the activation, with no reaper
    // tick and no cleanup worker.
    assert_eq!(h.supervisor().publisher.registry_len(), 0);
    settle(&h, &a, &vm).await;
    until(|| empty(&h)).await;

    // Daemon shutdown with a live publication.
    let published = call(&a, "publish_site", args(1119)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!(h.supervisor().publisher.registry_len(), 1);
    let supervisor = h.supervisor().clone();
    drop(a);
    h.shutdown().await.unwrap();
    assert_eq!(supervisor.publisher.registry_len(), 0);
    assert!(revocations_settled(&supervisor));
    assert!(!fake.local.load(SeqCst));
}

#[tokio::test]
async fn every_confirmed_stop_retires_its_activation_at_once() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1200).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // The publish success transaction fails: the worker's own confirmed
    // stop retires the activation before any reaper turn.
    trigger(
        &h,
        "CREATE TRIGGER refuse_commit BEFORE UPDATE OF phase ON vm_publication
             WHEN NEW.phase='published'
             BEGIN SELECT RAISE(ABORT, 'synthetic publish commit failure'); END;",
    );
    let pending = call(&a, "publish_site", args(1210)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| fake.posts.load(SeqCst) == 1).await;
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert!(!fake.local.load(SeqCst));
    assert_eq!(h.supervisor().publisher.registry_len(), 0);
    trigger(&h, "DROP TRIGGER refuse_commit");
    settle(&h, &a, &vm).await;
    assert_eq!(terminal(&a, &pending).await["state"], "failed");

    // A colliding owner unpublish never reaches a cleanup worker. Its
    // confirmed deferred stop retires the activation, with no reaper tick.
    let published = call(&a, "publish_site", args(1211)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    assert_eq!(h.supervisor().publisher.registry_len(), 1);
    assert_eq!(
        call(&a, "unpublish_site", args(1211)).await["reason"],
        "key_collision"
    );
    until(|| !fake.local.load(SeqCst)).await;
    until(|| revocations_settled(h.supervisor())).await;
    assert_eq!(h.supervisor().publisher.registry_len(), 0);
    settle(&h, &a, &vm).await;

    // Shutdown: its first stop fails, then a queued deferred stop
    // succeeds. The drain checks the final local state.
    let published = call(&a, "publish_site", args(1212)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let (stop, in_gate, release) = gate();
    *h.supervisor().publisher.stop_gate.lock().unwrap() = Some(stop);
    assert_eq!(
        call(&a, "unpublish_site", args(1212)).await["reason"],
        "key_collision"
    );
    entered(in_gate).await;
    fake.stop_failures.store(1, SeqCst);
    let releaser = {
        let fake = fake.clone();
        tokio::spawn(async move {
            // Released only after the drain's first stop has failed.
            while fake.stop_failures.load(SeqCst) != 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            release.send(()).unwrap();
        })
    };
    let supervisor = h.supervisor().clone();
    drop(a);
    h.shutdown().await.unwrap();
    releaser.await.unwrap();
    assert_eq!(supervisor.publisher.registry_len(), 0);
    assert!(!supervisor.publisher.stop_unconfirmed());
    assert!(revocations_settled(&supervisor));
    assert!(!fake.local.load(SeqCst));
}

#[tokio::test]
async fn cancellation_before_the_first_post_poll_keeps_the_no_submission_proof() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1220).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let (submit, in_gate, release) = gate();
    *h.supervisor().publisher.submit_gate.lock().unwrap() = Some(submit);
    let pending = call(&a, "publish_site", args(1230)).await;
    // Past the pre-submission check, before the POST future is polled.
    entered(in_gate).await;
    fake.routes.lock().unwrap().clear();
    let stop = call(&a, "vm_stop", args(1231)).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (
            &json!("failed"),
            &json!("origin_unavailable"),
            &json!("confirmed")
        ),
        "{failed}"
    );
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    // No DNS call of any kind after the marker.
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert!(fake.routes.lock().unwrap().is_empty());
    let start = call(&a, "vm_start", args(1232)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let published = call(&a, "publish_site", args(1233)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1234)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn owner_revocation_before_the_first_post_poll_never_starts_dns() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1300).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let (submit, in_gate, release) = gate();
    *h.supervisor().publisher.submit_gate.lock().unwrap() = Some(submit);
    let pending = call(&a, "publish_site", args(1310)).await;
    // Past the pre-submission check, before the POST future is polled.
    entered(in_gate).await;
    // A colliding owner unpublish revokes; its deferred stop is joined and
    // the connector is confirmed down before the worker resumes.
    assert_eq!(
        call(&a, "unpublish_site", args(1310)).await["reason"],
        "key_collision"
    );
    until(|| !fake.local.load(SeqCst)).await;
    until(|| revocations_settled(h.supervisor())).await;
    assert_eq!(h.supervisor().publisher.registry_len(), 0);
    release.send(()).unwrap();
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (&json!("failed"), &json!("cancelled"), &json!("confirmed")),
        "{failed}"
    );
    // DNS start was never called, and the publication released.
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    let published = call(&a, "publish_site", args(1311)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1312)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_refused_publish_keeps_the_retired_revocation_cause() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1320).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let published = call(&a, "publish_site", args(1330)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    // A colliding owner unpublish stops the connector; no cleanup has run.
    assert_eq!(
        call(&a, "unpublish_site", args(1330)).await["reason"],
        "key_collision"
    );
    until(|| !fake.local.load(SeqCst)).await;
    until(|| revocations_settled(h.supervisor())).await;
    assert_eq!(h.supervisor().publisher.registry_len(), 0);
    // A refused republish registers and abandons a candidate.
    assert_eq!(
        call(&a, "publish_site", args(1331)).await["reason"],
        "publish_cleanup_pending"
    );
    // The reaper's cleanup still reports the owner revocation as its cause.
    fake.credential.store(false, SeqCst);
    h.tick();
    let pending = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let row = phase(&a, &vm).await;
            if row["phase"] == "cleanup_pending" {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("cleanup did not record its pending state");
    assert_eq!(pending["reason"], "cancelled", "{pending}");
    fake.credential.store(true, SeqCst);
    assert_eq!(settle(&h, &a, &vm).await["reason"], "cancelled");
    let published = call(&a, "publish_site", args(1332)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1333)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn shutdown_leaves_an_unstarted_registration_to_its_worker() {
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, _fake) = enrolled(&h, &a, 1340).await;
    // The worker parks uncancellably before any effect, so it can only
    // settle once released, after the drain's first stop pass.
    let (worker, in_gate, release) = gate();
    *h.supervisor().publisher.activate_gate.lock().unwrap() = Some(worker);
    let pending = call(
        &a,
        "publish_site",
        json!({"vm_id":vm,"request_id":key(1350)}),
    )
    .await;
    assert_eq!(pending["ok"], true, "{pending}");
    entered(in_gate).await;
    // Registered and admitted, with no connector yet.
    assert_eq!(h.supervisor().publisher.registry_len(), 1);
    let supervisor = h.supervisor().clone();
    supervisor
        .publisher
        .cleanup_registry
        .lock()
        .unwrap()
        .clear();
    let (passed, first_pass) = tokio::sync::oneshot::channel();
    *supervisor.drain_first_pass.lock().unwrap() = Some(passed);
    let releaser = tokio::spawn(async move {
        first_pass.await.unwrap();
        release.send(()).unwrap();
    });
    drop(a);
    h.shutdown().await.unwrap();
    releaser.await.unwrap();
    // The worker settled with its registration still present; only then
    // did the drain clear the registry.
    assert_eq!(
        *supervisor.publisher.cleanup_registry.lock().unwrap(),
        vec![1]
    );
    assert_eq!(supervisor.publisher.registry_len(), 0);
}

#[tokio::test]
async fn owner_revocation_during_tls_setup_never_writes_the_post() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1400).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let (tls, in_tls, _release) = gate();
    *fake.tls_gate.lock().unwrap() = Some(tls);
    let pending = call(&a, "publish_site", args(1410)).await;
    // The POST transport is setting up its connection; nothing is written.
    entered(in_tls).await;
    assert_eq!(
        call(&a, "unpublish_site", args(1410)).await["reason"],
        "key_collision"
    );
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (&json!("failed"), &json!("cancelled"), &json!("confirmed")),
        "{failed}"
    );
    until(|| revocations_settled(h.supervisor())).await;
    assert!(!fake.local.load(SeqCst));
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    let published = call(&a, "publish_site", args(1411)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1412)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn vm_stop_during_tls_setup_releases_as_never_sent() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1420).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let (tls, in_tls, _release) = gate();
    *fake.tls_gate.lock().unwrap() = Some(tls);
    let pending = call(&a, "publish_site", args(1430)).await;
    entered(in_tls).await;
    fake.routes.lock().unwrap().clear();
    let stop = call(&a, "vm_stop", args(1431)).await;
    assert_eq!(terminal(&a, &stop).await["state"], "succeeded");
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (
            &json!("failed"),
            &json!("origin_unavailable"),
            &json!("confirmed")
        ),
        "{failed}"
    );
    // Released as never sent: no POST and no lookup, and the slot is free.
    assert_eq!(fake.posts.load(SeqCst), 0);
    assert!(fake.routes.lock().unwrap().is_empty());
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    let start = call(&a, "vm_start", args(1432)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let published = call(&a, "publish_site", args(1433)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1434)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_zero_byte_first_write_failure_releases_without_dns() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1480).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    fake.first_write_error.store(true, SeqCst);
    let failed = call(&a, "publish_site", args(1490)).await;
    let failed = terminal(&a, &failed).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (
            &json!("failed"),
            &json!("dns_unavailable"),
            &json!("confirmed")
        ),
        "{failed}"
    );
    // Only the preflight lookup ran: no POST, no cleanup lookup, no delete.
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (0, 0));
    assert_eq!(fake.routes.lock().unwrap().len(), 1);
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    let published = call(&a, "publish_site", args(1491)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1492)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn an_unremoved_ingress_residue_is_never_reported_as_confirmed_cleanup() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1500).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    // The connector start fails after a failed ingress-file write whose
    // removal could not be confirmed, before any process or DNS effect.
    fake.residue.store(true, SeqCst);
    let failed = call(&a, "publish_site", args(1510)).await;
    let failed = terminal(&a, &failed).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (
            &json!("failed"),
            &json!("cleanup_unconfirmed"),
            &json!(proof_wire(false))
        ),
        "{failed}"
    );
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (0, 0));
    assert!(!fake.local.load(SeqCst));
    // No DNS effect exists, so the intent is released. The private residue
    // is never handed to a connector, so later publication proceeds.
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    let published = call(&a, "publish_site", args(1511)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1512)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    assert!(
        h.shutdown().await.is_err(),
        "the drain claimed a clean settlement with an unremoved residue"
    );
}

#[tokio::test]
async fn owner_revocation_is_authorized_generation_scoped_and_never_replayed() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let (vm, fake) = enrolled(&h, &a, 1700).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});

    // A connector start parked before readiness holds the local slot.
    // Another principal neither sees nor revokes it; the owner's colliding
    // call aborts the start.
    let (start, in_start, _release) = gate();
    *fake.start_gate.lock().unwrap() = Some(start);
    let starts = fake.starts.load(SeqCst);
    let pending = call(&a, "publish_site", args(1710)).await;
    entered(in_start).await;
    assert_eq!(
        call(&b, "unpublish_site", args(1711)).await["reason"],
        "not_found"
    );
    // Recorded synchronously before the reply, so a revocation by another
    // principal would be visible here whatever its stop runner did.
    let publisher = &h.supervisor().publisher;
    assert_eq!(
        (publisher.owner_causes(), publisher.stop_obligations()),
        (0, 0),
        "another principal revoked the publication"
    );
    assert_eq!(
        call(&a, "unpublish_site", args(1710)).await["reason"],
        "key_collision"
    );
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (&json!("failed"), &json!("cancelled"), &json!("confirmed")),
        "{failed}"
    );
    assert_eq!(fake.starts.load(SeqCst), starts + 1);
    assert!(!fake.local.load(SeqCst));
    assert_eq!(fake.posts.load(SeqCst), 0);
    until(|| revocations_settled(h.supervisor())).await;
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    failed_stop_retries_per_generation(&mut h, a, b, &vm, &fake).await;
}

async fn failed_stop_retries_per_generation(
    h: &mut Harness,
    a: Client,
    b: Client,
    vm: &Value,
    fake: &crate::vm::runtime::publication::Fake,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id": vm, "request_id": key(n)});
    let unpublishes = |h: &Harness| {
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| {
                Ok(
                    db.query_row("SELECT count(*) FROM activity WHERE action=16", [], |row| {
                        row.get::<_, i64>(0)
                    })?,
                )
            })
            .unwrap()
    };
    let runners_idle = |h: &Harness| {
        let supervisor = h.supervisor();
        let mut stops = supervisor.stops.lock().unwrap();
        stops.reap(&supervisor.publisher);
        stops.set.is_empty()
    };

    // A failed stop stays retryable with one obligation per generation:
    // a duplicate request coalesces while it runs, and the next request
    // after the failure retries it.
    let live_site = call(&a, "publish_site", args(1712)).await;
    assert_eq!(terminal(&a, &live_site).await["state"], "succeeded");
    fake.stop_failures.store(1, SeqCst);
    let (stop, stop_entered, release_stop) = gate();
    *h.supervisor().publisher.stop_gate.lock().unwrap() = Some(stop);
    let spawned = stops_spawned(h.supervisor());
    assert_eq!(
        call(&a, "unpublish_site", args(1712)).await["reason"],
        "key_collision"
    );
    entered(stop_entered).await;
    assert_eq!(
        call(&a, "unpublish_site", args(1712)).await["reason"],
        "key_collision"
    );
    assert_eq!(
        (
            stops_spawned(h.supervisor()),
            h.supervisor().publisher.stop_obligations()
        ),
        (spawned + 1, 1)
    );
    release_stop.send(()).unwrap();
    until(|| h.supervisor().publisher.stop_unconfirmed() && runners_idle(h)).await;
    assert!(fake.local.load(SeqCst));
    assert_eq!(h.supervisor().publisher.stop_obligations(), 1);
    assert_eq!(
        call(&a, "unpublish_site", args(1712)).await["reason"],
        "key_collision"
    );
    until(|| !fake.local.load(SeqCst)).await;
    until(|| revocations_settled(h.supervisor())).await;
    assert_eq!(stops_spawned(h.supervisor()), spawned + 2);
    assert!(!h.supervisor().publisher.stop_unconfirmed());
    assert_eq!(settle(h, &a, vm).await["reason"], "cancelled");

    // Generation n ends through an admitted owner unpublish.
    let old = call(&a, "publish_site", args(1713)).await;
    assert_eq!(terminal(&a, &old).await["state"], "succeeded");
    let first = call(&a, "unpublish_site", args(1714)).await;
    assert_eq!(terminal(&a, &first).await["state"], "succeeded");
    // Generation n+1 is live.
    let next_site = call(&a, "publish_site", args(1715)).await;
    assert_eq!(terminal(&a, &next_site).await["state"], "succeeded");
    assert!(fake.local.load(SeqCst));
    let (starts, receipts) = (fake.starts.load(SeqCst), unpublishes(h));
    // Replaying the old unpublish returns its receipt and admits nothing.
    // The newly delivered authenticated owner call still revokes the live
    // generation as a safety revoke.
    let replayed = call(&a, "unpublish_site", args(1714)).await;
    assert_eq!(
        replayed["operation_id"], first["operation_id"],
        "{replayed}"
    );
    until(|| !fake.local.load(SeqCst)).await;
    assert_eq!(unpublishes(h), receipts);
    assert_eq!(phase(&a, vm).await["phase"], "published");
    assert_eq!(settle(h, &a, vm).await["reason"], "cancelled");
    // Replaying the old publish recreates no effect.
    let replayed = call(&a, "publish_site", args(1713)).await;
    assert_eq!(replayed["operation_id"], old["operation_id"], "{replayed}");
    assert_eq!(fake.starts.load(SeqCst), starts);
    assert!(!fake.local.load(SeqCst));
    assert_eq!(phase(&a, vm).await["phase"], "unpublished");
    drop((a, b));
    h.shutdown().await.unwrap();
}

/// The latest release audit's publication cause.
fn release_cause(h: &Harness) -> Option<i64> {
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT publication_failure FROM activity WHERE action=17
                     ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )?)
        })
        .unwrap()
}

#[tokio::test]
async fn the_owner_cause_survives_post_errors_checkpoint_outages_and_shutdown() {
    use std::sync::atomic::Ordering::SeqCst;
    let cancelled = Some(crate::vm::FailureReason::Cancelled as i64);
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1800).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let host = h.supervisor().host_id;

    // The owner revokes after the POST's first byte and the POST then
    // fails. The receipt keeps the owner cause over the DNS failure, and
    // the attributed record is removed.
    let (post, in_post, release_post) = gate();
    *fake.post_gate.lock().unwrap() = Some(post);
    let pending = call(&a, "publish_site", args(1810)).await;
    entered(in_post).await;
    assert_eq!(
        call(&a, "unpublish_site", args(1810)).await["reason"],
        "key_collision"
    );
    until(|| !fake.local.load(SeqCst)).await;
    drop(release_post);
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (&json!("failed"), &json!("cancelled"), &json!("confirmed")),
        "{failed}"
    );
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (1, 1));
    let status = phase(&a, &vm).await;
    assert_eq!(
        (&status["phase"], &status["reason"]),
        (&json!("unpublished"), &json!("cancelled")),
        "{status}"
    );

    // The owner revokes before connector start and the `revoking`
    // checkpoint fails. SQLite recovers and shutdown runs before any
    // reaper turn: the final reconciliation still records the owner cause
    // on the release, its audit and the receipt.
    let (worker, in_worker, release_worker) = gate();
    *h.supervisor().publisher.activate_gate.lock().unwrap() = Some(worker);
    let pending = call(&a, "publish_site", args(1811)).await;
    entered(in_worker).await;
    assert_eq!(
        call(&a, "unpublish_site", args(1811)).await["reason"],
        "key_collision"
    );
    until(|| revocations_settled(h.supervisor())).await;
    trigger(
        &h,
        "CREATE TRIGGER refuse_revoking BEFORE UPDATE OF phase ON vm_publication
             WHEN NEW.phase='revoking'
             BEGIN SELECT RAISE(ABORT, 'synthetic checkpoint failure'); END;",
    );
    release_worker.send(()).unwrap();
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(phase(&a, &vm).await["phase"], "publishing");
    trigger(&h, "DROP TRIGGER refuse_revoking");
    drop(a);
    h.shutdown().await.unwrap();
    let h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"]),
        (&json!("failed"), &json!("cancelled")),
        "{failed}"
    );
    let status = phase(&a, &vm).await;
    assert_eq!(
        (&status["phase"], &status["reason"]),
        (&json!("unpublished"), &json!("cancelled")),
        "{status}"
    );
    assert_eq!(release_cause(&h), cancelled);
    withdrawal_and_release_failure_keeps_the_owner_cause(h, a, vm, fake, host, cancelled).await;
}

async fn withdrawal_and_release_failure_keeps_the_owner_cause(
    mut h: Harness,
    a: Client,
    vm: Value,
    fake: std::sync::Arc<crate::vm::runtime::publication::Fake>,
    host: Id,
    cancelled: Option<i64>,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let args = |n| json!({"vm_id": vm, "request_id": key(n)});

    // The owner revokes between the possible-POST marker and submission,
    // and the withdrawal and the release both fail. SQLite recovers and
    // shutdown runs before any reaper turn: the in-memory no-submission
    // proof releases the intent without DNS, with the owner cause.
    let start = call(&a, "vm_start", args(1812)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let (marker, in_marker, release_marker) = gate();
    *h.supervisor().publisher.marker_gate.lock().unwrap() = Some(marker);
    let posts = fake.posts.load(SeqCst);
    let pending = call(&a, "publish_site", args(1813)).await;
    entered(in_marker).await;
    assert_eq!(
        call(&a, "unpublish_site", args(1813)).await["reason"],
        "key_collision"
    );
    trigger(
        &h,
        "CREATE TRIGGER withdrawal_failure BEFORE UPDATE OF post_possible ON vm_publication_hosts
             WHEN OLD.post_possible=1 AND NEW.post_possible=0
             BEGIN SELECT RAISE(ABORT, 'synthetic withdrawal failure'); END;
             CREATE TRIGGER release_failure BEFORE DELETE ON vm_publication
             BEGIN SELECT RAISE(ABORT, 'synthetic release failure'); END;",
    );
    release_marker.send(()).unwrap();
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(phase(&a, &vm).await["phase"], "revoking");
    trigger(
        &h,
        "DROP TRIGGER withdrawal_failure; DROP TRIGGER release_failure;",
    );
    fake.routes.lock().unwrap().clear();
    drop(a);
    h.shutdown().await.unwrap();
    assert!(fake.routes.lock().unwrap().is_empty(), "DNS consulted");
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    let failed = terminal(&a, &pending).await;
    assert_eq!(
        (&failed["state"], &failed["reason"]),
        (&json!("failed"), &json!("cancelled")),
        "{failed}"
    );
    let status = phase(&a, &vm).await;
    assert_eq!(
        (&status["phase"], &status["reason"]),
        (&json!("unpublished"), &json!("cancelled")),
        "{status}"
    );
    assert_eq!(release_cause(&h), cancelled);
    assert_eq!(fake.posts.load(SeqCst), posts);
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_later_admitted_unpublish_never_erases_a_durable_owner_cause() {
    use std::sync::atomic::Ordering::SeqCst;
    let cancelled = Some(crate::vm::FailureReason::Cancelled as i64);
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 2000).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let host = h.supervisor().host_id;
    let published = call(&a, "publish_site", args(2010)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    // The owner's admitted unpublish leaves DNS cleanup pending.
    fake.credential.store(false, SeqCst);
    let first = call(&a, "unpublish_site", args(2011)).await;
    assert_eq!(terminal(&a, &first).await["state"], "failed");
    let status = phase(&a, &vm).await;
    assert_eq!(
        (&status["phase"], &status["reason"]),
        (&json!("cleanup_pending"), &json!("cancelled")),
        "{status}"
    );
    drop(a);
    assert!(h.shutdown().await.is_err());
    // A new process holds no in-memory owner cause. A second admitted
    // unpublish writes a null reason and its cleanup a DNS failure; the
    // durable owner cause survives both.
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    let second = call(&a, "unpublish_site", args(2012)).await;
    assert_eq!(terminal(&a, &second).await["state"], "failed");
    let status = phase(&a, &vm).await;
    assert_eq!(
        (&status["phase"], &status["reason"]),
        (&json!("cleanup_pending"), &json!("cancelled")),
        "{status}"
    );
    fake.credential.store(true, SeqCst);
    assert_eq!(settle(&h, &a, &vm).await["reason"], "cancelled");
    assert_eq!(release_cause(&h), cancelled);
    assert_eq!(fake.deletes.load(SeqCst), 1);
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_clean_foreground_drain_requires_full_publication_settlement() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1900).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let host = h.supervisor().host_id;
    let intent = |h: &Harness| h.supervisor().controller.publication_intent().unwrap();
    let refuse_commit = "CREATE TRIGGER refuse_commit BEFORE UPDATE OF phase ON vm_publication
             WHEN NEW.phase='published'
             BEGIN SELECT RAISE(ABORT, 'synthetic publish commit failure'); END;";

    // A handled worker error is superseded by a confirmed reconciliation:
    // the publish commit fails after DNS ID custody, and the final turn
    // removes the record.
    trigger(&h, refuse_commit);
    let pending = call(&a, "publish_site", args(1910)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| fake.posts.load(SeqCst) == 1).await;
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert!(intent(&h).unwrap().hosts[0].record.is_some());
    trigger(&h, "DROP TRIGGER refuse_commit");
    drop(a);
    h.shutdown().await.unwrap();
    assert_eq!(fake.deletes.load(SeqCst), 1);
    assert!(!fake.local.load(SeqCst));

    // The same failed terminal write with the DNS credential gone: local
    // ingress stops, the intent and its record stay, and the drain is
    // unconfirmed. Restart cleanup removes the record once the credential
    // returns.
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    let start = call(&a, "vm_start", args(1911)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    trigger(&h, refuse_commit);
    let pending = call(&a, "publish_site", args(1912)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| fake.posts.load(SeqCst) == 2).await;
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    trigger(&h, "DROP TRIGGER refuse_commit");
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
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    let after = intent(&h).unwrap();
    assert_eq!(
        (&after.nonce, &after.hosts[0].record),
        (&before.nonce, &before.hosts[0].record)
    );
    fake.credential.store(true, SeqCst);
    let a = h.client(0).await;
    settle(&h, &a, &vm).await;
    assert_eq!(fake.deletes.load(SeqCst), 2);
    assert_ne!(terminal(&a, &pending).await["state"], "succeeded");

    // A final reconciliation parked past the drain deadline is unconfirmed
    // and keeps the intent for restart cleanup.
    let start = call(&a, "vm_start", args(1913)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let published = call(&a, "publish_site", args(1914)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let (remove, _in_remove, _held) = gate();
    *fake.remove_gate.lock().unwrap() = Some(remove);
    drop(a);
    assert!(
        h.shutdown().await.is_err(),
        "a final reconciliation past its deadline reported clean"
    );
    assert!(!fake.local.load(SeqCst));
    assert!(fake.record.load(SeqCst));
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    assert!(intent(&h).is_some());
    let a = h.client(0).await;
    settle(&h, &a, &vm).await;
    assert_eq!(fake.deletes.load(SeqCst), 3);

    // A worker panics after its POST's first byte. Another publication
    // call harvests the panic and its cleanup settles the publication,
    // yet the drain stays unconfirmed.
    let start = call(&a, "vm_start", args(1915)).await;
    let started = terminal_static_start(&a, &start).await;
    assert_settled_static_start(&h, &vm, &started);
    let posts = fake.posts.load(SeqCst);
    fake.panic_after_post.store(true, SeqCst);
    let pending = call(&a, "publish_site", args(1916)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(fake.posts.load(SeqCst), posts + 1);
    let revoke = call(&a, "unpublish_site", args(1917)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert!(h.supervisor().publisher.lost());
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert!(!fake.record.load(SeqCst));
    drop(a);
    assert!(
        h.shutdown().await.is_err(),
        "a harvested worker panic disappeared from the drain"
    );

    // A deferred stop panics. Shutdown still contains the connector and
    // settles the publication, and the drain stays unconfirmed.
    assert_deferred_stop_panic_unconfirmed_drain(h, &fake, host, &args).await;
}

async fn assert_deferred_stop_panic_unconfirmed_drain(
    h: Harness,
    fake: &Arc<crate::vm::runtime::publication::Fake>,
    host: Id,
    args: &impl Fn(u64) -> Value,
) {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    let start = call(&a, "vm_start", args(1918)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    let published = call(&a, "publish_site", args(1919)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    fake.stop_panic.store(true, SeqCst);
    assert_eq!(
        call(&a, "unpublish_site", args(1919)).await["reason"],
        "key_collision"
    );
    until(|| h.supervisor().publisher.lost()).await;
    drop(a);
    assert!(
        h.shutdown().await.is_err(),
        "a lost stop completion disappeared from the drain"
    );
    assert!(!fake.local.load(SeqCst));
    assert!(!fake.record.load(SeqCst));
}

/// A start that fails after spawn hands back a process whose termination
/// it could not confirm. The process stays in the local slot: cleanup
/// reports it unconfirmed and closes publish admission, a retried stop
/// settles it, and while it stays unconfirmed the drain is not quiescent
/// and custody recovery never runs.
#[tokio::test]
async fn a_start_that_cannot_confirm_termination_keeps_process_custody() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 2100).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    fake.start_held.store(true, SeqCst);
    fake.stop_failures.store(1, SeqCst);
    let failed = call(&a, "publish_site", args(2110)).await;
    let failed = terminal(&a, &failed).await;
    assert_eq!(
        (&failed["state"], &failed["reason"], &failed["cleanup"]),
        (
            &json!("failed"),
            &json!("cleanup_unconfirmed"),
            &json!(proof_wire(false))
        ),
        "{failed}"
    );
    assert!(fake.local.load(SeqCst), "the held process was not kept");
    assert!(h.supervisor().publisher.stop_unconfirmed());
    assert_eq!(phase(&a, &vm).await["phase"], "cleanup_pending");
    assert_eq!(
        call(&a, "publish_site", args(2111)).await["reason"],
        "state_unavailable"
    );
    // The next reaper turn retries the stop and settles the publication.
    let status = settle(&h, &a, &vm).await;
    assert_eq!(status["reason"], "cleanup_unconfirmed", "{status}");
    assert!(!fake.local.load(SeqCst));
    assert!(!h.supervisor().publisher.stop_unconfirmed());
    let published = call(&a, "publish_site", args(2112)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(2113)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");

    // A held process whose stop keeps failing bars custody recovery.
    fake.start_held.store(true, SeqCst);
    fake.stop_failures.store(1_000, SeqCst);
    let failed = call(&a, "publish_site", args(2114)).await;
    assert_eq!(terminal(&a, &failed).await["state"], "failed");
    assert!(fake.local.load(SeqCst));
    let supervisor = h.supervisor().clone();
    let _recovery = Stall::install(&supervisor.stall_recovery);
    drop(a);
    assert!(h.shutdown().await.is_err());
    assert!(
        supervisor.stall_recovery.lock().unwrap().is_some(),
        "custody recovery ran with process termination unconfirmed"
    );
    assert!(fake.local.load(SeqCst));
    fake.stop_failures.store(0, SeqCst);
}

/// A failed ingress-file disposition leaves its publish receipt
/// unconfirmed even when the receipt's own terminal write fails after the
/// no-POST intent was released and orphan settlement records it, by the
/// final drain before any reaper turn or by a reaper turn.
#[tokio::test]
async fn an_orphaned_residue_receipt_stays_unconfirmed() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 2200).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let host = h.supervisor().host_id;
    let fail_terminal = "CREATE TRIGGER terminal_failure BEFORE UPDATE OF status ON activity
             WHEN OLD.action=15 AND OLD.status=0 AND NEW.status<>0
             BEGIN SELECT RAISE(ABORT, 'synthetic terminal write failure'); END;";
    let unconfirmed = |row: &Value| {
        assert_eq!(
            (&row["state"], &row["reason"], &row["cleanup"]),
            (
                &json!("failed"),
                &json!("cleanup_unconfirmed"),
                &json!(proof_wire(false))
            ),
            "{row}"
        );
    };

    // Settled by the final drain before any reaper turn.
    fake.residue.store(true, SeqCst);
    trigger(&h, fail_terminal);
    let pending = call(&a, "publish_site", args(2210)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!(operation(&a, &pending).await["state"], "pending");
    trigger(&h, "DROP TRIGGER terminal_failure");
    drop(a);
    assert!(h.shutdown().await.is_err());
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    unconfirmed(&terminal(&a, &pending).await);

    // Settled by a reaper turn.
    let start = call(&a, "vm_start", args(2211)).await;
    assert_eq!(
        terminal_static_start(&a, &start).await["state"],
        "succeeded"
    );
    fake.residue.store(true, SeqCst);
    trigger(&h, fail_terminal);
    let pending = call(&a, "publish_site", args(2212)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(operation(&a, &pending).await["state"], "pending");
    trigger(&h, "DROP TRIGGER terminal_failure");
    h.tick();
    unconfirmed(&terminal(&a, &pending).await);
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (0, 0));
    drop(a);
    assert!(h.shutdown().await.is_err());
}

/// A residue publish whose worker cleanup fails before its terminal
/// receipt write (here the `revoking` checkpoint). Once `SQLite` recovers,
/// the reaper or the final drain releases the intent and settles the
/// orphaned receipt, which stays unconfirmed on both paths.
#[tokio::test]
async fn a_residue_receipt_stays_unconfirmed_when_worker_cleanup_fails() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 2300).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let host = h.supervisor().host_id;
    let refuse_revoking = "CREATE TRIGGER refuse_revoking BEFORE UPDATE OF phase ON vm_publication
             WHEN NEW.phase='revoking'
             BEGIN SELECT RAISE(ABORT, 'synthetic checkpoint failure'); END;";
    let unconfirmed = |row: &Value| {
        assert_eq!(
            (&row["state"], &row["cleanup"]),
            (&json!("failed"), &json!(proof_wire(false))),
            "an orphaned residue receipt claims confirmed cleanup: {row}"
        );
    };

    // Settled by a reaper turn.
    fake.residue.store(true, SeqCst);
    trigger(&h, refuse_revoking);
    let pending = call(&a, "publish_site", args(2310)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(operation(&a, &pending).await["state"], "pending");
    assert_eq!(phase(&a, &vm).await["phase"], "publishing");
    trigger(&h, "DROP TRIGGER refuse_revoking");
    h.tick();
    unconfirmed(&terminal(&a, &pending).await);
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");

    // Settled by foreground shutdown before any reaper turn, checked
    // after restart.
    fake.residue.store(true, SeqCst);
    trigger(&h, refuse_revoking);
    let pending = call(&a, "publish_site", args(2311)).await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(operation(&a, &pending).await["state"], "pending");
    trigger(&h, "DROP TRIGGER refuse_revoking");
    drop(a);
    assert!(
        h.shutdown().await.is_err(),
        "a residue drain reported clean"
    );
    let mut h = h.reopen(|_| {}).await;
    enroll(&h, &fake, true, Profile::synthetic(host, "tunnel-site"));
    let a = h.client(0).await;
    unconfirmed(&terminal(&a, &pending).await);
    assert_eq!(phase(&a, &vm).await["phase"], "unpublished");
    assert_eq!((fake.posts.load(SeqCst), fake.deletes.load(SeqCst)), (0, 0));
    assert!(!fake.local.load(SeqCst));
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_failed_revoking_checkpoint_keeps_the_worker_cause() {
    use std::sync::atomic::Ordering::SeqCst;

    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 2340).await;
    fake.health.store(1, SeqCst); // Connector exits before publication.
    trigger(
        &h,
        "CREATE TRIGGER refuse_revoking BEFORE UPDATE OF phase ON vm_publication
             WHEN NEW.phase='revoking'
             BEGIN SELECT RAISE(ABORT, 'synthetic checkpoint failure'); END;",
    );
    let pending = call(
        &a,
        "publish_site",
        json!({"vm_id":vm,"request_id":key(2350)}),
    )
    .await;
    assert_eq!(pending["ok"], true, "{pending}");
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(fake.starts.load(SeqCst), 1);
    assert_eq!(operation(&a, &pending).await["state"], "pending");
    assert_eq!(phase(&a, &vm).await["phase"], "publishing");

    trigger(&h, "DROP TRIGGER refuse_revoking");
    assert_eq!(settle(&h, &a, &vm).await["reason"], "connector_exited");
    let failed = terminal(&a, &pending).await;
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["reason"], "connector_exited");
    assert_eq!(failed["cleanup"], "confirmed");
    assert_eq!(fake.posts.load(SeqCst), 0);
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_failed_revoking_checkpoint_keeps_the_owner_cause() {
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, _fake) = enrolled(&h, &a, 1440).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    // Parked before connector startup.
    let (worker, in_gate, release) = gate();
    *h.supervisor().publisher.activate_gate.lock().unwrap() = Some(worker);
    let pending = call(&a, "publish_site", args(1450)).await;
    entered(in_gate).await;
    // The owner revokes; the deferred stop finds an empty local slot.
    assert_eq!(
        call(&a, "unpublish_site", args(1450)).await["reason"],
        "key_collision"
    );
    until(|| revocations_settled(h.supervisor())).await;
    trigger(
        &h,
        "CREATE TRIGGER refuse_revoking BEFORE UPDATE OF phase ON vm_publication
             WHEN NEW.phase='revoking'
             BEGIN SELECT RAISE(ABORT, 'synthetic checkpoint failure'); END;",
    );
    release.send(()).unwrap();
    until(|| h.supervisor().publisher.workers().is_empty()).await;
    assert_eq!(phase(&a, &vm).await["phase"], "publishing");
    trigger(&h, "DROP TRIGGER refuse_revoking");
    // After SQLite recovers, the release records the owner cause.
    assert_eq!(settle(&h, &a, &vm).await["reason"], "cancelled");
    assert_eq!(terminal(&a, &pending).await["state"], "failed");
    drop(a);
    h.shutdown().await.unwrap();
}

/// A revocation linearized before the seal recorded its stop obligation;
/// its dispatch is parked at the old lookup-then-enqueue gap, so no runner
/// exists. The drain runs that obligation before it clears the registry,
/// and the runner spawned after the drain finds nothing to stop.
#[tokio::test]
async fn a_stop_recorded_before_the_seal_settles_before_the_registry_clears() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1460).await;
    let published = call(
        &a,
        "publish_site",
        json!({"vm_id":vm,"request_id":key(1470)}),
    )
    .await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let supervisor = h.supervisor().clone();
    let mut parked = Stall::install(&supervisor.stall_revoked);
    let inventory = supervisor.connection("alpha".into()).inventory();
    let late_vm = vm.clone();
    let dispatch = tokio::task::spawn_blocking(move || {
        inventory.dispatch(
            request(
                "unpublish_site",
                &json!({"vm_id":late_vm,"request_id":key(1471)}),
            ),
            || false,
        )
    });
    parked.entered().await;
    assert_eq!(supervisor.publisher.stop_obligations(), 1);
    let spawned = stops_spawned(&supervisor);
    supervisor.publisher.events.lock().unwrap().clear();
    drop(a);
    h.shutdown().await.unwrap();
    assert_eq!(
        *supervisor.publisher.events.lock().unwrap(),
        vec!["stopped", "cleared"],
        "the registry was cleared before the recorded stop ran"
    );
    assert_eq!(supervisor.publisher.stop_obligations(), 0);
    assert_eq!(stops_spawned(&supervisor), spawned);
    assert!(!fake.local.load(SeqCst));
    // The parked dispatch resumes after the drain and spawns its runner,
    // which finds no obligation and changes nothing.
    parked.release_and_join().await;
    assert!(dispatch.await.unwrap().is_err());
    assert_eq!(stops_spawned(&supervisor), spawned + 1);
    until(|| revocations_settled(&supervisor)).await;
    assert_eq!(
        *supervisor.publisher.events.lock().unwrap(),
        vec!["stopped", "cleared"]
    );
    assert_eq!(supervisor.publisher.registry_len(), 0);
}

/// An accepted stop is running, held across drain entry. The drain waits
/// for it before it clears the registry.
#[tokio::test]
async fn an_accepted_stop_held_across_drain_entry_settles_before_the_registry_clears() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1560).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let published = call(&a, "publish_site", args(1570)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let supervisor = h.supervisor().clone();
    let (stop, stop_entered, release_stop) = gate();
    *supervisor.publisher.stop_gate.lock().unwrap() = Some(stop);
    assert_eq!(
        call(&a, "unpublish_site", args(1570)).await["reason"],
        "key_collision"
    );
    entered(stop_entered).await;
    supervisor.publisher.events.lock().unwrap().clear();
    let (passed, first_pass) = tokio::sync::oneshot::channel();
    *supervisor.drain_first_pass.lock().unwrap() = Some(passed);
    let releaser = tokio::spawn(async move {
        first_pass.await.unwrap();
        // Long enough for a drain that skipped the running stop to clear.
        tokio::time::sleep(Duration::from_millis(50)).await;
        release_stop.send(()).unwrap();
    });
    drop(a);
    h.shutdown().await.unwrap();
    releaser.await.unwrap();
    assert_eq!(
        *supervisor.publisher.events.lock().unwrap(),
        vec!["stopped", "cleared"],
        "the registry was cleared before the accepted stop completed"
    );
    assert_eq!(supervisor.publisher.stop_obligations(), 0);
    assert!(!fake.local.load(SeqCst));
}

/// A dispatch whose revocation runs only after the seal has no authority:
/// it records no stop obligation, spawns no runner and changes no
/// connector. The registered worker settles and only then is the registry
/// cleared.
#[tokio::test]
async fn a_revocation_after_the_seal_records_no_stop() {
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, _fake) = enrolled(&h, &a, 1660).await;
    let (worker, worker_entered, release_worker) = gate();
    *h.supervisor().publisher.activate_gate.lock().unwrap() = Some(worker);
    let pending = call(
        &a,
        "publish_site",
        json!({"vm_id":vm,"request_id":key(1670)}),
    )
    .await;
    assert_eq!(pending["ok"], true, "{pending}");
    entered(worker_entered).await;
    let supervisor = h.supervisor().clone();
    supervisor.publisher.events.lock().unwrap().clear();
    let spawned = stops_spawned(&supervisor);
    let (passed, first_pass) = tokio::sync::oneshot::channel();
    *supervisor.drain_first_pass.lock().unwrap() = Some(passed);
    let late = supervisor.clone();
    let late_vm = vm.clone();
    let releaser = tokio::spawn(async move {
        first_pass.await.unwrap();
        let inventory = late.connection("alpha".into()).inventory();
        let reply = tokio::task::spawn_blocking(move || {
            inventory.dispatch(
                request(
                    "unpublish_site",
                    &json!({"vm_id":late_vm,"request_id":key(1671)}),
                ),
                || false,
            )
        })
        .await
        .unwrap();
        let recorded = (late.publisher.stop_obligations(), stops_spawned(&late));
        release_worker.send(()).unwrap();
        (reply.is_err(), recorded)
    });
    drop(a);
    h.shutdown().await.unwrap();
    let (refused, recorded) = releaser.await.unwrap();
    assert!(refused);
    assert_eq!(
        recorded,
        (0, spawned),
        "a revocation after the seal recorded a stop"
    );
    assert_eq!(
        *supervisor.publisher.events.lock().unwrap(),
        vec!["cleared"]
    );
    assert_eq!(supervisor.publisher.registry_len(), 0);
}

#[tokio::test]
async fn a_failed_deferred_stop_blocks_publish_only_until_a_confirmed_stop() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut h = Harness::start_with_web(false, false, true).await;
    let a = h.client(0).await;
    let (vm, fake) = enrolled(&h, &a, 1120).await;
    let args = |n| json!({"vm_id":vm,"request_id":key(n)});
    let published = call(&a, "publish_site", args(1130)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");

    let (stop, stop_entered, release_stop) = gate();
    let (worker, worker_entered, release_worker) = gate();
    *h.supervisor().publisher.stop_gate.lock().unwrap() = Some(stop);
    *h.supervisor().publisher.unpublish_gate.lock().unwrap() = Some(worker);
    fake.stop_failures.store(1, SeqCst);
    let revoke = call(&a, "unpublish_site", args(1131)).await;
    assert_eq!(revoke["ok"], true, "{revoke}");
    entered(stop_entered).await;
    entered(worker_entered).await;
    // The deferred stop fails and leaves the connector live.
    release_stop.send(()).unwrap();
    until(|| h.supervisor().publisher.stop_unconfirmed()).await;
    assert!(fake.local.load(SeqCst));
    assert_eq!(
        call(&a, "publish_site", args(1132)).await["reason"],
        "state_unavailable"
    );
    // The unpublish worker's stop is confirmed, which reopens admission.
    release_worker.send(()).unwrap();
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    assert!(!h.supervisor().publisher.stop_unconfirmed());
    assert!(!fake.local.load(SeqCst));
    let published = call(&a, "publish_site", args(1133)).await;
    assert_eq!(terminal(&a, &published).await["state"], "succeeded");
    let revoke = call(&a, "unpublish_site", args(1134)).await;
    assert_eq!(terminal(&a, &revoke).await["state"], "succeeded");
    drop(a);
    h.shutdown().await.unwrap();
}
