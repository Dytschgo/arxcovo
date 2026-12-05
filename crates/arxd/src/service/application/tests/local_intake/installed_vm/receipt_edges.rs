use super::*;

#[tokio::test]
async fn installed_receipt_window_survives_reopen_with_regressed_clock() {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let mut retained = None;
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        let template = catalog(&mut owner).await["entries"][0]["template_id"].clone();
        enrollment.qualify();
        let older_args = create_args(&template, &enrollment.request_key(40));
        let older = vm_tool(&mut owner, "vm_create", older_args.clone()).await;
        let older_status = terminal(&mut owner, &older).await;
        assert_eq!(older_status["state"], "succeeded");

        enrollment.advance(1);
        let newer_args = create_args(&template, &enrollment.request_key(41));
        let newer = vm_tool(&mut owner, "vm_create", newer_args.clone()).await;
        let newer_status = terminal(&mut owner, &newer).await;
        assert_eq!(newer_status["state"], "succeeded");
        assert_ne!(newer["operation_id"], older["operation_id"]);

        enrollment.advance(crate::vm::RETRY_WINDOW_MS - 1);
        enrollment.sweep().await;
        assert_eq!(counts(&enrollment), (2, 0));
        assert_eq!(
            vm_tool(&mut owner, "vm_create", older_args.clone()).await,
            older
        );
        assert_eq!(terminal(&mut owner, &older).await, older_status);

        // Observe expiry while the row is still stored. Reopening below this
        // observation must not make the receipt visible again.
        enrollment.advance(1);
        let lookup = json!({"operation_id":older["operation_id"]});
        assert_eq!(
            vm_tool(&mut owner, "vm_operation", lookup).await,
            refused("not_found")
        );
        assert_eq!(counts(&enrollment), (2, 0));
        retained = Some((older_args, older_status, newer_args, newer, newer_status));
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(counts(&enrollment), (2, 0));

    enrollment.advance(-1);
    let (older_args, older_status, newer_args, newer, newer_status) = retained.unwrap();
    let lookup = json!({"operation_id":older_status["operation_id"]});
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        assert_eq!(counts(&enrollment), (2, 0));
        assert_eq!(
            vm_tool(&mut owner, "vm_operation", lookup.clone()).await,
            refused("not_found")
        );
        assert_eq!(
            vm_tool(&mut owner, "vm_create", older_args.clone()).await,
            refused("stale_key")
        );

        // An ordinary fresh key prunes the expired row, while the newer
        // receipt at the inclusive boundary keeps its original result.
        let pruner = vm_args(&older_status["vm_id"], &enrollment.request_key(42));
        assert_eq!(
            vm_tool(&mut owner, "vm_start", pruner).await,
            refused("not_found")
        );
        assert_eq!(counts(&enrollment), (1, 0));
        assert_eq!(
            vm_tool(&mut owner, "vm_operation", lookup).await,
            refused("not_found")
        );
        assert_eq!(
            vm_tool(&mut owner, "vm_create", older_args).await,
            refused("stale_key")
        );
        assert_eq!(vm_tool(&mut owner, "vm_create", newer_args).await, newer);
        assert_eq!(terminal(&mut owner, &newer).await, newer_status);
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(counts(&enrollment), (1, 0));
    assert_eq!(enrollment.effects(), [2, 0, 0]);
}

#[tokio::test]
async fn installed_matching_first_creates_share_one_receipt() {
    overlap_first_creates(false).await;
}

#[tokio::test]
async fn installed_conflicting_first_creates_keep_first_receipt() {
    overlap_first_creates(true).await;
}

async fn overlap_first_creates(conflicting: bool) {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut first = connect(&endpoint).await;
        let mut second = connect(&endpoint).await;
        let template = catalog(&mut first).await["entries"][0]["template_id"].clone();
        enrollment.qualify();
        let key = enrollment.request_key(50);
        let issued_at = i64::from_str_radix(&key[..16], 16).unwrap();
        let args = create_args(&template, &key);
        let mut competing = args.clone();
        if conflicting {
            competing["ttl_s"] = json!(121);
        }

        let (parked, resume) = pause_clone(&enrollment, false);
        let mut stall = enrollment.stall_dispatch();
        send(&mut first, call("vm_create", &args)).await;
        stall.entered().await;
        send(&mut second, call("vm_create", &competing)).await;
        // The second session has accepted its request while the first still
        // holds the admission gate and the key has no durable binding.
        ping(&mut second).await;
        assert_eq!(counts(&enrollment), (0, 0));
        stall.release_and_join().await;

        let admitted = vm_result(&receive(&mut first, &json!(1)).await);
        let concurrent = vm_result(&receive(&mut second, &json!(1)).await);
        assert_eq!(admitted["ok"], true, "{admitted}");
        assert_eq!(admitted["expires_at_ms"], issued_at + 120_000);
        if conflicting {
            assert_eq!(concurrent, refused("key_collision"));
        } else {
            assert_eq!(concurrent, admitted);
        }
        parked.await.unwrap();
        assert_eq!(counts(&enrollment), (1, 1));
        assert_eq!(enrollment.effects(), [0, 0, 0]);

        resume.send(true).unwrap();
        let settled = terminal(&mut second, &admitted).await;
        assert_eq!(settled["state"], "succeeded");
        assert_eq!(settled["expires_at_ms"], admitted["expires_at_ms"]);
        assert_eq!(settled["template_id"], template);
        assert_eq!(vm_tool(&mut first, "vm_create", args).await, admitted);
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(counts(&enrollment), (1, 1));
    assert_eq!(enrollment.effects(), [1, 0, 0]);
}

#[tokio::test]
async fn installed_cancelled_retry_preserves_admitted_receipt_across_reopen() {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let mut retained = None;
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        let mut retry = connect(&endpoint).await;
        let template = catalog(&mut owner).await["entries"][0]["template_id"].clone();
        enrollment.qualify();
        let args = create_args(&template, &enrollment.request_key(60));

        let (parked, resume) = pause_clone(&enrollment, false);
        let admitted = vm_tool(&mut owner, "vm_create", args.clone()).await;
        assert_eq!(admitted["ok"], true, "{admitted}");
        parked.await.unwrap();
        let lookup = json!({"operation_id":admitted["operation_id"]});
        let pending = vm_tool(&mut owner, "vm_operation", lookup.clone()).await;
        assert_eq!(pending["state"], "pending");
        let charge = clone_charge(&enrollment, &admitted).expect("pending clone charge");

        // A changed TTL makes an uncancelled retry write a collision refusal.
        // Cancel while the request is parked before the dispatch decision.
        let mut competing = args.clone();
        competing["ttl_s"] = json!(121);
        let mut stall = enrollment.stall_dispatch();
        send(&mut retry, call("vm_create", &competing)).await;
        stall.entered().await;
        send(
            &mut retry,
            json!({"jsonrpc":"2.0","method":"notifications/cancelled",
                   "params":{"requestId":1,"reason":"fixture cancellation"}}),
        )
        .await;
        ping(&mut retry).await;
        stall.release_and_join().await;
        assert_eq!(clone_refusals(&enrollment), 0);
        assert_eq!(counts(&enrollment), (1, 1));
        assert_eq!(clone_charge(&enrollment, &admitted), Some(charge));
        assert_eq!(vm_tool(&mut owner, "vm_operation", lookup).await, pending);
        assert_eq!(enrollment.effects(), [0, 0, 0]);

        // Control: the same request without a notification reaches the ledger.
        assert_eq!(
            vm_tool(&mut owner, "vm_create", competing).await,
            refused("key_collision")
        );
        assert_eq!(clone_refusals(&enrollment), 1);
        resume.send(true).unwrap();
        let settled = terminal(&mut owner, &admitted).await;
        assert_eq!(settled["state"], "succeeded");
        retained = Some((args, admitted, settled));
    })
    .await;
    assert_eq!(code, ExitCode::Clean);

    let (args, admitted, settled) = retained.unwrap();
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        assert_eq!(vm_tool(&mut owner, "vm_create", args).await, admitted);
        assert_eq!(terminal(&mut owner, &admitted).await, settled);
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(clone_refusals(&enrollment), 1);
    assert_eq!(counts(&enrollment), (1, 1));
    assert_eq!(enrollment.effects(), [1, 0, 0]);
}

#[tokio::test]
async fn installed_cancelled_first_create_retains_committed_operation() {
    let dir = private_temp();
    let enrollment = InstalledEnrollment::new(dir.path());
    let mut retained = None;
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut first = connect(&endpoint).await;
        let mut retry = connect(&endpoint).await;
        let template = catalog(&mut first).await["entries"][0]["template_id"].clone();
        enrollment.qualify();
        let key = enrollment.request_key(61);
        let args = create_args(&template, &key);

        let (parked, resume) = pause_clone(&enrollment, false);
        let reply_pending = enrollment.observe_create_cancellation();
        send(&mut first, call("vm_create", &args)).await;
        parked.await.unwrap();
        let token = reply_pending.await.unwrap();
        assert!(!token.is_cancelled());

        // Identify the committed first call from the ledger, without reading
        // its MCP reply or retrying the request.
        let (operation, expires): (String, i64) = enrollment
            .ledger()
            .query_row(
                "SELECT lower(hex(operation_id)),lease_end_ms FROM vm_operations
                 WHERE principal='test' AND action=1 AND request_key=unhex(?1)
                   AND binding_kind='template' AND subject_id=unhex(?2) AND status=0",
                [key.as_str(), template.as_str().unwrap()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let admitted = json!({"ok":true,"operation_id":operation,"expires_at_ms":expires});
        let charge = clone_charge(&enrollment, &admitted).expect("committed clone charge");
        assert_eq!((charge.persistent, charge.staging), (128, 0));
        let lookup = json!({"operation_id":operation});
        let pending = json!({
            "ok":true,"operation_id":operation,"expires_at_ms":expires,
            "action":"create","state":"pending","stage":"cloning",
            "vm_id":charge.vm_id,"template_id":template,
        });
        assert_eq!(counts(&enrollment), (1, 1));
        assert_eq!(enrollment.effects(), [0, 0, 0]);

        send(
            &mut first,
            json!({"jsonrpc":"2.0","method":"notifications/cancelled",
                   "params":{"requestId":1,"reason":"fixture cancellation"}}),
        )
        .await;
        token.cancelled().await;
        ping(&mut first).await;
        assert_eq!(clone_charge(&enrollment, &admitted).as_ref(), Some(&charge));
        assert_eq!(
            exchange(&mut retry, call("vm_operation", &lookup)).await["result"],
            redacted_vm_result(&pending)
        );
        assert_eq!(
            exchange(&mut retry, call("vm_create", &args)).await["result"],
            redacted_vm_result(&admitted)
        );
        assert_eq!(counts(&enrollment), (1, 1));
        assert_eq!(enrollment.effects(), [0, 0, 0]);

        resume.send(true).unwrap();
        let settled = json!({
            "ok":true,"operation_id":operation,"expires_at_ms":expires,
            "action":"create","state":"succeeded","cleanup":"confirmed",
            "vm_id":charge.vm_id,"template_id":template,
        });
        assert_eq!(
            terminal_reply(&mut retry, &admitted).await["result"],
            redacted_vm_result(&settled)
        );
        retained = Some((args, admitted, settled, charge));
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(enrollment.effects(), [1, 0, 0]);

    let (args, admitted, settled, charge) = retained.unwrap();
    let code = installed(dir.path(), &enrollment, async |endpoint| {
        let mut owner = connect(&endpoint).await;
        assert_eq!(catalog(&mut owner).await["capability"]["available"], false);
        let lookup = json!({"operation_id":admitted["operation_id"]});
        for (tool, args, expected) in [
            ("vm_create", args, &admitted),
            ("vm_operation", lookup, &settled),
        ] {
            let reply = exchange(&mut owner, call(tool, &args)).await;
            assert_eq!(reply["result"], redacted_vm_result(expected));
        }
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(counts(&enrollment), (1, 1));
    assert_eq!(clone_charge(&enrollment, &admitted), Some(charge));
    assert_eq!(enrollment.effects(), [1, 0, 0]);
}

fn redacted_vm_result(expected: &Value) -> Value {
    json!({"structuredContent":expected,"content":[],"isError":false})
}

async fn ping(raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>) {
    let reply = exchange(raw, json!({"jsonrpc":"2.0","id":2,"method":"ping"})).await;
    assert!(reply["result"].is_object(), "{reply}");
}

fn clone_refusals(enrollment: &InstalledEnrollment) -> i64 {
    let db = enrollment.ledger();
    db.busy_timeout(Duration::from_millis(250)).unwrap();
    db.query_row(
        "SELECT count(*) FROM activity WHERE principal='test' AND action=1 AND status=4",
        [],
        |row| row.get(0),
    )
    .unwrap()
}
