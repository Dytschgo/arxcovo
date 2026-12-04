#[tokio::test]
async fn authenticated_windows_fixture_build_and_clone_keep_guest_kind() {
    let mut h = Harness::start_configured(false, false, true, |fixture| {
        fixture.windows_recipe = true;
    })
    .await;
    let client = h.client(0).await;
    let windows = hex::encode(Controller::windows_recipe_id());
    let first = call(&client, "vm_catalog", json!({"limit":1})).await;
    assert_eq!(
        first["entries"],
        json!([{"recipe_id":hex::encode(RECIPE.0),"guest":"ubuntu","state":"buildable"}])
    );
    let rest = call(
        &client,
        "vm_catalog",
        json!({"cursor":first["next_cursor"]}),
    )
    .await;
    assert_eq!(
        rest["entries"],
        json!([
            {"recipe_id":windows,"guest":"windows","state":"buildable"},
            {"recipe_id":hex::encode(WEB_RECIPE_ID),"guest":"ubuntu","state":"buildable"},
        ])
    );
    let build_args = json!({"recipe_id":windows,"request_id":key(90)});
    let build = call(&client, "vm_template_build", build_args.clone()).await;
    assert_eq!(build["ok"], true);
    assert_eq!(call(&client, "vm_template_build", build_args).await, build);
    let before = call(&client, "vm_catalog", json!({})).await;
    assert_eq!(
        before["entries"][3],
        json!({
            "operation_id":build["operation_id"],"recipe_id":windows,"state":"building"
        })
    );
    h.hold_build.notify_one();
    let sealed = terminal(&client, &build).await;
    assert_eq!(sealed["state"], "succeeded", "{sealed}");
    let template = &sealed["template_id"];
    assert_eq!(
        call(&client, "vm_catalog", json!({})).await["entries"][3],
        json!({
            "template_id":template,"recipe_id":windows,"guest":"windows","state":"sealed"
        })
    );
    let create = call(
        &client,
        "vm_create",
        json!({"template_id":template,"request_id":key(91)}),
    )
    .await;
    let cloned = terminal(&client, &create).await;
    let vm = &cloned["vm_id"];
    let get = json!({"vm_id":vm});
    let stopped = call(&client, "vm_get", get.clone()).await;
    assert_eq!(stopped["guest"], "windows");
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(stopped["ready"], false);
    let start = call(
        &client,
        "vm_start",
        json!({"vm_id":vm,"request_id":key(92)}),
    )
    .await;
    assert_eq!(terminal(&client, &start).await["state"], "succeeded");
    assert_eq!(call(&client, "vm_get", get).await["ready"], true);
    let script = call(
        &client,
        "vm_run_script",
        json!({
            "vm_id":vm,"request_id":key(93),"script":"exit 0"
        }),
    )
    .await;
    h.hold_script.notify_one();
    assert_eq!(terminal(&client, &script).await["state"], "succeeded");
    let stop = call(&client, "vm_stop", json!({"vm_id":vm,"request_id":key(94)})).await;
    assert_eq!(terminal(&client, &stop).await["state"], "succeeded");
    client.cancel().await.unwrap();
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn real_local_sdk_sqlite_journey() {
    // Hang guard only; the journey's step-level assertions are what matter.
    tokio::time::timeout(Duration::from_mins(2), journey())
        .await
        .unwrap();
}

async fn journey() {
    const EXPECTED_TOOL_COUNT: usize = 18 + 4 + 7;
    let mut h = Harness::start(false, false).await;
    let a = h.client(0).await;
    let b = h.client(1).await;
    let tools = a.list_tools(None).await.unwrap();
    let names = tools
        .tools
        .iter()
        .map(|tool| tool.name.as_ref())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), EXPECTED_TOOL_COUNT);
    assert_eq!(names, ToolName::ALL.map(ToolName::name));
    for (tool_name, required, optional) in [
        (
            "compose_deploy",
            &["vm_id", "project_id", "release_id", "request_id"][..],
            &[][..],
        ),
        (
            "compose_start",
            &["vm_id", "project_id", "request_id"][..],
            &[][..],
        ),
        (
            "compose_stop",
            &["vm_id", "project_id", "request_id"][..],
            &[][..],
        ),
        (
            "compose_down",
            &["vm_id", "project_id", "request_id"][..],
            &[][..],
        ),
        ("compose_status", &["vm_id", "project_id"][..], &[][..]),
        (
            "compose_logs",
            &["vm_id", "project_id"][..],
            &["limit", "cursor"][..],
        ),
        (
            "compose_backup",
            &["vm_id", "project_id", "request_id"][..],
            &[][..],
        ),
        (
            "vm_snapshot_create",
            &["vm_id", "request_id"][..],
            &["name"][..],
        ),
        ("vm_snapshot_list", &["vm_id"][..], &["limit", "cursor"][..]),
        (
            "vm_snapshot_restore",
            &["vm_id", "snapshot_id", "request_id"][..],
            &[][..],
        ),
        (
            "vm_snapshot_delete",
            &["vm_id", "snapshot_id", "request_id"][..],
            &[][..],
        ),
    ] {
        let tool = tools
            .tools
            .iter()
            .find(|tool| tool.name.as_ref() == tool_name)
            .unwrap_or_else(|| panic!("missing tool {tool_name}"));
        let actual_required = tool
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            actual_required, required,
            "required mismatch for {tool_name}"
        );
        let properties = tool
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap();
        assert_eq!(
            properties.len(),
            required.len() + optional.len(),
            "property count mismatch for {tool_name}"
        );
        for prop in required.iter().chain(optional.iter()) {
            assert!(
                properties.contains_key(*prop),
                "missing property {prop} on {tool_name}"
            );
        }
    }
    assert!(
        tools
            .tools
            .iter()
            .all(|tool| { tool.input_schema.get("additionalProperties") == Some(&json!(false)) })
    );
    for name in ["run_command", "discover_tools"] {
        assert_eq!(
            call(&a, name, json!({})).await,
            json!({"ok":false,"reason":"host_execution_disabled"})
        );
    }
    assert_eq!(
        call(&a, "no_such_tool", json!({})).await,
        json!({"ok":false,"reason":"unknown_tool"})
    );
    assert_eq!(
        call(&a, "list_hosts", json!({})).await["hosts"][0]["execution"],
        json!({"available":false,"reason":"host_execution_disabled"})
    );
    let rejected = h.connect(&"c".repeat(64)).await;
    assert_eq!(rejected.err().unwrap().to_string(), "peer-auth-rejected");
    #[cfg(windows)]
    let wrong = String::from("S-1-5-18");
    #[cfg(unix)]
    let wrong = (crate::unix_ffi::effective_uid() ^ 1).to_string();
    let rejected = local::connect_vm_fixture(&h.endpoint.address, &wrong, &h.tokens[0]).await;
    assert_eq!(
        rejected.err().unwrap().to_string(),
        "peer-connect-or-identity"
    );

    let recipe = hex::encode(RECIPE.0);
    let build_args = json!({"recipe_id":recipe,"request_id":key(1)});
    let call_build = |id: u64| {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"vm_template_build","arguments":build_args}})
    };

    // MCP cancellation through the SDK before admission opens no work
    // and leaves the session usable.
    let mut raw = h.raw().await;
    let (entered, release, done) = h.hold();
    wire(&mut raw, call_build(7)).await;
    entered.notified().await;
    wire(
        &mut raw,
        json!({"jsonrpc":"2.0","method":"notifications/cancelled",
        "params":{"requestId":7,"reason":"fixture"}}),
    )
    .await;
    wire(&mut raw, json!({"jsonrpc":"2.0","id":8,"method":"ping"})).await;
    assert!(reply(&mut raw, 8).await["result"].is_object());
    release.notify_one();
    done.await.unwrap();
    // EOF while a call waits for admission closes that connection's path.
    let (entered, release, done) = h.hold();
    let closed = h.supervisor().closed_connections.load(Ordering::Relaxed);
    wire(&mut raw, call_build(9)).await;
    entered.notified().await;
    drop(raw);
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.supervisor().closed_connections.load(Ordering::Relaxed) == closed {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    release.notify_one();
    done.await.unwrap();
    let refusals = h.audit();
    assert_eq!(refusals.len(), 3, "cancelled calls opened work");
    // Two host-execution refusals and one unknown tool name, each a
    // bounded uncorrelated row that stores no caller-supplied label.
    assert!(refusals.iter().all(|row| row.action == HOST_REFUSAL_ACTION
        && row.vm.is_none()
        && row.operation.is_none()));
    let mut reasons = refusals.iter().map(|row| row.reason).collect::<Vec<_>>();
    let mut expected = vec![
        Some(Refusal::HostExecutionDisabled as i64),
        Some(Refusal::HostExecutionDisabled as i64),
        Some(Refusal::UnknownTool as i64),
    ];
    reasons.sort();
    expected.sort();
    assert_eq!(reasons, expected);
    // Direct detached handlers obey the same closed flags.
    let closed = h.supervisor().connection("alpha".into());
    let detached = closed.inventory();
    drop(closed);
    assert_eq!(
        detached
            .dispatch(request("vm_template_build", &build_args.clone()), || false)
            .unwrap_err()
            .0,
        "shutdown"
    );
    let active = h.supervisor().connection("alpha".into());

    let first = call(&a, "vm_catalog", json!({})).await;
    assert_eq!(
        first,
        json!({"ok":true,"arch":"x86_64","capability":{"available":true},
            "entries":[{"recipe_id":recipe,"guest":"ubuntu","state":"buildable"}]})
    );
    let build = call(&a, "vm_template_build", build_args.clone()).await;
    let pending = call(&a, "vm_catalog", json!({"limit":1})).await;
    let cursor = pending["next_cursor"].as_str().unwrap().to_owned();
    let second = call(&a, "vm_catalog", json!({"cursor":cursor})).await;
    assert_eq!(
        second["entries"],
        json!([{"operation_id":build["operation_id"],"recipe_id":recipe,"state":"building"}])
    );
    assert!(second.get("next_cursor").is_none());
    assert_eq!(
        call(&b, "vm_catalog", json!({})).await["entries"],
        first["entries"]
    );
    let mut altered = cursor.clone();
    altered.replace_range(0..1, "Z");
    for (peer, tool, item) in [
        (&b, "vm_catalog", cursor.as_str()),
        (&a, "vm_list", cursor.as_str()),
        (&a, "vm_catalog", altered.as_str()),
    ] {
        assert_eq!(
            call(peer, tool, json!({"cursor":item})).await,
            json!({"ok":false,"reason":"invalid_cursor"})
        );
    }
    let operation = json!({"operation_id":build["operation_id"]});
    assert_eq!(
        call(&b, "vm_operation", operation.clone()).await,
        json!({"ok":false,"reason":"not_found"})
    );
    assert_eq!(
        call(&a, "vm_operation", operation).await,
        json!({"ok":true,"operation_id":build["operation_id"],"action":"template_build",
            "state":"pending","stage":"staging","recipe_id":recipe})
    );
    h.hold_build.notify_one();
    let build_result = terminal(&a, &build).await;
    let template = build_result["template_id"].clone();
    assert_eq!(
        build_result,
        json!({"ok":true,"operation_id":build["operation_id"],"action":"template_build",
            "state":"succeeded","cleanup":"confirmed","recipe_id":recipe,"template_id":template})
    );
    let reused = call(&b, "vm_template_build", build_args.clone()).await;
    assert_ne!(reused["operation_id"], build["operation_id"]);
    assert_eq!(terminal(&b, &reused).await["template_id"], template);

    // Scope and subject state precede native or fixture eligibility.
    assert_eq!(
        call(
            &a,
            "vm_create",
            json!({"template_id":"0".repeat(32),"request_id":key(20)})
        )
        .await,
        json!({"ok":false,"reason":"not_found"})
    );
    let create = json!({"template_id":template,"request_id":key(2),"ttl_s":60});
    let clone = call(&a, "vm_create", create.clone()).await;
    let clone_result = terminal(&a, &clone).await;
    let vm = clone_result["vm_id"].clone();
    assert_eq!(
        clone_result,
        json!({"ok":true,"operation_id":clone["operation_id"],"action":"create",
            "state":"succeeded","cleanup":"confirmed","vm_id":vm,"template_id":template,"expires_at_ms":UTC+60_000})
    );
    assert_eq!(call(&a, "vm_create", create).await, clone);
    assert_eq!(
        call(
            &a,
            "vm_create",
            json!({"template_id":template,"request_id":key(2),"ttl_s":61})
        )
        .await,
        json!({"ok":false,"reason":"key_collision"})
    );
    let other = call(
        &a,
        "vm_create",
        json!({"template_id":template,"request_id":key(21)}),
    )
    .await;
    let other_vm = terminal(&a, &other).await["vm_id"].clone();
    let get = json!({"vm_id":vm});
    assert_eq!(
        call(&a, "vm_get", get.clone()).await,
        json!({"ok":true,"vm_id":vm,"template_id":template,"guest":"ubuntu",
            "state":"stopped","ready":false,"expires_at_ms":UTC+60_000,"snapshots":[]})
    );
    // Two caller-owned VMs page with a principal- and tool-bound cursor.
    let page = call(&a, "vm_list", json!({"limit":1})).await;
    let list_cursor = page["next_cursor"].as_str().unwrap().to_owned();
    let rest = call(&a, "vm_list", json!({"cursor":list_cursor})).await;
    let mut seen = [
        page["entries"][0]["vm_id"].clone(),
        rest["entries"][0]["vm_id"].clone(),
    ];
    seen.sort_by_key(std::string::ToString::to_string);
    let mut expected = [vm.clone(), other_vm.clone()];
    expected.sort_by_key(std::string::ToString::to_string);
    assert_eq!(seen, expected);
    assert!(rest.get("next_cursor").is_none());
    assert_eq!(
        call(&b, "vm_list", json!({"cursor":list_cursor})).await["reason"],
        "invalid_cursor"
    );
    assert_eq!(call(&b, "vm_get", get.clone()).await["reason"], "not_found");
    assert_eq!(call(&b, "vm_list", json!({})).await["entries"], json!([]));
    for (tool, args) in [
        ("vm_stop", json!({"vm_id":vm,"request_id":key(3)})),
        ("vm_start", json!({"vm_id":vm,"request_id":key(3)})),
        (
            "vm_extend",
            json!({"vm_id":vm,"request_id":key(3),"ttl_s":60}),
        ),
    ] {
        assert_eq!(
            call(&b, tool, args).await,
            json!({"ok":false,"reason":"not_found"})
        );
    }
    assert_eq!(
        call(
            &a,
            "vm_run_script",
            json!({"vm_id":vm,"request_id":key(3),"script":"exit 0"})
        )
        .await,
        json!({"ok":false,"reason":"not_ready"})
    );
    let start = call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(4)})).await;
    assert_eq!(
        terminal(&a, &start).await,
        json!({"ok":true,"operation_id":start["operation_id"],"action":"start",
            "state":"succeeded","cleanup":"confirmed","vm_id":vm})
    );
    assert_eq!(call(&a, "vm_get", get.clone()).await["ready"], true);

    // A committed script survives the caller's lost reply and disconnect.
    let mut raw = h.raw().await;
    let script_args = json!({"vm_id":vm,"request_id":key(5),"script":"exit 7"});
    wire(
        &mut raw,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"vm_run_script","arguments":script_args}}),
    )
    .await;
    let pending = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let row = call(&a, "list_activity", json!({"limit":1})).await["activities"][0].clone();
            if row["action"] == "run_script" && row["state"] == "pending" {
                break row;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(raw);
    // The channel stays healthy while its one exchange slot is held.
    assert_eq!(call(&a, "vm_get", get.clone()).await["ready"], true);
    let script = call(
        &a,
        "vm_run_script",
        json!({"vm_id":vm,"request_id":key(5),"script":"exit 0","timeout_s":1}),
    )
    .await;
    assert_eq!(script["operation_id"], pending["operation_id"]);
    let audit = h.audit().len();
    for args in [
        json!({"vm_id":vm,"request_id":key(6),"script":null}),
        json!({"vm_id":vm,"request_id":key(6),"script":"\0"}),
        json!({"vm_id":vm,"request_id":key(6),"script":"é".repeat(2049)}),
        json!({"vm_id":vm,"request_id":key(6),"script":"exit 0","timeout_s":1.5}),
        json!({"vm_id":vm,"request_id":key(6),"script":"exit 0","timeout_s":"30"}),
        json!({"vm_id":vm,"request_id":key(6),"script":"exit 0","timeout_s":121}),
        json!({"vm_id":vm,"request_id":key(6).to_uppercase(),"script":"exit 0"}),
        json!({"vm_id":"F".repeat(32),"request_id":key(6),"script":"exit 0"}),
        json!({"vm_id":vm,"request_id":key(6),"script":"exit 0","interpreter":"sh"}),
    ] {
        assert_eq!(
            call(&a, "vm_run_script", args).await,
            json!({"ok":false,"reason":"invalid"})
        );
    }
    // Trusted invalid calls are audited once each, correlated only to
    // the caller-owned VM; the foreign-shaped ID stays uncorrelated.
    let rows = h.audit();
    assert_eq!(rows.len(), audit + 9, "one refusal per trusted call");
    assert_eq!(rows[..9].iter().filter(|row| row.vm.is_none()).count(), 1);
    assert!(
        rows[..9]
            .iter()
            .all(|row| { row.state == 4 && row.reason == Some(Refusal::Invalid as i64) })
    );
    let mut raw = h.raw().await;
    for (id, name, arguments) in [
        (2, "vm_template_build", Value::Null),
        (3, "vm_list", json!("x")),
        (4, "vm_list", json!([])),
    ] {
        wire(
            &mut raw,
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":name,"arguments":arguments}}),
        )
        .await;
        let result = reply(&mut raw, id).await["result"].clone();
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["structuredContent"],
            json!({"ok":false,"reason":"invalid"})
        );
    }
    drop(raw);
    let rows = h.audit();
    assert_eq!(rows.len(), audit + 12);
    for (row, action) in rows
        .iter()
        .zip([READ_REFUSAL_ACTION, READ_REFUSAL_ACTION, BUILD_ACTION])
    {
        assert_eq!(
            (row.action, row.state, row.reason, row.vm),
            (action, 4, Some(Refusal::Invalid as i64), None)
        );
    }

    h.hold_script.notify_one();
    let done = terminal(&a, &script).await;
    assert_eq!(
        done,
        json!({"ok":true,"operation_id":script["operation_id"],"action":"run_script",
            "state":"failed","cleanup":"confirmed","vm_id":vm,"script_status":"exited",
            "exit_code":7})
    );
    let stop_vm = call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(7)})).await;
    assert_eq!(
        terminal(&a, &stop_vm).await,
        json!({"ok":true,"operation_id":stop_vm["operation_id"],"action":"stop",
            "state":"succeeded","cleanup":"confirmed","vm_id":vm})
    );
    assert_eq!(
        call(&a, "vm_stop", json!({"vm_id":vm,"request_id":key(8)})).await,
        json!({"ok":false,"reason":"busy"})
    );
    let extend = call(
        &a,
        "vm_extend",
        json!({"vm_id":vm,"request_id":key(9),"ttl_s":120}),
    )
    .await;
    assert_eq!(extend["expires_at_ms"], UTC + 120_000);
    assert_eq!(
        call(
            &a,
            "vm_extend",
            json!({"vm_id":vm,"request_id":key(9),"ttl_s":180})
        )
        .await,
        extend
    );
    assert_eq!(
        call(
            &a,
            "vm_operation",
            json!({"operation_id":extend["operation_id"]})
        )
        .await,
        json!({"ok":true,"operation_id":extend["operation_id"],"action":"extend",
            "state":"succeeded","vm_id":vm,"expires_at_ms":UTC+120_000})
    );

    // Expiry through the supervised reaper runner on an injected tick.
    h.now.store(UTC + 120_000, Ordering::Relaxed);
    assert_eq!(call(&a, "vm_get", get.clone()).await["state"], "teardown");
    h.tick().await;
    let tombstone = json!({"ok":true,"vm_id":vm,"state":"expired","ready":false,
        "expired_at_ms":UTC+120_000,"cleanup":"confirmed","snapshots":[]});
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let mut current = call(&a, "vm_get", get.clone()).await;
            if current["state"] == "expired" {
                assert!(
                    current
                        .as_object_mut()
                        .unwrap()
                        .remove("cleanup_activity_id")
                        .and_then(|value| value.as_i64())
                        .is_some_and(|id| id > 0)
                );
                assert_eq!(current, tombstone);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(call(&b, "vm_get", get.clone()).await["reason"], "not_found");
    assert_eq!(
        call(&a, "vm_start", json!({"vm_id":vm,"request_id":key(10)})).await,
        json!({"ok":false,"reason":"expired"})
    );
    let listed = call(&a, "vm_list", json!({})).await["entries"].clone();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["vm_id"], other_vm);
    // The golden pair and the live clone remain; the expired pair is gone.
    assert_eq!(fs::read_dir(&h.media).unwrap().count(), 4);

    let activity = call(
        &a,
        "list_activity",
        json!({"limit":50,"include_reads":true}),
    )
    .await;
    assert!(
        activity["activities"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["identity_mode"] == "local_vm_principal")
    );
    let own = activity["activities"][0]["activity_id"].clone();
    assert_eq!(
        call(&b, "list_activity", json!({"activity_id":own})).await["activities"],
        json!([])
    );
    let files = state_bytes(h.temp.path());
    assert!(
        files
            .iter()
            .any(|(path, _)| path.ends_with("activity.sqlite3"))
    );
    for sentinel in [
        "exit 7",
        "exit 0",
        h.tokens[0].as_str(),
        h.tokens[1].as_str(),
        h.media.to_str().unwrap(),
    ] {
        assert!(!activity.to_string().contains(sentinel));
        for (path, bytes) in &files {
            assert!(
                !bytes
                    .windows(sentinel.len())
                    .any(|window| window == sentinel.as_bytes()),
                "sentinel in {}",
                path.display()
            );
        }
    }

    let audit = h.audit().len();
    frame_cases(&h).await;
    assert_eq!(h.audit().len(), audit, "untrusted frames were audited");
    // A trusted call with non-object arguments at the exact frame limit
    // keeps its classification through the pump's rewrite, including the
    // one-byte value that grows the most. One byte more is untrusted.
    let exact = |arguments: &str, extra: usize| {
        let fixed = format!(
            r#"{{"jsonrpc":"2.0","id":"","method":"tools/call","params":{{"name":"vm_template_build","arguments":{arguments}}}}}"#
        );
        let long_id = "x".repeat(local::FRAME_LIMIT - fixed.len() - 1 + extra);
        let frame = fixed.replacen(r#""id":"""#, &format!(r#""id":"{long_id}""#), 1);
        assert_eq!(frame.len() + 1, local::FRAME_LIMIT + extra);
        (format!("{frame}\n"), long_id)
    };
    for (count, arguments) in [(1, "null"), (2, "0")] {
        let mut raw = h.raw().await;
        let (frame, long_id) = exact(arguments, 0);
        raw.get_mut().write_all(frame.as_bytes()).await.unwrap();
        let mut line = String::new();
        assert!(
            raw.read_line(&mut line).await.unwrap() > 0,
            "the exact-limit trusted call was dropped"
        );
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], long_id);
        assert_eq!(response["result"]["isError"], true);
        assert_eq!(
            response["result"]["structuredContent"],
            json!({"ok":false,"reason":"invalid"})
        );
        let rows = h.audit();
        assert_eq!(rows.len(), audit + count);
        // The extra receipt is exactly the uncorrelated build refusal.
        assert_eq!(
            (rows[0].action, rows[0].state, rows[0].reason, rows[0].vm),
            (BUILD_ACTION, 4, Some(Refusal::Invalid as i64), None)
        );
        assert_eq!((rows[0].operation, rows[0].cleanup), (None, None));
    }
    let mut raw = h.raw().await;
    let _ = raw.get_mut().write_all(exact("0", 1).0.as_bytes()).await;
    let mut line = String::new();
    assert!(
        matches!(raw.read_line(&mut line).await, Ok(0) | Err(_)),
        "an oversized rewrite-leg frame had a reply"
    );
    assert_eq!(h.audit().len(), audit + 2, "an oversized frame was audited");
    drop(raw);

    // Ctrl+C equivalent: drain, join and recover, then refuse detached work.
    h.interrupt.take().unwrap().send(()).unwrap();
    h.server.take().unwrap().await.unwrap().unwrap();
    assert_eq!(
        active
            .inventory()
            .dispatch(request("vm_template_build", &build_args.clone()), || false)
            .unwrap_err()
            .0,
        "shutdown"
    );
    drop((a, b, active, detached));

    // A restart keeps durable receipts but invalidates old cursors.
    h.supervisor = None;
    let reopened = Supervisor::new(
        h.temp.path(),
        VmPolicy::default(),
        ForegroundClock {
            utc: Some(h.now.clone()),
        },
        Some(RECIPE),
        NativeRefusal::QualificationMissing,
        None,
    )
    .unwrap();
    let connection = reopened.connection("alpha".into());
    let inventory = connection.inventory();
    assert_eq!(
        inventory
            .dispatch(request("vm_list", &json!({"cursor":list_cursor})), || false)
            .unwrap_err()
            .0,
        "invalid_cursor"
    );
    assert_eq!(
        inventory
            .dispatch(
                request(
                    "vm_operation",
                    &json!({"operation_id":build["operation_id"]})
                ),
                || false
            )
            .unwrap()["template_id"],
        template
    );
}

async fn frame_cases(h: &Harness) {
    const PREFIX: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":1,\"params\":{\"name\":\"vm_list\",\"arguments\":{}}}";
    for (frame, valid) in [
        ([PREFIX, &vec![b' '; local::FRAME_LIMIT - PREFIX.len() - 1], b"\n"].concat(), true),
        ([PREFIX, &vec![b' '; local::FRAME_LIMIT - PREFIX.len()], b"\n"].concat(), false),
        (b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":1,\"params\":{\"name\":\"vm_list\",\"arguments\":{\"limit\":1,\"l\\u0069mit\":2}}}\n".to_vec(), false),
        (b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":1,\"params\":{\"name\":\"vm_template_build\",\"arguments\":null},\"params\":{}}\n".to_vec(), false),
        ([b"{\"text\":\"".as_slice(), &[255], b"\"}\n"].concat(), false),
        ([vec![b'['; 17], vec![b']'; 17], vec![b'\n']].concat(), false),
        ([PREFIX, b" {}\n"].concat(), false),
    ] {
        let mut raw = h.raw().await;
        let _ = raw.get_mut().write_all(&frame).await;
        let mut line = String::new();
        let read = raw.read_line(&mut line).await;
        if valid {
            assert!(read.unwrap() > 0);
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["result"]["structuredContent"]["ok"], true);
        } else {
            assert!(matches!(read, Ok(0) | Err(_)), "rejected frame had a reply");
        }
    }
}
