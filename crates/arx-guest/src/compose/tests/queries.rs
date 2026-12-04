use super::*;

#[test]
fn logs_are_typed_bounded_and_paged() {
    let h = Harness::new();
    h.deployed();
    for cycle in 0..6 {
        h.lifecycle(10 + 2 * cycle, PROJECT, OperationKind::Stop);
        h.settle();
        h.lifecycle(11 + 2 * cycle, PROJECT, OperationKind::Start);
        h.settle();
        assert_eq!(h.operation(11 + 2 * cycle).state, OperationState::Succeeded);
    }
    let page = |cursor: u64| match h.svc.handle(ComposeRequest::ComposeLogs {
        id: 12,
        project_id: PROJECT.to_owned(),
        cursor,
        limit: MAX_LOG_ENTRIES,
    }) {
        reply @ ComposeResponse::ComposeLogPage { .. } => {
            assert!(serde_json::to_vec(&reply).unwrap().len() <= MAX_LOG_PAGE);
            let ComposeResponse::ComposeLogPage {
                entries,
                next_cursor,
                ..
            } = reply
            else {
                unreachable!()
            };
            (entries, next_cursor)
        }
        other => panic!("{other:?}"),
    };
    let (first, next) = page(0);
    assert_eq!(first.len(), MAX_LOG_ENTRIES as usize);
    assert_eq!(first[0].event, LogEvent::SecretDelivered);
    let (second, after) = page(next);
    assert!(!second.is_empty());
    assert_eq!(second[0].seq, next);
    assert!(second.windows(2).all(|pair| pair[0].seq < pair[1].seq));
    let (third, last) = page(after);
    assert!(third.is_empty());
    assert_eq!(last, after);
    let (other, cursor) = match h.svc.handle(ComposeRequest::ComposeLogs {
        id: 13,
        project_id: "other".to_owned(),
        cursor: 0,
        limit: 1,
    }) {
        ComposeResponse::ComposeLogPage {
            entries,
            next_cursor,
            ..
        } => (entries, next_cursor),
        reply => panic!("{reply:?}"),
    };
    assert!(other.is_empty());
    assert_eq!(cursor, 0);
}

#[test]
fn replies_carry_no_paths_or_urls() {
    let h = Harness::new();
    let mut replies = vec![h.hello()];
    let digest = h.stage(&bytes(&manifest()));
    replies.push(h.put_secret(90, &digest, 1, b"first value"));
    replies.push(h.deploy(1, PROJECT, 1, &digest));
    h.settle();
    replies.push(h.svc.handle(ComposeRequest::ComposeOperation {
        id: 9,
        operation_id: op(1),
    }));
    replies.push(h.svc.handle(ComposeRequest::ComposeStatus {
        id: 10,
        project_id: PROJECT.to_owned(),
    }));
    replies.push(h.svc.handle(ComposeRequest::ComposeLogs {
        id: 11,
        project_id: PROJECT.to_owned(),
        cursor: 0,
        limit: MAX_LOG_ENTRIES,
    }));
    replies.push(h.lifecycle(2, PROJECT, OperationKind::Down));
    h.settle();
    for reply in replies {
        let text = serde_json::to_string(&reply).unwrap();
        assert!(!text.contains('/') && !text.contains('\\'), "{text}");
    }
}

#[test]
fn ps_parsing_keeps_all_attributed_services_of_the_project() {
    let line = |service: &str, project: Option<&str>, state: &str| {
        let labels = match project {
            Some(project) => format!("org.arxcovo.project={project},org.arxcovo.revision=4"),
            None => String::new(),
        };
        json!({
            "ID": "000000000001",
            "Service": service,
            "State": state,
            "Health": "healthy",
            "Labels": labels,
        })
        .to_string()
    };
    let ndjson = [
        line("web", Some(PROJECT), "running"),
        line("web", Some("other"), "running"),
        line("retired", Some(PROJECT), "running"),
        line("foreign", None, "running"),
    ]
    .join("\n");
    let views = parse_ps(ndjson.as_bytes(), PROJECT).unwrap();
    assert_eq!(
        views,
        vec![
            ServiceView {
                name: "retired".to_owned(),
                state: ServiceState::Running,
                health: HealthState::Healthy,
                revision: Some(4),
            },
            ServiceView {
                name: "web".to_owned(),
                state: ServiceState::Running,
                health: HealthState::Healthy,
                revision: Some(4),
            },
        ]
    );
    let array = format!(
        "[{},{}]",
        line("web", Some(PROJECT), "exited"),
        line("web", Some(PROJECT), "running")
    );
    let views = parse_ps(array.as_bytes(), PROJECT).unwrap();
    assert_eq!(
        views[0].state,
        ServiceState::Unknown,
        "duplicate containers"
    );
    assert_eq!(parse_ps(b"", PROJECT), Some(Vec::new()));
    assert_eq!(parse_ps(b"not json", PROJECT), None);
}

// =========================================================================
// Contract Row H: Existing fences & canary on all new query paths
// =========================================================================

fn assert_no_canary_leak(
    h: &Harness,
    replies: &[ComposeResponse],
    canary: &str,
    encoded: &str,
    digest: &str,
) {
    // Verify all three new query commands actually ran with canary active.
    assert!(h.count("volume ls") >= 2);
    assert!(h.count("container inspect") >= 2);
    assert!(h.count("network ls") >= 2);

    let mut haystacks: Vec<String> = replies
        .iter()
        .map(|reply| serde_json::to_string(reply).unwrap() + &format!("{reply:?}"))
        .collect();
    haystacks.extend(h.calls().iter().map(|argv| argv.join(" ")));
    haystacks.extend(
        ENGINE_ENV
            .iter()
            .map(|(name, value)| format!("{name}={value}")),
    );
    let inst2 = secret_instance(SLOT, digest, 2, GENERATION);
    {
        let disk = h.disk.lock().unwrap();
        haystacks.extend(disk.revisions.values().cloned());
        haystacks.extend(disk.rotations.values().cloned());
        let state_text = String::from_utf8(disk.state.clone().unwrap()).unwrap();
        // Pillar 2: persistent state must not contain any plaintext-derived verifier hash.
        assert!(
            !state_text.contains(&sha256_hex(canary.as_bytes())),
            "state contains plaintext hash"
        );
        haystacks.push(state_text);
        assert_eq!(
            disk.secrets[&(PROJECT.to_owned(), inst2)].0,
            canary.as_bytes(),
            "the tmpfs file holds the value"
        );
    }
    for haystack in &haystacks {
        assert!(!haystack.contains(canary), "canary leaked: {haystack}");
        assert!(
            !haystack.contains(encoded),
            "encoded canary leaked: {haystack}"
        );
    }
}

#[test]
fn contract_h_existing_fences_and_new_query_canary() {
    let canary = format!("arx-canary-{:016x}", 0x5eed_c0de_feed_f00d_u64);
    let encoded = encode_base64(canary.as_bytes());
    let h = Harness::new();
    // Emit raw and base64 canary from EVERY subprocess, including the new
    // `volume ls`, `container inspect`, and `network ls` queries on success AND failure.
    {
        let mut docker = h.docker.lock().unwrap();
        docker.output_canary = Some(format!("proc-out {canary} {encoded}\n"));
        // Keep a benign unrelated network present so `network ls` always emits a
        // canary-bearing JSON object even after the project network is removed.
        docker.networks.insert(
            "b".repeat(64),
            FakeNetwork {
                id: "b".repeat(64),
                name: "bridge".to_owned(),
                project_label: None,
            },
        );
    }
    let mut replies = vec![h.hello()];
    let digest = h.stage(&bytes(&manifest()));
    replies.push(h.put_secret(90, &digest, 1, canary.as_bytes()));
    // Failing `volume ls` carrying the canary before succeeding Deploy.
    h.docker.lock().unwrap().faults.push(Fault {
        needle: "volume ls",
        result: exited(1, format!("vol-err {canary} {encoded}\n")),
        apply: false,
    });
    replies.push(h.deploy(88, PROJECT, 1, &digest));
    h.settle();
    replies.push(h.svc.handle(ComposeRequest::ComposeOperation {
        id: 7,
        operation_id: op(88),
    }));
    replies.push(h.deploy(1, PROJECT, 2, &digest));
    h.settle();
    replies.push(h.put_secret(91, &digest, 2, canary.as_bytes()));
    h.settle();
    // Failing `container inspect` carrying the canary.
    h.docker.lock().unwrap().faults.push(Fault {
        needle: "container inspect",
        result: exited(1, format!("inspect-err {canary} {encoded}\n")),
        apply: false,
    });
    replies.push(h.lifecycle(89, PROJECT, OperationKind::Start));
    h.settle();
    // Failing `network ls` carrying the canary.
    h.docker.lock().unwrap().faults.push(Fault {
        needle: "network ls",
        result: exited(1, format!("net-err {canary} {encoded}\n")),
        apply: false,
    });
    replies.push(h.lifecycle(94, PROJECT, OperationKind::Down));
    h.settle();
    replies.push(h.svc.handle(ComposeRequest::ComposeOperation {
        id: 8,
        operation_id: op(94),
    }));
    // Succeeding `Down` exercises `network ls` on success path with canary-bearing JSON.
    replies.push(h.lifecycle(95, PROJECT, OperationKind::Down));
    h.settle();
    replies.push(h.put_secret(92, &digest, 1, canary.as_bytes()));
    replies.push(h.put_secret_as(
        93,
        GENERATION + 1,
        PROJECT,
        &digest,
        SLOT,
        5,
        canary.as_bytes(),
    ));
    replies.push(h.put_secret_as(
        96,
        GENERATION,
        PROJECT,
        &digest,
        "other",
        5,
        canary.as_bytes(),
    ));
    replies.push(h.svc.handle(ComposeRequest::ComposeOperation {
        id: 9,
        operation_id: op(91),
    }));
    replies.push(h.svc.handle(ComposeRequest::ComposeStatus {
        id: 10,
        project_id: PROJECT.to_owned(),
    }));
    replies.push(h.svc.handle(ComposeRequest::ComposeLogs {
        id: 11,
        project_id: PROJECT.to_owned(),
        cursor: 0,
        limit: MAX_LOG_ENTRIES,
    }));

    assert_no_canary_leak(&h, &replies, &canary, &encoded, &digest);
}
