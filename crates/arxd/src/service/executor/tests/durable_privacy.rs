use super::*;

// The whole-file privacy scan also sees the unrelated random hex host ID.
// Pin only this fixture value so short decimal UID/GID markers cannot collide.
fn pin_durable_privacy_host_id(dir: &std::path::Path) {
    let db = rusqlite::Connection::open(dir.join("activity.sqlite3")).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE;").unwrap();
    db.execute(
        "UPDATE local_host_identity SET host_id=?1",
        ["a".repeat(64)],
    )
    .unwrap();
}

#[test]
fn adr0017_durable_privacy_host_id_collision() {
    let dir = private_temp();
    let activity = Activity::open_service_fixture(dir.path()).unwrap();
    let path = dir.path().join("activity.sqlite3");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE;").unwrap();
    let colliding_id = format!("{}6200263003", "a".repeat(54));
    db.execute("UPDATE local_host_identity SET host_id=?1", [&colliding_id])
        .unwrap();
    // This is a valid store identity, before any executor/report has run.
    assert_eq!(activity.host_id().unwrap(), colliding_id);
    let contains =
        |bytes: &[u8], marker: &str| bytes.windows(marker.len()).any(|b| b == marker.as_bytes());
    let bytes = std::fs::read(&path).unwrap();
    for marker in ["62002", "63003"] {
        assert!(contains(&bytes, marker), "synthetic host ID collision");
    }
    pin_durable_privacy_host_id(dir.path());
    let bytes = std::fs::read(&path).unwrap();
    for marker in ["62002", "63003"] {
        assert!(!contains(&bytes, marker), "synthetic host ID pinned");
    }
    // Pinning the identity must not conceal persisted synthetic report bytes.
    // A separate probe table permits even identifiers rejected by store CHECKs.
    db.execute_batch("CREATE TABLE privacy_probe(payload TEXT);")
        .unwrap();
    for marker in [
        SID_B,
        OUTPUT_MARKER,
        "62002",
        "63003",
        "S-1-x",
        &format!("S-1-5-{}1", "0".repeat(178)),
    ] {
        db.execute("INSERT INTO privacy_probe VALUES(?1)", [marker])
            .unwrap();
        pin_durable_privacy_host_id(dir.path());
        assert!(
            contains(&std::fs::read(&path).unwrap(), marker),
            "synthetic row leak remains visible"
        );
    }
}

type DurableCase = (
    String,
    Platform,
    Rights,
    Evidence,
    Option<bool>,
    Option<Reason>,
    bool,
);

const DURABLE_MATRIX_ALIASES: [(&str, &str); 23] = [
    ("out_sid_b", "SID_B"),
    ("out_same_sid_full", "P2"),
    ("out_same_sid_limited_denyonly", "limited"),
    ("out_admin_pin_standard_token", "standard_admin_pin"),
    ("out_unix_uid_b", "UID_B"),
    ("out_unix_gid_b", "GID_B"),
    ("out_no_observation", "P0"),
    ("out_wrong_kind", "unix_windows"),
    ("out_wrong_point", "pre_exec_windows"),
    ("out_malformed", "malformed"),
    ("out_sid_b_cleanup_null", "SID_B_cleanup_NULL"),
    ("out_none_wrong_boundary", "P0"),
    ("out_ok", "windows_standard"),
    ("out_exit_nonzero", "nonzero"),
    ("out_timeout", "Timeout_Some(true)"),
    ("out_cancelled", "Cancelled_Some(true)"),
    ("out_output_limit", "OutputLimit_Some(true)"),
    ("out_shutdown", "Shutdown_Some(true)"),
    ("out_sid_a_cleanup_null", "P1"),
    ("out_sid_a_wrong_boundary", "P4"),
    ("out_stop_failed", "failed"),
    ("out_linux_ok", "linux_standard"),
    ("out_macos_exit_nonzero", "mac_standard"),
];

fn durable_windows_negative_cases(win: &Evidence) -> Vec<(&'static str, Evidence, Reason)> {
    let mut out = Vec::new();
    let mut push = |name: &'static str, mutate: fn(&mut Evidence), reason: Reason| {
        let mut ev = win.clone();
        mutate(&mut ev);
        out.push((name, ev, reason));
    };
    push(
        "P0",
        |e| {
            e.observation = None;
            e.point = None;
        },
        Reason::ExecutionFailed,
    );
    push(
        "P1",
        |e| e.cleanup_confirmed = None,
        Reason::CleanupUnconfirmed,
    );
    push(
        "P2",
        |e| *e = good(Platform::Windows, Rights::Admin),
        Reason::IdentityMismatch,
    );
    push(
        "P3",
        |e| e.point = Some(ObservationPoint::Child),
        Reason::ExecutionFailed,
    );
    push(
        "P4",
        |e| e.tree_boundary = Some(TreeBoundary::ProcessGroup),
        Reason::CleanupUnconfirmed,
    );
    push(
        "missing_boundary",
        |e| e.tree_boundary = None,
        Reason::CleanupUnconfirmed,
    );
    push(
        "linux_boundary_windows",
        |e| e.tree_boundary = Some(TreeBoundary::LinuxCgroup),
        Reason::CleanupUnconfirmed,
    );
    push(
        "cleanup_false",
        |e| e.cleanup_confirmed = Some(false),
        Reason::CleanupUnconfirmed,
    );
    push("stop_NULL", |e| e.stop = None, Reason::ExecutionFailed);
    push(
        "exited_no_code",
        |e| e.exit_code = None,
        Reason::ExecutionFailed,
    );
    push(
        "timeout_with_code",
        |e| e.stop = Some(StopReason::Timeout),
        Reason::ExecutionFailed,
    );
    push(
        "failed",
        |e| e.stop = Some(StopReason::Failed),
        Reason::ExecutionFailed,
    );
    push(
        "pre_exec_windows",
        |e| e.point = Some(ObservationPoint::PreExec),
        Reason::ExecutionFailed,
    );
    push(
        "unix_windows",
        |e| {
            e.observation = Some(Observation::Unix {
                uid: 61001,
                gid: 61001,
            });
        },
        Reason::ExecutionFailed,
    );
    push(
        "no_observation_failed",
        |e| {
            e.observation = None;
            e.stop = Some(StopReason::Failed);
        },
        Reason::ExecutionFailed,
    );
    out
}

fn push_durable_sid_cases(cases: &mut Vec<DurableCase>, win: &Evidence) {
    let mut add = |name: &str, ev, reason| {
        cases.push((
            name.into(),
            Platform::Windows,
            Rights::Standard,
            ev,
            None,
            Some(reason),
            true,
        ));
    };
    for (name, sid) in [
        ("SID_B", SID_B.to_string()),
        ("malformed", "S-1-x".into()),
        ("overlong", format!("S-1-5-{}1", "0".repeat(178))),
    ] {
        let mut ev = win.clone();
        if let Some(Observation::Windows { sid: obs_sid, .. }) = &mut ev.observation {
            *obs_sid = sid;
        }
        let reason = if name == "SID_B" {
            Reason::IdentityMismatch
        } else {
            Reason::ExecutionFailed
        };
        add(name, ev.clone(), reason);
        if name == "SID_B" {
            add(
                "SID_B_cleanup_NULL",
                Evidence {
                    cleanup_confirmed: None,
                    ..ev.clone()
                },
                Reason::CleanupUnconfirmed,
            );
            ev.stop = Some(StopReason::Failed);
            add("mismatch_failed", ev.clone(), reason);
            ev.cleanup_confirmed = None;
            add("cleanup_mismatch_failed", ev, Reason::CleanupUnconfirmed);
        }
    }
}

fn push_durable_sid_and_token_cases(cases: &mut Vec<DurableCase>, win: &Evidence) {
    push_durable_sid_cases(cases, win);
    for (name, ty, group, elevated) in [
        (
            "deny_only",
            ElevationType::Default,
            GroupState::DenyOnly,
            false,
        ),
        (
            "other_group",
            ElevationType::Default,
            GroupState::PresentOther,
            false,
        ),
        ("limited", ElevationType::Limited, GroupState::Absent, false),
        (
            "default_elevated",
            ElevationType::Default,
            GroupState::Absent,
            true,
        ),
        (
            "full_not_elevated",
            ElevationType::Full,
            GroupState::Absent,
            false,
        ),
    ] {
        let mut ev = win.clone();
        if let Some(Observation::Windows {
            elevation_type,
            administrators,
            elevated: obs_elevated,
            ..
        }) = &mut ev.observation
        {
            *elevation_type = ty;
            *administrators = group;
            *obs_elevated = elevated;
        }
        cases.push((
            name.into(),
            Platform::Windows,
            Rights::Standard,
            ev,
            None,
            Some(Reason::IdentityMismatch),
            true,
        ));
    }
}

fn push_durable_unix_and_stop_cases(cases: &mut Vec<DurableCase>, win: &Evidence) {
    for (name, uid, gid) in [
        ("UID_B", 62002, 61001),
        ("GID_B", 61001, 63003),
        ("both_B", 62002, 63003),
    ] {
        cases.push((
            name.into(),
            Platform::Linux,
            Rights::Standard,
            Evidence {
                observation: Some(Observation::Unix { uid, gid }),
                ..good(Platform::Linux, Rights::Standard)
            },
            None,
            Some(Reason::IdentityMismatch),
            true,
        ));
    }
    for (name, platform, ev, reason) in [
        (
            "windows_linux",
            Platform::Linux,
            Evidence {
                observation: win.observation.clone(),
                ..good(Platform::Linux, Rights::Standard)
            },
            Reason::ExecutionFailed,
        ),
        (
            "child_unix",
            Platform::Linux,
            Evidence {
                point: Some(ObservationPoint::Child),
                ..good(Platform::Linux, Rights::Standard)
            },
            Reason::ExecutionFailed,
        ),
        (
            "process_group_mac",
            Platform::Macos,
            Evidence {
                tree_boundary: Some(TreeBoundary::ProcessGroup),
                ..good(Platform::Macos, Rights::Standard)
            },
            Reason::CleanupUnconfirmed,
        ),
    ] {
        cases.push((
            name.into(),
            platform,
            Rights::Standard,
            ev,
            None,
            Some(reason),
            true,
        ));
    }
    for stop in [
        StopReason::Timeout,
        StopReason::Cancelled,
        StopReason::OutputLimit,
        StopReason::Shutdown,
    ] {
        for cleanup in [Some(true), None] {
            cases.push((
                format!("{stop:?}_{cleanup:?}"),
                Platform::Windows,
                Rights::Standard,
                Evidence {
                    stop: Some(stop),
                    exit_code: None,
                    cleanup_confirmed: cleanup,
                    ..win.clone()
                },
                None,
                cleanup.is_none().then_some(Reason::CleanupUnconfirmed),
                cleanup.is_none(),
            ));
        }
    }
}

fn build_base_durable_cases() -> Vec<DurableCase> {
    let mut cases = Vec::new();
    let win = good(Platform::Windows, Rights::Standard);
    for (name, platform, rights) in [
        ("windows_standard", Platform::Windows, Rights::Standard),
        ("windows_admin", Platform::Windows, Rights::Admin),
        ("linux_standard", Platform::Linux, Rights::Standard),
        ("linux_admin", Platform::Linux, Rights::Admin),
        ("mac_standard", Platform::Macos, Rights::Standard),
    ] {
        cases.push((
            name.into(),
            platform,
            rights,
            good(platform, rights),
            None,
            None,
            false,
        ));
    }
    cases.push((
        "discovery_N".into(),
        Platform::Windows,
        Rights::Standard,
        win.clone(),
        Some(true),
        None,
        false,
    ));
    for (case_name, ev, reason) in durable_windows_negative_cases(&win) {
        cases.push((
            case_name.into(),
            Platform::Windows,
            Rights::Standard,
            ev,
            None,
            Some(reason),
            true,
        ));
    }
    push_durable_sid_and_token_cases(&mut cases, &win);
    cases.push((
        "standard_admin_pin".into(),
        Platform::Windows,
        Rights::Admin,
        win.clone(),
        None,
        Some(Reason::IdentityMismatch),
        true,
    ));
    cases.push((
        "invalid_discovery".into(),
        Platform::Windows,
        Rights::Standard,
        win.clone(),
        Some(false),
        Some(Reason::ExecutionFailed),
        true,
    ));
    cases.push((
        "failed_discovery".into(),
        Platform::Windows,
        Rights::Standard,
        Evidence {
            stop: Some(StopReason::Failed),
            ..win.clone()
        },
        Some(true),
        Some(Reason::ExecutionFailed),
        true,
    ));
    push_durable_unix_and_stop_cases(&mut cases, &win);
    cases.push((
        "nonzero".into(),
        Platform::Windows,
        Rights::Standard,
        Evidence {
            exit_code: Some(7),
            ..win
        },
        None,
        None,
        false,
    ));
    assert_eq!(cases.len(), 50, "original assessment matrix");
    cases
}

fn build_review_durable_cases(extra: &mut Vec<DurableCase>) {
    for (name, rights, rid, elevated) in [
        (
            "review_standard_low_integrity",
            Rights::Standard,
            4096,
            false,
        ),
        (
            "review_standard_high_integrity",
            Rights::Standard,
            12288,
            false,
        ),
        ("review_admin_medium_integrity", Rights::Admin, 8192, true),
        ("review_admin_not_elevated", Rights::Admin, 12288, false),
    ] {
        let mut evidence = good(Platform::Windows, rights);
        if let Some(Observation::Windows {
            integrity_rid,
            elevated: value,
            ..
        }) = &mut evidence.observation
        {
            *integrity_rid = rid;
            *value = elevated;
        }
        extra.push((
            name.into(),
            Platform::Windows,
            rights,
            evidence,
            None,
            Some(Reason::IdentityMismatch),
            true,
        ));
    }
    for (name, platform) in [
        ("review_linux_post_switch", Platform::Linux),
        ("review_macos_post_switch", Platform::Macos),
    ] {
        let mut evidence = good(platform, Rights::Standard);
        evidence.point = Some(ObservationPoint::PostSwitch);
        extra.push((
            name.into(),
            platform,
            Rights::Standard,
            evidence,
            None,
            Some(Reason::ExecutionFailed),
            true,
        ));
    }
    for (name, platform, boundary) in [
        (
            "review_linux_mac_boundary",
            Platform::Linux,
            TreeBoundary::MacUidSweep,
        ),
        (
            "review_macos_linux_boundary",
            Platform::Macos,
            TreeBoundary::LinuxCgroup,
        ),
    ] {
        let mut evidence = good(platform, Rights::Standard);
        evidence.tree_boundary = Some(boundary);
        extra.push((
            name.into(),
            platform,
            Rights::Standard,
            evidence,
            None,
            Some(Reason::CleanupUnconfirmed),
            true,
        ));
    }
}

fn build_all_durable_cases() -> Vec<DurableCase> {
    let cases = build_base_durable_cases();
    let mut extra = Vec::new();
    for (label, original) in DURABLE_MATRIX_ALIASES {
        let mut case = cases.iter().find(|c| c.0 == original).unwrap().clone();
        case.0 = label.into();
        if label == "out_same_sid_limited_denyonly"
            && let Some(Observation::Windows { administrators, .. }) = &mut case.3.observation
        {
            *administrators = GroupState::DenyOnly;
        }
        if label == "out_none_wrong_boundary" {
            case.3.tree_boundary = Some(TreeBoundary::ProcessGroup);
            case.5 = Some(Reason::CleanupUnconfirmed);
        }
        if ["out_exit_nonzero", "out_macos_exit_nonzero"].contains(&label) {
            case.3.exit_code = Some(2);
        }
        if label == "out_stop_failed" {
            case.3.exit_code = None;
        }
        extra.push(case);
    }
    build_review_durable_cases(&mut extra);
    extra.extend(cases);
    assert_eq!(
        extra.len(),
        81,
        "assessment and output matrix plus eight review cases"
    );
    extra
}

fn expected_durable_metadata(
    name: &str,
    platform: Platform,
    rights: Rights,
    evidence: &Evidence,
    reason: Option<Reason>,
) -> (bool, Option<&'static str>, Metadata) {
    let admissible = ![
        "P0",
        "P3",
        "pre_exec_windows",
        "unix_windows",
        "no_observation_failed",
        "malformed",
        "overlong",
        "windows_linux",
        "child_unix",
        "review_linux_post_switch",
        "review_macos_post_switch",
    ]
    .contains(&name);
    let expected_id = if !admissible
        || [
            "SID_B",
            "mismatch_failed",
            "cleanup_mismatch_failed",
            "SID_B_cleanup_NULL",
            "UID_B",
            "both_B",
        ]
        .contains(&name)
    {
        None
    } else {
        Some(if platform == Platform::Windows {
            SID_A
        } else {
            "61001"
        })
    };
    let expected_group_id =
        if platform != Platform::Windows && admissible && !["GID_B", "both_B"].contains(&name) {
            Some(61001)
        } else {
            None
        };
    let (integrity_rid, elevation) = if admissible {
        match &evidence.observation {
            Some(Observation::Windows {
                integrity_rid,
                elevated,
                ..
            }) => (Some(*integrity_rid), Some(*elevated)),
            Some(Observation::Unix { .. }) | None => (None, None),
        }
    } else {
        (None, None)
    };
    let expected = Metadata {
        reason,
        rights: Some(rights),
        identity_mode: Some(IdentityMode::DedicatedAccount),
        stop_reason: evidence.stop,
        exit_code: evidence.exit_code,
        tree_boundary: evidence.tree_boundary,
        cleanup_confirmed: Some(reason != Some(Reason::CleanupUnconfirmed)),
        observed_kind: admissible.then_some(if platform == Platform::Windows {
            ObservedKind::WindowsSid
        } else {
            ObservedKind::UnixUid
        }),
        observed_id: expected_id.map(str::to_string),
        observed_gid: expected_group_id,
        integrity_rid,
        elevation,
        observation_point: if admissible { evidence.point } else { None },
        identity_matches_pin: admissible.then_some(
            reason != Some(Reason::IdentityMismatch)
                && !["cleanup_mismatch_failed", "SID_B_cleanup_NULL"].contains(&name),
        ),
        ..Default::default()
    };
    (admissible, expected_id, expected)
}

fn assert_stored_durable_activity(
    dir: &std::path::Path,
    activity: &Activity,
    id: i64,
    name: &str,
    expected_id: Option<&str>,
    expected: &Metadata,
    reply: &Value,
) {
    let db = rusqlite::Connection::open(dir.join("activity.sqlite3")).unwrap();
    let columns = [
        "outcome",
        "reason",
        "stop_reason",
        "exit_code",
        "rights",
        "observed_kind",
        "observed_id",
        "observed_gid",
        "integrity_rid",
        "elevation",
        "observation_point",
        "identity_matches_pin",
        "tree_boundary",
        "cleanup_confirmed",
        "identity_mode",
    ];
    let stored: Value = db
        .query_row(
            "SELECT outcome,reason,stop_reason,exit_code,rights,observed_kind,observed_id,observed_gid,integrity_rid,elevation,observation_point,identity_matches_pin,tree_boundary,cleanup_confirmed,identity_mode FROM activity WHERE id=?",
            [id],
            |row| {
                let mut obj = serde_json::Map::new();
                for (index, key) in columns.iter().enumerate() {
                    let value = match row.get_ref(index)? {
                        rusqlite::types::ValueRef::Null => Value::Null,
                        rusqlite::types::ValueRef::Integer(num) if [9, 11, 13].contains(&index) => json!(num != 0),
                        rusqlite::types::ValueRef::Integer(num) => json!(num),
                        rusqlite::types::ValueRef::Text(text) => json!(std::str::from_utf8(text).unwrap()),
                        _ => panic!("unexpected column type"),
                    };
                    obj.insert((*key).into(), value);
                }
                Ok(Value::Object(obj))
            },
        )
        .unwrap();
    assert_eq!(stored["outcome"], reply["outcome"], "{name}");
    let serialized = serde_json::to_value(expected).unwrap();
    for key in &columns[1..] {
        assert_eq!(stored[*key], serialized[*key], "{name} {key}");
        assert_eq!(
            reply["metadata"][*key], serialized[*key],
            "{name} immediate {key}"
        );
    }
    assert_private(&stored);
    let read = activity.start("alpha", "list_activity").unwrap();
    let page = activity
        .list(
            "alpha",
            read,
            &crate::store::ListActivity {
                limit: 50,
                before_id: None,
                include_reads: false,
            },
        )
        .unwrap();
    let page = serde_json::to_value(page).unwrap();
    assert_private(&page);
    assert!(!page.to_string().contains(OUTPUT_MARKER));
    assert_eq!(
        page["activities"][0]["observed_id"],
        json!(expected_id),
        "{name}"
    );
}

fn assert_durable_privacy_files_clean(dir: &std::path::Path, name: &str) {
    for path in [
        dir.join("activity.sqlite3"),
        dir.join("activity.sqlite3-journal"),
    ] {
        if path.exists() {
            let bytes = std::fs::read(path).unwrap();
            for (marker, secret) in [
                ("sid_b", SID_B),
                ("output", OUTPUT_MARKER),
                ("uid_b", "62002"),
                ("gid_b", "63003"),
                ("malformed_sid", "S-1-x"),
                ("overlong_sid", &format!("S-1-5-{}1", "0".repeat(178))),
            ] {
                assert!(
                    !bytes
                        .windows(secret.len())
                        .any(|slice| slice == secret.as_bytes()),
                    "{name}: persisted synthetic marker {marker}"
                );
            }
        }
    }
}

fn record_durable_output_release(
    reply: &Value,
    label: &str,
    expected: &Metadata,
    quarantine: bool,
    output_counts: &mut (usize, usize),
    cleanup_pair: &mut Vec<(Value, Value, bool, bool)>,
) {
    let released = expected.identity_matches_pin == Some(true);
    assert_output_release(reply, released, label);
    if label.starts_with("out_") {
        if released {
            output_counts.1 += 1;
        } else {
            output_counts.0 += 1;
        }
    }
    if ["out_sid_b_cleanup_null", "out_sid_a_cleanup_null"].contains(&label) {
        cleanup_pair.push((
            reply["outcome"].clone(),
            reply["reason"].clone(),
            quarantine,
            released,
        ));
    }
}

async fn run_durable_matrix_case(
    case: DurableCase,
    output_counts: &mut (usize, usize),
    cleanup_pair: &mut Vec<(Value, Value, bool, bool)>,
) {
    let (label, platform, rights, evidence, discovery, reason, quarantine) = case;
    let name = DURABLE_MATRIX_ALIASES
        .iter()
        .find(|(alias, _)| *alias == label)
        .map_or(label.as_str(), |(_, original)| *original)
        .to_string();
    let dir = private_temp();
    let activity = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    pin_durable_privacy_host_id(dir.path());
    let pin = if platform == Platform::Windows {
        windows_pin(rights)
    } else {
        Pin::for_test(platform, "61001", Some(61001), rights)
    };
    let (admissible, expected_id, expected) =
        expected_durable_metadata(&name, platform, rights, &evidence, reason);
    let succeeded = reason.is_none()
        && evidence.stop == Some(StopReason::Exited)
        && evidence.exit_code == Some(0);
    let report = if let Some(valid) = discovery {
        Report::Discovered {
            evidence,
            tools: if valid { tools() } else { vec![] },
        }
    } else {
        completed(evidence)
    };
    let executor = backend_fixture(Arc::new(OnceReport(Mutex::new(Some(report)))), Ok(pin));
    let id = activity
        .start_dedicated(
            "alpha",
            if discovery.is_some() {
                "discover_tools"
            } else {
                "run_command"
            },
        )
        .unwrap();
    let reply = executor
        .dispatch(discovery.is_none().then(request), activity.clone(), id)
        .await
        .unwrap_or_else(|failure| {
            panic!(
                "{name}: dispatch must finish durably, got {:?}",
                failure.reason
            )
        });
    assert_durable_reply_identity(
        &reply,
        &name,
        rights,
        discovery,
        (succeeded, admissible, reason, expected_id, &expected),
    );
    if discovery.is_none() {
        record_durable_output_release(
            &reply,
            &label,
            &expected,
            quarantine,
            output_counts,
            cleanup_pair,
        );
    } else {
        assert_private(&reply);
    }
    assert_stored_durable_activity(
        dir.path(),
        &activity,
        id,
        &name,
        expected_id,
        &expected,
        &reply,
    );
    assert_eq!(
        executor.quarantined.load(Ordering::Acquire),
        quarantine,
        "{name}"
    );
    if quarantine {
        let next = activity.start_dedicated("alpha", "run_command").unwrap();
        assert_eq!(
            executor
                .dispatch(Some(request()), activity.clone(), next)
                .await
                .err()
                .unwrap()
                .execution_reason,
            Some(Unavailable::Quarantined)
        );
    }
    executor.drain().await.unwrap();
    drop(activity);
    drop(executor);
    assert_durable_privacy_files_clean(dir.path(), &name);
}

fn assert_durable_reply_identity(
    reply: &Value,
    name: &str,
    rights: Rights,
    discovery: Option<bool>,
    expect: (bool, bool, Option<Reason>, Option<&'static str>, &Metadata),
) {
    let (succeeded, admissible, reason, expected_id, expected) = expect;
    assert_eq!(
        reply["outcome"],
        if succeeded { "succeeded" } else { "failed" },
        "{name}"
    );
    assert_eq!(reply["reason"], json!(reason), "{name}");
    assert_eq!(
        reply.get("tools").is_some(),
        discovery.is_some() && succeeded,
        "{name}"
    );
    assert_eq!(
        reply["observed_identity"]["id"],
        json!(expected_id),
        "{name}"
    );
    assert_eq!(reply["metadata"]["identity_mode"], "dedicated_account");
    assert_eq!(reply["rights"], json!(rights), "{name} pinned rights");
    assert_eq!(
        reply["observed_identity"],
        if admissible {
            json!({
                "kind": expected.observed_kind, "id": expected.observed_id,
                "gid": expected.observed_gid, "integrity_rid": expected.integrity_rid,
                "elevation": expected.elevation, "observation_point": expected.observation_point
            })
        } else {
            Value::Null
        },
        "{name} observed identity"
    );
}

#[tokio::test]
async fn adr0017_dispatch_durable_matrix() {
    // Each case uses a new store and backend, real dispatch, and every metadata
    // column is compared with the expected sanitized assessment.
    let cases = build_all_durable_cases();
    let mut cleanup_pair = vec![];
    let mut output_counts = (0, 0);
    for case in cases {
        run_durable_matrix_case(case, &mut output_counts, &mut cleanup_pair).await;
    }
    assert_eq!(output_counts, (12, 11), "exact output follow-up cases");
    assert_eq!(
        cleanup_pair,
        vec![
            (json!("failed"), json!("cleanup_unconfirmed"), true, false),
            (json!("failed"), json!("cleanup_unconfirmed"), true, true),
        ],
        "identity versus cleanup-only release"
    );
}
#[tokio::test]
async fn adr0017_withheld_capture_shape_constant() {
    let mut shapes = vec![];
    for large in [false, true] {
        let dir = private_temp();
        let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
        let mut evidence = good(Platform::Windows, Rights::Standard);
        evidence.observation = None;
        evidence.point = None;
        let capture = || CapturedOutput {
            head: if large { vec![0xff; 8192] } else { vec![] },
            tail: if large { vec![0xff; 8192] } else { vec![] },
            dropped_bytes: if large { u64::MAX } else { 0 },
        };
        let e = backend_fixture(
            Arc::new(OnceReport(Mutex::new(Some(Report::Completed {
                evidence,
                stdout: capture(),
                stderr: capture(),
            })))),
            Ok(windows_pin(Rights::Standard)),
        );
        let id = a.start_dedicated("alpha", "run_command").unwrap();
        let v = e
            .dispatch(Some(request()), a, id)
            .await
            .unwrap_or_else(|_| panic!("constant-shape dispatch failed"));
        assert_output_release(&v, false, "empty versus 8192FF/u64MAX");
        shapes.push(serde_json::to_vec(&json!([v["stdout"], v["stderr"]])).unwrap());
        e.drain().await.unwrap();
    }
    assert_eq!(shapes[0], shapes[1], "capture-independent withheld shape");
}
