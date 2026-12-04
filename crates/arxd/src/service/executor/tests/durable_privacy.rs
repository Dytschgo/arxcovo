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

#[tokio::test]
async fn adr0017_dispatch_durable_matrix() {
    // Each case uses a new store and backend, real dispatch, and every metadata
    // column is compared with the expected sanitized assessment.
    type Case = (
        String,
        Platform,
        Rights,
        Evidence,
        Option<bool>,
        Option<Reason>,
        bool,
    );
    let mut cases: Vec<Case> = vec![];
    let w = good(Platform::Windows, Rights::Standard);
    let mut add = |name: &str, platform, rights, ev, discovery, reason, quarantine| {
        cases.push((
            name.into(),
            platform,
            rights,
            ev,
            discovery,
            reason,
            quarantine,
        ));
    };
    for (name, platform, rights) in [
        ("windows_standard", Platform::Windows, Rights::Standard),
        ("windows_admin", Platform::Windows, Rights::Admin),
        ("linux_standard", Platform::Linux, Rights::Standard),
        ("linux_admin", Platform::Linux, Rights::Admin),
        ("mac_standard", Platform::Macos, Rights::Standard),
    ] {
        add(
            name,
            platform,
            rights,
            good(platform, rights),
            None,
            None,
            false,
        );
    }
    add(
        "discovery_N",
        Platform::Windows,
        Rights::Standard,
        w.clone(),
        Some(true),
        None,
        false,
    );
    let negatives: Vec<(&str, Evidence, Reason)> = vec![
        (
            "P0",
            Evidence {
                observation: None,
                point: None,
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "P1",
            Evidence {
                cleanup_confirmed: None,
                ..w.clone()
            },
            Reason::CleanupUnconfirmed,
        ),
        (
            "P2",
            good(Platform::Windows, Rights::Admin),
            Reason::IdentityMismatch,
        ),
        (
            "P3",
            Evidence {
                point: Some(ObservationPoint::Child),
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "P4",
            Evidence {
                tree_boundary: Some(TreeBoundary::ProcessGroup),
                ..w.clone()
            },
            Reason::CleanupUnconfirmed,
        ),
        (
            "missing_boundary",
            Evidence {
                tree_boundary: None,
                ..w.clone()
            },
            Reason::CleanupUnconfirmed,
        ),
        (
            "linux_boundary_windows",
            Evidence {
                tree_boundary: Some(TreeBoundary::LinuxCgroup),
                ..w.clone()
            },
            Reason::CleanupUnconfirmed,
        ),
        (
            "cleanup_false",
            Evidence {
                cleanup_confirmed: Some(false),
                ..w.clone()
            },
            Reason::CleanupUnconfirmed,
        ),
        (
            "stop_NULL",
            Evidence {
                stop: None,
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "exited_no_code",
            Evidence {
                exit_code: None,
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "timeout_with_code",
            Evidence {
                stop: Some(StopReason::Timeout),
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "failed",
            Evidence {
                stop: Some(StopReason::Failed),
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "pre_exec_windows",
            Evidence {
                point: Some(ObservationPoint::PreExec),
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "unix_windows",
            Evidence {
                observation: Some(Observation::Unix {
                    uid: 61001,
                    gid: 61001,
                }),
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
        (
            "no_observation_failed",
            Evidence {
                observation: None,
                stop: Some(StopReason::Failed),
                ..w.clone()
            },
            Reason::ExecutionFailed,
        ),
    ];
    for (case_name, ev, reason) in negatives {
        add(
            case_name,
            Platform::Windows,
            Rights::Standard,
            ev,
            None,
            Some(reason),
            true,
        );
    }
    for (name, sid) in [
        ("SID_B", SID_B.to_string()),
        ("malformed", "S-1-x".into()),
        ("overlong", format!("S-1-5-{}1", "0".repeat(178))),
    ] {
        let mut ev = w.clone();
        if let Some(Observation::Windows { sid: obs_sid, .. }) = &mut ev.observation {
            *obs_sid = sid;
        }
        let reason = if name == "SID_B" {
            Reason::IdentityMismatch
        } else {
            Reason::ExecutionFailed
        };
        add(
            name,
            Platform::Windows,
            Rights::Standard,
            ev.clone(),
            None,
            Some(reason),
            true,
        );
        if name == "SID_B" {
            add(
                "SID_B_cleanup_NULL",
                Platform::Windows,
                Rights::Standard,
                Evidence {
                    cleanup_confirmed: None,
                    ..ev.clone()
                },
                None,
                Some(Reason::CleanupUnconfirmed),
                true,
            );
            ev.stop = Some(StopReason::Failed);
            add(
                "mismatch_failed",
                Platform::Windows,
                Rights::Standard,
                ev.clone(),
                None,
                Some(reason),
                true,
            );
            ev.cleanup_confirmed = None;
            add(
                "cleanup_mismatch_failed",
                Platform::Windows,
                Rights::Standard,
                ev,
                None,
                Some(Reason::CleanupUnconfirmed),
                true,
            );
        }
    }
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
        let mut ev = w.clone();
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
        add(
            name,
            Platform::Windows,
            Rights::Standard,
            ev,
            None,
            Some(Reason::IdentityMismatch),
            true,
        );
    }
    add(
        "standard_admin_pin",
        Platform::Windows,
        Rights::Admin,
        w.clone(),
        None,
        Some(Reason::IdentityMismatch),
        true,
    );
    add(
        "invalid_discovery",
        Platform::Windows,
        Rights::Standard,
        w.clone(),
        Some(false),
        Some(Reason::ExecutionFailed),
        true,
    );
    add(
        "failed_discovery",
        Platform::Windows,
        Rights::Standard,
        Evidence {
            stop: Some(StopReason::Failed),
            ..w.clone()
        },
        Some(true),
        Some(Reason::ExecutionFailed),
        true,
    );
    for (name, uid, gid) in [
        ("UID_B", 62002, 61001),
        ("GID_B", 61001, 63003),
        ("both_B", 62002, 63003),
    ] {
        add(
            name,
            Platform::Linux,
            Rights::Standard,
            Evidence {
                observation: Some(Observation::Unix { uid, gid }),
                ..good(Platform::Linux, Rights::Standard)
            },
            None,
            Some(Reason::IdentityMismatch),
            true,
        );
    }
    for (name, platform, e) in [
        (
            "windows_linux",
            Platform::Linux,
            Evidence {
                observation: w.observation.clone(),
                ..good(Platform::Linux, Rights::Standard)
            },
        ),
        (
            "child_unix",
            Platform::Linux,
            Evidence {
                point: Some(ObservationPoint::Child),
                ..good(Platform::Linux, Rights::Standard)
            },
        ),
        (
            "process_group_mac",
            Platform::Macos,
            Evidence {
                tree_boundary: Some(TreeBoundary::ProcessGroup),
                ..good(Platform::Macos, Rights::Standard)
            },
        ),
    ] {
        let r = if name == "process_group_mac" {
            Reason::CleanupUnconfirmed
        } else {
            Reason::ExecutionFailed
        };
        add(name, platform, Rights::Standard, e, None, Some(r), true);
    }
    for stop in [
        StopReason::Timeout,
        StopReason::Cancelled,
        StopReason::OutputLimit,
        StopReason::Shutdown,
    ] {
        for cleanup in [Some(true), None] {
            add(
                &format!("{stop:?}_{cleanup:?}"),
                Platform::Windows,
                Rights::Standard,
                Evidence {
                    stop: Some(stop),
                    exit_code: None,
                    cleanup_confirmed: cleanup,
                    ..w.clone()
                },
                None,
                if cleanup.is_none() {
                    Some(Reason::CleanupUnconfirmed)
                } else {
                    None
                },
                cleanup.is_none(),
            );
        }
    }
    add(
        "nonzero",
        Platform::Windows,
        Rights::Standard,
        Evidence {
            exit_code: Some(7),
            ..w
        },
        None,
        None,
        false,
    );
    assert_eq!(cases.len(), 50, "original assessment matrix");
    let aliases = [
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
    let mut extra = vec![];
    for (label, original) in aliases {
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
    extra.extend(cases);
    assert_eq!(
        extra.len(),
        81,
        "assessment and output matrix plus eight review cases"
    );
    let cases = extra;
    let mut cleanup_pair = vec![];
    let mut output_counts = (0, 0);
    for (name, platform, rights, evidence, discovery, reason, quarantine) in cases {
        let label = name.clone();
        let name = aliases
            .iter()
            .find(|(label, _)| *label == name)
            .map_or(name.as_str(), |(_, original)| *original)
            .to_string();
        let dir = private_temp();
        let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
        pin_durable_privacy_host_id(dir.path());
        let pin = if platform == Platform::Windows {
            windows_pin(rights)
        } else {
            Pin::for_test(platform, "61001", Some(61001), rights)
        };
        // Expected row is built from the named fixture and contract, never assess.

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
        .contains(&name.as_str());

        let expected_id = if !admissible
            || [
                "SID_B",
                "mismatch_failed",
                "cleanup_mismatch_failed",
                "SID_B_cleanup_NULL",
                "UID_B",
                "both_B",
            ]
            .contains(&name.as_str())
        {
            None
        } else {
            Some(if platform == Platform::Windows {
                SID_A
            } else {
                "61001"
            })
        };

        let expected_group_id = if platform != Platform::Windows
            && admissible
            && !["GID_B", "both_B"].contains(&name.as_str())
        {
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
            observed_kind: if admissible {
                Some(if platform == Platform::Windows {
                    ObservedKind::WindowsSid
                } else {
                    ObservedKind::UnixUid
                })
            } else {
                None
            },
            observed_id: expected_id.map(str::to_string),
            observed_gid: expected_group_id,
            integrity_rid,
            elevation,
            observation_point: if admissible { evidence.point } else { None },
            identity_matches_pin: if admissible {
                Some(
                    reason != Some(Reason::IdentityMismatch)
                        && !["cleanup_mismatch_failed", "SID_B_cleanup_NULL"]
                            .contains(&name.as_str()),
                )
            } else {
                None
            },
            ..Default::default()
        };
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
        let e = backend_fixture(Arc::new(OnceReport(Mutex::new(Some(report)))), Ok(pin));
        let id = a
            .start_dedicated(
                "alpha",
                if discovery.is_some() {
                    "discover_tools"
                } else {
                    "run_command"
                },
            )
            .unwrap();
        let v = e
            .dispatch(discovery.is_none().then(request), a.clone(), id)
            .await
            .unwrap_or_else(|failure| {
                panic!(
                    "{name}: dispatch must finish durably, got {:?}",
                    failure.reason
                )
            });
        assert_eq!(
            v["outcome"],
            if succeeded { "succeeded" } else { "failed" },
            "{name}"
        );
        assert_eq!(v["reason"], json!(reason), "{name}");
        assert_eq!(
            v.get("tools").is_some(),
            discovery.is_some() && succeeded,
            "{name}"
        );
        assert_eq!(v["observed_identity"]["id"], json!(expected_id), "{name}");
        assert_eq!(v["metadata"]["identity_mode"], "dedicated_account");
        assert_eq!(v["rights"], json!(rights), "{name} pinned rights");
        assert_eq!(
            v["observed_identity"],
            if admissible {
                json!({"kind":expected.observed_kind,"id":expected.observed_id,"gid":expected.observed_gid,
                "integrity_rid":expected.integrity_rid,"elevation":expected.elevation,"observation_point":expected.observation_point})
            } else {
                Value::Null
            },
            "{name} observed identity"
        );
        if discovery.is_none() {
            let released = expected.identity_matches_pin == Some(true);
            assert_output_release(&v, released, &label);
            if label.starts_with("out_") {
                if released {
                    output_counts.1 += 1;
                } else {
                    output_counts.0 += 1;
                }
            }
            if ["out_sid_b_cleanup_null", "out_sid_a_cleanup_null"].contains(&label.as_str()) {
                cleanup_pair.push((
                    v["outcome"].clone(),
                    v["reason"].clone(),
                    quarantine,
                    released,
                ));
            }
        } else {
            assert_private(&v);
        }
        let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        let stored:Value=db.query_row("SELECT outcome,reason,stop_reason,exit_code,rights,observed_kind,observed_id,observed_gid,integrity_rid,elevation,observation_point,identity_matches_pin,tree_boundary,cleanup_confirmed,identity_mode FROM activity WHERE id=?",[id],|r| {
            let mut obj=serde_json::Map::new();
            for (i,key) in ["outcome","reason","stop_reason","exit_code","rights","observed_kind","observed_id","observed_gid","integrity_rid","elevation","observation_point","identity_matches_pin","tree_boundary","cleanup_confirmed","identity_mode"].iter().enumerate() {
                let value=match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Null=>Value::Null,
                    rusqlite::types::ValueRef::Integer(n) if [9,11,13].contains(&i)=>json!(n!=0),
                    rusqlite::types::ValueRef::Integer(n)=>json!(n),
                    rusqlite::types::ValueRef::Text(t)=>json!(std::str::from_utf8(t).unwrap()),
                    _=>panic!("unexpected column type"),
                };obj.insert((*key).into(),value);
            } Ok(Value::Object(obj))
        }).unwrap();
        assert_eq!(stored["outcome"], v["outcome"], "{name}");
        let serialized = serde_json::to_value(&expected).unwrap();
        for key in [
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
        ] {
            assert_eq!(stored[key], serialized[key], "{name} {key}");
            assert_eq!(
                v["metadata"][key], serialized[key],
                "{name} immediate {key}"
            );
        }
        assert_private(&stored);
        let read = a.start("alpha", "list_activity").unwrap();
        let page = a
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
        assert_eq!(e.quarantined.load(Ordering::Acquire), quarantine, "{name}");
        if quarantine {
            let next = a.start_dedicated("alpha", "run_command").unwrap();
            assert_eq!(
                e.dispatch(Some(request()), a.clone(), next)
                    .await
                    .err()
                    .unwrap()
                    .execution_reason,
                Some(Unavailable::Quarantined)
            );
        }
        e.drain().await.unwrap();
        drop(db);
        drop(a);
        drop(e);
        for path in [
            dir.path().join("activity.sqlite3"),
            dir.path().join("activity.sqlite3-journal"),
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
                        !bytes.windows(secret.len()).any(|b| b == secret.as_bytes()),
                        "{name}: persisted synthetic marker {marker}"
                    );
                }
            }
        }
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
