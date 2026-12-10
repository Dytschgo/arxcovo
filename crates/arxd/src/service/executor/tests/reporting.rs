use super::*;

#[test]
fn output_fits_sdk_double_json_worst_cases() {
    for byte in [b'"', b'\\', b'\n', 0, 255] {
        let o = || {
            output_value(
                &CapturedOutput {
                    head: vec![byte; 4096],
                    tail: vec![byte; 4096],
                    dropped_bytes: 0,
                },
                8192,
            )
        };
        let sid = format!("S-1-5-{}", vec!["4294967295"; 15].join("-"));
        let pin = Pin::for_test(Platform::Windows, &sid, None, Rights::Admin);
        let mut evidence = good(Platform::Windows, Rights::Admin);
        evidence.observation = Some(Observation::Windows {
            sid,
            integrity_rid: u32::MAX,
            elevated: true,
            elevation_type: ElevationType::Full,
            administrators: GroupState::Enabled,
        });
        evidence.exit_code = Some(i32::MIN);
        let (_, mut metadata, _) = assess(&pin, evidence, None);
        metadata.argc = Some(128);
        let inner = json!({"activity_id":i64::MAX,"outcome":"failed","reason":null,"exit_code":i32::MIN,"rights":"admin","cleanup_confirmed":true,"tree_boundary":"windows_job","observed_identity":serde_json::to_value(&metadata).unwrap(),"stdout":o(),"stderr":o(),"metadata":serde_json::to_value(&metadata).unwrap()});
        let outer=json!({"jsonrpc":"2.0","id":i64::MAX,"result":{"content":[{"type":"text","text":inner.to_string()}]}}).to_string();
        assert!(outer.len() + 1 < 65536, "{}", outer.len());
    }
}

#[test]
fn discovery_fixed_names_printable_bounded_and_no_paths() {
    let mut tools: Vec<_> = crate::development::TOOLS
        .iter()
        .map(|n| ToolVersion {
            name: (*n).into(),
            found: true,
            version: Some("synthetic 1.0".into()),
        })
        .collect();
    assert!(valid_tools(&tools));
    for version in [
        "x".repeat(129),
        "bad\nversion".into(),
        "C:\\private\\tool.exe".into(),
        "/private/tool".into(),
    ] {
        tools[0].version = Some(version);
        assert!(!valid_tools(&tools));
    }
    tools[0].version = None;
    tools[0].name = "other".into();
    assert!(!valid_tools(&tools));
}

fn boundary_report(case: usize) -> (Report, Option<Reason>, bool) {
    let mut m = good(Platform::Windows, Rights::Standard);
    match case {
        0 => {
            m.cleanup_confirmed = Some(false);
            (
                Report::Discovered {
                    evidence: m,
                    tools: vec![],
                },
                Some(Reason::CleanupUnconfirmed),
                true,
            )
        }
        1 => {
            m.stop = Some(StopReason::Failed);
            (
                Report::Discovered {
                    evidence: m,
                    tools: tools(),
                },
                Some(Reason::ExecutionFailed),
                true,
            )
        }
        2 => (
            Report::Discovered {
                evidence: m,
                tools: vec![],
            },
            Some(Reason::ExecutionFailed),
            true,
        ),
        3 => {
            m.stop = None;
            (
                Report::Discovered {
                    evidence: m,
                    tools: tools(),
                },
                Some(Reason::ExecutionFailed),
                true,
            )
        }
        4 => (
            Report::Failed {
                creation: Creation::NotInvoked,
            },
            Some(Reason::ExecutionFailed),
            false,
        ),
        5 => (
            Report::Failed {
                creation: Creation::Created,
            },
            Some(Reason::CleanupUnconfirmed),
            true,
        ),
        6 => {
            m.observation = Some(Observation::Windows {
                sid: SID_B.into(),
                integrity_rid: 8192,
                elevated: false,
                elevation_type: ElevationType::Default,
                administrators: GroupState::Absent,
            });
            (
                Report::Discovered {
                    evidence: m,
                    tools: vec![],
                },
                Some(Reason::IdentityMismatch),
                true,
            )
        }
        _ => (
            Report::Completed {
                evidence: m,
                stdout: CapturedOutput {
                    head: vec![],
                    tail: vec![],
                    dropped_bytes: 0,
                },
                stderr: CapturedOutput {
                    head: vec![],
                    tail: vec![],
                    dropped_bytes: 0,
                },
            },
            None,
            false,
        ),
    }
}

async fn report_boundary_case(case: usize) {
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let (report, reason, quarantine) = boundary_report(case);
    let e = default_fixture(Arc::new(OnceReport(Mutex::new(Some(report)))));
    let id = if case == 7 {
        a.start("alpha", "discover_tools")
    } else {
        a.start_dedicated("alpha", "discover_tools")
    }
    .unwrap();
    let v = e.dispatch(None, a.clone(), id).await.ok().unwrap();
    assert_eq!(v["reason"], json!(reason), "case {case}");
    if case == 7 {
        assert_eq!(v["metadata"]["identity_mode"], "dedicated_account");
    }
    if case == 0 {
        assert_eq!(v["metadata"]["cleanup_confirmed"], false);
        assert_eq!(v["metadata"]["stop_reason"], "exited");
    }
    assert_eq!(
        e.quarantined.load(Ordering::Acquire),
        quarantine,
        "case {case}"
    );
    assert!(a.finish(id, "failed").is_err());
}

#[tokio::test]
async fn report_boundary_case_0() {
    report_boundary_case(0).await;
}
#[tokio::test]
async fn report_boundary_case_1() {
    report_boundary_case(1).await;
}
#[tokio::test]
async fn report_boundary_case_2() {
    report_boundary_case(2).await;
}
#[tokio::test]
async fn report_boundary_case_3() {
    report_boundary_case(3).await;
}
#[tokio::test]
async fn report_boundary_case_4() {
    report_boundary_case(4).await;
}
#[tokio::test]
async fn report_boundary_case_5() {
    report_boundary_case(5).await;
}
#[tokio::test]
async fn report_boundary_case_6() {
    report_boundary_case(6).await;
}
#[tokio::test]
async fn report_boundary_case_7() {
    report_boundary_case(7).await;
}
