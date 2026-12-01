use super::*;

#[test]
fn adr0017_debug_and_pins() {
    for observation in [
        Observation::Windows {
            sid: SID_B.into(),
            integrity_rid: 8192,
            elevated: false,
            elevation_type: ElevationType::Default,
            administrators: GroupState::Absent,
        },
        Observation::Unix {
            uid: 62002,
            gid: 63003,
        },
    ] {
        let debug = format!("{observation:?}");
        for secret in [SID_B, "62002", "63003"] {
            assert!(!debug.contains(secret));
        }
        assert!(debug.contains("<withheld>"));
    }
    assert!(matches!(
        Pin::new(Platform::Macos, "61001".into(), Some(61001), Rights::Admin),
        Err(Unavailable::AdminUnsupportedOnPlatform)
    ));
    for (platform, id, gid) in [
        (Platform::Windows, SID_A, Some(1)),
        (Platform::Linux, "abc", Some(1)),
        (Platform::Linux, "61001", None),
        (Platform::Windows, "S-1-x", None),
    ] {
        assert!(matches!(
            Pin::new(platform, id.into(), gid, Rights::Standard),
            Err(Unavailable::PreflightFailed)
        ));
    }
}
struct PhaseScript {
    phase: Creation,
    cancel: bool,
    events: Arc<Mutex<Vec<&'static str>>>,
}
impl Executor for PhaseScript {
    fn preflight(&self) -> Result<(), Unavailable> {
        Ok(())
    }
    fn run(&self, _: Option<&Request>, _: &Cancellation, _: &Cancellation) -> Report {
        let mut events = self.events.lock().unwrap();
        if self.cancel {
            events.push("final cancel recheck");
            return Report::CancelledBeforeSpawn;
        }
        match self.phase {
            Creation::NotInvoked => {}
            Creation::ProvenNone => {
                events.push("creation primitive called");
                events.push("proven no child");
            }
            Creation::Created => {
                events.push("creation primitive called");
                events.push("child created");
                events.push("pre-exec failed");
            }
            Creation::Unknown => {
                events.push("creation primitive called");
                events.push("outcome indistinguishable");
            }
        }
        Report::Failed {
            creation: self.phase,
        }
    }
}
#[tokio::test]
async fn adr0017_creation_phases_and_pin_refusal() {
    for (phase, cancel, spawned) in [
        (Creation::NotInvoked, false, false),
        (Creation::ProvenNone, false, false),
        (Creation::Created, false, true),
        (Creation::Unknown, false, true),
        (Creation::NotInvoked, true, false),
    ] {
        let dir = private_temp();
        let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
        let events = Arc::new(Mutex::new(vec![]));
        let e = default_fixture(Arc::new(PhaseScript {
            phase,
            cancel,
            events: events.clone(),
        }));
        let id = a.start_dedicated("alpha", "run_command").unwrap();
        let v = e
            .dispatch(Some(request()), a.clone(), id)
            .await
            .ok()
            .unwrap();
        assert_eq!(v["outcome"], "failed");
        assert_eq!(
            v["reason"],
            json!(if cancel {
                None
            } else {
                Some(if spawned {
                    Reason::CleanupUnconfirmed
                } else {
                    Reason::ExecutionFailed
                })
            })
        );
        assert_eq!(v["observed_identity"], Value::Null);
        assert_eq!(
            v["rights"],
            if spawned {
                json!("standard")
            } else {
                Value::Null
            }
        );
        assert_eq!(
            v["cleanup_confirmed"],
            if spawned { json!(false) } else { Value::Null }
        );
        let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        type PhaseRow = (
            String,
            Option<String>,
            String,
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<String>,
            Option<i64>,
            Option<i64>,
        );
        let row: PhaseRow=db.query_row("SELECT outcome,reason,stop_reason,rights,cleanup_confirmed,observed_kind,observed_id,observed_gid,integrity_rid,elevation,observation_point,tree_boundary,identity_matches_pin,exit_code FROM activity WHERE id=?",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?,r.get(11)?,r.get(12)?,r.get(13)?))).unwrap();
        assert_eq!(row.0, "failed");
        assert_eq!(json!(row.1), v["reason"]);
        assert_eq!(row.2, if cancel { "cancelled" } else { "failed" });
        assert_eq!(row.3, spawned.then(|| "standard".into()));
        assert_eq!(row.4, spawned.then_some(0));
        assert_eq!(
            (
                row.5, row.6, row.7, row.8, row.9, row.10, row.11, row.12, row.13
            ),
            (None, None, None, None, None, None, None, None, None)
        );
        assert_eq!(e.quarantined.load(Ordering::Acquire), spawned);
        let before = events.lock().unwrap().clone();
        assert_eq!(
            before.contains(&"creation primitive called"),
            phase != Creation::NotInvoked
        );
        assert_eq!(
            before.contains(&"child created"),
            phase == Creation::Created
        );
        if spawned {
            let next = a.start_dedicated("alpha", "run_command").unwrap();
            assert_eq!(
                e.dispatch(Some(request()), a.clone(), next)
                    .await
                    .err()
                    .unwrap()
                    .execution_reason,
                Some(Unavailable::Quarantined)
            );
            assert_eq!(*events.lock().unwrap(), before);
        }
        e.drain().await.unwrap();
    }
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let events = Arc::new(Mutex::new(vec![]));
    let e = backend_fixture(
        Arc::new(PhaseScript {
            phase: Creation::NotInvoked,
            cancel: false,
            events: events.clone(),
        }),
        Pin::new(Platform::Macos, "61001".into(), Some(61001), Rights::Admin),
    );
    let id = a.start_dedicated("alpha", "run_command").unwrap();
    assert_eq!(
        e.dispatch(Some(request()), a.clone(), id)
            .await
            .err()
            .unwrap()
            .reason,
        Reason::PreflightFailed
    );
    assert!(events.lock().unwrap().is_empty());
    e.drain().await.unwrap();
}

#[tokio::test]
async fn adr0017_backend_refusal_rows() {
    for refusal in [Unavailable::MechanismUnavailable, Unavailable::Busy] {
        let dir = private_temp();
        let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
        let e = default_fixture(Arc::new(OnceReport(Mutex::new(Some(Report::Unavailable(
            refusal,
        ))))));
        let id = a.start_dedicated("alpha", "run_command").unwrap();
        let failure = e
            .dispatch(Some(request()), a.clone(), id)
            .await
            .err()
            .unwrap();
        assert_eq!(failure.execution_reason, Some(refusal));
        assert_eq!(failure.reason, refusal.stored_reason());
        let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        type RefusalRow = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<i64>,
            String,
        );
        let row: RefusalRow =
            db.query_row("SELECT outcome,reason,rights,stop_reason,observed_kind,cleanup_confirmed,identity_mode FROM activity WHERE id=?", [id],
                |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).unwrap();
        assert_eq!(
            row,
            (
                "refused".into(),
                refusal.stored_reason().as_str().into(),
                None,
                None,
                None,
                None,
                "dedicated_account".into()
            )
        );
        assert!(!e.quarantined.load(Ordering::Acquire));
        e.drain().await.unwrap();
    }
}

#[test]
fn adr0017_capability_retains_configured_rights_with_missing_unix_gid() {
    use crate::service::{
        config::{
            ServiceConfig,
            tests::{FakeResolver, fixture},
        },
        layout::Layout,
    };
    for rights in ["standard", "admin"] {
        for gid in [Value::Null, json!(1002)] {
            let layout = Layout::for_test(Platform::Linux);
            let mut wire = fixture();
            wire["rights"] = json!(rights);
            wire["build_account"]["gid"] = gid.clone();
            let config = ServiceConfig::parse_inventory(
                &serde_json::to_vec(&wire).unwrap(),
                &layout,
                &FakeResolver::default(),
            )
            .unwrap();
            let e = Execution::configured(layout, config);
            assert_eq!(e.pin.is_err(), gid.is_null());
            // capability is cached; do not call preflight or its NativeResolver.
            assert_eq!(
                e.capability(),
                json!({"available":false,
                "reason":"mechanism_unavailable", "rights":rights,
                "service_hardening":null, "service_state_protected":rights != "admin"})
            );
        }
    }
}

struct ReviewRefusingBackend {
    preflights: Arc<AtomicUsize>,
    runs: Arc<AtomicUsize>,
}
impl Executor for ReviewRefusingBackend {
    fn preflight(&self) -> Result<(), Unavailable> {
        self.preflights.fetch_add(1, Ordering::SeqCst);
        Err(Unavailable::AccountMissing)
    }
    fn run(&self, _: Option<&Request>, _: &Cancellation, _: &Cancellation) -> Report {
        self.runs.fetch_add(1, Ordering::SeqCst);
        Report::Failed {
            creation: Creation::NotInvoked,
        }
    }
}
#[tokio::test]
async fn adr0017_backend_preflight_refusal_precedes_invalid_pin() {
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let preflights = Arc::new(AtomicUsize::new(0));
    let runs = Arc::new(AtomicUsize::new(0));
    let e = backend_fixture(
        Arc::new(ReviewRefusingBackend {
            preflights: preflights.clone(),
            runs: runs.clone(),
        }),
        Err(Unavailable::PreflightFailed),
    );
    let id = a.start_dedicated("alpha", "run_command").unwrap();
    let refusal = e
        .dispatch(Some(request()), a.clone(), id)
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.execution_reason, Some(Unavailable::AccountMissing));
    assert_eq!(refusal.reason, Reason::PreflightFailed);
    assert_eq!(preflights.load(Ordering::SeqCst), 1);
    assert_eq!(runs.load(Ordering::SeqCst), 0);
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let row: (String, String) = db
        .query_row(
            "SELECT outcome,reason FROM activity WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row, ("refused".into(), "preflight_failed".into()));
    assert!(!e.quarantined.load(Ordering::Acquire));
    e.drain().await.unwrap();
}

/// ADR 0086 PR 2: the owner-session profile has no build account, so the
/// executor holds no pin and its preflight reports `owner_session_absent`
/// without observing any account. No request can reach a backend.
#[tokio::test]
async fn adr0086_owner_profile_executor_has_no_pin_and_refuses() {
    use crate::service::{
        config::{Account, Resolver, ServiceConfig, owner_tests::owner_fixture},
        layout::{Error, Layout},
    };
    struct NoSam;
    impl Resolver for NoSam {
        fn account(&self, _: &str) -> Result<Account, Error> {
            Err(Error::Identity)
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            Ok(true)
        }
    }
    for owner in [
        "S-1-12-1-1234567890-2234567890-3234567890-4234567890",
        "S-1-5-21-100-200-300-1001",
    ] {
        let layout = Layout::for_test(Platform::Windows);
        let config = ServiceConfig::parse_inventory(
            &serde_json::to_vec(&owner_fixture(owner)).unwrap(),
            &layout,
            &NoSam,
        )
        .unwrap();
        let e = Execution::configured(layout, config);
        assert!(matches!(e.pin, Err(Unavailable::OwnerSessionAbsent)));
        assert_eq!(e.preflight(), Err(Unavailable::OwnerSessionAbsent));
        e.set_reason(Unavailable::OwnerSessionAbsent);
        let capability = e.capability();
        assert_eq!(capability["available"], false);
        assert_eq!(capability["reason"], "owner_session_absent");
        e.drain().await.unwrap();
    }
}
