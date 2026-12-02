use super::*;

async fn entered(calls: &AtomicUsize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unpolled_drop_finishes_once_and_shutdown_joins() {
    let dir = private_temp();
    let activity = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let (e, calls) = fake(true, true);
    let id = activity.start("alpha", "run_command").unwrap();
    let work = e.dispatch(Some(request()), activity.clone(), id);
    entered(&calls).await;
    drop(work);
    let observer = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let state: String = observer
                .query_row("SELECT outcome FROM activity WHERE id=?", [id], |r| {
                    r.get(0)
                })
                .unwrap();
            if state != "started" {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        observer
            .query_row::<String, _, _>("SELECT stop_reason FROM activity WHERE id=?", [id], |r| r
                .get(0))
            .unwrap(),
        "cancelled"
    );
    drop(observer);
    e.drain().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let row: (String, String, i64) = db
        .query_row(
            "SELECT outcome,stop_reason,count(*) FROM activity WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row.0, "failed");
    assert!(["cancelled", "shutdown"].contains(&row.1.as_str()));
    assert_eq!(row.2, 1);
    assert!(activity.finish(id, "succeeded").is_err());
    assert_eq!(db.query_row::<i64,_,_>("SELECT count(*) FROM activity WHERE observed_kind IS NOT NULL OR observed_id IS NOT NULL OR rights IS NOT NULL",[],|r|r.get(0)).unwrap(),0);
}
#[tokio::test]
async fn busy_cleanup_precedence_quarantine_and_completion_withholding() {
    let dir = private_temp();
    let activity = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let (e, calls) = fake(true, false);
    let first = activity.start("alpha", "run_command").unwrap();
    let work = e.dispatch(Some(request()), activity.clone(), first);
    entered(&calls).await;
    let second = activity.start("beta", "run_command").unwrap();
    assert_eq!(
        e.dispatch(Some(request()), activity.clone(), second)
            .await
            .err()
            .unwrap()
            .execution_reason,
        Some(Unavailable::Busy)
    );
    drop(work);
    e.drain().await.unwrap();
    assert_eq!(e.preflight(), Err(Unavailable::Quarantined));
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    assert_eq!(
        db.query_row::<String, _, _>("SELECT reason FROM activity WHERE id=?", [first], |r| r
            .get(0))
            .unwrap(),
        "cleanup_unconfirmed"
    );
    let (e, _) = fake(false, true);
    let id = activity.start("alpha", "run_command").unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE; CREATE TRIGGER fail_finish BEFORE UPDATE ON activity BEGIN SELECT RAISE(FAIL,'synthetic'); END;").unwrap();
    assert_eq!(
        e.dispatch(Some(request()), activity.clone(), id)
            .await
            .err()
            .unwrap()
            .reason,
        Reason::StorageFailed
    );
    assert_eq!(e.drain().await, Err(Reason::ExecutionFailed));
    db.execute_batch("DROP TRIGGER fail_finish").unwrap();
    activity.shutdown_pending().unwrap();
    assert_eq!(
        db.query_row::<String, _, _>("SELECT outcome FROM activity WHERE id=?", [id], |r| r
            .get(0))
            .unwrap(),
        "started"
    );
}

#[tokio::test]
async fn explicit_shutdown_is_terminal_and_workers_are_joined() {
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let (e, calls) = fake(true, true);
    let id = a.start("alpha", "run_command").unwrap();
    let work = e.dispatch(Some(request()), a.clone(), id);
    entered(&calls).await;
    e.shutdown();
    e.drain().await.unwrap();
    let value = work.await.ok().unwrap();
    assert_eq!(value["metadata"]["stop_reason"], "shutdown");
    assert!(e.workers.lock().unwrap().is_empty());
    assert_eq!(e.preflight(), Err(Unavailable::Stopping));
}

#[tokio::test]
async fn cancellation_after_gated_preflight_never_enters_backend() {
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let gate = Gate::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let e = default_fixture(Arc::new(GatedBackend {
        gate: gate.clone(),
        preflight_gate: true,
        calls: calls.clone(),
    }));
    let id = a.start("alpha", "run_command").unwrap();
    let work = e.dispatch(Some(request()), a.clone(), id);
    gate.entered.notified().await;
    drop(work);
    gate.release();
    let mut workers = std::mem::take(&mut *e.workers.lock().unwrap());
    while let Some(result) = workers.join_next().await {
        result.unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    e.drain().await.unwrap();
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let row: (String, Option<String>, i64) = db
        .query_row(
            "SELECT outcome,stop_reason,count(*) FROM activity WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row, ("failed".into(), Some("cancelled".into()), 1));
    assert!(a.finish(id, "failed").is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn late_dispatch_after_drain_finishes_without_worker_or_poll() {
    for discovery in [false, true] {
        for storage_failure in [false, true] {
            let dir = private_temp();
            let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
            let (e, calls) = fake(false, true);
            e.drain().await.unwrap();
            let id = a
                .start_dedicated(
                    "alpha",
                    if discovery {
                        "discover_tools"
                    } else {
                        "run_command"
                    },
                )
                .unwrap();
            let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
            if storage_failure {
                db.execute_batch("PRAGMA journal_mode=TRUNCATE; CREATE TRIGGER fail_late_finish BEFORE UPDATE ON activity BEGIN SELECT RAISE(FAIL,'synthetic'); END;").unwrap();
            }
            let work = e.dispatch((!discovery).then(request), a.clone(), id);
            // Snapshot before polling or dropping the caller future. A registered
            // worker is a bug even if the blocking pool has already run it.
            let registered = e.workers.lock().unwrap().len();
            let row: (String, Option<String>, String, Option<String>, Option<i64>) = db
                .query_row(
                    "SELECT outcome,reason,identity_mode,program,argc FROM activity WHERE id=?",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap();
            let schema: u32 = db
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .unwrap();
            let result = work.await;
            let drained = e.drain().await;
            // Always join old-behavior workers before any regression assertion.
            assert_eq!(schema, 5);
            assert_eq!(registered, 0, "late dispatch registered an unjoined worker");
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let failure = result.err().unwrap();
            if storage_failure {
                assert_eq!(failure.reason, Reason::StorageFailed);
                assert_eq!(failure.execution_reason, None);
                assert_eq!(drained, Err(Reason::ExecutionFailed));
                assert_eq!(row.0, "started");
            } else {
                assert_eq!(failure.reason, Reason::Shutdown);
                assert_eq!(failure.execution_reason, Some(Unavailable::Stopping));
                assert!(drained.is_ok());
                assert_eq!(
                    row,
                    (
                        "refused".into(),
                        Some("shutdown".into()),
                        "dedicated_account".into(),
                        (!discovery).then(|| "cargo".into()),
                        (!discovery).then_some(1)
                    )
                );
                assert!(a.finish(id, "succeeded").is_err());
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn late_dispatch_during_drain_preserves_gated_accepted_worker() {
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let gate = Gate::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let e = default_fixture(Arc::new(GatedBackend {
        gate: gate.clone(),
        preflight_gate: false,
        calls: calls.clone(),
    }));
    let first = a.start_dedicated("alpha", "run_command").unwrap();
    let work = e.dispatch(Some(request()), a.clone(), first);
    gate.entered.notified().await;
    let mut drain = Box::pin(e.drain());
    let pending =
        std::future::poll_fn(|cx| std::task::Poll::Ready(drain.as_mut().poll(cx).is_pending()))
            .await;
    let late = a.start_dedicated("alpha", "run_command").unwrap();
    let late_work = e.dispatch(Some(request()), a.clone(), late);
    let registered = e.workers.lock().unwrap().len();
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let before = db.query_row("SELECT outcome FROM activity WHERE id=?", [first], |r| {
        r.get::<_, String>(0)
    });
    let late_before = db.query_row("SELECT outcome FROM activity WHERE id=?", [late], |r| {
        r.get::<_, String>(0)
    });
    drop(late_work); // Disconnect cannot undo a synchronous refusal.
    gate.release();
    let drained = drain.await;
    let value = work.await;
    e.drain().await.unwrap(); // Clean up replacement-set workers on old code.
    assert!(pending, "drain must await accepted backend cleanup");
    assert_eq!(before.unwrap(), "started");
    assert_eq!(registered, 0, "late dispatch registered during drain");
    assert_eq!(late_before.unwrap(), "refused");
    assert!(drained.is_ok());
    assert_eq!(value.ok().unwrap()["metadata"]["stop_reason"], "shutdown");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(e.workers.lock().unwrap().is_empty());
    assert!(a.finish(first, "succeeded").is_err());
    assert!(a.finish(late, "succeeded").is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn late_dispatch_after_shutdown_persists_even_when_caller_disconnects() {
    let dir = private_temp();
    let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let (e, calls) = fake(false, true);
    e.shutdown();
    let id = a.start_dedicated("alpha", "run_command").unwrap();
    let work = e.dispatch(Some(request()), a.clone(), id);
    let registered = e.workers.lock().unwrap().len();
    let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    let row = db.query_row(
        "SELECT outcome,reason FROM activity WHERE id=?",
        [id],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    );
    drop(work);
    let drained = e.drain().await;
    assert!(drained.is_ok());
    assert_eq!(registered, 0);
    assert_eq!(row.unwrap(), ("refused".into(), "shutdown".into()));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(a.finish(id, "succeeded").is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn stopping_refusal_preserves_quarantine_precedence() {
    for discovery in [false, true] {
        let dir = private_temp();
        let a = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
        let (e, calls) = fake(false, true);
        e.quarantined.store(true, Ordering::Release);
        e.drain().await.unwrap();
        let capability = e.capability();
        let id = a
            .start_dedicated(
                "alpha",
                if discovery {
                    "discover_tools"
                } else {
                    "run_command"
                },
            )
            .unwrap();
        let work = e.dispatch((!discovery).then(request), a.clone(), id);
        let registered = e.workers.lock().unwrap().len();
        let result = work.await;
        e.drain().await.unwrap();
        assert_eq!(registered, 0);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(capability["reason"], "quarantined");
        let failure = result.err().unwrap();
        assert_eq!(failure.reason, Reason::Quarantined);
        assert_eq!(failure.execution_reason, Some(Unavailable::Quarantined));
        let db = rusqlite::Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        let row: (String, String, String) = db
            .query_row(
                "SELECT outcome,reason,identity_mode FROM activity WHERE id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (
                "refused".into(),
                "quarantined".into(),
                "dedicated_account".into()
            )
        );
    }
}
