//! ADR 0086 PR 5: terminal audit for owner execution. A request that may have
//! reached the worker is recorded as dispatched (`failed` with a stop reason),
//! never as `refused`; the terminal commit runs off the lease lock and still
//! precedes the release of a result.
use super::execution::{Response, began, command, setup};
use super::vm::vm_settings;
use super::*;
use crate::{
    service::owner_worker::surface::{Called, Failure, OwnerExecution, StartHold},
    store::{Activity, Outcome},
};

use tokio_util::sync::CancellationToken;

const PRINCIPAL: &str = "fixture-agent";

/// `(outcome, reason, stop_reason, identity_mode)` of one activity row.
type Row = (String, Option<String>, Option<String>, Option<String>);

fn row(dir: &std::path::Path, id: i64) -> Row {
    let db = rusqlite::Connection::open(dir.join("activity.sqlite3")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.query_row(
        "SELECT outcome,reason,stop_reason,identity_mode FROM activity WHERE id=?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .unwrap()
}
fn expect(outcome: &str, reason: Option<&str>, stop: Option<&str>) -> Row {
    (
        outcome.into(),
        reason.map(Into::into),
        stop.map(Into::into),
        Some("current_user".into()),
    )
}

struct Bench {
    dir: tempfile::TempDir,
    activity: Arc<Activity>,
    owner: Arc<OwnerExecution>,
}
fn bench(supervisor: &Supervisor) -> Bench {
    let dir = crate::service::application::tests::private_temp();
    let activity = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
    let owner = Arc::new(OwnerExecution::new(vm_settings()));
    owner.attach(supervisor.client());
    Bench {
        dir,
        activity,
        owner,
    }
}
fn spawn_call(bench: &Bench) -> tokio::task::JoinHandle<Result<Called, crate::store::Reason>> {
    let (owner, activity) = (bench.owner.clone(), bench.activity.clone());
    tokio::spawn(async move {
        owner
            .call(
                activity,
                PRINCIPAL,
                "run_command",
                Some(command()),
                CancellationToken::new(),
            )
            .await
    })
}

#[tokio::test]
async fn dispatched_then_revoked_commands_are_audited_failed_never_refused() {
    for (trigger, reason) in [
        ("logoff", Refusal::OwnerSessionAbsent),
        ("exit", Refusal::WorkerExited),
        ("new_logon", Refusal::StaleGeneration),
    ] {
        let (fake, supervisor, _) = setup(true).await;
        let bench = bench(&supervisor);
        let call = spawn_call(&bench);
        began(&fake).await;
        match trigger {
            "logoff" => fake.sessions.lock().unwrap().0.clear(),
            "exit" => fake.children.lock().unwrap()[0].store(false, Ordering::SeqCst),
            _ => fake.token_mut(2, |facts| facts.authentication += 1),
        }
        let Called {
            id,
            outcome,
            result,
        } = tokio::time::timeout(Duration::from_secs(2), call)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Err(failure @ Failure::Worker(refusal)) = result else {
            panic!("{trigger}: expected a worker refusal");
        };
        assert_eq!(refusal, reason, "{trigger}");
        // The command may have run: failed, with the stop reason.
        assert_eq!(
            row(bench.dir.path(), id),
            expect("failed", Some("unavailable"), Some("failed")),
            "{trigger}"
        );
        // The MCP caller sees the durable row's outcome, never `refused`.
        assert_eq!(outcome, Outcome::Failed, "{trigger}");
        let error = crate::mcp::owner_execution_error(id, outcome, &failure);
        let data = error.data.unwrap();
        assert_eq!(data["outcome"], "failed", "{trigger}");
        assert_eq!(data["activity_id"], id, "{trigger}");
        assert_eq!(data["execution_reason"], reason.as_str(), "{trigger}");
        assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    }
}

#[tokio::test]
async fn a_cancelled_dispatched_command_is_audited_failed_cancelled() {
    let (fake, supervisor, _) = setup(true).await;
    let bench = bench(&supervisor);
    let (owner, activity) = (bench.owner.clone(), bench.activity.clone());
    // The caller stops waiting once the worker has the request: dropping the
    // call cancels it, which revokes the launch (ADR 0086 PR 4 behaviour).
    let work = owner.call(
        activity,
        PRINCIPAL,
        "run_command",
        Some(command()),
        CancellationToken::new(),
    );
    tokio::select! {
        _ = work => panic!("the command never completes in this test"),
        () = began(&fake) => {}
    }
    let id = {
        let db = rusqlite::Connection::open(bench.dir.path().join("activity.sqlite3")).unwrap();
        db.query_row(
            "SELECT max(id) FROM activity WHERE tool='run_command'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while row(bench.dir.path(), id).0 == "started" {
        assert!(tokio::time::Instant::now() < deadline, "row stayed started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        row(bench.dir.path(), id),
        expect("failed", Some("shutdown"), Some("cancelled"))
    );
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

#[tokio::test]
async fn undispatched_refusals_stay_refused_and_success_commits_before_release() {
    // Disarmed: nothing is dispatched, so the row is refused.
    let (_, disarmed, _) = setup(false).await;
    let bench_disarmed = bench(&disarmed);
    let Called {
        id,
        outcome,
        result,
    } = spawn_call(&bench_disarmed).await.unwrap().unwrap();
    let Err(failure @ Failure::Worker(Refusal::DispatchUnverified)) = result else {
        panic!("expected the disarmed refusal");
    };
    assert_eq!(
        row(bench_disarmed.dir.path(), id),
        expect("refused", Some("unavailable"), None)
    );
    // Never dispatched: the caller and the row agree on `refused`.
    assert_eq!(outcome, Outcome::Refused);
    let data = crate::mcp::owner_execution_error(id, outcome, &failure)
        .data
        .unwrap();
    assert_eq!(data["outcome"], "refused");
    assert_eq!(disarmed.drain(Duration::from_secs(1)).await, Drain::Clean);

    // Armed and answered: the released result follows its committed row.
    let (fake, supervisor, _) = setup(true).await;
    let bench = bench(&supervisor);
    let call = spawn_call(&bench);
    began(&fake).await;
    fake.exchange.permit.notify_one();
    let Called {
        id,
        outcome,
        result,
    } = call.await.unwrap().unwrap();
    assert_eq!(result.unwrap()["stdout"], "owner output");
    assert_eq!(outcome, Outcome::Succeeded);
    assert_eq!(
        row(bench.dir.path(), id),
        expect("succeeded", None, Some("exited"))
    );
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

fn last_row(dir: &std::path::Path) -> Option<i64> {
    let db = rusqlite::Connection::open(dir.join("activity.sqlite3")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.query_row(
        "SELECT max(id) FROM activity WHERE tool='run_command'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

/// Review finding (PR 5): the MCP cancel arm drops the caller's future while
/// the start insert is still running. The insert, the refusal and the
/// terminal commit stay with one owner task; nothing is sent, and drain waits
/// for that audit writer.
#[tokio::test]
async fn a_cancel_during_the_start_insert_terminalizes_the_row_before_drain_returns() {
    let (fake, supervisor, _) = setup(true).await;
    let bench = bench(&supervisor);
    let (entered, inserting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    bench.owner.hold_next_start(StartHold {
        entered,
        release: released,
    });
    let call = spawn_call(&bench);
    inserting.await.unwrap();
    // The caller stops waiting during the insert: its future is dropped.
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    assert_eq!(last_row(bench.dir.path()), None, "insert still held");
    let owner = bench.owner.clone();
    let mut drain = tokio::spawn(async move { owner.drain().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !drain.is_finished(),
        "drain waits for the audit writer that owns the admission"
    );
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), &mut drain)
        .await
        .expect("drain completes once the audit writer finishes")
        .unwrap();
    // Drain returned only after the terminal commit: refused (never sent),
    // with the cancellation's shutdown reason; never left `started`.
    let id = last_row(bench.dir.path()).expect("the insert committed");
    assert_eq!(
        row(bench.dir.path(), id),
        expect("refused", Some("shutdown"), None)
    );
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 0, "no frame");
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

/// Review finding (PR 5, round 2): a request whose MCP context is already
/// cancelled can win the select's first poll. It is terminal before
/// admission: no audit row, no admission for drain to wait on and no frame.
#[tokio::test]
async fn an_already_cancelled_request_never_reaches_admission() {
    let (fake, supervisor, _) = setup(true).await;
    let bench = bench(&supervisor);
    let (owner, activity) = (bench.owner.clone(), bench.activity.clone());
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let refused = owner
        .call(
            activity,
            PRINCIPAL,
            "run_command",
            Some(command()),
            cancelled,
        )
        .await;
    assert_eq!(refused.unwrap_err(), crate::store::Reason::Shutdown);
    assert_eq!(last_row(bench.dir.path()), None, "no audit row");
    // Nothing holds the admission: drain returns at once.
    tokio::time::timeout(Duration::from_secs(1), bench.owner.drain())
        .await
        .expect("no admission was taken");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 0, "no frame");
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

/// Review finding (PR 5, round 2): the caller's cancellation is sampled
/// through the pre-dispatch handoff, not only when its future is dropped. A
/// cancellation during the start insert, with the caller still polling,
/// refuses the row before submission and sends nothing.
#[tokio::test]
async fn a_cancellation_during_the_start_insert_refuses_before_submission() {
    let (fake, supervisor, _) = setup(true).await;
    let bench = bench(&supervisor);
    let (entered, inserting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    bench.owner.hold_next_start(StartHold {
        entered,
        release: released,
    });
    let cancelled = CancellationToken::new();
    let call = {
        let (owner, activity) = (bench.owner.clone(), bench.activity.clone());
        let cancelled = cancelled.clone();
        tokio::spawn(async move {
            owner
                .call(
                    activity,
                    PRINCIPAL,
                    "run_command",
                    Some(command()),
                    cancelled,
                )
                .await
        })
    };
    inserting.await.unwrap();
    cancelled.cancel();
    release.send(()).unwrap();
    let Called {
        id,
        outcome,
        result,
    } = tokio::time::timeout(Duration::from_secs(2), call)
        .await
        .expect("refused before submission, not dispatched")
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(Failure::Worker(Refusal::Cancelled))));
    assert_eq!(outcome, Outcome::Refused);
    assert_eq!(
        row(bench.dir.path(), id),
        expect("refused", Some("shutdown"), None)
    );
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 0, "no frame");
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

/// Review finding (PR 5, round 2): a typed failure the worker returns after
/// it took the request (for example a cleanup it could not confirm once the
/// command ran) is a dispatched failure. The row and the MCP reply both say
/// `failed`, never `refused`; even an argument rejection from the worker is
/// not reported as the service's own `invalid_params`.
#[tokio::test]
async fn a_typed_failure_after_dispatch_is_failed_in_the_row_and_the_reply() {
    use crate::store::Reason;
    for reason in [Reason::CleanupUnconfirmed, Reason::InvalidArguments] {
        let (fake, supervisor, _) = setup(true).await;
        *fake.exchange.response.lock().unwrap() = Response::Typed(reason);
        let bench = bench(&supervisor);
        let call = spawn_call(&bench);
        began(&fake).await;
        fake.exchange.permit.notify_one();
        let Called {
            id,
            outcome,
            result,
        } = tokio::time::timeout(Duration::from_secs(2), call)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Err(failure @ Failure::Executor(typed)) = result else {
            panic!("{reason:?}: expected the worker's typed failure");
        };
        assert_eq!(typed, reason);
        assert_eq!(outcome, Outcome::Failed, "{reason:?}");
        assert_eq!(
            row(bench.dir.path(), id),
            expect("failed", Some(reason.as_str()), Some("failed")),
            "{reason:?}"
        );
        let error = crate::mcp::owner_execution_error(id, outcome, &failure);
        let data = error.data.expect("the audited failure, not invalid_params");
        assert_eq!(data["outcome"], "failed", "{reason:?}");
        assert_eq!(data["activity_id"], id, "{reason:?}");
        assert_eq!(data["execution_reason"], reason.as_str(), "{reason:?}");
        assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    }
}

// Paused time keeps the 20 ms heartbeat from withdrawing the idle offer
// while the audit start is still being written.
#[tokio::test(start_paused = true)]
async fn request_cancel_after_rendezvous_prevents_commit_without_polling_the_waiter() {
    let (fake, supervisor, _) = setup(true).await;
    let bench = bench(&supervisor);
    let token = CancellationToken::new();
    let signal = token.clone();
    // The broker has taken the slot and polled the select's cancellation arm.
    // Signal from inside that same poll: the current-thread runtime cannot
    // poll or drop the MCP waiter in between this hook and the send decision.
    supervisor
        .client()
        .capability()
        .unwrap()
        .before_commit(move || signal.cancel());
    let Called {
        id,
        outcome,
        result,
    } = tokio::time::timeout(
        Duration::from_secs(2),
        bench.owner.call(
            bench.activity,
            PRINCIPAL,
            "run_command",
            Some(command()),
            token,
        ),
    )
    .await
    .expect("the broker refused without waiting for a worker reply")
    .unwrap();
    assert!(
        matches!(result, Err(Failure::Worker(Refusal::Cancelled))),
        "{result:?}"
    );
    assert_eq!(outcome, Outcome::Refused);
    assert_eq!(
        row(bench.dir.path(), id),
        expect("refused", Some("shutdown"), None)
    );
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 0);
    assert!(
        supervisor.client().capability().is_ok(),
        "the pipe is untouched"
    );
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

#[tokio::test]
async fn cancellation_precedes_argument_validation_and_lease_availability_after_admission() {
    use crate::store::Reason;
    let (_, supervisor, _) = setup(false).await;
    for unavailable in [Refusal::OwnerSessionAbsent, Refusal::DispatchUnverified] {
        let bench = if unavailable == Refusal::OwnerSessionAbsent {
            let dir = crate::service::application::tests::private_temp();
            let activity = Arc::new(Activity::open_service_fixture(dir.path()).unwrap());
            Bench {
                dir,
                owner: Arc::new(OwnerExecution::new(vm_settings())),
                activity,
            }
        } else {
            bench(&supervisor)
        };
        for (cancel, valid) in [(true, true), (true, false), (false, false), (false, true)] {
            let (entered, inserting) = tokio::sync::oneshot::channel();
            let (release, released) = std::sync::mpsc::channel();
            bench.owner.hold_next_start(StartHold {
                entered,
                release: released,
            });
            let token = CancellationToken::new();
            let call = {
                let (owner, activity, token) =
                    (bench.owner.clone(), bench.activity.clone(), token.clone());
                tokio::spawn(async move {
                    owner
                        .call(
                            activity,
                            PRINCIPAL,
                            "run_command",
                            valid.then(command),
                            token,
                        )
                        .await
                })
            };
            inserting.await.unwrap();
            if cancel {
                token.cancel();
            }
            release.send(()).unwrap();
            let Called {
                id,
                outcome,
                result,
            } = call.await.unwrap().unwrap();
            let expected = if cancel {
                assert!(matches!(result, Err(Failure::Worker(Refusal::Cancelled))));
                (Outcome::Refused, "refused", Reason::Shutdown)
            } else if valid {
                assert!(matches!(result, Err(Failure::Worker(reason)) if reason == unavailable));
                (Outcome::Refused, "refused", Reason::Unavailable)
            } else {
                assert!(matches!(
                    result,
                    Err(Failure::Executor(Reason::InvalidArguments))
                ));
                (Outcome::Rejected, "rejected", Reason::InvalidArguments)
            };
            assert_eq!(outcome, expected.0);
            assert_eq!(
                row(bench.dir.path(), id),
                expect(expected.1, Some(expected.2.as_str()), None)
            );
        }
    }
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}
