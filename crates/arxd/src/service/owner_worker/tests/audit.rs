//! ADR 0086 PR 5: terminal audit for owner execution. A request that may have
//! reached the worker is recorded as dispatched (`failed` with a stop reason),
//! never as `refused`; the terminal commit runs off the lease lock and still
//! precedes the release of a result.
use super::execution::{began, command, setup};
use super::vm::vm_settings;
use super::*;
use crate::{
    service::owner_worker::surface::{Failure, OwnerExecution},
    store::Activity,
};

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
type Called = Result<(i64, Result<serde_json::Value, Failure>), crate::store::Reason>;
fn spawn_call(bench: &Bench) -> tokio::task::JoinHandle<Called> {
    let (owner, activity) = (bench.owner.clone(), bench.activity.clone());
    tokio::spawn(async move {
        owner
            .call(activity, PRINCIPAL, "run_command", Some(command()))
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
        let (id, result) = tokio::time::timeout(Duration::from_secs(2), call)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            matches!(result, Err(Failure::Worker(r)) if r == reason),
            "{trigger}"
        );
        // The command may have run: failed, with the stop reason.
        assert_eq!(
            row(bench.dir.path(), id),
            expect("failed", Some("unavailable"), Some("failed")),
            "{trigger}"
        );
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
    let work = owner.call(activity, PRINCIPAL, "run_command", Some(command()));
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
    let (id, result) = spawn_call(&bench_disarmed).await.unwrap().unwrap();
    assert!(matches!(
        result,
        Err(Failure::Worker(Refusal::DispatchUnverified))
    ));
    assert_eq!(
        row(bench_disarmed.dir.path(), id),
        expect("refused", Some("unavailable"), None)
    );
    assert_eq!(disarmed.drain(Duration::from_secs(1)).await, Drain::Clean);

    // Armed and answered: the released result follows its committed row.
    let (fake, supervisor, _) = setup(true).await;
    let bench = bench(&supervisor);
    let call = spawn_call(&bench);
    began(&fake).await;
    fake.exchange.permit.notify_one();
    let (id, result) = call.await.unwrap().unwrap();
    assert_eq!(result.unwrap()["stdout"], "owner output");
    assert_eq!(
        row(bench.dir.path(), id),
        expect("succeeded", None, Some("exited"))
    );
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}
