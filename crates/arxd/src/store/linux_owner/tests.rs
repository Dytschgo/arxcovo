use super::*;
use crate::config::{Agent, Config};
use crate::store::{ActivityRow, ListActivity};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

const AGENT: &str = "fixture-agent";
const UID: u32 = 1024;
const GID: u32 = 2048;

fn config(state_dir: &std::path::Path, token: &str) -> Config {
    Config {
        state_dir: state_dir.to_path_buf(),
        agents: vec![Agent {
            principal: AGENT.into(),
            token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
        }],
        ..Config::default()
    }
}

fn authenticated_agent(state_dir: &std::path::Path) -> AuthenticatedAgent {
    let token = "a".repeat(64);
    config(state_dir, &token)
        .authenticate_agent(&token)
        .unwrap()
}

fn list(store: &Activity, principal: &str, activity_id: i64) -> Vec<ActivityRow> {
    receipts(store, principal, Some(activity_id), true).unwrap()
}

fn receipts(
    store: &Activity,
    principal: &str,
    activity_id: Option<i64>,
    include_reads: bool,
) -> Result<Vec<ActivityRow>> {
    let read = store.start(principal, "list_activity").unwrap();
    let result = store.list_filtered(
        principal,
        read,
        &ListActivity {
            limit: 10,
            before_id: None,
            include_reads,
        },
        activity_id,
    );
    store.finish(read, "succeeded").unwrap();
    Ok(result?.activities)
}

fn clean_evidence() -> LinuxOwnerEvidence {
    LinuxOwnerEvidence {
        pre_exec: Some((UID, GID)),
        standard_rights: true,
        stop: Some(StopReason::Exited),
        exit_code: Some(0),
        boundary: Some(TreeBoundary::LinuxCgroup),
        cleanup_confirmed: Some(true),
    }
}

#[test]
fn authenticated_started_and_terminal_receipt_is_agent_scoped_and_bounded() {
    let dir = crate::service::application::tests::private_temp();
    let path = dir.path().join("activity.sqlite3");
    let store = Activity::open(dir.path()).unwrap();
    let token = "a".repeat(64);
    let cfg = config(dir.path(), &token);
    cfg.validate().unwrap();
    assert!(cfg.authenticate_agent(&"b".repeat(64)).is_none());
    assert!(cfg.authenticate_agent("owner").is_none());
    let agent = cfg.authenticate_agent(&token).unwrap();
    assert!(
        store
            .start_linux_owner(&agent, Tool::ListHosts, None)
            .is_err()
    );
    assert!(
        store
            .start_execution(AGENT, "run_command", IdentityMode::InstalledLinuxOwner)
            .is_err()
    );
    assert!(LinuxOwnerPin::new(0, GID).is_err());
    assert!(LinuxOwnerPin::new(UID, 0).is_err());
    let pending = store
        .start_linux_owner(
            &agent,
            Tool::RunCommand,
            Some(LinuxOwnerPin::new(UID, GID).unwrap()),
        )
        .unwrap();
    let started = list(&store, AGENT, pending.id).pop().unwrap();
    assert_eq!(
        started.execution_mode,
        Some(IdentityMode::InstalledLinuxOwner)
    );
    assert_eq!(started.outcome, Outcome::Started);
    assert!(started.started_at_ms.is_some() && started.finished_at_ms.is_none());
    assert!(started.metadata.observed_id.is_none() && started.metadata.observed_gid.is_none());
    assert!(store.finish(pending.id, "succeeded").is_err());
    let id = pending
        .finish(Outcome::Succeeded, None, Some(clean_evidence()))
        .unwrap();

    let db = Connection::open(&path).unwrap();
    let binding: (String, String, String) = db
        .query_row(
            "SELECT principal,actor_kind,class FROM activity WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(binding, (AGENT.into(), "agent".into(), "action".into()));
    assert!(list(&store, "owner", id).is_empty());
    assert!(list(&store, "other-agent", id).is_empty());
    let terminal = list(&store, AGENT, id).pop().unwrap();
    let serialized = serde_json::to_value(&terminal).unwrap();
    assert_eq!(terminal.id, started.id);
    assert_eq!(terminal.started_at_ms, started.started_at_ms);
    assert!(terminal.finished_at_ms.is_some());
    assert_eq!(serialized["execution_mode"], "installed_linux_owner");
    assert_eq!(serialized["identity_mode"], "installed_linux_owner");
    assert_eq!(serialized["outcome"], "succeeded");
    assert_eq!(serialized["observed_kind"], "unix_uid");
    assert_eq!(serialized["observed_id"], UID.to_string());
    assert_eq!(serialized["observed_gid"], GID);
    assert_eq!(serialized["observation_point"], "pre_exec");
    assert_eq!(serialized["rights"], "standard");
    assert_eq!(serialized["tree_boundary"], "linux_cgroup");
    assert_eq!(serialized["identity_matches_pin"], true);
    assert_eq!(serialized["cleanup_confirmed"], true);
    for field in ["claim", "integrity_rid", "elevation", "program", "argc"] {
        assert!(serialized[field].is_null(), "{field}");
    }
    for field in [
        "principal",
        "login",
        "path",
        "args",
        "stdout",
        "stderr",
        "token",
    ] {
        assert!(serialized.get(field).is_none(), "{field}");
    }
    drop(db);
    drop(store);
    let raw = std::fs::read(&path).unwrap();
    for marker in [token.as_bytes(), cfg.agents[0].token_sha256.as_bytes()] {
        assert!(!raw.windows(marker.len()).any(|bytes| bytes == marker));
    }
}

#[test]
fn incomplete_or_mismatched_evidence_never_completes_as_success() {
    let dir = crate::service::application::tests::private_temp();
    let store = Activity::open(dir.path()).unwrap();
    let agent = authenticated_agent(dir.path());
    let pin = LinuxOwnerPin::new(UID, GID).unwrap();
    for (identity, boundary, cleanup, reason) in [
        (
            Some((UID, GID)),
            TreeBoundary::LinuxCgroup,
            Some(false),
            Reason::CleanupUnconfirmed,
        ),
        (
            Some((UID, GID)),
            TreeBoundary::LinuxCgroup,
            None,
            Reason::CleanupUnconfirmed,
        ),
        (
            Some((UID, GID)),
            TreeBoundary::ProcessGroup,
            Some(true),
            Reason::CleanupUnconfirmed,
        ),
        (
            Some((4421, GID)),
            TreeBoundary::LinuxCgroup,
            Some(true),
            Reason::IdentityMismatch,
        ),
        (
            Some((UID, 8201)),
            TreeBoundary::LinuxCgroup,
            Some(true),
            Reason::IdentityMismatch,
        ),
        (
            None,
            TreeBoundary::LinuxCgroup,
            Some(true),
            Reason::ExecutionFailed,
        ),
    ] {
        let evidence = || LinuxOwnerEvidence {
            pre_exec: identity,
            boundary: Some(boundary),
            cleanup_confirmed: cleanup,
            ..clean_evidence()
        };
        let failed_write = store
            .start_linux_owner(&agent, Tool::RunCommand, Some(pin))
            .unwrap();
        let id = failed_write.id;
        assert!(
            failed_write
                .finish(Outcome::Succeeded, None, Some(evidence()))
                .is_err()
        );
        assert_eq!(list(&store, AGENT, id)[0].outcome, Outcome::Started);
        let id = store
            .start_linux_owner(&agent, Tool::RunCommand, Some(pin))
            .unwrap()
            .finish(Outcome::Failed, Some(reason), Some(evidence()))
            .unwrap();
        let exact = list(&store, AGENT, id).pop().unwrap();
        let paged = receipts(&store, AGENT, None, false)
            .unwrap()
            .into_iter()
            .find(|row| row.id == id)
            .unwrap();
        let matched = identity.map(|observed| observed == (UID, GID));
        for row in [exact, paged] {
            assert_eq!(row.outcome, Outcome::Failed);
            assert_eq!(row.metadata.reason, Some(reason));
            assert_eq!(row.metadata.stop_reason, Some(StopReason::Exited));
            assert_eq!(row.metadata.exit_code, Some(0));
            assert_eq!(row.metadata.cleanup_confirmed, cleanup);
            assert_eq!(row.metadata.tree_boundary, Some(boundary));
            assert_eq!(row.metadata.identity_matches_pin, matched);
            assert_eq!(
                row.metadata.observed_id,
                (matched == Some(true)).then(|| UID.to_string())
            );
            assert_eq!(
                row.metadata.observed_gid,
                (matched == Some(true)).then_some(GID)
            );
        }
    }
}

#[test]
fn unsuccessful_stops_preserve_their_evidence() {
    let dir = crate::service::application::tests::private_temp();
    let store = Activity::open(dir.path()).unwrap();
    let agent = authenticated_agent(dir.path());
    let pin = LinuxOwnerPin::new(UID, GID).unwrap();
    for (stop, exit) in [
        (StopReason::Cancelled, None),
        (StopReason::Timeout, None),
        (StopReason::Exited, Some(2)),
    ] {
        let id = store
            .start_linux_owner(&agent, Tool::RunCommand, Some(pin))
            .unwrap()
            .finish(
                Outcome::Failed,
                None,
                Some(LinuxOwnerEvidence {
                    stop: Some(stop),
                    exit_code: exit,
                    ..clean_evidence()
                }),
            )
            .unwrap();
        let row = list(&store, AGENT, id).pop().unwrap();
        assert_eq!(row.outcome, Outcome::Failed);
        assert_eq!(row.metadata.stop_reason, Some(stop));
        assert_eq!(row.metadata.exit_code, exit);
        assert_eq!(row.metadata.cleanup_confirmed, Some(true));
    }
}

#[test]
fn authenticated_refusal_and_failed_terminal_write_survive_reopen() {
    let dir = crate::service::application::tests::private_temp();
    let opened = Activity::open(dir.path()).unwrap();
    let agent = authenticated_agent(dir.path());
    let host_id = opened.host_id().unwrap();
    let pending = opened
        .start_linux_owner(&agent, Tool::DiscoverTools, None)
        .unwrap();
    let missing_pin = pending.id;
    assert!(
        pending
            .finish(Outcome::Succeeded, None, Some(clean_evidence()))
            .is_err()
    );
    let refused = opened
        .start_linux_owner(&agent, Tool::DiscoverTools, None)
        .unwrap()
        .finish(Outcome::Refused, Some(Reason::PreflightFailed), None)
        .unwrap();
    let rejected = opened
        .start_linux_owner(&agent, Tool::RunCommand, None)
        .unwrap()
        .finish(Outcome::Rejected, Some(Reason::InvalidArguments), None)
        .unwrap();
    let pending = opened
        .start_linux_owner(
            &agent,
            Tool::RunCommand,
            Some(LinuxOwnerPin::new(UID, GID).unwrap()),
        )
        .unwrap();
    let unfinished = pending.id;
    let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_owner_finish BEFORE UPDATE ON activity
        WHEN NEW.id=OLD.id AND NEW.outcome='succeeded' AND OLD.identity_mode='installed_linux_owner'
        BEGIN SELECT RAISE(ABORT,'fixture write failure'); END;",
    )
    .unwrap();
    assert!(
        pending
            .finish(Outcome::Succeeded, None, Some(clean_evidence()))
            .is_err()
    );
    opened.shutdown_pending().unwrap();
    assert_eq!(
        list(&opened, AGENT, unfinished)[0].outcome,
        Outcome::Started
    );
    drop(db);
    drop(opened);

    let reopened = Activity::open(dir.path()).unwrap();
    assert_eq!(reopened.host_id().unwrap(), host_id);
    for (id, outcome, reason) in [
        (missing_pin, Outcome::Interrupted, None),
        (unfinished, Outcome::Interrupted, None),
        (refused, Outcome::Refused, Some(Reason::PreflightFailed)),
        (rejected, Outcome::Rejected, Some(Reason::InvalidArguments)),
    ] {
        let row = list(&reopened, AGENT, id).pop().unwrap();
        assert_eq!(row.execution_mode, Some(IdentityMode::InstalledLinuxOwner));
        assert_eq!(row.outcome, outcome);
        assert_eq!(row.metadata.reason, reason);
        assert!(row.finished_at_ms.is_some());
        assert!(
            row.metadata.identity_matches_pin.is_none() && row.metadata.cleanup_confirmed.is_none()
        );
        assert!(reopened.finish(id, "succeeded").is_err());
    }
}

#[test]
fn sqlite_and_bounded_reader_enforce_linux_owner_shape() {
    let dir = crate::service::application::tests::private_temp();
    let store = Activity::open(dir.path()).unwrap();
    let agent = authenticated_agent(dir.path());
    let id = store
        .start_linux_owner(
            &agent,
            Tool::DiscoverTools,
            Some(LinuxOwnerPin::new(UID, GID).unwrap()),
        )
        .unwrap()
        .finish(Outcome::Succeeded, None, Some(clean_evidence()))
        .unwrap();
    let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    for assignment in [
        "actor_kind='owner',principal='owner',tool='run_command'",
        "class='read'",
        "tool='list_hosts'",
        "rights='admin'",
        "rights=NULL",
        "program='path',argc=1",
        "integrity_rid=8192",
        "elevation=0",
        "observed_gid=0",
        "observed_kind='windows_sid',observed_id='S-1-5-21-1001'",
        "observed_id='0'",
        "observed_gid=NULL",
        "observation_point='child'",
        "identity_matches_pin=0",
        "tree_boundary='process_group'",
        "cleanup_confirmed=0",
        "cleanup_confirmed=NULL",
        "stop_reason=NULL",
        "stop_reason='timeout'",
        "exit_code=5",
        "outcome='started'",
        "started_at_ms=NULL",
        "finished_at_ms=NULL",
        "observed_id='fixture-raw-login'",
        "program='/fixture/private/workspace'",
    ] {
        assert!(
            db.execute(
                &format!("UPDATE activity SET {assignment} WHERE id=?1"),
                [id]
            )
            .is_err(),
            "{assignment}"
        );
    }
    db.execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    db.execute("UPDATE activity SET cleanup_confirmed=0 WHERE id=?1", [id])
        .unwrap();
    let read = store.start(AGENT, "list_activity").unwrap();
    assert!(
        store
            .list_filtered(
                AGENT,
                read,
                &ListActivity {
                    limit: 10,
                    before_id: None,
                    include_reads: true
                },
                Some(id)
            )
            .is_err()
    );
}

#[test]
fn migrated_owner_identity_constraints_agree_with_exact_and_paged_reader() {
    for version in [4, 5] {
        let dir = crate::service::application::tests::private_temp();
        drop(Activity::open(dir.path()).unwrap());
        let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
        let ddl = crate::store::account_choice_tests::released_activity_ddl(version);
        db.execute_batch(&format!(
            "DROP TABLE activity; {ddl} PRAGMA user_version={version};"
        ))
        .unwrap();
        let store = Activity::open(dir.path()).unwrap();
        assert_eq!(
            db.pragma_query_value::<u32, _>(None, "user_version", |r| r.get(0))
                .unwrap(),
            6
        );
        let agent = authenticated_agent(dir.path());
        let id = store
            .start_linux_owner(
                &agent,
                Tool::RunCommand,
                Some(LinuxOwnerPin::new(UID, GID).unwrap()),
            )
            .unwrap()
            .finish(Outcome::Succeeded, None, Some(clean_evidence()))
            .unwrap();
        assert_eq!(list(&store, AGENT, id)[0].metadata.observed_gid, Some(GID));

        let uid = UID.to_string();
        let embedded_nul = format!("{uid}\0fixture-suffix");
        let update = "UPDATE activity SET outcome='failed',reason='execution_failed',
            observed_id=?1,observed_gid=?2,identity_matches_pin=?3 WHERE id=?4";
        for (uid_text, gid, matches) in [
            (Some(embedded_nul.as_str()), Some(GID), true),
            (Some(uid.as_str()), None, false),
            (None, Some(GID), false),
            (Some(uid.as_str()), None, true),
            (None, Some(GID), true),
        ] {
            assert!(
                db.execute(update, params![uid_text, gid, matches, id])
                    .is_err()
            );
            db.execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            db.execute(update, params![uid_text, gid, matches, id])
                .unwrap();
            assert!(receipts(&store, AGENT, Some(id), true).is_err());
            assert!(receipts(&store, AGENT, None, false).is_err());
            db.execute_batch("PRAGMA ignore_check_constraints=OFF")
                .unwrap();
            db.execute(update, params![uid, GID, true, id]).unwrap();
        }
    }
}

#[test]
fn action_retention_preserves_an_in_flight_owner_receipt() {
    let dir = crate::service::application::tests::private_temp();
    let store = Activity::open(dir.path()).unwrap();
    let agent = authenticated_agent(dir.path());
    let pending = store
        .start_linux_owner(&agent, Tool::DiscoverTools, None)
        .unwrap();
    let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    db.execute_batch(
        "WITH RECURSIVE newer(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM newer WHERE n<1001)
        INSERT INTO activity(principal,actor_kind,class,tool,outcome)
        SELECT 'fixture-other','agent','action','run_command','succeeded' FROM newer;",
    )
    .unwrap();
    let read = store.start(AGENT, "list_activity").unwrap();
    store.finish(read, "succeeded").unwrap();
    assert_eq!(
        db.query_row::<i64, _, _>(
            "SELECT count(*) FROM activity WHERE class='action'",
            [],
            |r| r.get(0)
        )
        .unwrap(),
        1001
    );
    pending
        .finish(Outcome::Refused, Some(Reason::PreflightFailed), None)
        .unwrap();
}

#[test]
fn delayed_rejection_survives_its_commit_and_first_audited_exact_read() {
    let dir = crate::service::application::tests::private_temp();
    let store = Activity::open(dir.path()).unwrap();
    let agent = authenticated_agent(dir.path());
    let pending = store
        .start_linux_owner(&agent, Tool::RunCommand, None)
        .unwrap();
    let db = Connection::open(dir.path().join("activity.sqlite3")).unwrap();
    db.execute_batch("WITH RECURSIVE newer(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM newer WHERE n<200)
        INSERT INTO activity(principal,actor_kind,class,tool,outcome)
        SELECT 'fixture-other','agent','read','list_hosts','succeeded' FROM newer;
        WITH RECURSIVE newer(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM newer WHERE n<200)
        INSERT INTO activity(principal,actor_kind,class,tool,outcome,started_at_ms,finished_at_ms,reason,identity_mode)
        SELECT 'fixture-other','agent','read','run_command','rejected',1,2,'invalid_arguments','installed_linux_owner' FROM newer;").unwrap();

    let id = pending
        .finish(Outcome::Rejected, Some(Reason::InvalidArguments), None)
        .unwrap();
    let row = list(&store, AGENT, id).pop().unwrap();
    assert_eq!(row.id, id);
    assert_eq!(row.outcome, Outcome::Rejected);
    assert_eq!(row.metadata.reason, Some(Reason::InvalidArguments));
    assert!(row.finished_at_ms.is_some());
    assert!(receipts(&store, AGENT, Some(id), false).unwrap().is_empty());
    assert!(list(&store, "fixture-other", id).is_empty());

    for mode_is_owner in [false, true] {
        assert_eq!(
            db.query_row::<i64, _, _>(
                "SELECT count(*) FROM activity WHERE class='read' AND (identity_mode IS 'installed_linux_owner')=?1",
                [mode_is_owner],
                |r| r.get(0),
            ).unwrap(),
            200
        );
    }
}
