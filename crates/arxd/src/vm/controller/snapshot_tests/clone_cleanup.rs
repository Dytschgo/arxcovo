#![forbid(unsafe_code)]

use super::*;
use rusqlite::{ErrorCode, OpenFlags};

struct Fixture {
    base: SnapshotFixture,
    template: Id,
    golden: PairSlots,
    proof: [ArtifactEvidence; 2],
    initial_charge: u64,
}

impl Fixture {
    fn new() -> Self {
        let base = SnapshotFixture::new();
        let (template, golden, proof, _) = base.build_template(1);
        let initial_charge = base
            .ctl
            .store
            .read_only(|db| store::disk_bytes(db))
            .unwrap()
            .unwrap();
        Self {
            base,
            template,
            golden,
            proof,
            initial_charge,
        }
    }

    fn reserve(
        &self,
        key: u8,
        bind: impl FnOnce(OperationRef) -> Result<()>,
    ) -> Result<Result<CloneAdmission, Refusal>> {
        self.base.ctl.admit_linked_clone_observing(
            Request {
                principal: OWNER,
                request_id: req_key(NOW, key),
                vm: [0; 16],
                disk: disk_claim(),
                operation: Operation::Clone {
                    template: self.template,
                    lease_seconds: Some(600),
                },
            },
            resources(),
            self.golden,
            self.proof,
            |_, _| host(),
            |_, _, operation| bind(operation),
        )
    }

    fn fail_bind(&self, reader: Option<&Connection>, expected: ErrorCode) -> OperationRef {
        let mut attempted = None;
        let error = self
            .reserve(2, |operation| {
                attempted = Some(operation);
                if let Some(reader) = reader {
                    // A separate read-only connection sees the committed reservation and
                    // keeps its shared lock until the test explicitly closes the reader.
                    reader.execute_batch("BEGIN DEFERRED")?;
                    let status: i64 = reader.query_row(
                        "SELECT status FROM vm_operations WHERE operation_id=?1",
                        [operation.id],
                        |row| row.get(0),
                    )?;
                    assert_eq!(status, Status::Pending.code());
                }
                anyhow::bail!("fixture bind refusal");
            })
            .unwrap_err();
        assert_sqlite(&error, expected);
        attempted.unwrap()
    }

    fn reader(&self) -> Connection {
        Connection::open_with_flags(
            self.base.root.path().join("activity.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap()
    }

    fn assert_pending(&self, attempted: OperationRef) {
        let status = self
            .base
            .ctl
            .operation_status(OWNER, attempted.id)
            .unwrap()
            .unwrap();
        assert_eq!(status.state, Status::Pending);
        assert_eq!(status.cleanup, None);
        self.assert_charge(self.initial_charge + disk_claim().total().unwrap());
    }

    fn assert_settled(&self, attempted: OperationRef) -> (i64, i64) {
        let CloneAdmission::Existing(replay) = self
            .reserve(2, |_| unreachable!("a replay cannot bind a worker"))
            .unwrap()
            .unwrap()
        else {
            panic!("expected original receipt");
        };
        assert_eq!(replay.id, attempted.id);
        assert_eq!(replay.receipt.activity_id, attempted.receipt.activity_id);
        assert_eq!(replay.receipt.status, Status::Failed);
        let status = self
            .base
            .ctl
            .operation_status(OWNER, replay.id)
            .unwrap()
            .unwrap();
        assert_eq!(status.cleanup, Some("confirmed"));
        assert_eq!(status.failure, Some(FailureReason::CloneFailed));
        self.base
            .ctl
            .store
            .read_only(|db| {
                Ok(db.query_row(
                    "SELECT finished_ms,terminal_order FROM activity WHERE id=?1",
                    [replay.receipt.activity_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })
            .unwrap()
    }

    fn assert_charge(&self, expected: u64) {
        assert_eq!(
            self.base
                .ctl
                .store
                .read_only(|db| store::disk_bytes(db))
                .unwrap(),
            Some(expected)
        );
    }

    fn admit_fresh(&self) {
        assert!(matches!(
            self.reserve(3, |_| Ok(())).unwrap().unwrap(),
            CloneAdmission::Fresh(..)
        ));
        self.assert_charge(self.initial_charge + disk_claim().total().unwrap());
    }
}

fn assert_sqlite(error: &anyhow::Error, expected: ErrorCode) {
    assert_eq!(
        error
            .downcast_ref::<rusqlite::Error>()
            .and_then(rusqlite::Error::sqlite_error_code),
        Some(expected),
        "{error:#}"
    );
}

#[test]
fn same_request_drains_untouched_clone_after_repeated_busy_commits() {
    let fixture = Fixture::new();
    let reader = fixture.reader();
    let attempted = fixture.fail_bind(Some(&reader), ErrorCode::DatabaseBusy);
    fixture.assert_pending(attempted);
    let error = fixture.reserve(2, |_| unreachable!()).unwrap_err();
    assert_sqlite(&error, ErrorCode::DatabaseBusy);
    let runtime = crate::vm::runtime::CandidateRuntime::new(None);
    assert!(!fixture.base.ctl.sweep_once(&runtime).unwrap());
    fixture.assert_pending(attempted);

    drop(reader);
    let terminal = fixture.assert_settled(attempted);
    fixture.assert_charge(fixture.initial_charge);
    fixture.admit_fresh();
    assert_eq!(fixture.assert_settled(attempted), terminal);
    fixture.assert_charge(fixture.initial_charge + disk_claim().total().unwrap());
}

#[test]
fn fresh_request_drains_untouched_clone_before_admission() {
    let fixture = Fixture::new();
    let reader = fixture.reader();
    let attempted = fixture.fail_bind(Some(&reader), ErrorCode::DatabaseBusy);
    fixture.assert_pending(attempted);

    drop(reader);
    fixture.admit_fresh();
    fixture.assert_settled(attempted);
    fixture.assert_charge(fixture.initial_charge + disk_claim().total().unwrap());
}

#[test]
fn recovery_after_drain_retries_untouched_clone_before_generic_recovery() {
    let fixture = Fixture::new();
    let reader = fixture.reader();
    let attempted = fixture.fail_bind(Some(&reader), ErrorCode::DatabaseBusy);
    fixture.base.ctl.close_admission().unwrap();
    let error = fixture.base.ctl.recover_after_drain().unwrap_err();
    assert_sqlite(&error, ErrorCode::DatabaseBusy);
    fixture.assert_pending(attempted);

    drop(reader);
    fixture.base.ctl.recover_after_drain().unwrap();
    fixture.assert_settled(attempted);
    fixture.assert_charge(fixture.initial_charge);
}

#[test]
fn untouched_clone_survives_a_non_busy_store_error() {
    let fixture = Fixture::new();
    let store = &fixture.base.ctl.store;
    store
        .transact(|db| {
            db.execute_batch(
                "CREATE TEMP TRIGGER refuse_delete BEFORE DELETE ON vm_instances
             BEGIN SELECT RAISE(ABORT, 'fixture cleanup refusal'); END;",
            )?;
            Ok(())
        })
        .unwrap();
    let attempted = fixture.fail_bind(None, ErrorCode::ConstraintViolation);
    fixture.assert_pending(attempted);

    store
        .transact(|db| {
            db.execute_batch("DROP TRIGGER refuse_delete")?;
            Ok(())
        })
        .unwrap();
    fixture.assert_settled(attempted);
    fixture.assert_charge(fixture.initial_charge);
    fixture.admit_fresh();
}
