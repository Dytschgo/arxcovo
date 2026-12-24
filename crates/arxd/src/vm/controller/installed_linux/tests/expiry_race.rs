//! A refused Start whose expiry disposal overtakes its F-1 projection (ADR 0096 addition).
//! The projector accepts exactly that outcome, bound to durable expiry proof, and still refuses
//! every real conflict.
#![forbid(unsafe_code)]

use super::*;
use crate::store::vm::linux_test::{disposal_owner, pin_disposal_release};

const BOOT: Id = [0xD7; 16];

struct Raced {
    s: Setup,
    vm: Id,
    claim: Id,
    create: Id,
    start: InstalledRunPlan,
    expiry: ExpiryClaim,
    exp: i64,
}

/// Created, a Start registered `BOOT` and was refused, then expiry claimed the VM.
fn raced(tag: u8) -> Result<Raced> {
    let s = Setup::open()?;
    let (vm, claim) = ([0x80 | tag; 16], [0x90 | tag; 16]);
    let created = s.create_and_publish(vm, claim, 40 + tag)?;
    s.clock.set(T0 + 500);
    let start = s.admit_run(Action::Start, vm, 50 + tag)?;
    s.rec_first(&start, BOOT)?;
    let exp = T0 + crate::vm::RETRY_WINDOW_MS + 10_000;
    s.clock.set(exp);
    let expiry = s.ctrl.installed_begin_expiry(&s.scope, exp)?[0].1;
    Ok(Raced {
        s,
        vm,
        claim,
        create: created.operation.id,
        start,
        expiry,
        exp,
    })
}

impl Raced {
    fn refused(&self) -> RunSettlement {
        RunSettlement {
            completion: Completion::Failed,
            cause: Some(FailureReason::BootFailed),
            ..settle(self.vm, &self.start, OutboxKind::Start, Some(BOOT))
        }
    }
    fn project(&self, settlement: RunSettlement) -> Result<Status> {
        self.s.ctrl.installed_settle_run(settlement)
    }
    fn complete_expiry(&self) -> Result<()> {
        let (c, sc) = (&self.s.ctrl, &self.s.scope);
        c.installed_complete_expiry(sc, self.expiry, Some(BOOT), self.exp)
    }
    /// Custody's first commit: the live Expiry owner pins this run's release (Wa).
    fn pin(&self) -> Result<()> {
        let (create, claim) = (self.create, self.claim);
        self.s.ctrl.store.transact(|db| {
            let owner = disposal_owner(db, create, claim)?.expect("expiry owner");
            pin_disposal_release(db, create, claim, owner)
        })
    }
    fn sql(&self, sql: &str, p: impl rusqlite::Params) -> Result<usize> {
        self.s.ctrl.store.transact(|db| Ok(db.execute(sql, p)?))
    }
    fn start_row(&self) -> Result<(i64, Option<i64>, String)> {
        let (act, op) = (
            self.start.operation.receipt.activity_id,
            self.start.operation.id,
        );
        self.s.ctrl.store.read_only(|db| {
            Ok(db.query_row(
                "SELECT a.status,a.cleanup_confirmed,o.state FROM activity a
                 JOIN installed_linux_outbox o ON o.activity_id=a.id
                 WHERE a.id=?1 AND o.operation_id=?2",
                params![act, op],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
    }
    /// A later Create is admitted in the same enrollment (a new storage scope).
    fn fresh_create(&self, tag: u8) -> Result<()> {
        self.s.clock.set(self.exp + 1_000);
        let (c, sc) = (&self.s.ctrl, &self.s.scope);
        let (req, storage) = self
            .s
            .new_req([0xA0 | tag; 16], [0xB0 | tag; 16], 60 + tag, 2002);
        let admitted = c.installed_admit_create(sc, &req, &storage, |_| Ok(()))?;
        assert!(
            matches!(admitted, Ok(InstalledCreateAdmission::Fresh(_))),
            "{admitted:?}"
        );
        Ok(())
    }
}

/// Disposal finished first (Wb): the Start is interrupted with confirmed cleanup and its outbox
/// row settled by expiry. The late refused completion is accepted unchanged, replays, writes
/// nothing, and a fresh Create follows.
#[test]
fn expiry_settled_first_accepts_the_refused_start() -> Result<()> {
    let r = raced(1)?;
    r.complete_expiry()?;
    let settled = r.start_row()?;
    assert_eq!(settled, (3, Some(1), "settled".into()));
    for _ in 0..2 {
        assert_eq!(r.project(r.refused())?, Status::Interrupted);
    }
    assert_eq!(r.start_row()?, settled, "nothing written");
    r.fresh_create(1)
}

/// Expiry pinned the run's release before the projection ran (Wa): the refused Start settles
/// (Interrupted, because its VM is already in expiry cleanup) without recording a second owner,
/// and expiry still completes once.
#[test]
fn expiry_pinned_first_settles_the_refused_start() -> Result<()> {
    let r = raced(2)?;
    r.pin()?;
    assert_eq!(r.project(r.refused())?, Status::Interrupted);
    assert_eq!(r.project(r.refused())?, Status::Interrupted, "replay");
    let (status, _, row) = r.start_row()?;
    assert_eq!((status, row.as_str()), (3, "failed"), "projected once");
    r.complete_expiry()?;
    let tomb = r.s.ctrl.installed_get(&r.s.scope, r.vm)?.expect("tomb");
    assert_eq!(tomb.state, "expired");
    r.fresh_create(2)
}

/// Each of these is a real conflict and still errors: another completion, the expiry proof
/// missing or not this settlement's, or a release owner that is not the pinned Expiry owner.
#[test]
fn expiry_race_conflicts_still_refuse() -> Result<()> {
    type Tamper = fn(&Raced) -> Result<RunSettlement>;
    let wb: [(&str, Tamper); 6] = [
        ("succeeded completion", |r| {
            Ok(RunSettlement {
                completion: Completion::Succeeded,
                cause: None,
                ..r.refused()
            })
        }),
        ("cleanup-unconfirmed completion", |r| {
            Ok(RunSettlement {
                completion: Completion::CleanupUnconfirmed,
                ..r.refused()
            })
        }),
        ("no scoped tombstone", |r| {
            r.sql(
                "DELETE FROM installed_linux_tombstones WHERE vm_id=?1",
                [r.vm],
            )?;
            Ok(r.refused())
        }),
        ("Start interrupted at another instant", |r| {
            let act = r.start.operation.receipt.activity_id;
            r.sql(
                "UPDATE activity SET finished_ms=finished_ms-1 WHERE id=?1",
                [act],
            )?;
            Ok(r.refused())
        }),
        ("Start cleanup unconfirmed", |r| {
            let act = r.start.operation.receipt.activity_id;
            r.sql("UPDATE activity SET cleanup_confirmed=0 WHERE id=?1", [act])?;
            Ok(r.refused())
        }),
        ("expiry cleanup unconfirmed", |r| {
            let act = r.expiry.activity_id;
            r.sql("UPDATE activity SET cleanup_confirmed=0 WHERE id=?1", [act])?;
            Ok(r.refused())
        }),
    ];
    for (tag, (what, tamper)) in (3_u8..).zip(wb) {
        let r = raced(tag)?;
        r.complete_expiry()?;
        let settlement = tamper(&r)?;
        let before = r.start_row()?;
        let err = r.project(settlement).expect_err(what);
        assert!(err.to_string().contains("conflicting"), "{what}: {err:#}");
        assert_eq!(r.start_row()?, before, "{what}");
    }

    // Wa: the pinned owner is no longer the preparation's cleanup owner, or the recorded owner
    // is not the live Expiry owner. Both stay a stale release proof.
    let wa: [(&str, Tamper); 2] = [
        ("unpinned preparation", |r| {
            r.sql(
                "UPDATE linux_test_preparation_v1 SET cleanup_owner=NULL",
                [],
            )?;
            Ok(r.refused())
        }),
        ("recorded owner is not the live expiry owner", |r| {
            r.sql(
                "UPDATE vm_instances SET state=1,cleanup_route=NULL,cleanup_id=NULL WHERE id=?1",
                [r.vm],
            )?;
            Ok(r.refused())
        }),
    ];
    for (tag, (what, tamper)) in (9_u8..).zip(wa) {
        let r = raced(tag)?;
        r.pin()?;
        let settlement = tamper(&r)?;
        let err = r.project(settlement).expect_err(what);
        assert!(err.to_string().contains("stale"), "{what}: {err:#}");
        assert_eq!(r.start_row()?.0, 0, "{what}: the Start stays pending");
    }
    Ok(())
}
