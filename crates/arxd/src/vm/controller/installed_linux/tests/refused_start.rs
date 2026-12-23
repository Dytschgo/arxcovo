//! A refused Start that kept its boot ID but no release evidence (ADR 0096 addition, 2026-12-24).
//! The settlement accepts it as cleanup unconfirmed only while the boot's stored permission is
//! unspent and no attempt names the boot or its operation; every other case still refuses, so
//! the projector fences as before.
#![forbid(unsafe_code)]

use super::*;
use crate::store::vm::linux_test::start_permit::settle_for_fixture;

const BOOT: Id = [0xC5; 16];

struct Refused {
    s: Setup,
    vm: Id,
    claim: Id,
    start: InstalledRunPlan,
}

/// Created, then a Start registered `BOOT` (issuing its `Pending` permission) and was refused.
fn refused(tag: u8) -> Result<Refused> {
    let s = Setup::open()?;
    let (vm, claim) = ([0x60 | tag; 16], [0x70 | tag; 16]);
    s.create_and_publish(vm, claim, 20 + tag)?;
    s.clock.set(T0 + 500);
    let start = s.admit_run(Action::Start, vm, 40 + tag)?;
    s.rec_first(&start, BOOT)?;
    Ok(Refused {
        s,
        vm,
        claim,
        start,
    })
}

impl Refused {
    /// The projector's settlement of `StartFailed(None)`: unconfirmed, with the receipt's boot.
    fn unconfirmed(&self, boot: Option<Id>) -> RunSettlement {
        RunSettlement {
            completion: Completion::CleanupUnconfirmed,
            cause: Some(FailureReason::CleanupUnconfirmed),
            ..settle(self.vm, &self.start, OutboxKind::Start, boot)
        }
    }
    fn project(&self, settlement: RunSettlement) -> Result<Status> {
        self.s.ctrl.installed_settle_run(settlement)
    }
    fn sql(&self, sql: &str, p: impl rusqlite::Params) -> Result<usize> {
        self.s.ctrl.store.transact(|db| Ok(db.execute(sql, p)?))
    }
    fn text(&self, sql: &str) -> Result<String> {
        self.s.ctrl.store.read_only(|db| {
            Ok(db
                .query_row(sql, [], |r| r.get::<_, Option<String>>(0))?
                .unwrap_or_else(|| "none".into()))
        })
    }
    /// Start activity status and cleanup, its outbox state and whether its boot intent remains,
    /// the permit state and whether the run is released.
    fn state(&self) -> Result<(String, String, String)> {
        let act = self.start.operation.receipt.activity_id;
        let start = self.text(&format!(
            "SELECT a.status||':'||coalesce(a.cleanup_confirmed,'-')||':'||o.state||':'||
                    (o.boot_intent IS NOT NULL)
             FROM activity a JOIN installed_linux_outbox o ON o.activity_id=a.id
             WHERE a.id={act}"
        ))?;
        let permit = self.text("SELECT group_concat(state) FROM linux_test_start_permit_v1")?;
        let released =
            self.text("SELECT group_concat(release_owner IS NOT NULL) FROM linux_test_run_v1")?;
        Ok((start, permit, released))
    }
    /// A guest attempt row that names `boot` and `operation`.
    fn attempt(&self, boot: Id, operation: Id) -> Result<usize> {
        let generation = self
            .s
            .ctrl
            .store
            .read_only(|db| Ok(load_vm_storage_meta(db, self.vm)?.expect("meta").2))?;
        self.sql(
            "INSERT INTO linux_test_guest_attempt_v1 (schema_version,installation,principal,vm_id,
                generation,boot_id,operation_id,boot_nonce,revision,phase,active_slot,disposition,
                sticky_charge,foreign_present,record)
             VALUES (1,?1,'alice',?2,?3,?4,?5,?6,1,0,1,0,0,0,X'7b7d')",
            params![
                [0x7e_u8; 16],
                self.vm,
                generation,
                boot,
                operation,
                [0x5c_u8; 16]
            ],
        )
    }
}

/// The unspent `Pending` permission: the Start settles once as cleanup unconfirmed (activity
/// interrupted, VM recovering, outbox failed, intent consumed), no release is recorded or
/// claimed, and the permission stays `Pending` for expiry's release. Replays are idempotent; a
/// replay for another receipt still refuses; a new Start of the recovering VM is not admitted.
#[test]
fn an_unspent_pending_permit_settles_the_refused_start_unconfirmed() -> Result<()> {
    let r = refused(1)?;
    let pending = r.state()?.0;
    assert!(
        pending.starts_with("0:-:") && pending.ends_with(":1"),
        "{pending}"
    );
    for _ in 0..3 {
        assert_eq!(r.project(r.unconfirmed(Some(BOOT)))?, Status::Interrupted);
    }
    let settled = ("3:0:failed:0".to_owned(), "1".to_owned(), "0".to_owned());
    assert_eq!(r.state()?, settled);
    assert_eq!(r.s.vm_state(r.vm)?, "recovering");
    let boot = r.s.boot_row(r.claim)?.expect("run kept for expiry");
    assert_eq!((boot.0.request.boot, boot.1), (BOOT, None));
    for other in [
        RunSettlement {
            activity_id: r.start.operation.receipt.activity_id + 1000,
            ..r.unconfirmed(Some(BOOT))
        },
        RunSettlement {
            kind: OutboxKind::Stop,
            ..r.unconfirmed(Some(BOOT))
        },
    ] {
        assert!(r.project(other).is_err());
    }
    assert_eq!(r.state()?, settled, "refused replays wrote nothing");
    let again = r.s.ctrl.installed_admit_start_stop(
        &r.s.scope,
        &r.s.run_req(Action::Start, r.vm, 90),
        |_| Ok(()),
    );
    assert!(
        !matches!(again, Ok(Ok(InstalledRunAdmission::Fresh(_)))),
        "{again:?}"
    );
    assert_eq!(r.state()?, settled);
    Ok(())
}

/// A `Cancelled` permission whose local cancellation answered too late is also unspent.
#[test]
fn a_late_cancelled_permit_settles_the_refused_start_unconfirmed() -> Result<()> {
    let r = refused(2)?;
    r.s.ctrl
        .store
        .transact(|db| settle_for_fixture(db, BOOT, false))?;
    assert_eq!(r.project(r.unconfirmed(Some(BOOT)))?, Status::Interrupted);
    assert_eq!(r.project(r.unconfirmed(Some(BOOT)))?, Status::Interrupted);
    let settled = ("3:0:failed:0".to_owned(), "3".to_owned(), "0".to_owned());
    assert_eq!(r.state()?, settled);
    assert_eq!(r.s.vm_state(r.vm)?, "recovering");
    Ok(())
}

/// Every other unconfirmed Start still refuses and writes nothing: no boot (today's fence),
/// another boot, a reserved permission, an attempt naming the boot or only its operation, a
/// missing permission, one whose run identity differs, one whose writer lineage no longer
/// verifies, and one whose run is already released.
#[test]
fn every_other_unconfirmed_start_still_refuses() -> Result<()> {
    type Tamper = fn(&Refused) -> Result<RunSettlement>;
    let cases: [(&str, Tamper); 9] = [
        ("no boot", |r| Ok(r.unconfirmed(None))),
        ("another boot", |r| Ok(r.unconfirmed(Some([0xC6; 16])))),
        ("reserved permit", |r| {
            r.s.ctrl
                .store
                .transact(|db| settle_for_fixture(db, BOOT, true))?;
            Ok(r.unconfirmed(Some(BOOT)))
        }),
        ("attempt names the boot", |r| {
            r.attempt(BOOT, [0x5d; 16])?;
            Ok(r.unconfirmed(Some(BOOT)))
        }),
        ("attempt names the operation", |r| {
            r.attempt([0x5e; 16], r.start.operation.id)?;
            Ok(r.unconfirmed(Some(BOOT)))
        }),
        ("missing permit", |r| {
            r.sql("DELETE FROM linux_test_start_permit_v1", [])?;
            Ok(r.unconfirmed(Some(BOOT)))
        }),
        ("mismatched permit", |r| {
            r.s.ctrl.store.transact(|db| {
                db.execute_batch(
                    "CREATE TEMP TABLE p AS SELECT * FROM linux_test_start_permit_v1;
                     DELETE FROM linux_test_start_permit_v1;
                     UPDATE p SET worker=X'5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f';
                     INSERT INTO linux_test_start_permit_v1 SELECT * FROM p;
                     DROP TABLE p;",
                )?;
                Ok(())
            })?;
            Ok(r.unconfirmed(Some(BOOT)))
        }),
        ("unverifiable writer lineage", |r| {
            r.sql("UPDATE linux_test_writer_v1 SET binding=zeroblob(32)", [])?;
            Ok(r.unconfirmed(Some(BOOT)))
        }),
        ("run already released", |r| {
            let act = r.start.operation.receipt.activity_id;
            r.sql("UPDATE linux_test_run_v1 SET release_owner=?1", [act])?;
            Ok(r.unconfirmed(Some(BOOT)))
        }),
    ];
    for (tag, (what, tamper)) in (3_u8..).zip(cases) {
        let r = refused(tag)?;
        let settlement = tamper(&r)?;
        let before = r.state()?;
        assert!(
            before.0.starts_with("0:-:") && before.0.ends_with(":1"),
            "{what}: {before:?}"
        );
        assert!(r.project(settlement).is_err(), "{what}");
        assert_eq!(r.state()?, before, "{what}: nothing written");
        assert_ne!(r.s.vm_state(r.vm)?, "recovering", "{what}");
    }
    Ok(())
}
