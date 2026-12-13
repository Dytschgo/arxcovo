//! Pin the V24 writer in the same guarded store transaction as its epoch and
//! grant, as live custody does. A refused pin, or a commit guard that refuses
//! after a matching pin, must leave none of them behind. The attested start,
//! the reservation and its charge must survive a reopen.
use super::super::super::qualification::assigned;
use super::*;
use crate::{
    store::vm::{count, disk_bytes},
    vm::linux_storage::clone::writer::{CloneLayout, record_plan},
};
use ledger::{PreparationPin, Reservation, Reserve, StartOutcome};
use rusqlite::OptionalExtension;

const NOW: i64 = 1_000;
const HELPER: Id = [82; 16];

/// The pinned writer columns, read without the writer and grant joins.
fn stored(db: &Connection, record: Reservation) -> Result<Option<WriterPin>> {
    Ok(db.query_row(
        "SELECT writer_helper,writer_boot,writer_binding,writer_epoch,writer_lease,writer_generation
         FROM linux_test_qualification_v1 WHERE preparation=?1",
        [record.id],
        |row| {
            let Some(helper) = row.get::<_, Option<Id>>(0)? else {
                return Ok(None);
            };
            Ok(Some(WriterPin {
                helper,
                boot: row.get(1)?,
                binding: row.get(2)?,
                epoch: row.get(3)?,
                lease: row.get(4)?,
                generation: row.get(5)?,
            }))
        },
    )?)
}

fn total_changes(db: &Connection) -> Result<i64> {
    Ok(db.query_row("SELECT total_changes()", [], |row| row.get(0))?)
}

/// Advance the epoch and record the grant as live custody does before it pins
/// the writer. Return the only pin that matches both.
fn grant_in(
    db: &Connection,
    store: &VmStore,
    fixture: &Fixture,
    a: Assignment,
    record: Reservation,
) -> Result<(WriterEpoch, WriterPin)> {
    let epoch = WriterEpoch::advance_gated_in(db, &fixture.enrollment, false, |_| Ok(()))?;
    let mut bound = a;
    bound.allocation = assigned(record).allocation;
    let grant = candidate(bound, 83, 1);
    SupervisorJournal(store).grant(StorageTx::within(db), &bound, grant)?;
    let pin = WriterPin {
        helper: HELPER,
        boot: a.enrollment.boot,
        binding: epoch.binding,
        epoch: epoch.number,
        lease: grant.pin.lease,
        generation: grant.pin.generation,
    };
    Ok((epoch, pin))
}

#[test]
fn v24_refused_writer_pin_rolls_back_its_epoch_and_grant_across_reopen() -> Result<()> {
    let dir = private_temp();
    let open = || VmStore::open(dir.path(), NOW);
    let fixture = Fixture::new();
    let stock = Setup::open()?;
    let mut a = assignment();
    a.enrollment.binding = fixture.enrollment.binding();
    a.enrollment.journal = fixture.enrollment.journal_binding();
    a.enrollment.boot = fixture.enrollment.boot;
    a.allocation = None;
    let scope = a.scope;
    let preparation = PreparationPin {
        id: [71; 16],
        nonce: [72; 32],
        stage: [73; 32],
        deployment: [74; 16],
        release: [75; 32],
        candidate: [76; 32],
        invocation: a.enrollment.invocation,
        boot: a.enrollment.boot,
        selection: 1,
        deadline_utc_ms: 5_000,
        deadline_monotonic_ms: 5_000,
    };
    // Commit the reservation and its attested start before any writer exists.
    let (record, attempt) = open()?.transact(|db| {
        let tpl = stock.scope.template_id;
        db.execute(
            "INSERT INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
             VALUES(?1,1,?2,?3,?4,4096)",
            params![tpl, [78_u8; 32], [79_u8; 32], [80_u8; 32]],
        )?;
        let record = ledger::reserve(
            db,
            &Reserve {
                pin: &preparation,
                journal: a.enrollment.journal,
                scope: ledger::QualificationScope {
                    id: scope.id,
                    gid: scope.gid,
                    anchor: scope.anchor,
                    objects: scope.baseline_objects,
                    bytes: scope.baseline_bytes,
                },
                charge: 8192,
                template: tpl,
                recipe: [78; 32],
                principal: &stock.scope.principal,
                now: NOW,
            },
        )?;
        let attempt = StartAttempt {
            preparation: record.id,
            boot: a.enrollment.boot,
            scope: scope.id,
            supervisor: a.enrollment.invocation,
            challenge: [81; 16],
        };
        ledger::begin_start(db, attempt)?;
        ledger::resolve_start(db, attempt, StartOutcome::Started(HELPER))?;
        Ok((record, attempt))
    })?;
    let started = Some((attempt, StartOutcome::Started(HELPER)));
    // Everything a refused pin must leave exactly as committed.
    let unchanged = || -> Result<Option<i64>> {
        open()?.read_only(|db| {
            assert_eq!(ledger::reservation(db, record.id)?, Some(record));
            assert_eq!(ledger::start_attempt(db, record.id)?, started);
            assert_eq!(disk_bytes(db)?, Some(12288));
            assert_eq!(stored(db, record)?, None);
            assert!(ledger::writer_pin(db, record).is_err());
            assert_eq!(
                count(db, "SELECT count(*) FROM linux_test_grant_v1", [])?,
                0
            );
            assert!(held_target(db, record.journal)?.is_none());
            Ok(db
                .query_row("SELECT epoch FROM linux_test_writer_v1", [], |row| {
                    row.get(0)
                })
                .optional()?)
        })
    };
    let epoch = unchanged()?;
    let mut tried = Vec::new();
    // Live custody pins inside `transact_guarded`, whose commit guard runs only
    // once the whole pin transaction has succeeded.
    let guarded = Cell::new(0);
    let guard = |_: &Connection| -> Result<()> {
        guarded.set(guarded.get() + 1);
        Ok(())
    };

    // A helper, boot or scope other than the attested start's is refused
    // before the UPDATE, so the commit guard never runs.
    for field in ["helper", "boot", "scope"] {
        let store = open()?;
        let refused = store
            .transact_guarded(
                |db| {
                    let (_, pin) = grant_in(db, &store, &fixture, a, record)?;
                    tried.push(pin.epoch);
                    let before = total_changes(db)?;
                    let (target, wrong) = match field {
                        "helper" => (
                            record,
                            WriterPin {
                                helper: [90; 16],
                                ..pin
                            },
                        ),
                        "boot" => (
                            record,
                            WriterPin {
                                boot: [91; 16],
                                ..pin
                            },
                        ),
                        _ => {
                            let mut other = record;
                            other.scope.id = [92; 16];
                            (other, pin)
                        }
                    };
                    assert_ne!((target, wrong), (record, pin), "{field}");
                    let error = ledger::commit_writer_pin(db, target, wrong).unwrap_err();
                    assert_eq!(total_changes(db)?, before, "{field}");
                    assert_eq!(stored(db, record)?, None, "{field}");
                    Err::<(), _>(error)
                },
                guard,
            )
            .unwrap_err();
        assert_eq!(
            refused.to_string(),
            "qualification writer differs from the attested start",
            "{field}"
        );
        drop(store);
        assert_eq!(unchanged()?, epoch, "{field}");
    }
    assert_eq!(guarded.get(), 0);

    // A generation or binding absent from the grant and writer rows passes the
    // start check and is written. Only the joined readback refuses it, after
    // the UPDATE, so the whole transaction must roll back.
    for field in ["generation", "binding"] {
        let store = open()?;
        let refused = store
            .transact_guarded(
                |db| {
                    let (_, pin) = grant_in(db, &store, &fixture, a, record)?;
                    tried.push(pin.epoch);
                    let wrong = if field == "generation" {
                        WriterPin {
                            generation: pin.generation + 1,
                            ..pin
                        }
                    } else {
                        WriterPin {
                            binding: [0xee; 32],
                            ..pin
                        }
                    };
                    assert_ne!(wrong, pin);
                    let error = ledger::commit_writer_pin(db, record, wrong).unwrap_err();
                    assert_eq!(stored(db, record)?, Some(wrong), "{field}");
                    // The refusal is the joined readback's own, however
                    // specific that diagnostic becomes.
                    let readback = ledger::writer_pin(db, record).unwrap_err();
                    assert_eq!(error.to_string(), readback.to_string(), "{field}");
                    Err::<(), _>(error)
                },
                guard,
            )
            .unwrap_err();
        assert_ne!(
            refused.to_string(),
            "qualification writer differs from the attested start",
            "{field}"
        );
        drop(store);
        assert_eq!(unchanged()?, epoch, "{field}");
    }
    assert_eq!(guarded.get(), 0);

    // The commit guard sees a matching pin that passed its readback. If the
    // guard then refuses, the pin, epoch and grant all roll back.
    let store = open()?;
    let refused = store
        .transact_guarded(
            |db| {
                let (_, pin) = grant_in(db, &store, &fixture, a, record)?;
                tried.push(pin.epoch);
                ledger::commit_writer_pin(db, record, pin)?;
                Ok(pin)
            },
            |db| -> Result<()> {
                guarded.set(guarded.get() + 1);
                let pin = ledger::writer_pin(db, record)?;
                assert_eq!(stored(db, record)?, Some(pin));
                anyhow::bail!("writer authority expired before commit")
            },
        )
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "writer authority expired before commit"
    );
    assert_eq!(guarded.get(), 1);
    drop(store);
    assert_eq!(unchanged()?, epoch);

    // The matching pin commits with the same epoch and grant generation that
    // each refused attempt saw, then holds the planned allocation.
    let store = open()?;
    let pin = store.transact_guarded(
        |db| {
            let (writer, pin) = grant_in(db, &store, &fixture, a, record)?;
            assert_eq!(pin.epoch, epoch.map_or(1, |number| number + 1));
            assert_eq!(tried, [pin.epoch; 6]);
            ledger::commit_writer_pin(db, record, pin)?;
            ledger::materialize(db, record)?;
            record_plan(
                db,
                record.journal,
                writer,
                assigned(record).allocation.unwrap(),
                scope,
                record.charge,
                CloneLayout::Flat,
            )?;
            Ok(pin)
        },
        guard,
    )?;
    assert_eq!(guarded.get(), 2);
    drop(store);
    open()?.read_only(|db| {
        let materialized = Reservation {
            phase: Phase::Materialized,
            ..record
        };
        assert_eq!(ledger::reservation(db, record.id)?, Some(materialized));
        assert_eq!(ledger::writer_pin(db, materialized)?, pin);
        assert_eq!(stored(db, record)?, Some(pin));
        assert_eq!(ledger::start_attempt(db, record.id)?, started);
        assert_eq!(disk_bytes(db)?, Some(12288));
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM linux_test_grant_v1 WHERE lease=?1 AND generation=?2",
                params![pin.lease, pin.generation]
            )?,
            1
        );
        assert!(held_target(db, record.journal)? == Some(assigned(record)));
        assert_eq!(
            count(
                db,
                "SELECT count(*) FROM linux_test_allocation_v1
                 WHERE state='pending' AND held_generation=?1 AND writer_epoch=?2",
                params![record.slots.disk.generation, pin.epoch]
            )?,
            1
        );
        Ok(())
    })
}
