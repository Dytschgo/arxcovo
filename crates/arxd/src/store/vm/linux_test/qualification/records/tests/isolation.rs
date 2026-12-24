//! Every ordinary consumer of the shared VM rows, one at a time: none lists, replays, claims
//! or changes a private reservation. The same rows without their V24 marker are the control.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    store::vm::{expiry_claims, ledger::operation_expiry_needs_clock_advance, recovery::recover},
    vm::{Admission, DashboardCatalog, Operation, Refusal, Request, installed_linux_tests::Setup},
};
use std::fmt::Write as _;

const FAR: i64 = 200_000_000;
const STAGING: &str = "UPDATE vm_instances SET state=4, cleanup_route='staging'";
const UNMARK: &str = "DELETE FROM linux_test_qualification_v1";

/// Whether the consumer exposed or claimed the reservation.
type Consumer = fn(&Connection, &Reservation) -> Result<bool>;

fn replay(db: &Connection, key: Id, issued_at_ms: i64) -> Result<bool> {
    let binding = Binding {
        principal: "alice",
        key: RequestId { key, issued_at_ms },
        subject: Subject::Template(TEMPLATE, [9; 32]),
        action: Action::Clone as i64,
    };
    Ok(matches!(
        binding.replay(db, issued_at_ms, false)?,
        Ok(Some(_))
    ))
}

const CONSUMERS: [(&str, &str, Consumer); 13] = [
    ("abandoned artifacts", "", |db, _| {
        vm::artifacts::abandon_inactive(db, None)?;
        Ok(false)
    }),
    ("startup recovery of a creation", "", |db, _| {
        recover(db, FAR)?;
        Ok(false)
    }),
    (
        "startup recovery of a run",
        "UPDATE vm_instances SET state=2",
        |db, _| {
            recover(db, FAR)?;
            Ok(false)
        },
    ),
    ("expiry of a creation", "", |db, _| {
        Ok(!expiry_claims(db, FAR)?.is_empty())
    }),
    (
        "expiry of a run",
        "UPDATE vm_instances SET state=2",
        |db, _| Ok(!expiry_claims(db, FAR)?.is_empty()),
    ),
    ("unclaimed staging cleanup", STAGING, |db, _| {
        Ok(!expiry_claims(db, FAR)?.is_empty())
    }),
    ("failed clone fence", STAGING, |db, _| {
        vm::has_failed_clone_cleanup(db)
    }),
    (
        "cleanup queue",
        "UPDATE vm_instances SET state=4, cleanup_route='staging',
         cleanup_id=(SELECT activity FROM linux_test_qualification_v1)",
        |db, _| Ok(!vm::cleanup_kinds(db)?.is_empty()),
    ),
    ("request replay", "", |db, record| {
        let key = db.query_row(
            "SELECT request_key FROM vm_operations WHERE operation_id=?1",
            [record.operation],
            |row| row.get(0),
        )?;
        replay(db, key, NOW)
    }),
    (
        "replay window",
        "UPDATE vm_operations SET status=1",
        |db, _| replay(db, [38; 16], FAR),
    ),
    ("operation poll", "", |db, record| {
        Ok(operation_status(db, "alice", record.operation, NOW)?.is_some())
    }),
    (
        "operation poll clock",
        "UPDATE vm_operations SET status=1",
        |db, record| operation_expiry_needs_clock_advance(db, "alice", record.operation, FAR),
    ),
    ("VM listing", "", |db, _| {
        Ok(!vm_status_rows(db, "alice", None, None, 20, NOW, None)?.is_empty())
    }),
];

/// Every shared row of the reservation, column by column.
fn shared_rows(db: &Connection, vm: Id) -> Result<Vec<String>> {
    let mut seen = Vec::new();
    for table in [
        "vm_instances WHERE id=?1",
        "activity WHERE vm=?1",
        "vm_operations WHERE vm=?1",
        "vm_disk_claims WHERE vm=?1",
        "vm_generations WHERE vm_id=?1",
        "vm_artifacts WHERE generation_id IN (SELECT id FROM vm_generations WHERE vm_id=?1)",
    ] {
        let mut statement = db.prepare(&format!("SELECT * FROM {table}"))?;
        let columns = statement.column_count();
        let mut rows = statement.query([vm])?;
        while let Some(row) = rows.next()? {
            let mut text = table.to_owned();
            for column in 0..columns {
                write!(text, "|{:?}", row.get_ref(column)?)?;
            }
            seen.push(text);
        }
    }
    seen.sort();
    Ok(seen)
}

#[test]
fn no_ordinary_consumer_lists_replays_claims_or_changes_a_private_reservation() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    seed(&store)?;
    let record = reserve_at(&store, 49, SCOPE)?;
    store.transact(|db| {
        for (name, arrange, consume) in CONSUMERS {
            for private in [true, false] {
                db.execute_batch("SAVEPOINT consumer")?;
                db.execute_batch(arrange)?;
                if !private {
                    db.execute_batch(UNMARK)?;
                }
                let before = shared_rows(db, record.vm)?;
                assert_eq!(before.len(), 7, "{name}");
                let exposed = consume(db, &record)?;
                let changed = shared_rows(db, record.vm)? != before;
                assert_eq!(exposed || changed, !private, "{name}, private={private}");
                db.execute_batch("ROLLBACK TO consumer; RELEASE consumer")?;
            }
        }
        Ok(())
    })?;

    let catalog = DashboardCatalog::open(dir.path())?;
    let listed = || -> Result<[usize; 2]> {
        Ok([None, Some(record.vm)].map(|id| catalog.list(id, NOW).unwrap().len()))
    };
    assert_eq!(listed()?, [0, 0], "dashboard");
    store.transact(|db| Ok(db.execute_batch(UNMARK)?))?;
    assert_eq!(listed()?, [1, 1], "dashboard control");
    Ok(())
}

#[test]
fn the_controller_neither_finds_a_private_vm_nor_reuses_its_identity() -> Result<()> {
    let setup = Setup::open()?;
    let (ctrl, store) = (&setup.ctrl, setup.ctrl.store_for_test());
    let principal = setup.scope.principal.as_str();
    let reserved = |id| {
        store.transact(|db| {
            reserve(
                db,
                &Reserve {
                    pin: &PreparationPin {
                        deadline_utc_ms: 200_000_000_000_000,
                        ..input(id)
                    },
                    journal: JOURNAL,
                    scope: SCOPE,
                    charge: 8192,
                    template: setup.scope.template_id,
                    recipe: [0x33; 32],
                    principal,
                    now: NOW,
                },
            )
        })
    };
    let admit = |vm, key, operation| -> Result<Option<Refusal>> {
        let like = setup.request(vm, key);
        let request = Request {
            principal,
            request_id: like.request_id,
            vm,
            disk: like.disk,
            operation,
        };
        Ok(match ctrl.admit(&request, like.host, like.resources)? {
            Admission::Refused(reason) => Some(reason),
            _ => None,
        })
    };
    let extend = |vm, key| -> Result<Option<Refusal>> {
        let request = setup.request(vm, key).request_id;
        Ok(ctrl.extend_lease(principal, vm, request, 3_600)?.err())
    };

    // A finished reservation keeps its VM identity out of use.
    let used = reserved(61)?;
    store.transact(|db| cancel(db, used, NOW))?;
    let clone = || Operation::Clone {
        template: setup.scope.template_id,
        lease_seconds: Some(3_600),
    };
    assert_eq!(admit(used.vm, 1, clone())?, Some(Refusal::Busy));

    let live = reserved(62)?;
    assert_eq!(
        admit(live.vm, 2, Operation::Start)?,
        Some(Refusal::NotFound)
    );
    assert_eq!(extend(live.vm, 3)?, Some(Refusal::NotFound));

    store.transact(|db| Ok(db.execute_batch(UNMARK)?))?;
    assert_eq!(admit(live.vm, 4, Operation::Start)?, Some(Refusal::Busy));
    assert_ne!(extend(live.vm, 5)?, Some(Refusal::NotFound));
    assert_eq!(admit(used.vm, 6, clone())?, None);
    Ok(())
}

/// Ordinary recovery runs right after the open, so a private marker whose public half is
/// missing or differs must stop the open first.
#[test]
fn a_reservation_without_its_exact_operation_stops_the_open_before_recovery() -> Result<()> {
    for damage in [
        "",
        "DELETE FROM vm_operations",
        "UPDATE vm_operations SET vm=randomblob(16)",
        "UPDATE vm_operations SET activity_id=activity_id+1",
        "UPDATE vm_operations SET binding_kind='vm'",
        "UPDATE vm_operations SET action=2",
    ] {
        let dir = private_temp();
        let store = VmStore::open(dir.path(), NOW)?;
        seed(&store)?;
        reserve_at(&store, 50, SCOPE)?;
        store.transact(|db| {
            db.execute_batch("PRAGMA ignore_check_constraints=ON")?;
            Ok(db.execute_batch(damage)?)
        })?;
        drop(store);
        let refused = VmStore::open(dir.path(), FAR).err().map(|e| e.to_string());
        let expected =
            (!damage.is_empty()).then_some("qualification reservation ledger is incomplete");
        assert_eq!(refused.as_deref(), expected, "{damage}");
    }
    Ok(())
}
