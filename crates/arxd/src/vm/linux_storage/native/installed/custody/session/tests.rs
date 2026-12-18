//! Store-backed writer selection, epoch drift and the atomic turnover gate.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::{
    clone::writer::StorageWriter,
    native::sweep::fixture::{DISK, Fixture},
};

mod composed;
mod grant_cell;
pub(super) mod p1;
mod qualification;
mod settlement;
mod turnover_gate;

#[test]
fn gated_acquire_preserves_epoch_for_every_open_phase_including_quarantine() {
    let f = Fixture::new();
    let store = f.store();
    GuestLedger::open_private(store).unwrap();
    let prior = f.writer().epoch();
    let acquire = || {
        StorageWriter::acquire_gated(
            store,
            &f.enrollment,
            &f.workspace,
            &&f.model,
            no_open_attempt,
        )
    };

    for phase in (0..=12).chain([15]) {
        store
            .transact(|db| {
                db.execute("DELETE FROM linux_test_guest_attempt_v1", [])?;
                db.execute(
                    "INSERT INTO linux_test_guest_attempt_v1 VALUES
                 (1,?1,'owner',?1,?1,?1,?1,?1,1,?2,1,0,0,0,X'0102')",
                    params![[1u8; 16], phase],
                )?;
                Ok(())
            })
            .unwrap();
        let Err(error) = acquire() else {
            panic!("phase {phase} permitted turnover")
        };
        assert!(matches!(
            error.downcast_ref::<Denied>(),
            Some(Denied(crate::vm::Refusal::CleanupUnconfirmed))
        ));
        assert_eq!(f.model.writer_epoch(), Some(prior));
    }

    store
        .transact(|db| {
            db.execute(
                "UPDATE linux_test_guest_attempt_v1 SET phase=14, active_slot=NULL",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let next = acquire().unwrap().epoch();
    assert_eq!(next.number, prior.number + 1);

    let stable = WriterBinding {
        identity: [9; 32],
        epoch: next,
        journal: f.enrollment.journal_binding(),
        boot: f.enrollment.boot,
    };
    store.read_only(|db| stable.check(db)).unwrap();
    let superseded = WriterBinding {
        epoch: prior,
        ..stable
    };
    assert!(store.read_only(|db| superseded.check(db)).is_err());
    store
        .transact(|db| {
            db.execute("UPDATE linux_test_writer_v1 SET boot_id=?1", [[2u8; 16]])?;
            Ok(())
        })
        .unwrap();
    assert!(store.read_only(|db| stable.check(db)).is_err());
}

#[test]
fn settled_allocation_stops_selecting_its_assignment() {
    use crate::vm::linux_storage::clone::writer::CloneLayout;

    let f = Fixture::new();
    let writer = f.writer();
    let journal = f.enrollment.journal_binding();
    let allocation = f.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let target = f
        .store()
        .read_only(|db| held_target(db, journal))
        .unwrap()
        .unwrap();
    assert_eq!(target.allocation, Some(allocation));
    assert!(f.store().read_only(|db| held_target(db, [0; 32])).is_err());
    f.store()
        .transact(|db| {
            db.execute(
                "UPDATE linux_test_allocation_v1 SET state='settled', held_generation=NULL",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(
        f.store()
            .read_only(|db| held_target(db, journal))
            .unwrap()
            .is_none()
    );
}

#[test]
fn bootstrap_selects_the_probe_then_the_held_vm_with_its_distinct_anchor() {
    use crate::vm::linux_storage::clone::writer::CloneLayout;

    let f = Fixture::new();
    let journal = f.enrollment.journal_binding();
    let probe = ClaimScope {
        id: [1; 16],
        gid: 2999,
        anchor: [2; 16],
        baseline_objects: 1,
        baseline_bytes: 4096,
    };
    let target = || {
        f.store()
            .read_only(|db| Target::read(db, journal, probe))
            .unwrap()
    };

    let bootstrap = target();
    assert_eq!(bootstrap.scope, probe);
    assert!(bootstrap.allocation.is_none());
    assert!(bootstrap == target());

    let writer = f.writer();
    let allocation = f.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let vm = target();
    assert_eq!(vm.allocation, Some(allocation));
    assert_ne!(vm.scope.gid, probe.gid);
    assert_ne!(vm.scope.anchor, probe.anchor);
    assert!(bootstrap != vm);
}

#[test]
fn guarded_commit_can_finish_while_helper_qualification_is_outstanding() {
    use std::{sync::mpsc, time::Duration};

    let fixture = Fixture::new();
    let store = fixture.store();
    let journal = fixture.enrollment.journal_binding();
    let probe = ClaimScope {
        id: [1; 16],
        gid: 2999,
        anchor: [2; 16],
        baseline_objects: 1,
        baseline_bytes: 4096,
    };
    let (entered, ready) = mpsc::channel();
    let (completed, release) = mpsc::channel();
    let timeout = Duration::from_secs(5);
    std::thread::scope(|scope| {
        let work = scope.spawn(move || {
            with_startup_target(store, journal, probe, |target| {
                assert!(target.allocation.is_none());
                entered.send(())?;
                release.recv_timeout(timeout)?;
                Ok(())
            })
        });
        ready.recv_timeout(timeout).unwrap();
        store
            .transact_guarded(
                |_| Ok(()),
                |db| {
                    assert!(held_target(db, journal)?.is_none());
                    Ok(())
                },
            )
            .unwrap();
        completed.send(()).unwrap();
        work.join().unwrap().unwrap();
    });
}

#[test]
fn failed_qualification_preserves_the_predecessor_epoch_and_held_allocation() {
    use crate::vm::linux_storage::clone::writer::CloneLayout;

    let fixture = Fixture::new();
    let writer = fixture.writer();
    let epoch = writer.epoch();
    let allocation = fixture.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let store = fixture.store();
    let journal = fixture.enrollment.journal_binding();
    let previous_boot = [91; 16];
    store
        .transact(|db| {
            db.execute(
                "UPDATE linux_test_writer_v1 SET boot_id=?1",
                [previous_boot],
            )?;
            Ok(())
        })
        .unwrap();
    let held = store
        .read_only(|db| held_target(db, journal))
        .unwrap()
        .unwrap();
    assert!(
        with_startup_target(store, journal, held.scope, |selected| -> Result<()> {
            assert_eq!(selected.allocation, Some(allocation));
            Err(UNCONFIRMED.into())
        })
        .is_err()
    );
    store
        .read_only(|db| {
            assert!(held_target(db, journal)?.is_some_and(|selected| selected == held));
            assert_eq!(
                db.query_row(
                    "SELECT boot_id,epoch FROM linux_test_writer_v1 WHERE singleton=1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?,
                (previous_boot, epoch.number),
            );
            Ok(())
        })
        .unwrap();
}
