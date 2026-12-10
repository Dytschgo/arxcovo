//! Store-backed writer selection, epoch drift and the atomic turnover gate.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::native::sweep::fixture::Fixture;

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
        epoch: prior,
        journal: f.enrollment.journal_binding(),
        boot: f.enrollment.boot,
    };
    store.read_only(|db| stable.check(db)).unwrap();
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
fn probe_bootstrap_reuses_its_session_and_turnover_selects_the_vm_anchor() {
    use crate::{
        service::application::tests::private_temp,
        vm::linux_storage::{
            clone::writer::CloneLayout, native::installed::custody::anchor::find_anchor,
        },
    };
    use rustix::fs::fstat;
    use std::{
        fs::{self, File},
        os::fd::AsFd,
    };

    let f = Fixture::new();
    let journal = f.enrollment.journal_binding();
    let dir = private_temp();
    fs::create_dir(dir.path().join("probe")).unwrap();
    fs::create_dir(dir.path().join("vm")).unwrap();
    let workspace = File::open(dir.path()).unwrap();
    let inode = |name| {
        fstat(File::open(dir.path().join(name)).unwrap())
            .unwrap()
            .st_ino
    };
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
    let hold = |scope: ClaimScope, vm_scope: ClaimScope| {
        // The fixture supplies the group/identity facts, with real no-follow descriptor opens.
        let (expected, gid) = if scope.anchor == probe.anchor {
            ("probe", probe.gid)
        } else {
            ("vm", vm_scope.gid)
        };
        assert_eq!(scope.gid, gid);
        find_anchor(
            workspace.as_fd(),
            |_| Ok(true),
            |fd| Ok(fstat(fd).unwrap().st_ino == inode(expected)),
        )
        .unwrap()
        .0
    };
    assert_eq!(hold(bootstrap.scope, probe).as_bytes(), b"probe");
    assert!(bootstrap.reusable_for(target(), || Ok(())));
    assert!(!bootstrap.reusable_for(target(), || Err(UNCONFIRMED.into())));

    let writer = f.writer();
    let allocation = f.reserve(&writer, CloneLayout::Flat).allocation();
    let vm = target();
    assert_eq!(vm.allocation, Some(allocation));
    assert_ne!(vm.scope.gid, probe.gid);
    assert_ne!(vm.scope.anchor, probe.anchor);
    assert!(!bootstrap.reusable_for(vm, || panic!("different scope cannot reuse a writer")));
    assert_eq!(hold(vm.scope, vm.scope).as_bytes(), b"vm");
}
