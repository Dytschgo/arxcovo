//! Installed single storage-aware admission: the committed reservation resumes at
//! `begin_preparation`, and every physical edge holds a revocable effect grant.
#![forbid(unsafe_code)]

use super::super::*;
use crate::{
    store::vm::installed_linux::InstalledStorageAdmission,
    vm::{InstalledCreateAdmission, InstalledCreatePlan, installed_linux_tests::Setup},
};
use std::cell::RefCell;

fn admit(s: &Setup, storage: &dyn InstalledStorageAdmission) -> InstalledCreatePlan {
    let req = s.request([0x91; 16], 9);
    let admission = s
        .ctrl
        .installed_admit_create(&s.scope, &req, storage, |_| Ok(()))
        .unwrap()
        .unwrap();
    let InstalledCreateAdmission::Fresh(plan) = admission else {
        panic!("fresh installed admission");
    };
    plan
}

fn allocation_of(plan: &InstalledCreatePlan) -> Allocation {
    Allocation {
        operation: plan.operation.id,
        generation: plan.slots.disk.generation,
        activity: plan.operation.receipt.activity_id,
        vars: plan.slots.vars.key,
        key: plan.slots.disk.key,
    }
}

fn rows(store: &crate::store::vm::VmStore) -> (i64, i64, String) {
    store
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT (SELECT count(*) FROM linux_test_allocation_v1),
                        (SELECT count(*) FROM linux_test_preparation_v1),
                        (SELECT state FROM linux_test_allocation_v1)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap()
}

#[test]
fn crash_after_admission_commit_resumes_at_begin_preparation() {
    let s = Setup::open().unwrap();
    let store = s.ctrl.compose_store();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let plan = {
        let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
        let charge = s.request([0x91; 16], 9).disk.total().unwrap();
        admit(&s, &InstalledReservation::new(&writer, charge))
        // The worker dies here: its writer and guard are gone before any preparation edge.
    };
    let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
    let allocation = allocation_of(&plan);
    let session = begin_admitted_preparation(&writer, allocation, NOW, || Ok(())).unwrap();
    assert_eq!(rows(store), (1, 1, "preparing".to_owned()));
    let ran = Cell::new(0);
    session
        .effect(session.key(), &mut || {
            ran.set(ran.get() + 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(ran.get(), 1);
    // The resumed row is never planned again, and a mismatched key cannot re-open it.
    assert_eq!(rows(store), (1, 1, "preparing".to_owned()));
    let wrong = Allocation {
        activity: allocation.activity + 1,
        ..allocation
    };
    assert!(begin_admitted_preparation(&writer, wrong, NOW, || Ok(())).is_err());
    drop(session);
    // Once a member is journaled the row belongs to recovery, not to a fresh resume.
    store
        .transact(|db| {
            db.execute("UPDATE linux_test_preparation_v1 SET root=zeroblob(52)", [])?;
            Ok(())
        })
        .unwrap();
    assert!(begin_admitted_preparation(&writer, allocation, NOW, || Ok(())).is_err());
}

#[test]
fn revoke_between_authorize_and_rename_blocks_publication_and_keeps_charge() {
    struct Token<'a>(&'a RefCell<Vec<&'static str>>);
    impl Drop for Token<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push("release");
        }
    }
    let s = Setup::open().unwrap();
    let store = s.ctrl.compose_store();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
    let charge = s.request([0x91; 16], 9).disk.total().unwrap();
    let plan = admit(&s, &InstalledReservation::new(&writer, charge));
    let revoked = Cell::new(false);
    let log = RefCell::new(Vec::new());
    let grant = || {
        if revoked.get() {
            anyhow::bail!("grant revoked");
        }
        log.borrow_mut().push("acquire");
        Ok(Token(&log))
    };
    let session = begin_admitted_preparation(&writer, allocation_of(&plan), NOW, grant).unwrap();
    session
        .effect(session.key(), &mut || {
            log.borrow_mut().push("syscall");
            Ok(())
        })
        .unwrap();
    // The token is held through the syscall and released only after it.
    assert_eq!(*log.borrow(), ["acquire", "syscall", "release"]);

    // Authorization already passed; revocation now lands before the rename edge.
    revoked.set(true);
    let renamed = Cell::new(false);
    assert!(
        session
            .effect(session.key(), &mut || {
                renamed.set(true);
                Ok(())
            })
            .is_err()
    );
    assert!(!renamed.get());
    assert!(
        session
            .checkpoint(session.key(), Checkpoint::Root(preparation_id(7)))
            .is_err()
    );
    assert_eq!(log.borrow().len(), 3);
    // Nothing is published and the full charge stays held by the admitted allocation.
    assert_eq!(rows(store), (1, 1, "preparing".to_owned()));
    assert_eq!(writer.charged_bytes().unwrap(), charge);
}
