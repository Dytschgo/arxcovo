use super::super::{BoundFailure, BoundIntent, BoundStores, guard_id};
use super::{FAULT, SQL, probe};
use crate::cluster::startup_plan::{Owner, tests::objects};
use std::{
    cell::Cell,
    fs::File,
    path::{Path, PathBuf},
};

// These fixtures mutate the owned operation, never fabricate its error.
pub(super) fn real_failure(
    owner: &mut Owner,
    point: &'static str,
    intent: BoundIntent,
    expected: BoundFailure,
    both: bool,
) -> usize {
    SQL.with(|n| n.set(0));
    FAULT.with(|f| *f.borrow_mut() = Some((point, false)));
    let stores = BoundStores::acquire(owner, intent);
    FAULT.with(|f| *f.borrow_mut() = None);
    assert_eq!(stores.status(), Err(expected), "{point}");
    probe(&stores.owner.plan.state, "cluster-owner", true);
    probe(&stores.owner.plan.state, "cluster-state", true);
    if both {
        probe(&stores.owner.plan.state, "cluster-log", true);
    }
    match point {
        "sqlite-open" => {
            assert!(stores.pending.guard.is_some());
            assert!(stores.pending.db.is_none());
            assert!(stores.opens.is_empty());
        }
        "mismatch" => {
            assert!(stores.pending.guard.is_some());
            assert!(stores.pending.db.is_some());
            assert_eq!(stores.opens.len(), 1);
            let actual = guard_id(
                &File::open(sqlite_open_path_for_witness(&stores.owner.plan.state)).unwrap(),
            )
            .unwrap();
            assert_ne!(
                actual,
                guard_id(stores.pending.guard.as_ref().unwrap()).unwrap()
            );
        }
        "staging" => {
            assert!(stores.state.is_some() && stores.log.is_some());
            assert_eq!(stores.opens.len(), 2);
        }
        _ => {
            assert!(stores.pending.bound.is_some());
            assert_eq!(stores.state.is_some(), both);
        }
    }
    let sql = SQL.with(Cell::get);
    drop(stores);
    probe(&owner.plan.state, "cluster-owner", true);
    probe(&owner.plan.state, "cluster-state", false);
    if both {
        probe(&owner.plan.state, "cluster-log", false);
    }
    let before = objects(&owner.plan.state);
    let retry = BoundStores::acquire(owner, intent);
    assert_eq!(retry.first_failure(), Some(expected));
    assert_eq!(retry.accesses, 0);
    assert!(retry.opens.is_empty());
    drop(retry);
    assert_eq!(before, objects(&owner.plan.state));
    assert_eq!(SQL.with(Cell::get), sql);
    sql
}
fn sqlite_open_path_for_witness(dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        dir.join("different.sqlite3")
    }
    #[cfg(unix)]
    {
        dir.join("cluster-state.sqlite3")
    }
}
