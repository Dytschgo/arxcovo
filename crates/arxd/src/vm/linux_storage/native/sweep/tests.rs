#![forbid(unsafe_code)]

use super::{
    fixture::{Fixture, Guard, NOW, scope_of},
    *,
};
use crate::vm::{
    linux_preparation::PreparationCleanup,
    linux_storage::clone::writer::{ObjectIdentity, StorageEffects},
    template::linux_prepare::{
        TestSlot, slot_path,
        tests::{Fixture as RunnerAssets, limits, write_overlay},
    },
};
use std::{
    cell::{Cell, RefCell},
    fs,
};

struct Ledger {
    rows: RefCell<Vec<Candidate>>,
    asked: RefCell<Vec<([u8; 32], Id)>>,
    commits: RefCell<Vec<(Candidate, ReleaseOwner, Trigger)>>,
    accept: Cell<bool>,
}

impl Ledger {
    fn with(rows: &[Candidate]) -> Self {
        Self {
            rows: RefCell::new(rows.to_vec()),
            asked: RefCell::new(Vec::new()),
            commits: RefCell::new(Vec::new()),
            accept: Cell::new(true),
        }
    }
}

impl CleanupLedger for Ledger {
    fn candidates(&self, journal: [u8; 32], operation: Id) -> Result<Vec<Candidate>, Denied> {
        self.asked.borrow_mut().push((journal, operation));
        Ok(self.rows.borrow().clone())
    }

    fn commit(
        &self,
        target: &Candidate,
        owner: ReleaseOwner,
        trigger: Trigger,
    ) -> Result<i64, Denied> {
        if !self.accept.get() {
            return Err(UNCONFIRMED);
        }
        self.commits.borrow_mut().push((*target, owner, trigger));
        Ok(90)
    }
}

/// The failed clone's journal row and the request naming exactly it.
fn target(f: &Fixture, allocation: Allocation, owner: ReleaseOwner) -> Candidate {
    Candidate {
        journal: f.enrollment.journal_binding(),
        allocation,
        scope: scope_of(allocation),
        resource: Resource::TestClone,
        layout: CloneLayout::Flat,
        owner: Some(owner),
        settled: false,
    }
}

fn request_of(row: &Candidate, owner: ReleaseOwner) -> CleanupRequest {
    CleanupRequest {
        journal: row.journal,
        operation: row.allocation.operation,
        generation: row.allocation.generation,
        claim: row.scope.id,
        owner,
        trigger: Trigger::CreateFailure,
    }
}

/// A clone whose disk was staged, published and written before the clone
/// failed; its cleanup owner is designated through the ledger.
fn failed_clone(
    f: &Fixture,
    writer: &mut StorageWriter<'_, Guard<'_>>,
) -> (Candidate, ReleaseOwner, ObjectIdentity) {
    let clone = f.reserve(writer, CloneLayout::Flat);
    clone.allocate_disk(writer, b"partial disk").unwrap();
    let allocation = clone.allocation();
    let owner = f.designate(allocation);
    let named = f.model.named.get().unwrap();
    assert_eq!((named.allocation, named.reserved), (allocation, 4096));
    f.model.calls.borrow_mut().clear();
    (target(f, allocation, owner), owner, named.identity)
}

fn assert_retained(f: &Fixture, ledger: &Ledger, row: &Candidate) {
    assert!(f.model.named.get().is_some());
    assert!(f.model.removals.borrow().is_empty());
    assert!(!f.receipt(row.allocation));
    assert_eq!(f.journal_row().0, 1);
    assert!(ledger.commits.borrow().is_empty());
}

fn root() -> tempfile::TempDir {
    crate::service::application::tests::private_temp()
}

#[test]
fn a_flat_claim_is_disposed_only_by_the_writer_after_durable_intent() {
    let f = Fixture::new();
    let mut writer = f.writer();
    let (row, owner, identity) = failed_clone(&f, &mut writer);
    let ledger = Ledger::with(&[row]);
    let unused = root();
    let request = request_of(&row, owner);
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Ok(Outcome::Settled(90))
    );
    // The model unlinks only when the committed journal already names this
    // owner and object as the disposal intent.
    assert_eq!(*f.model.removals.borrow(), vec![(identity, owner)]);
    assert!(f.model.named.get().is_none());
    assert!(f.receipt(row.allocation));
    assert_eq!(f.journal_row().0, 0);
    assert_eq!(f.model.scopes_touched(), vec![row.scope.id]);
    assert_eq!(
        *ledger.asked.borrow(),
        vec![(row.journal, row.allocation.operation)]
    );
    assert_eq!(
        *ledger.commits.borrow(),
        vec![(row, owner, Trigger::CreateFailure)]
    );

    // A lost tombstone reply replays from the durable receipt alone.
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Ok(Outcome::Settled(90))
    );
    assert_eq!(f.model.removals.borrow().len(), 1);
    assert_eq!(ledger.commits.borrow().len(), 2);
}

#[test]
fn a_removal_without_journaled_intent_is_refused_by_the_fence() {
    let f = Fixture::new();
    let mut writer = f.writer();
    let (row, owner, identity) = failed_clone(&f, &mut writer);
    assert_eq!(f.model.disposal_intent(row.allocation.operation), None);
    assert!(
        writer
            .guard
            .remove(row.allocation, row.scope, identity, owner)
            .is_err()
    );
    assert!(f.model.named.get().is_some());
    assert!(f.model.removals.borrow().is_empty());
}

#[test]
fn a_writer_replaced_by_a_later_acquisition_never_unlinks() {
    let f = Fixture::new();
    let mut stale = f.writer();
    let (row, owner, _) = failed_clone(&f, &mut stale);
    let ledger = Ledger::with(&[row]);
    let unused = root();
    f.model.expire_custody();
    let mut current = f.writer();
    assert!(current.epoch().number > stale.epoch().number);
    let request = request_of(&row, owner);
    assert_eq!(
        sweep(&request, &ledger, &mut stale, unused.path(), NOW),
        Err(Halt::Refused)
    );
    assert_retained(&f, &ledger, &row);
    assert_eq!(f.journal_row(), (1, false, false));
    assert!(f.model.calls.borrow().is_empty());
    drop(stale);

    // A superseded guard refuses the same way.
    f.model.lost.set(true);
    assert_eq!(
        sweep(&request, &ledger, &mut current, unused.path(), NOW),
        Err(Halt::Refused)
    );
    assert_retained(&f, &ledger, &row);
    // The refused writer stays invalidated; only a fresh acquisition settles.
    f.model.lost.set(false);
    assert_eq!(
        sweep(&request, &ledger, &mut current, unused.path(), NOW),
        Err(Halt::Refused)
    );
    drop(current);
    let mut fresh = f.writer();
    assert_eq!(
        sweep(&request, &ledger, &mut fresh, unused.path(), NOW),
        Ok(Outcome::Settled(90))
    );
    assert!(f.receipt(row.allocation));
}

#[test]
fn a_mismatched_object_identity_is_refused_without_unlinking() {
    let f = Fixture::new();
    let mut writer = f.writer();
    let (row, owner, _) = failed_clone(&f, &mut writer);
    let ledger = Ledger::with(&[row]);
    let unused = root();
    let request = request_of(&row, owner);
    f.model.substitute.set(true);
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Err(Halt::Retained)
    );
    assert_retained(&f, &ledger, &row);
    // The owner is pinned, but no disposal intent was journaled.
    assert_eq!(f.journal_row(), (1, true, false));
    assert!(!f.model.calls.borrow().iter().any(|&(op, _)| op == "remove"));

    f.model.substitute.set(false);
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Ok(Outcome::Settled(90))
    );
    assert_eq!(f.model.removals.borrow().len(), 1);
}

#[test]
fn leftover_prepared_members_are_disposed_through_the_preparation_fence() {
    let f = Fixture::new();
    let data = root();
    *f.model.preparation_root.borrow_mut() = Some(data.path().to_owned());
    let mut writer = f.writer();
    let clone = f.reserve(&writer, CloneLayout::Prepared);
    let allocation = clone.allocation();
    let session = clone.begin_preparation(&writer, NOW).unwrap();
    let key = session.key();
    let assets = RunnerAssets::new();
    let slot = TestSlot::create(data.path(), key, &session).unwrap();
    slot.prepare_clone(
        assets.golden_asset(),
        assets.vars_asset(),
        limits(),
        write_overlay,
    )
    .unwrap();
    // The clone fails before handoff and leaves its members behind.
    drop(slot);
    drop(session);
    let path = slot_path(data.path(), key.generation).unwrap();
    assert!(fs::read_dir(&path).unwrap().count() >= 2);
    let owner = f.designate(allocation);
    f.model.calls.borrow_mut().clear();
    let row = Candidate {
        layout: CloneLayout::Prepared,
        ..target(&f, allocation, owner)
    };
    let ledger = Ledger::with(&[row]);
    let request = CleanupRequest {
        trigger: Trigger::Startup,
        ..request_of(&row, owner)
    };

    // An unrecorded entry keeps every member and the full charge.
    let stray = path.join("stray");
    fs::write(&stray, b"x").unwrap();
    assert_eq!(
        sweep(&request, &ledger, &mut writer, data.path(), NOW),
        Err(Halt::Retained)
    );
    assert!(path.exists() && !f.receipt(allocation));
    assert!(ledger.commits.borrow().is_empty());
    fs::remove_file(stray).unwrap();

    assert_eq!(
        sweep(&request, &ledger, &mut writer, data.path(), NOW),
        Ok(Outcome::Settled(90))
    );
    assert!(!path.exists());
    assert!(f.receipt(allocation));
    assert_eq!(f.journal_row().0, 0);
    assert!(f.model.removals.borrow().is_empty());
    assert_eq!(f.model.scopes_touched(), vec![row.scope.id]);
    assert_eq!(ledger.commits.borrow()[0].2, Trigger::Startup);
    let cleanup = PreparationSession::new(&writer, allocation, NOW);
    assert!(matches!(
        cleanup.claim_released(key).unwrap(),
        crate::vm::linux_preparation::CleanupClaim::Settled(found) if found == key
    ));
}

#[test]
fn rows_outside_the_request_or_journal_refuse_before_any_storage_effect() {
    let f = Fixture::new();
    let mut writer = f.writer();
    let (row, owner, _) = failed_clone(&f, &mut writer);
    let unused = root();
    let other = ReleaseOwner {
        activity: owner.activity + 100,
        ..owner
    };
    let mut cases = vec![
        vec![Candidate {
            journal: [12; 32],
            ..row
        }],
        vec![Candidate {
            allocation: Allocation {
                operation: [5; 16],
                ..row.allocation
            },
            ..row
        }],
        vec![Candidate { owner: None, ..row }],
        vec![Candidate {
            owner: Some(other),
            ..row
        }],
        vec![row, row],
        vec![row; MAX_ROWS + 1],
    ];
    for resource in [Resource::Static, Resource::Backup, Resource::Qualification] {
        cases.push(vec![Candidate { resource, ..row }]);
    }
    let request = request_of(&row, owner);
    for rows in cases {
        let ledger = Ledger::with(&rows);
        assert_eq!(
            sweep(&request, &ledger, &mut writer, unused.path(), NOW),
            Err(Halt::Refused)
        );
        assert_retained(&f, &ledger, &row);
        assert!(f.model.calls.borrow().is_empty());
    }

    // Rows naming the request but disagreeing with the writer's journal:
    // another scope, the wrong layout, or an undesignated owner.
    let regid = Candidate {
        scope: ClaimScope {
            gid: row.scope.gid + 1,
            ..row.scope
        },
        ..row
    };
    let prepared = Candidate {
        layout: CloneLayout::Prepared,
        ..row
    };
    let undesignated = Candidate {
        owner: Some(other),
        ..row
    };
    for (bad, owner) in [(regid, owner), (prepared, owner), (undesignated, other)] {
        let ledger = Ledger::with(&[bad]);
        let request = request_of(&bad, owner);
        assert_eq!(
            sweep(&request, &ledger, &mut writer, unused.path(), NOW),
            Err(Halt::Refused)
        );
        assert_retained(&f, &ledger, &row);
        assert!(f.model.calls.borrow().is_empty());
    }
    let foreign = CleanupRequest {
        journal: [12; 32],
        ..request
    };
    let ledger = Ledger::with(&[row]);
    assert_eq!(
        sweep(&foreign, &ledger, &mut writer, unused.path(), NOW),
        Err(Halt::Refused)
    );
    assert!(ledger.asked.borrow().is_empty());
}

#[test]
fn other_generations_of_the_operation_and_settled_rows_are_left_alone() {
    let f = Fixture::new();
    let mut writer = f.writer();
    let (row, owner, _) = failed_clone(&f, &mut writer);
    let unused = root();
    let retried = Candidate {
        allocation: Allocation {
            generation: [13; 16],
            ..row.allocation
        },
        ..row
    };
    let request = request_of(&row, owner);
    let ledger = Ledger::with(&[retried]);
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Ok(Outcome::Nothing)
    );
    let settled = Ledger::with(&[Candidate {
        settled: true,
        ..row
    }]);
    assert_eq!(
        sweep(&request, &settled, &mut writer, unused.path(), NOW),
        Ok(Outcome::AlreadySettled)
    );
    assert_retained(&f, &settled, &row);
    assert!(f.model.calls.borrow().is_empty());
}

#[test]
fn a_stop_owner_or_an_unreleased_worker_never_disposes() {
    let f = Fixture::new();
    let mut writer = f.writer();
    let (row, owner, _) = failed_clone(&f, &mut writer);
    let unused = root();
    let ledger = Ledger::with(&[row]);
    let stop = CleanupRequest {
        owner: ReleaseOwner {
            route: ReleaseRoute::Stop,
            ..owner
        },
        ..request_of(&row, owner)
    };
    assert_eq!(
        sweep(&stop, &ledger, &mut writer, unused.path(), NOW),
        Err(Halt::Refused)
    );
    assert!(ledger.asked.borrow().is_empty());

    f.model.busy.set(true);
    assert_eq!(
        sweep(
            &request_of(&row, owner),
            &ledger,
            &mut writer,
            unused.path(),
            NOW
        ),
        Err(Halt::Refused)
    );
    let ops: Vec<_> = f.model.calls.borrow().iter().map(|&(op, _)| op).collect();
    assert_eq!(ops, ["scope", "released"]);
    assert_retained(&f, &ledger, &row);
    assert_eq!(f.journal_row(), (1, false, false));
}

#[test]
fn usage_not_back_at_baseline_or_a_refused_tombstone_retains_the_charge() {
    let f = Fixture::new();
    let mut writer = f.writer();
    let (row, owner, _) = failed_clone(&f, &mut writer);
    let unused = root();
    let ledger = Ledger::with(&[row]);
    let request = request_of(&row, owner);

    // The leaf is unlinked but a held descriptor keeps its bytes charged.
    f.model.keep_unlinked.set(true);
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Err(Halt::Retained)
    );
    assert_eq!(f.model.unlinked.get(), 4096);
    assert!(!f.receipt(row.allocation));
    assert_eq!(f.journal_row(), (1, true, true));
    assert!(ledger.commits.borrow().is_empty());

    // Once the descriptor closes, the parent directory sync must still
    // succeed before the journaled intent can settle the absent leaf.
    f.model.keep_unlinked.set(false);
    f.model.unlinked.set(0);
    f.model.failing.borrow_mut().push("sync");
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Err(Halt::Retained)
    );
    f.model.failing.borrow_mut().clear();
    assert!(!f.receipt(row.allocation));
    assert_eq!(f.journal_row().0, 1);

    // The canonical receipt is durable but the tombstone is refused.
    ledger.accept.set(false);
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Err(Halt::Retained)
    );
    assert!(f.receipt(row.allocation));
    ledger.accept.set(true);
    assert_eq!(
        sweep(&request, &ledger, &mut writer, unused.path(), NOW),
        Ok(Outcome::Settled(90))
    );
    assert_eq!(f.model.removals.borrow().len(), 1);
}

#[test]
fn select_refuses_rows_outside_the_request_without_storage() {
    let allocation = Allocation {
        operation: [1; 16],
        generation: [2; 16],
        activity: 3,
        vars: [4; 16],
        key: [5; 16],
    };
    let owner = ReleaseOwner {
        activity: 71,
        route: ReleaseRoute::Staging,
        boot: None,
    };
    let row = Candidate {
        journal: [11; 32],
        allocation,
        scope: scope_of(allocation),
        resource: Resource::TestClone,
        layout: CloneLayout::Flat,
        owner: Some(owner),
        settled: false,
    };
    let request = request_of(&row, owner);
    assert_eq!(select(&request, &[row]).ok(), Some(Some(row)));
    assert!(select(&request, &[row, row]).is_err());
    assert!(select(&request, &[row; MAX_ROWS + 1]).is_err());
    let elsewhere = Candidate {
        scope: ClaimScope {
            id: [9; 16],
            ..row.scope
        },
        ..row
    };
    assert_eq!(select(&request, &[elsewhere]).ok(), Some(None));
}
