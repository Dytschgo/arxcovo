#![forbid(unsafe_code)]

use super::*;
use crate::vm::{
    ArtifactEvidence,
    linux_preparation::{Checkpoint, PreparationLeaf},
    linux_storage::{
        clone::writer::ObjectIdentity,
        native::qualification::tests::{Claim, Disk},
        preparation::PreparationPhase,
    },
};
use std::cell::{Cell, RefCell};

/// Prepared-claim members are removed by the preparation session; the
/// model exposes only the release-owner check and slot absence.
impl PreparedStorage for Disk {
    fn inspect_prepared(
        &self,
        _: Allocation,
        _: ClaimScope,
        _: Checkpoint,
        _: PreparationPhase,
    ) -> Result<Id, Denied> {
        Err(UNCONFIRMED)
    }

    fn check_preparation_usage(
        &self,
        _: Allocation,
        _: ClaimScope,
        _: &[(Checkpoint, Id)],
        _: PreparationPhase,
    ) -> Result<(), Denied> {
        Err(UNCONFIRMED)
    }

    fn verify_prepared_artifact(
        &self,
        _: Allocation,
        _: ClaimScope,
        _: PreparationLeaf,
        _: ArtifactEvidence,
    ) -> Result<(), Denied> {
        Err(UNCONFIRMED)
    }

    fn verify_release_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.with("release-owner", allocation, scope, |claim| {
            (claim.released && claim.owner == Some(owner))
                .then_some(())
                .ok_or(UNCONFIRMED)
        })
    }

    fn sync_preparation_absence(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<(), Denied> {
        self.with("slot-absent", allocation, scope, |claim| {
            (!claim.slot).then_some(()).ok_or(UNCONFIRMED)
        })
    }
}

const JOURNAL: [u8; 32] = [11; 32];
const OWNER: ReleaseOwner = ReleaseOwner {
    activity: 71,
    route: ReleaseRoute::Staging,
    boot: None,
};

fn allocation(operation: u8, generation: u8) -> Allocation {
    Allocation {
        operation: [operation; 16],
        generation: [generation; 16],
        activity: i64::from(operation),
        vars: [generation ^ 0x40; 16],
        key: [generation ^ 0x80; 16],
    }
}

fn scope(id: u8) -> ClaimScope {
    ClaimScope {
        id: [id; 16],
        gid: 2000 + u32::from(id),
        anchor: [id ^ 0x20; 16],
        baseline_objects: 1,
        baseline_bytes: 4096,
    }
}

/// The failed clone the request names: operation 1, generation 2, claim 3.
fn target() -> Candidate {
    Candidate {
        journal: JOURNAL,
        allocation: allocation(1, 2),
        scope: scope(3),
        resource: Resource::TestClone,
        layout: CloneLayout::Flat,
        owner: Some(OWNER),
        settled: false,
    }
}

fn request() -> CleanupRequest {
    CleanupRequest {
        journal: JOURNAL,
        operation: [1; 16],
        generation: [2; 16],
        claim: [3; 16],
        owner: OWNER,
        trigger: Trigger::CreateFailure,
    }
}

fn named(allocation: Allocation, owner: ReleaseOwner, id: u8) -> Claim {
    Claim {
        named: Some((ObjectIdentity([id; 16]), 8192)),
        ..Claim::empty(allocation, owner)
    }
}

/// The target plus an unrelated VM's claim, a static resource and the
/// qualification claim, each holding a named object.
fn disk() -> Disk {
    let disk = Disk::new((1 << 20, 8));
    let other = ReleaseOwner {
        activity: 72,
        ..OWNER
    };
    disk.insert(scope(3), named(allocation(1, 2), OWNER, 0x33));
    disk.insert(scope(4), named(allocation(5, 6), other, 0x44));
    disk.insert(scope(7), named(allocation(8, 9), other, 0x77));
    disk.insert(scope(10), named(allocation(11, 12), other, 0xaa));
    disk
}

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

fn untouched_except_target(disk: &Disk) {
    for (id, object) in [(4, 0x44), (7, 0x77), (10, 0xaa)] {
        let claim = disk.claim([id; 16]).unwrap();
        assert_eq!(claim.named, Some((ObjectIdentity([object; 16]), 8192)));
    }
}

#[test]
fn a_scoped_flat_sweep_removes_only_its_claim_and_commits_one_tombstone() {
    let mut disk = disk();
    let ledger = Ledger::with(&[target()]);
    assert_eq!(
        sweep(&request(), &ledger, &mut disk),
        Ok(Outcome::Settled(90))
    );
    assert_eq!(disk.claim([3; 16]).unwrap().named, None);
    untouched_except_target(&disk);
    assert_eq!(disk.scopes_touched(), vec![[3; 16]]);
    assert_eq!(*ledger.asked.borrow(), vec![(JOURNAL, [1; 16])]);
    assert_eq!(
        *ledger.commits.borrow(),
        vec![(target(), OWNER, Trigger::CreateFailure)]
    );
}

#[test]
fn rows_outside_the_request_refuse_before_any_storage_effect() {
    let foreign_journal = Candidate {
        journal: [12; 32],
        ..target()
    };
    let foreign_operation = Candidate {
        allocation: allocation(5, 2),
        ..target()
    };
    let other_owner = Candidate {
        owner: Some(ReleaseOwner {
            activity: 72,
            ..OWNER
        }),
        ..target()
    };
    let unowned = Candidate {
        owner: None,
        ..target()
    };
    let mut cases = vec![
        vec![foreign_journal],
        vec![foreign_operation],
        vec![other_owner],
        vec![unowned],
        vec![target(), target()],
        vec![target(); MAX_ROWS + 1],
    ];
    for resource in [Resource::Static, Resource::Backup, Resource::Qualification] {
        cases.push(vec![Candidate {
            resource,
            ..target()
        }]);
    }
    for rows in cases {
        let mut disk = disk();
        let ledger = Ledger::with(&rows);
        assert_eq!(sweep(&request(), &ledger, &mut disk), Err(Halt::Refused));
        assert!(disk.touched.borrow().is_empty());
        assert!(ledger.commits.borrow().is_empty());
        assert_eq!(
            disk.claim([3; 16]).unwrap().named.map(|(_, b)| b),
            Some(8192)
        );
        untouched_except_target(&disk);
    }
}

#[test]
fn other_generations_and_claims_of_the_operation_are_left_alone() {
    let retried = Candidate {
        allocation: allocation(1, 13),
        scope: scope(4),
        ..target()
    };
    let mut disk = disk();
    let ledger = Ledger::with(&[retried]);
    assert_eq!(sweep(&request(), &ledger, &mut disk), Ok(Outcome::Nothing));
    assert!(disk.touched.borrow().is_empty());

    let ledger = Ledger::with(&[retried, target()]);
    assert_eq!(
        sweep(&request(), &ledger, &mut disk),
        Ok(Outcome::Settled(90))
    );
    assert_eq!(disk.scopes_touched(), vec![[3; 16]]);
    untouched_except_target(&disk);
}

#[test]
fn a_stop_owner_or_an_unreleased_worker_never_disposes() {
    let mut disk = disk();
    let ledger = Ledger::with(&[target()]);
    let stop = CleanupRequest {
        owner: ReleaseOwner {
            route: ReleaseRoute::Stop,
            ..OWNER
        },
        ..request()
    };
    assert_eq!(sweep(&stop, &ledger, &mut disk), Err(Halt::Refused));
    assert!(ledger.asked.borrow().is_empty());

    let mut live = disk.claim([3; 16]).unwrap();
    live.released = false;
    disk.insert(scope(3), live);
    assert_eq!(sweep(&request(), &ledger, &mut disk), Err(Halt::Refused));
    let ops: Vec<_> = disk.touched.borrow().iter().map(|&(op, _)| op).collect();
    assert_eq!(ops, ["scope", "released"]);
    assert!(disk.claim([3; 16]).unwrap().named.is_some());
}

#[test]
fn usage_not_back_at_baseline_retains_the_charge_without_a_tombstone() {
    let mut disk = disk();
    disk.keep_unlinked.set(true);
    let ledger = Ledger::with(&[target()]);
    assert_eq!(sweep(&request(), &ledger, &mut disk), Err(Halt::Retained));
    assert!(ledger.commits.borrow().is_empty());

    // A hidden charge beside the named object is never guessed away.
    let mut disk = self::disk();
    let mut hidden = disk.claim([3; 16]).unwrap();
    hidden.unlinked = 4096;
    disk.insert(scope(3), hidden);
    assert_eq!(sweep(&request(), &ledger, &mut disk), Err(Halt::Refused));
    assert!(!disk.touched.borrow().iter().any(|&(op, _)| op == "remove"));

    let mut disk = self::disk();
    ledger.accept.set(false);
    assert_eq!(sweep(&request(), &ledger, &mut disk), Err(Halt::Retained));
    assert!(ledger.commits.borrow().is_empty());
}

#[test]
fn a_prepared_claim_commits_only_after_its_slot_is_gone() {
    let prepared = Candidate {
        layout: CloneLayout::Prepared,
        ..target()
    };
    let ledger = Ledger::with(&[prepared]);
    let mut disk = disk();
    let mut slot = Claim::empty(allocation(1, 2), OWNER);
    slot.slot = true;
    disk.insert(scope(3), slot);
    assert_eq!(sweep(&request(), &ledger, &mut disk), Err(Halt::Retained));
    assert!(ledger.commits.borrow().is_empty());

    slot.slot = false;
    disk.insert(scope(3), slot);
    let scheduled = CleanupRequest {
        trigger: Trigger::Scheduler,
        ..request()
    };
    assert_eq!(
        sweep(&scheduled, &ledger, &mut disk),
        Ok(Outcome::Settled(90))
    );
    assert_eq!(ledger.commits.borrow()[0].2, Trigger::Scheduler);
    assert!(!disk.touched.borrow().iter().any(|&(op, _)| op == "remove"));
    untouched_except_target(&disk);
}

#[test]
fn an_already_settled_row_is_idempotent_and_touches_nothing() {
    let mut disk = disk();
    let ledger = Ledger::with(&[Candidate {
        settled: true,
        ..target()
    }]);
    let startup = CleanupRequest {
        trigger: Trigger::Startup,
        ..request()
    };
    assert_eq!(
        sweep(&startup, &ledger, &mut disk),
        Ok(Outcome::AlreadySettled)
    );
    assert!(disk.touched.borrow().is_empty());
    assert!(ledger.commits.borrow().is_empty());
}
