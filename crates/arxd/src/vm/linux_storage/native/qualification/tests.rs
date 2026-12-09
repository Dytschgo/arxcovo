#![forbid(unsafe_code)]

use super::*;
use crate::vm::Refusal;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
};

const DENIED: Denied = Denied(Refusal::CleanupUnconfirmed);

/// One claim in the typed-effects model.
#[derive(Clone, Copy, Debug)]
pub(in crate::vm::linux_storage) struct Claim {
    pub(in crate::vm::linux_storage) allocation: Allocation,
    pub(in crate::vm::linux_storage) named: Option<(ObjectIdentity, u64)>,
    pub(in crate::vm::linux_storage) unlinked: u64,
    /// A prepared slot directory still present in the claim.
    pub(in crate::vm::linux_storage) slot: bool,
    pub(in crate::vm::linux_storage) released: bool,
    pub(in crate::vm::linux_storage) owner: Option<ReleaseOwner>,
}

impl Claim {
    pub(in crate::vm::linux_storage) fn empty(allocation: Allocation, owner: ReleaseOwner) -> Self {
        Self {
            allocation,
            named: None,
            unlinked: 0,
            slot: false,
            released: true,
            owner: Some(owner),
        }
    }
}

pub(in crate::vm::linux_storage) struct Staged {
    count: Rc<Cell<u64>>,
    leak: bool,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.leak {
            self.count.set(self.count.get() - 1);
        }
    }
}

/// A typed `StorageEffects` model: anonymous staged objects are charged
/// until their descriptor closes, named objects until removed, and every
/// call is recorded with the scope it touched.
pub(in crate::vm::linux_storage) struct Disk {
    pub(in crate::vm::linux_storage) claims: RefCell<HashMap<Id, Claim>>,
    pub(in crate::vm::linux_storage) touched: RefCell<Vec<(&'static str, Id)>>,
    pub(in crate::vm::linux_storage) failing: RefCell<Vec<&'static str>>,
    /// Remaining `(bytes, objects)` headroom above the baseline.
    pub(in crate::vm::linux_storage) headroom: Cell<(u64, u64)>,
    pub(in crate::vm::linux_storage) enforce: Cell<bool>,
    pub(in crate::vm::linux_storage) leak_staged: Cell<bool>,
    pub(in crate::vm::linux_storage) keep_unlinked: Cell<bool>,
    pub(in crate::vm::linux_storage) foreign_publish: Cell<bool>,
    staged: Rc<Cell<u64>>,
    next: Cell<u8>,
}

impl Disk {
    pub(in crate::vm::linux_storage) fn new(headroom: (u64, u64)) -> Self {
        Self {
            claims: RefCell::new(HashMap::new()),
            touched: RefCell::new(Vec::new()),
            failing: RefCell::new(Vec::new()),
            headroom: Cell::new(headroom),
            enforce: Cell::new(true),
            leak_staged: Cell::new(false),
            keep_unlinked: Cell::new(false),
            foreign_publish: Cell::new(false),
            staged: Rc::new(Cell::new(0)),
            next: Cell::new(1),
        }
    }

    pub(in crate::vm::linux_storage) fn insert(&self, scope: ClaimScope, claim: Claim) {
        self.claims.borrow_mut().insert(scope.id, claim);
    }

    pub(in crate::vm::linux_storage) fn claim(&self, scope: Id) -> Option<Claim> {
        self.claims.borrow().get(&scope).copied()
    }

    pub(in crate::vm::linux_storage) fn scopes_touched(&self) -> Vec<Id> {
        let mut scopes: Vec<Id> = self.touched.borrow().iter().map(|&(_, id)| id).collect();
        scopes.sort_unstable();
        scopes.dedup();
        scopes
    }

    fn op(&self, name: &'static str, scope: Id) -> Result<(), Denied> {
        self.touched.borrow_mut().push((name, scope));
        if self.failing.borrow().contains(&name) {
            return Err(DENIED);
        }
        Ok(())
    }

    pub(in crate::vm::linux_storage) fn with<T>(
        &self,
        name: &'static str,
        allocation: Allocation,
        scope: ClaimScope,
        change: impl FnOnce(&mut Claim) -> Result<T, Denied>,
    ) -> Result<T, Denied> {
        self.op(name, scope.id)?;
        let mut claims = self.claims.borrow_mut();
        let claim = claims.get_mut(&scope.id).ok_or(DENIED)?;
        if claim.allocation != allocation {
            return Err(DENIED);
        }
        change(claim)
    }
}

impl StorageEffects for Disk {
    type Staged = Staged;

    fn check(&self, _: [u8; 32]) -> Result<(), Denied> {
        Ok(())
    }

    fn stage_empty(&mut self, scope: ClaimScope) -> Result<(Staged, ObjectIdentity), Denied> {
        self.op("stage", scope.id)?;
        if !self.claims.borrow().contains_key(&scope.id) {
            return Err(DENIED);
        }
        self.staged.set(self.staged.get() + 1);
        let id = self.next.get();
        self.next
            .set(id.checked_add(1).expect("a few staged objects per test"));
        let staged = Staged {
            count: Rc::clone(&self.staged),
            leak: self.leak_staged.get(),
        };
        Ok((staged, ObjectIdentity([id; 16])))
    }

    fn publish(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        staged: Staged,
        identity: ObjectIdentity,
    ) -> Result<(), Denied> {
        let foreign = self.foreign_publish.get();
        self.with("publish", allocation, scope, |claim| {
            if claim.named.is_some() {
                return Err(DENIED);
            }
            let named = if foreign {
                ObjectIdentity([0xee; 16])
            } else {
                identity
            };
            claim.named = Some((named, 0));
            Ok(())
        })?;
        drop(staged);
        Ok(())
    }

    fn write(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        identity: ObjectIdentity,
        data: &[u8],
    ) -> Result<(), Denied> {
        let blocks = u64::try_from(data.len()).unwrap().div_ceil(4096) * 4096;
        self.with("write", allocation, scope, |claim| match &mut claim.named {
            Some((found, bytes)) if *found == identity => {
                *bytes += blocks;
                Ok(())
            }
            _ => Err(DENIED),
        })
    }

    fn check_admission(&self) -> Result<(), Denied> {
        Err(DENIED)
    }

    fn bind_reservation(&self, _: WriterEpoch, _: Allocation) -> Result<(), Denied> {
        Err(DENIED)
    }

    fn check_headroom(&self, bytes: u64, objects: u64) -> Result<(), Denied> {
        self.op("headroom", [0; 16])?;
        let (free_bytes, free_objects) = self.headroom.get();
        if self.enforce.get() && (bytes > free_bytes || objects > free_objects) {
            return Err(DENIED);
        }
        Ok(())
    }

    fn check_empty_plan(&self, _: ClaimScope) -> Result<(), Denied> {
        Err(DENIED)
    }

    fn select_scope(&self, _: Allocation) -> Result<ClaimScope, Denied> {
        Err(DENIED)
    }

    fn check_scope(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.with("scope", allocation, scope, |_| Ok(()))
    }

    fn check_released(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.with("released", allocation, scope, |claim| {
            claim.released.then_some(()).ok_or(DENIED)
        })
    }

    fn presence(&self, allocation: Allocation, scope: ClaimScope) -> Result<Presence, Denied> {
        self.with("presence", allocation, scope, |claim| {
            Ok(claim
                .named
                .map_or(Presence::Absent, |(id, bytes)| Presence::Owned(id, bytes)))
        })
    }

    fn observe_allocation(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<ClaimAllocation, Denied> {
        let staged = self.staged.get();
        self.with("observe", allocation, scope, |claim| {
            if !claim.released {
                return Err(DENIED);
            }
            let named = claim.named.map_or(0, |(_, bytes)| bytes);
            Ok(ClaimAllocation {
                live_objects: staged + u64::from(claim.named.is_some()) + u64::from(claim.slot),
                charged_bytes: named + claim.unlinked,
            })
        })
    }

    fn remove(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        expected: ObjectIdentity,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        let keep = self.keep_unlinked.get();
        self.with("remove", allocation, scope, |claim| match claim.named {
            Some((found, bytes))
                if found == expected && claim.released && claim.owner == Some(owner) =>
            {
                claim.named = None;
                if keep {
                    claim.unlinked += bytes;
                }
                Ok(())
            }
            _ => Err(DENIED),
        })
    }

    fn verify_disposal_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.with("disposal-owner", allocation, scope, |claim| {
            (claim.owner == Some(owner)).then_some(()).ok_or(DENIED)
        })
    }

    fn sync_parent(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.with("sync", allocation, scope, |_| Ok(()))
    }
}

const OWNER: ReleaseOwner = ReleaseOwner {
    activity: 61,
    route: ReleaseRoute::Staging,
    boot: None,
};

fn plan() -> ProbePlan {
    ProbePlan {
        designated: [51; 16],
        claim: Allocation {
            operation: [52; 16],
            generation: [53; 16],
            activity: 54,
            vars: [55; 16],
            key: [56; 16],
        },
        scope: ClaimScope {
            id: [51; 16],
            gid: 1030,
            anchor: [57; 16],
            baseline_objects: 1,
            baseline_bytes: 4096,
        },
        limits: QuotaLimits {
            objects: 5,
            bytes: 16_384,
        },
        owner: 1000,
        prior_epoch: 3,
        charge_bytes: 8192,
        over_budget_bytes: 12_289,
        cleanup: OWNER,
    }
}

fn disk(plan: &ProbePlan) -> Disk {
    let disk = Disk::new((12_288, 4));
    disk.insert(plan.scope, Claim::empty(plan.claim, OWNER));
    disk
}

struct Custody {
    stamps: RefCell<Vec<WriterStamp>>,
    cleanup: Cell<CleanupState>,
}

const STAMP: WriterStamp = WriterStamp {
    owner: 1000,
    epoch: WriterEpoch {
        binding: [10; 32],
        number: 4,
    },
    lease: [41; 16],
};

impl Custody {
    fn steady() -> Self {
        Self {
            stamps: RefCell::new(Vec::new()),
            cleanup: Cell::new(CleanupState::Settled(OWNER.activity)),
        }
    }
}

impl ProbeCustody for Custody {
    /// Returns queued stamps first, then the steady stamp.
    fn stamp(&self) -> Result<WriterStamp, Denied> {
        let mut queued = self.stamps.borrow_mut();
        Ok(if queued.is_empty() {
            STAMP
        } else {
            queued.remove(0)
        })
    }

    fn cleanup(&self, owner: ReleaseOwner) -> Result<CleanupState, Denied> {
        if owner != OWNER {
            return Err(DENIED);
        }
        Ok(self.cleanup.get())
    }
}

#[test]
fn a_clean_probe_issues_lh03_only_after_returning_to_the_baseline() {
    let plan = plan();
    let mut disk = disk(&plan);
    let receipt = run(&plan, &mut disk, &Custody::steady()).unwrap();
    assert_eq!(receipt.claim(), (plan.claim, plan.scope));
    assert_eq!(receipt.writer(), STAMP);
    assert_eq!(receipt.cleanup_activity(), OWNER.activity);
    let (charged, refused) = receipt.charges();
    assert_eq!(charged.live_objects, 1);
    assert_eq!(charged.charged_bytes, 8192);
    assert_eq!(refused, 12_289);
    let claim = disk.claim(plan.scope.id).unwrap();
    assert_eq!((claim.named, claim.unlinked), (None, 0));
    // Only the designated claim and the scope-free headroom query.
    assert_eq!(disk.scopes_touched(), vec![[0; 16], plan.scope.id]);
    let ops: Vec<_> = disk.touched.borrow().iter().map(|&(op, _)| op).collect();
    for (step, op) in ["stage", "publish", "write", "remove", "sync"]
        .into_iter()
        .enumerate()
    {
        assert!(ops.contains(&op), "missing step {step}: {op}");
    }
    // The refusal was a reservation request only: no write ever exceeded
    // the predeclared bounded charge.
    assert_eq!(ops.iter().filter(|&&op| op == "write").count(), 1);
}

#[test]
fn malformed_or_undesignated_plans_are_refused_before_any_effect() {
    let base = plan();
    let mut designated_elsewhere = base;
    designated_elsewhere.designated = [99; 16];
    let mut unbounded = base;
    unbounded.charge_bytes = MAX_PROBE_BYTES + 4096;
    let mut unaligned = base;
    unaligned.charge_bytes = 4095;
    let mut admissible = base;
    admissible.over_budget_bytes = 12_288;
    let mut fill = base;
    fill.over_budget_bytes = INNER_CEILING + 1;
    let mut stop_owner = base;
    stop_owner.cleanup.route = ReleaseRoute::Stop;
    let mut no_owner = base;
    no_owner.owner = 0;
    for bad in [
        designated_elsewhere,
        unbounded,
        unaligned,
        admissible,
        fill,
        stop_owner,
        no_owner,
    ] {
        let mut disk = disk(&base);
        assert_eq!(
            run(&bad, &mut disk, &Custody::steady()),
            Err(ProbeFailure::Refused(Step::Plan))
        );
        assert!(disk.touched.borrow().is_empty());
    }
}

#[test]
fn an_unenforced_limit_or_stale_writer_fails_without_any_allocation() {
    let plan = plan();
    let mut disk = disk(&plan);
    disk.enforce.set(false);
    assert_eq!(
        run(&plan, &mut disk, &Custody::steady()),
        Err(ProbeFailure::Refused(Step::OverBudget))
    );
    assert!(!disk.touched.borrow().iter().any(|&(op, _)| op == "stage"));

    let mut disk = self::disk(&plan);
    let custody = Custody::steady();
    custody.stamps.borrow_mut().push(WriterStamp {
        epoch: WriterEpoch {
            number: 2,
            ..STAMP.epoch
        },
        ..STAMP
    });
    assert_eq!(
        run(&plan, &mut disk, &custody),
        Err(ProbeFailure::Refused(Step::Writer))
    );
    let custody = Custody::steady();
    custody.stamps.borrow_mut().push(WriterStamp {
        owner: 1001,
        ..STAMP
    });
    assert_eq!(
        run(&plan, &mut disk, &custody),
        Err(ProbeFailure::Refused(Step::Writer))
    );
    assert!(disk.touched.borrow().is_empty());
}

#[test]
fn ambiguous_cleanup_retains_the_charge_and_withholds_the_receipt() {
    let plan = plan();
    for state in [
        CleanupState::Pending,
        CleanupState::Unknown,
        CleanupState::Settled(62),
    ] {
        let mut disk = disk(&plan);
        let custody = Custody::steady();
        custody.cleanup.set(state);
        assert_eq!(
            run(&plan, &mut disk, &custody),
            Err(ProbeFailure::Retained(Step::Cleanup))
        );
    }

    let mut disk = disk(&plan);
    disk.keep_unlinked.set(true);
    assert_eq!(
        run(&plan, &mut disk, &Custody::steady()),
        Err(ProbeFailure::Retained(Step::Baseline))
    );
    assert_eq!(disk.claim(plan.scope.id).unwrap().unlinked, 8192);

    let mut disk = self::disk(&plan);
    disk.failing.borrow_mut().push("sync");
    assert_eq!(
        run(&plan, &mut disk, &Custody::steady()),
        Err(ProbeFailure::Retained(Step::Cleanup))
    );
}

#[test]
fn interrupted_staging_must_release_its_unlinked_charge_on_reopen() {
    let plan = plan();
    let mut disk = disk(&plan);
    disk.leak_staged.set(true);
    assert_eq!(
        run(&plan, &mut disk, &Custody::steady()),
        Err(ProbeFailure::Retained(Step::Reopen))
    );
    assert!(!disk.touched.borrow().iter().any(|&(op, _)| op == "publish"));
}

#[test]
fn recovery_must_reopen_the_exact_same_object_and_writer() {
    let plan = plan();
    let mut disk = disk(&plan);
    disk.foreign_publish.set(true);
    assert_eq!(
        run(&plan, &mut disk, &Custody::steady()),
        Err(ProbeFailure::Retained(Step::Recovery))
    );
    assert!(!disk.touched.borrow().iter().any(|&(op, _)| op == "remove"));

    let mut disk = self::disk(&plan);
    let custody = Custody::steady();
    custody.stamps.borrow_mut().extend([
        STAMP,
        WriterStamp {
            epoch: WriterEpoch {
                number: 5,
                ..STAMP.epoch
            },
            ..STAMP
        },
    ]);
    assert_eq!(
        run(&plan, &mut disk, &custody),
        Err(ProbeFailure::Retained(Step::Writer))
    );
}
