#![forbid(unsafe_code)]

use super::*;
use crate::vm::{
    Refusal,
    linux_storage::{
        clone::writer::CloneLayout,
        native::sweep::fixture::{DISK, Fixture, HEADROOM, Model, NOW, scope_of},
    },
};
use std::cell::Cell;

const DENIED: Denied = Denied(Refusal::CleanupUnconfirmed);
const UID: u32 = 1000;
const CHARGE: u64 = 8192;

/// The supervisor journal's readback of the committed writer epoch.
struct Supervisor<'m> {
    model: &'m Model,
    owner: Cell<u32>,
    /// Keep answering with the first stamp observed: a stale readback.
    frozen: Cell<bool>,
    seen: Cell<Option<WriterStamp>>,
}

impl<'m> Supervisor<'m> {
    fn new(model: &'m Model) -> Self {
        Self {
            model,
            owner: Cell::new(UID),
            frozen: Cell::new(false),
            seen: Cell::new(None),
        }
    }
}

impl ProbeCustody for Supervisor<'_> {
    fn stamp(&self) -> Result<WriterStamp, Denied> {
        if self.frozen.get()
            && let Some(seen) = self.seen.get()
        {
            return Ok(seen);
        }
        let epoch = self.model.writer_epoch().ok_or(DENIED)?;
        let stamp = WriterStamp {
            owner: self.owner.get(),
            epoch,
            lease: [u8::try_from(epoch.number).unwrap(); 16],
        };
        self.seen.set(Some(stamp));
        Ok(stamp)
    }
}

/// Reserve the designated qualification claim through the shared VM
/// admission, then describe it as the host manifest would.
fn reserved(f: &Fixture) -> ProbePlan {
    let writer = f.writer();
    let claim = f.reserve(&writer, CloneLayout::Flat).allocation();
    let prior_epoch = writer.epoch().number;
    drop(writer);
    f.model.calls.borrow_mut().clear();
    f.model.headroom_requests.borrow_mut().clear();
    let scope = scope_of(claim);
    ProbePlan {
        designated: scope.id,
        claim,
        scope,
        limits: QuotaLimits {
            objects: scope.baseline_objects + HEADROOM.1,
            bytes: scope.baseline_bytes + HEADROOM.0,
        },
        owner: UID,
        prior_epoch,
        claim_bytes: DISK.total().unwrap(),
        charge_bytes: CHARGE,
        over_budget_bytes: HEADROOM.0 + 4096,
    }
}

fn probe(f: &Fixture, plan: &ProbePlan, supervisor: &Supervisor<'_>) -> Result<Lh03, ProbeFailure> {
    crate::vm::linux_test_admission::native::ledger::GuestLedger::open_private(f.store()).unwrap();
    let custody = &f.model;
    let storage = ProbeStorage {
        store: f.store(),
        enrollment: &f.enrollment,
        held: &f.workspace,
        custody: &custody,
    };
    run(plan, &storage, supervisor, NOW)
}

fn ops(model: &Model) -> Vec<&'static str> {
    model.calls.borrow().iter().map(|&(op, _)| op).collect()
}

/// Nothing staged, journaled or removed.
fn nothing_allocated(f: &Fixture, plan: &ProbePlan) {
    assert!(!ops(&f.model).contains(&"stage"));
    assert_eq!(f.journal_row().0, 0);
    assert!(f.model.named.get().is_none() && f.model.removals.borrow().is_empty());
    assert!(!f.receipt(plan.claim));
}

/// The charge stays journaled and held; no receipt is issued.
fn charge_retained(f: &Fixture, plan: &ProbePlan) {
    assert_eq!(f.journal_row().0, 1);
    assert!(!f.receipt(plan.claim));
}

#[test]
fn a_clean_probe_issues_lh03_only_after_recovering_the_reopened_claim() {
    let f = Fixture::new();
    let plan = reserved(&f);
    let supervisor = Supervisor::new(&f.model);
    let receipt = probe(&f, &plan, &supervisor).unwrap();
    assert_eq!(receipt.claim(), (plan.claim, plan.scope));

    // The interrupted writer was replaced by a strictly later epoch of the
    // same binding, held by the installing owner.
    let (opened, reopened) = receipt.writers();
    assert_eq!(opened.number, plan.prior_epoch + 1);
    assert_eq!(reopened.epoch.number, opened.number + 1);
    assert_eq!(reopened.epoch.binding, opened.binding);
    assert_eq!(reopened.owner, UID);

    // The staged unlinked inode was charged while open, and the written
    // delayed-allocation bytes were still charged after reopening.
    let held = ClaimAllocation {
        live_objects: 1,
        charged_bytes: CHARGE,
    };
    let unlinked = ClaimAllocation {
        live_objects: 1,
        charged_bytes: 0,
    };
    assert_eq!(receipt.interrupted(), [unlinked, held]);
    assert_eq!(receipt.charges(), (held, plan.over_budget_bytes));

    // Disposal ran once, only after the journal named this owner and object.
    let removals = f.model.removals.borrow();
    assert_eq!(removals.len(), 1);
    assert_eq!(removals[0].1.activity, receipt.cleanup_activity());
    assert!(f.receipt(plan.claim));
    assert_eq!(f.journal_row().0, 0);
    assert!(f.model.named.get().is_none());
    assert_eq!(f.model.unlinked.get(), 0);

    // The oversized request was refused by the limit and again by the
    // writer's reservation plan; only the bounded charge was ever written.
    assert_eq!(
        *f.model.headroom_requests.borrow(),
        vec![
            plan.claim_bytes,
            plan.over_budget_bytes,
            plan.over_budget_bytes,
            plan.claim_bytes
        ]
    );
    let calls = ops(&f.model);
    assert_eq!(calls.iter().filter(|&&op| op == "write").count(), 1);
    assert_eq!(calls.iter().filter(|&&op| op == "stage").count(), 1);
    assert!(calls.contains(&"sync"));
    assert_eq!(f.model.scopes_touched(), vec![[0; 16], plan.scope.id]);
}

#[test]
fn malformed_or_undesignated_plans_are_refused_before_any_effect() {
    let f = Fixture::new();
    let base = reserved(&f);
    let headroom = HEADROOM.0;
    let mut bad = Vec::new();
    let changes: [fn(&mut ProbePlan); 6] = [
        |plan| plan.designated = [99; 16],
        |plan| plan.charge_bytes = MAX_PROBE_BYTES + 4096,
        |plan| plan.charge_bytes = 4095,
        |plan| plan.owner = 0,
        |plan| plan.claim_bytes = CHARGE - 4096,
        |plan| plan.over_budget_bytes = INNER_CEILING + 1,
    ];
    for change in changes {
        let mut plan = base;
        change(&mut plan);
        bad.push(plan);
    }
    bad.push(ProbePlan {
        over_budget_bytes: headroom,
        ..base
    });
    bad.push(ProbePlan {
        claim_bytes: headroom + 4096,
        ..base
    });
    let before = f.model.writer_epoch();
    let supervisor = Supervisor::new(&f.model);
    for plan in bad {
        assert_eq!(
            probe(&f, &plan, &supervisor),
            Err(ProbeFailure::Refused(Step::Plan))
        );
        assert!(f.model.calls.borrow().is_empty());
        assert_eq!(f.model.writer_epoch(), before);
    }
}

#[test]
fn an_unenforced_limit_a_stale_journal_or_another_owner_allocates_nothing() {
    let f = Fixture::new();
    let plan = reserved(&f);
    let supervisor = Supervisor::new(&f.model);
    f.model.unenforced.set(true);
    assert_eq!(
        probe(&f, &plan, &supervisor),
        Err(ProbeFailure::Refused(Step::OverBudget))
    );
    nothing_allocated(&f, &plan);
    f.model.unenforced.set(false);

    // The writer journal must advance past the last recorded epoch.
    let current = f.model.writer_epoch().unwrap().number;
    let rolled_back = ProbePlan {
        prior_epoch: current + 1,
        ..plan
    };
    assert_eq!(
        probe(&f, &rolled_back, &supervisor),
        Err(ProbeFailure::Refused(Step::Writer))
    );
    supervisor.owner.set(UID + 1);
    assert_eq!(
        probe(&f, &plan, &supervisor),
        Err(ProbeFailure::Refused(Step::Writer))
    );
    nothing_allocated(&f, &plan);

    // The same reserved claim still qualifies once every check holds.
    supervisor.owner.set(UID);
    assert!(probe(&f, &plan, &supervisor).is_ok());
    assert!(f.receipt(plan.claim));
}

#[test]
fn a_reopened_writer_must_be_read_back_at_its_later_epoch() {
    let f = Fixture::new();
    let plan = reserved(&f);
    let supervisor = Supervisor::new(&f.model);
    supervisor.frozen.set(true);
    assert_eq!(
        probe(&f, &plan, &supervisor),
        Err(ProbeFailure::Retained(Step::Reopen))
    );
    charge_retained(&f, &plan);
    let named = f.model.named.get().unwrap();
    assert_eq!(named.reserved, CHARGE);
    assert!(f.model.removals.borrow().is_empty());

    // The retained claim is still recoverable by a later attended writer.
    let mut writer = f.writer();
    writer.recover(plan.claim, NOW).unwrap();
    assert!(f.receipt(plan.claim));
    assert_eq!(f.model.removals.borrow().len(), 1);
}

#[test]
fn ambiguous_cleanup_retains_the_charge_and_withholds_the_receipt() {
    let f = Fixture::new();
    let plan = reserved(&f);
    let supervisor = Supervisor::new(&f.model);
    // The leaf is unlinked, but a leaked descriptor keeps its bytes charged.
    f.model.keep_unlinked.set(true);
    assert_eq!(
        probe(&f, &plan, &supervisor),
        Err(ProbeFailure::Retained(Step::Cleanup))
    );
    charge_retained(&f, &plan);
    assert_eq!(f.model.unlinked.get(), CHARGE);
    assert_eq!(f.journal_row(), (1, true, true));

    let f = Fixture::new();
    let plan = reserved(&f);
    let supervisor = Supervisor::new(&f.model);
    f.model.failing.borrow_mut().push("sync");
    assert_eq!(
        probe(&f, &plan, &supervisor),
        Err(ProbeFailure::Retained(Step::Cleanup))
    );
    charge_retained(&f, &plan);
    assert_eq!(f.model.removals.borrow().len(), 1);

    // A different inode behind the published name is never disposed.
    let f = Fixture::new();
    let plan = reserved(&f);
    let supervisor = Supervisor::new(&f.model);
    f.model.substitute.set(true);
    assert_eq!(
        probe(&f, &plan, &supervisor),
        Err(ProbeFailure::Retained(Step::Staging))
    );
    charge_retained(&f, &plan);
    assert!(f.model.removals.borrow().is_empty());
}
