//! Production closure: confined containment, reap, transport retirement,
//! sealed residue, lost-ACK re-read, settlement and cold recovery. The leaf
//! control files are fake; the child, its pidfd and the ledger are real.
#![forbid(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use super::super::{
    ActiveCapacityCharge, AttemptPhase, AttemptRecord, AttemptTransition as T, GuestJournal,
    LedgerAuthority, LocalGuestJournal, ReleaseRouteKind as Route, ReplayQuery, ReserveAttempt,
    VmStoreHandle,
    fence::{
        NativeLinuxFence,
        tests::{CHILD_PID, Rig, set_leaf},
    },
};
use crate::vm::linux_test_admission::{
    AdmissionError, ChildClosure, Disposition, Id, LinuxFence, Refusal, Result, StopProof,
    owner_custody::transfer_tests::connect,
};

const DENY: Option<Refusal> = Some(Refusal::CleanupUnconfirmed);

fn closed(proof: StopProof) -> crate::vm::linux_test_admission::ClosedAttempt {
    match proof {
        StopProof::Closed(closed) => closed,
        StopProof::Unconfirmed => panic!("closure unconfirmed"),
    }
}

/// Reaps a child left alive by a refusing test.
fn kill(rig: &Rig) {
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn graceful_quiesce_never_signals_and_stays_unconfirmed_while_the_child_lives() {
    let mut rig = Rig::new(0x21);
    let child = rig.born("30");
    rig.drains();
    rig.scope_ms(Route::Graceful, None, 150);
    let proof = rig.fence.quiesce(&rig.binding(), Some(&child));
    assert!(matches!(proof, StopProof::Unconfirmed));
    let rec = rig.record();
    assert_eq!(rec.phase, AttemptPhase::StopIntent);
    assert_eq!(rec.stop_route, Some(Route::Graceful));
    // The child was never signalled: a bounded probe still finds it live.
    assert!(rig.with(|e| e.receipt.is_none()));
    let probe = std::time::Instant::now() + std::time::Duration::from_millis(50);
    assert!(rig.fx.issuer.wait_and_retire(rig.key, probe).is_err());
    kill(&rig);
}

#[test]
fn force_contains_through_the_pidfd_then_seals_reaped_residue_and_settles() {
    let mut rig = Rig::new(0x22);
    let child = rig.born("30");
    rig.drains();
    // The kernel removes a killed member; the fake leaf models that state.
    set_leaf(&rig.leaf_dir(), &[]);
    rig.scope(Route::Force, None);
    let proof = closed(rig.fence.quiesce(&rig.binding(), Some(&child)));
    assert!(
        matches!(proof.child, ChildClosure::Reaped(id) if id == rig.record().child_birth.unwrap())
    );
    assert!(proof.forced && proof.workers_joined);
    let rec = rig.record();
    assert_eq!(
        (rec.phase, rec.stop_route),
        (AttemptPhase::Closed, Some(Route::Force))
    );
    // Replay returns the cached closure without a second commit.
    let again = closed(rig.fence.quiesce(&rig.binding(), Some(&child)));
    assert!(again.forced);
    assert_eq!(rig.record().revision, rec.revision);
    rig.fence
        .settle(&rig.binding(), Disposition::Dirty)
        .unwrap();
    assert_eq!(rig.record().phase, AttemptPhase::SettledDirty);
    rig.fence
        .settle(&rig.binding(), Disposition::Dirty)
        .unwrap();
}

#[test]
fn a_foreign_member_is_recorded_and_the_attempt_stays_charged() {
    let mut rig = Rig::new(0x23);
    let child = rig.born("30");
    rig.drains();
    set_leaf(&rig.leaf_dir(), &[CHILD_PID, 9999]);
    rig.scope(Route::Force, None);
    let proof = rig.fence.quiesce(&rig.binding(), Some(&child));
    assert!(matches!(proof, StopProof::Unconfirmed));
    let rec = rig.record();
    assert!(rec.foreign_member_evidence.is_some() && rec.sticky_charge);
    assert_ne!(rec.phase, AttemptPhase::Closed);
    // The latch holds even after the foreign member leaves.
    set_leaf(&rig.leaf_dir(), &[]);
    let proof = rig.fence.quiesce(&rig.binding(), Some(&child));
    assert!(matches!(proof, StopProof::Unconfirmed));
    kill(&rig);
}

#[test]
fn unjoined_drains_refuse_the_seal_but_keep_the_cached_receipt() {
    let mut rig = Rig::new(0x24);
    let child = rig.born("30");
    set_leaf(&rig.leaf_dir(), &[]);
    rig.scope(Route::Force, None);
    // No drains were started: a reaped child needs both joined.
    let proof = rig.fence.quiesce(&rig.binding(), Some(&child));
    assert!(matches!(proof, StopProof::Unconfirmed));
    assert!(rig.with(|e| e.receipt.is_some() && e.closed.is_none()));
    assert_eq!(rig.record().phase, AttemptPhase::StopIntent);
    rig.drains();
    let proof = closed(rig.fence.quiesce(&rig.binding(), Some(&child)));
    assert!(proof.workers_joined);
}

#[test]
fn population_between_quiesce_and_settle_records_a_foreign_member() {
    let mut rig = Rig::new(0x26);
    let child = rig.born("30");
    rig.drains();
    set_leaf(&rig.leaf_dir(), &[]);
    rig.scope(Route::Force, None);
    closed(rig.fence.quiesce(&rig.binding(), Some(&child)));
    set_leaf(&rig.leaf_dir(), &[7777]);
    let settled = rig.fence.settle(&rig.binding(), Disposition::Dirty);
    assert_eq!(settled.err(), DENY);
    // The foreign member quarantines the closed record and keeps the charge.
    let rec = rig.record();
    assert_eq!(rec.phase, AttemptPhase::Quarantined);
    assert!(rec.sticky_charge && rec.foreign_member_evidence.is_some());
    assert!(rig.with(|e| e.settled.is_none() && e.leaf.foreign().is_some()));
    // No durable settlement, so the leaf is never removed.
    assert!(rig.leaf_dir().is_dir());
}

#[test]
fn unretired_leases_leave_the_reaped_attempt_unconfirmed_until_dropped() {
    let mut rig = Rig::new(0x2a);
    let child = rig.born("30");
    rig.drains();
    rig.scope(Route::Force, None);
    let _peers = connect(&rig.fx, rig.key);
    let leases = rig.fence.lease().unwrap();
    set_leaf(&rig.leaf_dir(), &[]);
    let proof = rig.fence.quiesce(&rig.binding(), Some(&child));
    assert!(matches!(proof, StopProof::Unconfirmed));
    // Reaped once and cached; the leased transports keep the charge.
    assert!(rig.with(|e| e.receipt.is_some() && e.closed.is_none()));
    assert_eq!(rig.record().phase, AttemptPhase::StopIntent);
    drop(leases);
    let proof = closed(rig.fence.quiesce(&rig.binding(), Some(&child)));
    assert!(proof.forced && proof.workers_joined);
}

#[test]
fn a_child_reaped_elsewhere_gives_no_receipt_and_keeps_the_charge() {
    let mut rig = Rig::new(0x2b);
    let child = rig.born("30");
    rig.drains();
    set_leaf(&rig.leaf_dir(), &[]);
    // Another reaper retires the original child first: no registered entry remains.
    kill(&rig);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while rig.fx.issuer.wait_and_retire(rig.key, until).is_err() {
        assert!(std::time::Instant::now() < until, "reap");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    rig.scope_ms(Route::Force, None, 200);
    let proof = rig.fence.quiesce(&rig.binding(), Some(&child));
    assert!(matches!(proof, StopProof::Unconfirmed));
    assert!(rig.with(|e| e.receipt.is_none() && e.closed.is_none()));
    let rec = rig.record();
    assert_eq!(rec.phase, AttemptPhase::StopIntent);
    assert!(rec.closure.is_none() && rec.residue.is_none());
}

#[test]
fn never_placed_attempt_closes_without_a_child() {
    let mut rig = Rig::new(0x27);
    rig.scope(Route::Force, None);
    let proof = closed(rig.fence.quiesce(&rig.binding(), None));
    assert!(matches!(proof.child, ChildClosure::NeverPlaced));
    assert_eq!(rig.record().phase, AttemptPhase::Closed);
}

/// Faults the first transition matching `hit`: `before` refuses it with
/// nothing written; otherwise the write lands and only its ACK is lost.
pub(in crate::vm) struct Faulty {
    inner: LocalGuestJournal,
    hit: fn(&T) -> bool,
    before: bool,
    armed: AtomicBool,
}

impl Faulty {
    pub(in crate::vm) fn journal(
        hit: fn(&T) -> bool,
        before: bool,
    ) -> impl FnOnce(Arc<dyn VmStoreHandle>) -> Arc<dyn GuestJournal> {
        move |store| {
            let (inner, armed) = (
                LocalGuestJournal::new(store).unwrap(),
                AtomicBool::new(true),
            );
            Arc::new(Self {
                inner,
                hit,
                before,
                armed,
            })
        }
    }
}

impl GuestJournal for Faulty {
    fn authenticate_replay(
        &self,
        q: &ReplayQuery,
        a: &LedgerAuthority,
    ) -> Result<Option<Disposition>> {
        self.inner.authenticate_replay(q, a)
    }
    fn read_attempt(&self, q: &ReplayQuery, a: &LedgerAuthority) -> Result<Option<AttemptRecord>> {
        self.inner.read_attempt(q, a)
    }
    fn active_charge(&self, i: Id, a: &LedgerAuthority) -> Result<Option<ActiveCapacityCharge>> {
        self.inner.active_charge(i, a)
    }
    fn reserve(
        &self,
        r: &ReserveAttempt,
        a: &LedgerAuthority,
    ) -> std::result::Result<AttemptRecord, AdmissionError> {
        self.inner.reserve(r, a)
    }
    fn transition(&self, t: (Id, Id, i64), a: &LedgerAuthority, tr: T) -> Result<AttemptRecord> {
        self.fault(tr, |tr| self.inner.transition(t, a, tr))
    }
    fn reconcile(&self, t: (Id, Id, i64), a: &LedgerAuthority, tr: T) -> Result<AttemptRecord> {
        self.fault(tr, |tr| self.inner.reconcile(t, a, tr))
    }
}

impl Faulty {
    fn fault(
        &self,
        tr: T,
        write: impl FnOnce(T) -> Result<AttemptRecord>,
    ) -> Result<AttemptRecord> {
        let fault = (self.hit)(&tr) && self.armed.swap(false, Ordering::SeqCst);
        if fault && self.before {
            return Err(Refusal::Ledger);
        }
        let rec = write(tr)?;
        if fault {
            return Err(Refusal::Ledger);
        }
        Ok(rec)
    }
}

#[test]
fn a_lost_mark_closed_ack_is_confirmed_only_by_the_durable_row() {
    let lose = Faulty::journal(|t| matches!(t, T::MarkClosed(..)), false);
    let mut rig = Rig::with_journal(0x28, lose);
    let child = rig.born("30");
    rig.drains();
    set_leaf(&rig.leaf_dir(), &[]);
    rig.scope(Route::Force, None);
    closed(rig.fence.quiesce(&rig.binding(), Some(&child)));
    assert_eq!(rig.record().phase, AttemptPhase::Closed);
    assert!(rig.with(|e| e.closed.is_some()));
}

#[test]
fn cold_recovery_refuses_the_same_boot_and_reconciles_another_boot_once() {
    let rig = Rig::new(0x29);
    let _child = rig.born("30");
    let query = rig.producers.req.query.clone();
    let mut cold = NativeLinuxFence::open(rig.parts.clone()).unwrap();
    assert_eq!(cold.recover(&query).err(), DENY);
    assert_eq!(rig.record().phase, AttemptPhase::BirthRecorded);
    kill(&rig);
    // The host rebooted: the attested scope now names a different boot.
    rig.fx.reboot([0x77; 16]);
    let auth = LedgerAuthority {
        scope: rig.fx.issuer.scope().unwrap(),
        ..rig.auth
    };
    let mut cold = NativeLinuxFence::open(rig.parts.clone()).unwrap();
    assert_eq!(cold.recover(&query), Ok(Disposition::Dirty));
    let rec = rig
        .parts
        .journal
        .read_attempt(&query, &auth)
        .unwrap()
        .unwrap();
    assert_eq!(rec.phase, AttemptPhase::SettledDirty);
    let mut again = NativeLinuxFence::open(rig.parts.clone()).unwrap();
    assert_eq!(again.recover(&query), Ok(Disposition::Dirty));
    let same = rig
        .parts
        .journal
        .read_attempt(&query, &auth)
        .unwrap()
        .unwrap();
    assert_eq!(same.revision, rec.revision);
}

/// Reboots the rig's host with a live record parked at `phase`.
fn rebooted(rig: &Rig, steps: Vec<T>, boot: Id) -> ReplayQuery {
    let _child = rig.born("30");
    rig.commit(steps);
    kill(rig);
    rig.fx.reboot(boot);
    rig.producers.req.query.clone()
}

#[test]
fn cold_recovery_from_running_confirmed_survives_each_lost_reconcile_ack() {
    let hits: [fn(&T) -> bool; 2] = [
        |t| matches!(t, T::MarkClosed(..)),
        |t| matches!(t, T::SettleRuntime(_)),
    ];
    for (salt, hit) in [(0x2c_u8, hits[0]), (0x2d, hits[1])] {
        let rig = Rig::with_journal(salt, Faulty::journal(hit, false));
        let running = vec![
            T::Ready,
            T::ExecIntent,
            T::GoConfirmed,
            T::PausedObserved,
            T::ResumeIntent,
            T::RunningConfirmed,
        ];
        let query = rebooted(&rig, running, [salt; 16]);
        let auth = LedgerAuthority {
            scope: rig.fx.issuer.scope().unwrap(),
            ..rig.auth
        };
        // The write landed but its ACK was lost: the durable row confirms it.
        let mut cold = NativeLinuxFence::open(rig.parts.clone()).unwrap();
        assert_eq!(cold.recover(&query), Ok(Disposition::Dirty));
        let rec = rig.parts.journal.read_attempt(&query, &auth).unwrap();
        let rec = rec.unwrap();
        assert_eq!(rec.phase, AttemptPhase::SettledDirty);
        assert_eq!(rec.release_route, Some(Route::Recover));
        assert!(!rec.sticky_charge && rec.stop_route.is_none());
        // A second recovery replays the settled row without another write.
        let mut again = NativeLinuxFence::open(rig.parts.clone()).unwrap();
        assert_eq!(again.recover(&query), Ok(Disposition::Dirty));
        let same = rig.parts.journal.read_attempt(&query, &auth).unwrap();
        assert_eq!(same.unwrap().revision, rec.revision);
    }
}
