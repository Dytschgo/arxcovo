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
    fence::{
        NativeLinuxFence,
        tests::{CHILD_PID, Rig, set_leaf},
    },
};
use crate::vm::linux_test_admission::{
    AdmissionError, ChildClosure, Disposition, Id, LinuxFence, Refusal, Result, StopProof,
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
    // The child was never signalled: it is still unreaped and live.
    assert!(rig.with(|e| e.receipt.is_none()));
    assert!(
        rig.fx
            .issuer
            .wait_and_retire(rig.key, std::time::Instant::now())
            .is_err()
    );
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
    let rec = rig.record();
    assert_eq!(rec.phase, AttemptPhase::Closed);
    assert!(rig.with(|e| e.settled.is_none() && e.leaf.foreign().is_some()));
}

#[test]
fn never_placed_attempt_closes_without_a_child() {
    let mut rig = Rig::new(0x27);
    rig.scope(Route::Force, None);
    let proof = closed(rig.fence.quiesce(&rig.binding(), None));
    assert!(matches!(proof.child, ChildClosure::NeverPlaced));
    assert_eq!(rig.record().phase, AttemptPhase::Closed);
}

/// Applies every write but loses the `MarkClosed` acknowledgement once.
struct LostAck {
    inner: LocalGuestJournal,
    lose: AtomicBool,
}

impl GuestJournal for LostAck {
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
        let mark = matches!(tr, T::MarkClosed(..));
        let rec = self.inner.transition(t, a, tr)?;
        if mark && self.lose.swap(false, Ordering::SeqCst) {
            return Err(Refusal::Ledger);
        }
        Ok(rec)
    }
    fn reconcile(&self, t: (Id, Id, i64), a: &LedgerAuthority, tr: T) -> Result<AttemptRecord> {
        self.inner.reconcile(t, a, tr)
    }
}

#[test]
fn a_lost_mark_closed_ack_is_confirmed_only_by_the_durable_row() {
    let mut rig = Rig::with_journal(0x28, |store| {
        let inner = LocalGuestJournal::new(store).unwrap();
        let lose = AtomicBool::new(true);
        Arc::new(LostAck { inner, lose })
    });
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
