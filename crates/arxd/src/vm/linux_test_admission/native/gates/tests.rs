//! Exec/Resume gates over a real Go sender and the real guest ledger:
//! separate intents, the spent marker, and the A1 start fence held across
//! the single `sendmsg`.
#![forbid(unsafe_code)]

use std::{
    os::fd::AsFd,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use super::super::{
    AttemptPhase, AttemptTransition as T, ReleaseRouteKind as Route,
    fence::{
        GuestChild,
        tests::{CountingFence, Rig, reading},
    },
};
use crate::vm::{
    linux_bootstrap::channel::guarded_tests::guest_go_count,
    linux_test_admission::{
        Captures, Dispatch, Gate, LinuxFence, Refusal, ReleaseGate, Stamp, TimePair,
    },
    linux_test_live::native::WriteFence,
};

fn permit() -> ReleaseGate {
    let now = reading();
    let stamp = Stamp {
        monotonic: now.monotonic,
        utc_ms: Some(now.utc_ms),
    };
    let far = TimePair {
        monotonic: now.monotonic + Duration::from_mins(1),
        utc_ms: now.utc_ms + 60_000,
    };
    ReleaseGate {
        previous: now,
        captures: Captures::one(stamp),
        deadline: far,
        watchdog: far,
    }
}

/// A born, ready attempt with an armed Go sender.
fn ready(salt: u8) -> (Rig, GuestChild, std::os::fd::OwnedFd) {
    let rig = Rig::new(salt);
    let child = rig.born("30");
    rig.commit(vec![T::Ready]);
    let peer = rig.go();
    (rig, child, peer)
}

fn refused(dispatch: &Dispatch) -> Option<Refusal> {
    match dispatch {
        Dispatch::Refused(reason) => Some(*reason),
        Dispatch::Sent(_) | Dispatch::Uncertain => None,
    }
}

#[test]
fn exec_go_is_sent_once_under_the_start_fence_and_then_confirmed() {
    let (mut rig, child, peer) = ready(0x31);
    let start = Arc::new(CountingFence::default());
    let fence: Arc<dyn WriteFence> = start.clone();
    rig.scope(Route::Force, Some(fence));
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    assert_eq!(rig.record().phase, AttemptPhase::ExecIntent);
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert!(matches!(sent, Dispatch::Sent(_)));
    assert_eq!(guest_go_count(peer.as_fd()), 1);
    assert_eq!(start.acquired.load(Ordering::SeqCst), 1);
    assert_eq!(rig.record().phase, AttemptPhase::GoConfirmed);
    // The Go is spent: neither gate admits a second one.
    let again = rig.fence.journal_gate(&child, Gate::Exec);
    assert_eq!(again.err(), Some(Refusal::Spent));
    let again = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert_eq!(refused(&again), Some(Refusal::Spent));
    assert_eq!(guest_go_count(peer.as_fd()), 0);
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn an_unbound_or_refusing_start_fence_sends_zero_bytes_and_spends_the_go() {
    for refuse in [None, Some(true)] {
        let (mut rig, child, peer) = ready(0x32 + u8::from(refuse.is_some()));
        let start = refuse.map(|r| {
            let fence = CountingFence::default();
            fence.refuse.store(r, Ordering::SeqCst);
            Arc::new(fence) as Arc<dyn WriteFence>
        });
        rig.scope(Route::Force, start);
        rig.fence.journal_gate(&child, Gate::Exec).unwrap();
        let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
        assert_eq!(refused(&sent), Some(Refusal::GateClosed));
        assert_eq!(guest_go_count(peer.as_fd()), 0);
        assert_eq!(rig.record().phase, AttemptPhase::ExecIntent);
        assert!(rig.with(|e| e.spent.0 && e.go.is_none()));
        rig.fx.issuer.signal_registered(rig.key).unwrap();
    }
}

#[test]
fn resume_needs_a_spent_go_and_the_original_paused_monitor() {
    let (mut rig, child, peer) = ready(0x34);
    rig.scope(Route::Force, Some(Arc::new(CountingFence::default())));
    let early = rig.fence.journal_gate(&child, Gate::Resume);
    assert_eq!(early.err(), Some(Refusal::Spent));
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert!(matches!(sent, Dispatch::Sent(_)));
    assert_eq!(guest_go_count(peer.as_fd()), 1);
    // No monitor was attached: the paused observation refuses before intent.
    let resume = rig.fence.journal_gate(&child, Gate::Resume);
    assert_eq!(resume.err(), Some(Refusal::Paused));
    assert_eq!(rig.record().phase, AttemptPhase::GoConfirmed);
    let cont = rig.fence.release_gate(&child, Gate::Resume, permit());
    assert_eq!(refused(&cont), Some(Refusal::Spent));
    assert!(rig.fence.take_running().is_none());
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn a_foreign_child_or_a_closed_request_refuses_both_gates() {
    let (mut rig, child, peer) = ready(0x35);
    rig.scope(Route::Force, Some(Arc::new(CountingFence::default())));
    let wrong = GuestChild::new(rig.key, [0x66; 16]);
    let gate = rig.fence.journal_gate(&wrong, Gate::Exec);
    assert_eq!(gate.err(), Some(Refusal::Child));
    let sent = rig.fence.release_gate(&wrong, Gate::Exec, permit());
    assert_eq!(refused(&sent), Some(Refusal::Child));
    rig.fence.request().unwrap().cancel.cancel();
    let gate = rig.fence.journal_gate(&child, Gate::Exec);
    assert_eq!(gate.err(), Some(Refusal::Cancelled));
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert_eq!(refused(&sent), Some(Refusal::Cancelled));
    assert_eq!(guest_go_count(peer.as_fd()), 0);
    assert_eq!(rig.record().phase, AttemptPhase::Ready);
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}
