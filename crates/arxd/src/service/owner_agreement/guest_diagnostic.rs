//! Advisory PID 1 exit status for one ignored, sealed guest invocation.
//! No protocol input, timestamps, or error payloads enter the diagnostic.
#![forbid(unsafe_code)]

use super::Operation;
use std::{
    cell::RefCell,
    sync::{Arc, OnceLock},
};

// Ordinals shared by all three units with boots.py. Never overlap the
// startup gates (4..=99), libtest panic (101), or systemd setup failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(in super::super) enum Stage {
    ChallengeRead,
    ChallengeReceived,
    WaitMonitor,
    WaitWitness,
    WaitLookup,
    Listen,
    Monitor,
    Peer,
    Bind,
    Revalidate,
    Preflight,
    Witness,
    Finish,
    BindingCheck,
    Response,
    Ack,
    ObserverListen,
    ObserverControl,
    ObserverPeer,
    ObserverWitness,
    ObserverFinish,
    ServiceStart,
    ServiceAccept,
    Exchange,
}

struct Attempt {
    current: Option<Stage>,
    first: Arc<OnceLock<Stage>>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Attempt>> = const { RefCell::new(None) };
}

struct Restore(Option<Attempt>);

impl Drop for Restore {
    fn drop(&mut self) {
        ACTIVE.set(self.0.take());
    }
}

// No borrow spans the guest call. Restore even on unwind, without catching
// panics or turning them into advisory exits. Success never yields a status.
pub(super) fn track<T, E>(run: impl FnOnce() -> Result<T, E>) -> (Result<T, E>, Option<Stage>) {
    let _restore = Restore(ACTIVE.replace(Some(Attempt {
        current: None,
        first: Arc::new(OnceLock::new()),
    })));
    let result = run();
    let failure = if result.is_err() { refusal() } else { None };
    (result, failure)
}

// Latch the enclosing phase before a later cleanup check can also fail.
pub(super) fn refusal() -> Option<Stage> {
    ACTIVE.with_borrow(|active| {
        let attempt = active.as_ref()?;
        let current = attempt.current?;
        Some(*attempt.first.get_or_init(|| current))
    })
}

// Only observer monitor workers need to outlive the calling stack. A late
// worker cannot publish into the next attempt or decide whether to exit.
pub(super) fn monitor_slot() -> Option<Arc<OnceLock<Stage>>> {
    ACTIVE.with_borrow(|active| active.as_ref().map(|a| a.first.clone()))
}

impl Stage {
    pub(super) fn status(self) -> i32 {
        102 + i32::from(self as u8)
    }

    // Set the enclosing phase. Successful nested checks never change it.
    pub(super) fn enter(self) {
        ACTIVE.with_borrow_mut(|active| {
            if let Some(attempt) = active {
                attempt.current = Some(self);
            }
        });
    }

    pub(super) fn operation(op: Operation) {
        match op {
            Operation::Bind => Self::Bind,
            Operation::Revalidate => Self::Revalidate,
            Operation::Preflight => Self::Preflight,
        }
        .enter();
    }

    // Record at the refusing boundary before adapters can collapse an error
    // to Missing or Identity. An expected changed-boot disagreement is not
    // itself a diagnostic failure.
    pub(in super::super) fn check<T, E>(self, result: Result<T, E>) -> Result<T, E> {
        result.inspect_err(|_| {
            ACTIVE.with_borrow(|active| {
                if let Some(attempt) = active {
                    let _ = attempt.first.set(self);
                }
            });
        })
    }
}

#[test]
fn status_order_matches_the_host_decoder() {
    use Stage::*;
    let stages = [
        ChallengeRead,
        ChallengeReceived,
        WaitMonitor,
        WaitWitness,
        WaitLookup,
        Listen,
        Monitor,
        Peer,
        Bind,
        Revalidate,
        Preflight,
        Witness,
        Finish,
        BindingCheck,
        Response,
        Ack,
        ObserverListen,
        ObserverControl,
        ObserverPeer,
        ObserverWitness,
        ObserverFinish,
        ServiceStart,
        ServiceAccept,
        Exchange,
    ];
    assert_eq!(
        stages.map(Stage::status),
        std::array::from_fn(|i| 102 + i as i32)
    );
}

#[test]
fn first_refusal_is_scoped_even_across_unwind_and_late_workers() {
    let (slot, status) = track(|| {
        Stage::ObserverFinish.enter();
        Ok::<_, ()>(monitor_slot().unwrap())
    });
    assert_eq!(status, None);
    let stale = slot.unwrap();
    let (_, stage) = track(|| {
        Stage::ServiceAccept.enter();
        stale.set(Stage::Monitor).unwrap();
        let _ = Stage::Peer.check(Err::<(), _>(()));
        let _ = std::panic::catch_unwind(|| {
            track::<(), ()>(|| {
                Stage::Ack.enter();
                panic!()
            })
        });
        Stage::Finish.check(Err::<(), _>(()))
    });
    assert_eq!(stage, Some(Stage::Peer));
    assert_eq!(track(|| Err::<(), _>(())).1, None);
    assert!(monitor_slot().is_none());
}
