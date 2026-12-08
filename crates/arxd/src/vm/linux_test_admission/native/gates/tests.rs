//! Exec/Resume gates over a real Go sender, the real guest ledger and a
//! scripted prelaunch QMP stand-in: separate durable intents, the spent
//! marker, the A1 start fence held across each possible `sendmsg` or `cont`
//! poll, state changes and cancellation inside that guard, journal faults
//! around each intent, both clocks at equality, and sticky uncertainty with
//! at most one Go and one `cont`.
#![forbid(unsafe_code)]

use std::{
    fs, io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufStream, DuplexStream, duplex},
    runtime::Runtime,
};

use super::super::{
    AttemptPhase, AttemptTransition as T, ReleaseRouteKind as Route,
    fence::{
        GuestChild,
        tests::{CountingFence, Rig, reading},
    },
    gates::MonitorSlot,
    recovery::tests::Faulty,
    tests::{NOW_MS, WRITER_BINDING_1, seed_writer},
};
use crate::vm::{
    linux_bootstrap::channel::guarded_tests::{guest_go_count, guest_go_shut},
    linux_test_admission::{
        Captures, ClockReading, Dispatch, FRESHNESS_MS, Gate, LinuxFence, Refusal, ReleaseGate,
        Stamp, TimePair,
        owner_custody::{EndpointLeases, transfer_tests::connect},
    },
    linux_test_live::native::WriteFence,
    qemu_distribution::test_linux_distribution,
};

const GREETING: &[u8] = concat!(
    "{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":4},",
    "\"package\":\"\"},\"capabilities\":[]}}\n"
)
.as_bytes();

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
fn ready(rig: Rig) -> (Rig, GuestChild, OwnedFd) {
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

type Hook = Box<dyn Fn() + Send + Sync>;

/// A start fence that counts acquisitions and runs `hook` inside the
/// `at`-th one: the change lands after every earlier check, immediately
/// before that guard's single `sendmsg` or QMP poll.
#[derive(Default)]
struct Script {
    acquired: AtomicU32,
    at: u32,
    hook: OnceLock<Hook>,
}

impl WriteFence for Script {
    fn acquire(&self) -> io::Result<Box<dyn Send>> {
        let n = self.acquired.fetch_add(1, Ordering::SeqCst) + 1;
        if n == self.at
            && let Some(hook) = self.hook.get()
        {
            hook();
        }
        Ok(Box::new(()))
    }
}

fn script(at: u32) -> Arc<Script> {
    Arc::new(Script {
        at,
        ..Script::default()
    })
}

/// Prelaunch QMP over a duplex. Counts every `cont` it reads and answers it
/// only when `answer` is set.
async fn stand_in(io: DuplexStream, conts: Arc<AtomicUsize>, answer: bool) {
    let mut io = BufStream::new(io);
    if io.write_all(GREETING).await.is_err() || io.flush().await.is_err() {
        return;
    }
    let mut line = String::new();
    while io.read_line(&mut line).await.is_ok_and(|n| n > 0) {
        let command: serde_json::Value = serde_json::from_str(&line).unwrap();
        line.clear();
        let result = match command["execute"].as_str() {
            Some("query-status") => serde_json::json!({"running": false, "status": "prelaunch"}),
            Some("query-accelerators") => serde_json::json!({"enabled": "kvm", "present": ["kvm"]}),
            Some("cont") => {
                conts.fetch_add(1, Ordering::SeqCst);
                if !answer {
                    continue;
                }
                serde_json::json!({})
            }
            _ => serde_json::json!({}),
        };
        let reply = format!("{{\"return\":{result},\"id\":{}}}\n", command["id"]);
        if io.write_all(reply.as_bytes()).await.is_err() || io.flush().await.is_err() {
            return;
        }
    }
}

/// An attempt past a confirmed Go with both endpoints leased and the
/// original paused monitor attached to the QMP stand-in.
struct Live {
    rig: Rig,
    child: GuestChild,
    start: Arc<Script>,
    conts: Arc<AtomicUsize>,
    _held: (Runtime, (UnixStream, UnixStream), EndpointLeases, OwnedFd),
}

fn live(rig: Rig, start: Arc<Script>, answer: bool, ms: u64) -> Live {
    let (mut rig, child, peer) = ready(rig);
    rig.scope_ms(Route::Force, Some(start.clone()), ms);
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert!(matches!(sent, Dispatch::Sent(_)));
    let peers = connect(&rig.fx, rig.key);
    let leases = rig.fence.lease().unwrap();
    let (near, far) = duplex(4096);
    let (conts, rt) = (Arc::new(AtomicUsize::new(0)), Runtime::new().unwrap());
    rt.spawn(stand_in(far, Arc::clone(&conts), answer));
    let slot = MonitorSlot::new(
        rt.handle().clone(),
        test_linux_distribution(),
        Box::new(near),
    );
    rig.fence.attach_monitor(slot).unwrap();
    Live {
        rig,
        child,
        start,
        conts,
        _held: (rt, peers, leases, peer),
    }
}

impl Live {
    fn resume_intent(&mut self) -> crate::vm::linux_test_admission::Result<()> {
        self.rig.fence.journal_gate(&self.child, Gate::Resume)
    }
    fn release(&mut self) -> Dispatch {
        self.rig
            .fence
            .release_gate(&self.child, Gate::Resume, permit())
    }
    fn conts(&self) -> usize {
        self.conts.load(Ordering::SeqCst)
    }
    fn reap(&self) {
        self.rig.fx.issuer.signal_registered(self.rig.key).unwrap();
    }
}

#[test]
fn exec_go_is_sent_once_under_the_start_fence_and_then_confirmed() {
    let (mut rig, child, peer) = ready(Rig::new(0x31));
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
        let salt = 0x32 + u8::from(refuse.is_some());
        let (mut rig, child, peer) = ready(Rig::new(salt));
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
    let (mut rig, child, peer) = ready(Rig::new(0x34));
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
    let (mut rig, child, peer) = ready(Rig::new(0x35));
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

#[test]
fn resume_sends_one_cont_under_the_start_fence_and_hands_over_the_qmp() {
    let mut l = live(Rig::new(0x36), script(0), true, 5_000);
    l.resume_intent().unwrap();
    assert_eq!(l.rig.record().phase, AttemptPhase::ResumeIntent);
    assert!(matches!(l.release(), Dispatch::Sent(_)));
    assert_eq!(l.rig.record().phase, AttemptPhase::RunningConfirmed);
    // The Go, then the `cont` write, flush and post-reply polls, each guarded.
    assert_eq!(l.start.acquired.load(Ordering::SeqCst), 4);
    assert_eq!(l.conts(), 1);
    assert!(l.rig.fence.take_running().is_some());
    assert!(l.rig.fence.take_running().is_none());
    assert_eq!(l.resume_intent().err(), Some(Refusal::Spent));
    assert_eq!(refused(&l.release()), Some(Refusal::Spent));
    assert_eq!(l.conts(), 1);
    l.reap();
}

#[test]
fn an_unanswered_cont_is_uncertain_sticky_and_never_sent_again() {
    let mut l = live(Rig::new(0x37), script(0), false, 3_000);
    l.resume_intent().unwrap();
    assert!(matches!(l.release(), Dispatch::Uncertain));
    let rec = l.rig.record();
    assert!(rec.phase == AttemptPhase::Quarantined && rec.sticky_charge);
    // A fresh request still finds the `cont` spent.
    l.rig.scope(Route::Force, Some(l.start.clone()));
    assert_eq!(l.resume_intent().err(), Some(Refusal::Spent));
    assert_eq!(refused(&l.release()), Some(Refusal::Spent));
    assert_eq!(l.conts(), 1);
    assert_eq!(l.rig.record().phase, AttemptPhase::Quarantined);
    l.reap();
}

#[test]
fn an_ambiguous_go_is_quarantined_and_never_sent_again() {
    let mut rig = Rig::new(0x38);
    let child = rig.born("30");
    rig.commit(vec![T::Ready]);
    let (sender, peer) = guest_go_shut();
    rig.with(|e| e.go = Some(sender));
    rig.scope(Route::Force, Some(Arc::new(CountingFence::default())));
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert!(matches!(sent, Dispatch::Uncertain));
    let rec = rig.record();
    assert!(rec.phase == AttemptPhase::Quarantined && rec.sticky_charge);
    for _ in 0..2 {
        let gate = rig.fence.journal_gate(&child, Gate::Exec);
        assert_eq!(gate.err(), Some(Refusal::Spent));
        let again = rig.fence.release_gate(&child, Gate::Exec, permit());
        assert_eq!(refused(&again), Some(Refusal::Spent));
    }
    assert_eq!(guest_go_count(peer.as_fd()), 0);
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn cancellation_inside_each_guard_refuses_before_bytes_and_is_uncertain_after() {
    // Exec: cancelled inside the only Go acquisition, before `sendmsg`.
    let (mut rig, child, peer) = ready(Rig::new(0x39));
    let start = script(1);
    rig.scope(Route::Force, Some(start.clone()));
    let cancel = rig.fence.request().unwrap().cancel;
    assert!(start.hook.set(Box::new(move || cancel.cancel())).is_ok());
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert_eq!(refused(&sent), Some(Refusal::Cancelled));
    assert_eq!(guest_go_count(peer.as_fd()), 0);
    assert!(rig.with(|e| e.spent.0));
    rig.fx.issuer.signal_registered(rig.key).unwrap();
    // Resume: before the `cont` write (refused, nothing sent), during the
    // flush, and right after the reply (possible delivery: uncertain).
    for (salt, at, uncertain) in [(0x3a, 2, false), (0x3b, 3, true), (0x3c, 4, true)] {
        let mut l = live(Rig::new(salt), script(at), true, 5_000);
        l.resume_intent().unwrap();
        let cancel = l.rig.fence.request().unwrap().cancel;
        assert!(l.start.hook.set(Box::new(move || cancel.cancel())).is_ok());
        let sent = l.release();
        let phase = l.rig.record().phase;
        if uncertain {
            assert!(matches!(sent, Dispatch::Uncertain));
            assert_eq!(phase, AttemptPhase::Quarantined);
        } else {
            assert_eq!(refused(&sent), Some(Refusal::Cancelled));
            assert_eq!((phase, l.conts()), (AttemptPhase::ResumeIntent, 0));
        }
        l.rig.scope(Route::Force, None);
        assert_eq!(refused(&l.release()), Some(Refusal::Spent));
        assert!(l.conts() <= 1);
        l.reap();
    }
}

#[test]
fn leaf_or_writer_replacement_inside_the_guard_refuses_before_any_byte() {
    for writer in [false, true] {
        let (mut rig, child, peer) = ready(Rig::new(0x3d + u8::from(writer)));
        let start = script(1);
        rig.scope(Route::Force, Some(start.clone()));
        rig.fence.journal_gate(&child, Gate::Exec).unwrap();
        let (store, leaf) = (Arc::clone(&rig.store), rig.leaf_dir());
        let hook: Hook = if writer {
            Box::new(move || seed_writer(&store, 2, WRITER_BINDING_1))
        } else {
            Box::new(move || {
                fs::rename(&leaf, leaf.with_extension("old")).unwrap();
                fs::create_dir(&leaf).unwrap();
            })
        };
        assert!(start.hook.set(hook).is_ok());
        let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
        let want = if writer {
            Refusal::Binding
        } else {
            Refusal::Hierarchy
        };
        assert_eq!(refused(&sent), Some(want));
        assert_eq!(guest_go_count(peer.as_fd()), 0);
        assert_eq!(start.acquired.load(Ordering::SeqCst), 1);
        rig.fx.issuer.signal_registered(rig.key).unwrap();
    }
}

#[test]
fn a_journal_fault_around_each_intent_never_sends_without_a_durable_intent() {
    for before in [true, false] {
        let fault = Faulty::journal(|t| matches!(t, T::ExecIntent), before);
        let (mut rig, child, peer) = ready(Rig::with_journal(0x3f, fault));
        rig.scope(Route::Force, Some(Arc::new(CountingFence::default())));
        let gate = rig.fence.journal_gate(&child, Gate::Exec);
        assert_eq!(gate.err(), Some(Refusal::Ledger));
        let durable = if before {
            AttemptPhase::Ready
        } else {
            AttemptPhase::ExecIntent
        };
        assert_eq!(rig.record().phase, durable);
        assert!(rig.with(|e| !e.spent.0 && e.go.is_some()));
        // A refused write is no intent; a lost ACK still left a durable one.
        let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
        if before {
            assert_eq!(refused(&sent), Some(Refusal::Ledger));
            assert!(rig.with(|e| !e.spent.0));
        } else {
            assert!(matches!(sent, Dispatch::Sent(_)));
        }
        assert_eq!(guest_go_count(peer.as_fd()), usize::from(!before));
        rig.fx.issuer.signal_registered(rig.key).unwrap();
    }
    for before in [true, false] {
        let fault = Faulty::journal(|t| matches!(t, T::ResumeIntent), before);
        let mut l = live(Rig::with_journal(0x40, fault), script(0), true, 5_000);
        assert_eq!(l.resume_intent().err(), Some(Refusal::Ledger));
        let durable = if before {
            AttemptPhase::PausedObserved
        } else {
            AttemptPhase::ResumeIntent
        };
        assert_eq!(l.rig.record().phase, durable);
        let sent = l.release();
        if before {
            assert_eq!(refused(&sent), Some(Refusal::Ledger));
        } else {
            assert!(matches!(sent, Dispatch::Sent(_)));
        }
        assert_eq!(l.conts(), usize::from(!before));
        l.reap();
    }
}

#[test]
fn both_clocks_at_equality_or_a_stale_capture_refuse_at_the_effect() {
    for case in 0..3_u8 {
        let (mut rig, child, peer) = ready(Rig::new(0x41 + case));
        rig.scope(Route::Force, Some(Arc::new(CountingFence::default())));
        rig.fence.journal_gate(&child, Gate::Exec).unwrap();
        let mut gate = permit();
        // One base for both samples: the request check never lands after `t`.
        let base = reading();
        let t = base.monotonic + Duration::from_millis(100);
        let want = match case {
            0 => {
                gate.deadline.utc_ms = NOW_MS;
                Refusal::Deadline
            }
            1 => {
                gate.deadline.monotonic = t;
                Refusal::Deadline
            }
            _ => {
                let utc_ms = Some(NOW_MS - FRESHNESS_MS - 1);
                let monotonic = gate.previous.monotonic;
                gate.captures = Captures::one(Stamp { monotonic, utc_ms });
                Refusal::Freshness
            }
        };
        // Popped from the end: the request check, then the effect sample.
        let effect = ClockReading {
            utc_ms: NOW_MS,
            monotonic: t,
        };
        *rig.producers.clock.lock().unwrap() = vec![Ok(effect), Ok(base)];
        let sent = rig.fence.release_gate(&child, Gate::Exec, gate);
        assert_eq!(refused(&sent), Some(want));
        assert_eq!(guest_go_count(peer.as_fd()), 0);
        assert!(rig.with(|e| e.spent.0));
        rig.fx.issuer.signal_registered(rig.key).unwrap();
    }
}
