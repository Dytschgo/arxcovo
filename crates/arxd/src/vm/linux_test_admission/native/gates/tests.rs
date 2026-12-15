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
        mpsc,
    },
    time::{Duration, Instant},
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
    linux_test_live::native::{StopFenceRegistry, WriteFence, transports::FencedStream},
    qemu_distribution::test_linux_distribution,
};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OwnedTestVm},
    service::linux_test_installed::peer::{
        OperationContext,
        generation::Revoked,
        registered::{TestLinkGuard, install_test_link},
        use_time::tests::TestLink,
    },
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

// ADR 0101 A.2–A.6 (D2-2 C4): the registered actor's operation through the gates.

/// A registered test actor and one operation for `rig`'s attempt.
fn registered(rig: &Rig) -> (Arc<TestLink>, TestLinkGuard, OperationContext) {
    let link = TestLink::new();
    let installed = install_test_link(link.clone());
    let cutoff = Instant::now() + Duration::from_secs(5);
    let op = link.operation(rig.key.spawn_attempt_id(), cutoff);
    (link, installed, op)
}

fn boot_of(b: u8) -> BootIdentity {
    let vm = OwnedTestVm {
        owner: [b; 16],
        vm_id: [b + 1; 16],
        generation: [b + 2; 16],
        claim: [b + 3; 16],
    };
    BootIdentity {
        vm,
        boot_id: [b + 4; 16],
    }
}

/// As [`live`], for a registered actor: the request carries `op`, and the
/// paused monitor reaches QMP only through the boot's fenced stream, whose
/// negotiation slot takes `op`'s shared section on every write/flush poll.
fn live_op(salt: u8, start: Arc<Script>) -> (Live, Arc<TestLink>, TestLinkGuard) {
    let (mut rig, child, peer) = ready(Rig::new(salt));
    let (link, installed, op) = registered(&rig);
    rig.scope_op(Route::Force, Some(start.clone()), 5_000, Some(op.clone()));
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert!(matches!(sent, Dispatch::Sent(_)));
    let peers = connect(&rig.fx, rig.key);
    let leases = rig.fence.lease().unwrap();
    let (near, far) = duplex(4096);
    let (conts, rt) = (Arc::new(AtomicUsize::new(0)), Runtime::new().unwrap());
    rt.spawn(stand_in(far, Arc::clone(&conts), true));
    let (boot, registry) = (boot_of(salt), StopFenceRegistry::default());
    registry.open(boot, Some(op)).unwrap();
    let fenced = FencedStream::new(near, boot, registry);
    let slot = MonitorSlot::new(
        rt.handle().clone(),
        test_linux_distribution(),
        Box::new(fenced),
    );
    rig.fence.attach_monitor(slot).unwrap();
    let l = Live {
        rig,
        child,
        start,
        conts,
        _held: (rt, peers, leases, peer),
    };
    (l, link, installed)
}

#[test]
fn the_frozen_child_row_holds_one_bound_operation_of_the_registered_actor() {
    let rig = Rig::new(0x5a);
    let _child = rig.born("30");
    let (binding, key) = (rig.binding(), rig.key);
    let issuer = &rig.fx.issuer;
    // Unregistered fixtures keep the plain row.
    assert!(issuer.child(&binding, key).is_ok());
    let (link, _installed, op) = registered(&rig);
    // Registered: no entered operation, no row.
    assert_eq!(issuer.child(&binding, key).err(), Some(Refusal::Child));
    {
        let _entered = op.enter().unwrap();
        assert!(issuer.child(&binding, key).is_ok());
        assert!(issuer.child(&binding, key).is_ok());
    }
    // Another attempt's operation never reads this row, and is withdrawn by it.
    let cutoff = Instant::now() + Duration::from_secs(5);
    let other = link.operation([0x5b; 16], cutoff);
    {
        let _entered = other.enter().unwrap();
        assert_eq!(issuer.child(&binding, key).err(), Some(Refusal::Child));
    }
    assert!(other.check(Instant::now()).is_err());
    // A failed census withdraws the operation; it is never renewed.
    let lost = link.operation(key.spawn_attempt_id(), cutoff);
    {
        let _entered = lost.enter().unwrap();
        link.census_passes(0);
        assert_eq!(issuer.child(&binding, key).err(), Some(Refusal::Child));
        link.census_passes(-1);
        assert_eq!(issuer.child(&binding, key).err(), Some(Refusal::Child));
    }
    // After the supervisor revokes the generation, nothing answers.
    let late = link.operation(key.spawn_attempt_id(), cutoff);
    link.revoke();
    {
        let _entered = late.enter().unwrap();
        assert_eq!(issuer.child(&binding, key).err(), Some(Refusal::Child));
    }
    assert!(op.check(Instant::now()).is_err());
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn a_registered_go_needs_the_operation_and_a_withdrawal_at_the_cut_sends_nothing() {
    // Registered, but the request carries no operation: the GO is never sent.
    let (mut rig, child, peer) = ready(Rig::new(0x5c));
    let unbound = registered(&rig);
    rig.scope(Route::Force, Some(Arc::new(CountingFence::default())));
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert!(refused(&sent).is_some());
    assert_eq!(guest_go_count(peer.as_fd()), 0);
    assert!(rig.with(|e| e.spent.0));
    assert_ne!(rig.record().phase, AttemptPhase::Quarantined);
    rig.fx.issuer.signal_registered(rig.key).unwrap();
    drop(unbound);
    // The generation is revoked inside the start fence, after every earlier
    // check: refused before any byte, never uncertain.
    for (salt, revoke) in [(0x5d, true), (0x5e, false)] {
        let (mut rig, child, peer) = ready(Rig::new(salt));
        let (link, _installed, op) = registered(&rig);
        let start = script(1);
        rig.scope_op(Route::Force, Some(start.clone()), 5_000, Some(op));
        rig.fence.journal_gate(&child, Gate::Exec).unwrap();
        let hook: Hook = if revoke {
            Box::new(move || {
                let _ = link.revoke();
            })
        } else {
            Box::new(move || link.census_passes(0))
        };
        assert!(start.hook.set(hook).is_ok());
        let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
        assert!(refused(&sent).is_some(), "{salt:#x}");
        assert_eq!(guest_go_count(peer.as_fd()), 0);
        assert!(rig.with(|e| e.spent.0));
        assert_ne!(rig.record().phase, AttemptPhase::Quarantined);
        rig.fx.issuer.signal_registered(rig.key).unwrap();
    }
}

#[test]
fn a_registered_go_and_resume_run_through_the_fenced_monitor() {
    let (mut l, _link, _installed) = live_op(0x60, script(0));
    l.resume_intent().unwrap();
    assert!(
        l.rig
            .with(|e| e.paused.is_some() && e.paused_operation.is_some())
    );
    assert!(matches!(l.release(), Dispatch::Sent(_)));
    assert_eq!(l.conts(), 1);
    l.reap();
}

/// Where each census of one registered `Resume` intent runs: inside the entered operation
/// (the child observation's use guard) or not (the fenced QMP polls and the publication
/// section), from an unwithdrawn baseline run.
fn resume_census_trace() -> Vec<bool> {
    let (mut l, link, _installed) = live_op(0x7f, script(0));
    let before = link.census_trace().len();
    l.resume_intent().unwrap();
    let trace = link.census_trace().split_off(before);
    l.reap();
    trace
}

#[test]
fn withdrawal_at_any_prelaunch_poll_or_publication_leaves_no_pause() {
    let trace = resume_census_trace();
    assert!(trace.contains(&true), "the child observation: {trace:?}");
    assert_eq!(
        trace.first(),
        Some(&false),
        "the prelaunch polls: {trace:?}"
    );
    assert_eq!(trace.last(), Some(&false), "the publication: {trace:?}");
    // Withdrawn at census `n`: an entered census is the child row (`Child`), every other
    // one the handshake or the publication (`Paused`); past the last, the pause publishes.
    for n in 0..=trace.len() {
        let (mut l, link, _installed) = live_op(0x80 + u8::try_from(n).unwrap(), script(0));
        link.census_passes(isize::try_from(n).unwrap());
        let paused = l.resume_intent();
        let published = l
            .rig
            .with(|e| (e.paused.is_some(), e.paused_operation.is_some()));
        let expected = match trace.get(n) {
            None => Ok(()),
            Some(true) => Err(Refusal::Child),
            Some(false) => Err(Refusal::Paused),
        };
        assert_eq!(paused, expected, "census {n} of {trace:?}");
        let pause = expected.is_ok();
        assert_eq!(published, (pause, pause), "census {n}");
        assert_eq!(l.conts(), 0);
        l.reap();
    }
}

#[test]
fn the_worker_cancelled_during_the_child_observation_publishes_no_pause() {
    let (mut l, link, _installed) = live_op(0x78, script(0));
    let cancel = l.rig.fence.request().unwrap().cancel;
    link.at_census(move |entered| {
        if entered {
            cancel.cancel();
        }
        entered
    });
    // The child row itself still answers (the worker's signal is not the operation's latch);
    // the publication samples the signal again and refuses.
    assert_eq!(l.resume_intent(), Err(Refusal::Paused));
    assert!(
        l.rig
            .with(|e| e.paused.is_none() && e.paused_operation.is_none())
    );
    assert_eq!(l.conts(), 0);
    l.reap();
}

/// A start fence whose guard reports its drop, after the guarded `sendmsg`.
struct Reporting {
    acquired: AtomicU32,
    dropped: std::sync::Mutex<mpsc::Sender<()>>,
}

struct Report(mpsc::Sender<()>);

impl Drop for Report {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

impl WriteFence for Reporting {
    fn acquire(&self) -> io::Result<Box<dyn Send>> {
        self.acquired.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Report(self.dropped.lock().unwrap().clone())))
    }
}

/// Simulate `InFlight::drop` waiting for the effects mutex after `sendmsg`.
struct StalledStart {
    dropping: mpsc::Sender<()>,
    effects: Arc<std::sync::Mutex<()>>,
}

impl WriteFence for StalledStart {
    fn acquire(&self) -> io::Result<Box<dyn Send>> {
        struct Guard(mpsc::Sender<()>, Arc<std::sync::Mutex<()>>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
                drop(self.1.lock().unwrap());
            }
        }
        Ok(Box::new(Guard(self.dropping.clone(), self.effects.clone())))
    }
}

#[test]
fn generation_drains_while_the_go_start_guard_waits_for_the_effects_mutex() {
    let (mut rig, child, peer) = ready(Rig::new(0x7a));
    let (link, _installed, op) = registered(&rig);
    let (dropping, waiting) = mpsc::channel();
    let effects = Arc::new(std::sync::Mutex::new(()));
    let start = Arc::new(StalledStart {
        dropping,
        effects: effects.clone(),
    });
    rig.scope_op(Route::Force, Some(start), 5_000, Some(op));
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    let (locked, ready) = mpsc::channel();
    let revoker = std::thread::spawn(move || {
        let held = effects.lock().unwrap();
        locked.send(()).unwrap();
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        let result = link.revoke();
        drop(held);
        result
    });
    ready.recv_timeout(Duration::from_secs(10)).unwrap();
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert_eq!(revoker.join().unwrap(), Revoked::Acknowledged);
    assert!(matches!(sent, Dispatch::Sent(_)));
    assert_eq!(guest_go_count(peer.as_fd()), 1);
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn a_contended_request_slot_never_blocks_the_final_check_inside_the_go_section() {
    let (mut rig, child, peer) = ready(Rig::new(0x79));
    let (link, _installed, op) = registered(&rig);
    let (report, dropped) = mpsc::channel();
    let start = Arc::new(Reporting {
        acquired: AtomicU32::new(0),
        dropped: std::sync::Mutex::new(report),
    });
    rig.scope_op(Route::Force, Some(start.clone()), 5_000, Some(op));
    rig.fence.journal_gate(&child, Gate::Exec).unwrap();
    // At the GO section's own census (inside the start fence, outside an entered context),
    // another thread takes the request slot and keeps it until the GO's guard dropped.
    let shared = Arc::clone(&rig.fence.shared);
    let (held, outcome) = (Arc::new(std::sync::Barrier::new(2)), mpsc::channel());
    let mut holder = Some((shared, held, dropped, outcome.0));
    let fenced = Arc::clone(&start);
    link.at_census(move |entered| {
        if entered || fenced.acquired.load(Ordering::SeqCst) == 0 {
            return false;
        }
        let Some((shared, held, dropped, outcome)) = holder.take() else {
            return true;
        };
        let taken = Arc::clone(&held);
        std::thread::spawn(move || {
            let slot = shared.request_slot().lock().unwrap();
            taken.wait();
            let sent = dropped.recv_timeout(Duration::from_secs(3)).is_ok();
            drop(slot);
            outcome.send(sent).unwrap();
        });
        held.wait();
        true
    });
    let sent = rig.fence.release_gate(&child, Gate::Exec, permit());
    assert_eq!(
        outcome.1.recv_timeout(Duration::from_secs(10)),
        Ok(true),
        "the GO was sent and its guard dropped while the request slot was held"
    );
    assert!(matches!(sent, Dispatch::Sent(_)));
    assert_eq!(guest_go_count(peer.as_fd()), 1);
    assert_eq!(start.acquired.load(Ordering::SeqCst), 1);
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn withdrawal_at_status_or_each_cont_poll_is_refused_or_quarantined_never_resent() {
    // Census loss before `Status`, inside the `cont` write guard and inside
    // the flush guard (the GO took start acquisition 1).
    let mut seen = (false, false);
    for (salt, at) in [(0x6b, 0), (0x6c, 2), (0x6d, 3)] {
        let (mut l, link, _installed) = live_op(salt, script(at));
        l.resume_intent().unwrap();
        if at == 0 {
            link.census_passes(0);
        } else {
            let lost = Arc::clone(&link);
            assert!(
                l.start
                    .hook
                    .set(Box::new(move || lost.census_passes(0)))
                    .is_ok()
            );
        }
        let sent = l.release();
        let phase = l.rig.record().phase;
        match at {
            0 | 2 => {
                // Provably unwritten: no `cont` byte, a plain refusal.
                assert!(refused(&sent).is_some(), "{at}");
                assert_eq!((phase, l.conts()), (AttemptPhase::ResumeIntent, 0), "{at}");
                seen.0 = true;
            }
            _ => {
                // Possibly delivered: sticky uncertainty, at most one `cont`.
                assert!(matches!(sent, Dispatch::Uncertain), "{at}");
                assert_eq!(phase, AttemptPhase::Quarantined, "{at}");
                seen.1 = true;
            }
        }
        link.census_passes(-1);
        l.rig.scope(Route::Force, None);
        assert_eq!(refused(&l.release()), Some(Refusal::Spent));
        assert!(l.conts() <= 1);
        l.reap();
    }
    assert_eq!(seen, (true, true));
}

#[test]
fn a_pause_published_under_one_operation_never_resumes_under_another() {
    let (mut l, link, _installed) = live_op(0x6f, script(0));
    l.resume_intent().unwrap();
    let cutoff = Instant::now() + Duration::from_secs(5);
    let other = link.operation(l.rig.key.spawn_attempt_id(), cutoff);
    l.rig
        .scope_op(Route::Force, Some(l.start.clone()), 5_000, Some(other));
    assert_eq!(refused(&l.release()), Some(Refusal::Paused));
    assert_eq!(l.conts(), 0);
    assert!(l.rig.with(|e| !e.spent.1));
    l.reap();
}
