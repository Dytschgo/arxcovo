//! Guest route: actor fence binding and the service proxy's own checks. The actor's replies
//! are dispositions: forged or unconfirmed wire data mints no witness, release or storage
//! settlement, and a lost guest link drops readiness while the actor stays alive.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    mcp::vm::linux_test_run::{DeliveryFence, OwnedTestVm},
    service::linux_test_installed::clock::KernelClock,
    vm::linux_test_live::native::{EffectKind, PublicEffects},
};
use anyhow::Result;
use arx_guest::protocol::{PROTOCOL_VERSION, Response, ScriptExecution, write_frame};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn boot() -> BootIdentity {
    BootIdentity {
        vm: OwnedTestVm {
            owner: [1; 16],
            vm_id: [2; 16],
            generation: [3; 16],
            claim: [4; 16],
        },
        boot_id: [5; 16],
    }
}

/// An `ARXG` wire grant: magic, id, boot, operation, kind, activation, epoch, deadline.
fn grant(boot: Id, operation: Id, kind: u8, epoch: u64, deadline: u64) -> Vec<u8> {
    let mut w = vec![0; 101];
    w[..4].copy_from_slice(b"ARXG");
    w[4..20].fill(0x11);
    w[20..36].copy_from_slice(&boot);
    w[36..52].copy_from_slice(&operation);
    w[52] = kind;
    w[53..85].fill(0x22);
    w[85..93].copy_from_slice(&epoch.to_le_bytes());
    w[93..101].copy_from_slice(&deadline.to_le_bytes());
    w
}

#[test]
fn start_fence_unbound_refuses_go_and_cont() {
    let effects = PublicEffects::new(5, || Ok(1_000)).unwrap();
    let b = boot();
    let id = b.boot_id;
    // Another kind, boot, operation or epoch binds no fence and is never accepted.
    for wire in [
        grant(id, id, 3, 5, 9_000),
        grant([6; 16], id, 2, 5, 9_000),
        grant(id, [6; 16], 2, 5, 9_000),
        grant(id, id, 2, 4, 9_000),
        grant(id, id, 2, 5, 1_000),
    ] {
        assert!(bind_fence(&effects, &b, &wire, EffectKind::Start).is_none());
    }
    let fence = bind_fence(&effects, &b, &grant(id, id, 2, 5, 9_000), EffectKind::Start).unwrap();
    drop(fence.acquire().unwrap());
    // Only the exact grant was ever accepted; after revoke every Go and `cont` write refuses.
    let reports = effects.revoke(5, Duration::from_millis(10)).unwrap();
    assert_eq!(reports.len(), 1);
    assert!(fence.acquire().is_err());
    assert!(bind_fence(&effects, &b, &grant(id, id, 2, 5, 9_000), EffectKind::Start).is_none());
}

struct ScriptedRpc {
    calls: AtomicUsize,
    reply: Mutex<Option<(Verb, Vec<u8>)>>,
    link_up: AtomicBool,
    polls: AtomicUsize,
}

impl ActorRpc for ScriptedRpc {
    fn call(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.reply
            .lock()
            .unwrap()
            .take()
            .context("no scripted reply")
    }
    fn control(&self, verb: Verb, _: Scope, body: Vec<u8>, _: Duration) -> Result<(Verb, Vec<u8>)> {
        assert_eq!(verb, Verb::Reconcile);
        let polled: BootIdentity = serde_json::from_slice(&body)?;
        assert_eq!(polled, boot());
        self.polls.fetch_add(1, Ordering::SeqCst);
        Ok((
            Verb::Observation,
            vec![u8::from(self.link_up.load(Ordering::SeqCst))],
        ))
    }
    fn alive(&self) -> bool {
        true
    }
}

struct NoJournal;

impl JournalServer for NoJournal {
    fn serve(
        &self,
        _: &Scope,
        _: std::time::Instant,
        _: &[u8],
        _: Vec<std::os::fd::OwnedFd>,
    ) -> Vec<u8> {
        Vec::new()
    }
}

/// The service ledger's own view, scripted.
struct Ledger {
    closed: bool,
    running: bool,
}

impl LedgerView for Ledger {
    fn closed(&self, b: &BootIdentity) -> bool {
        self.closed && *b == boot()
    }
    fn running(&self, b: &BootIdentity) -> bool {
        self.running && *b == boot()
    }
    fn cancel_unreserved(&self, _: &BootIdentity, _: std::time::Instant) -> LocalCancel {
        LocalCancel::NotCancelled
    }
}

struct PassFence;

impl DeliveryFence for PassFence {
    fn activation(&self) -> [u8; 32] {
        [7; 32]
    }
    fn deliver(
        &self,
        _: BootIdentity,
        _: TokioInstant,
        transfer: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        transfer()
    }
    fn commit(&self, _: BootIdentity, commit: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        commit()
    }
}

fn proxy(reply: Option<(Verb, Vec<u8>)>, ledger: Ledger) -> (ActorBackendProxy, Arc<ScriptedRpc>) {
    let rpc = Arc::new(ScriptedRpc {
        calls: AtomicUsize::new(0),
        reply: Mutex::new(reply),
        link_up: AtomicBool::new(true),
        polls: AtomicUsize::new(0),
    });
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let proxy = ActorBackendProxy::new(
        rpc.clone(),
        Arc::new(UnissuedGrants),
        (Arc::new(NoJournal), Arc::new(ledger)),
        Arc::new(UnsettledStorage),
        clock,
    );
    (proxy, rpc)
}

const OPEN: Ledger = Ledger {
    closed: false,
    running: false,
};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn status(reply: &GuestReply) -> (Verb, Vec<u8>) {
    (Verb::Status, serde_json::to_vec(reply).unwrap())
}

#[test]
fn guarded_start_without_an_issued_grant_refuses_before_any_request() {
    let (p, rpc) = proxy(Some(status(&GuestReply::Started)), OPEN);
    let fence: DeliveryGuard = Arc::new(PassFence);
    let by = TokioInstant::now() + Duration::from_secs(5);
    let rt = runtime();
    let started = rt.block_on(p.start_guarded(boot(), by, fence));
    assert!(matches!(started, Guarded::Refused));
    assert!(
        rt.block_on(p.start(boot(), by)).is_none(),
        "unguarded Start never transfers"
    );
    assert_eq!(rpc.calls.load(Ordering::SeqCst), 0);
}

/// The `HelloAck` a guest answers `token` with.
fn hello_ack(token: Id) -> String {
    let mut frame = Vec::new();
    let ack = Response::HelloAck {
        challenge: hex::encode(token),
        version: PROTOCOL_VERSION,
        script_execution: ScriptExecution::Available,
    };
    write_frame(&mut frame, &ack).unwrap();
    hex::encode(frame)
}

#[test]
fn readiness_is_verified_against_the_service_challenge_and_its_running_record() {
    let token = [0x42; 16];
    let challenge = ReadinessChallenge::fixture(boot(), token);
    let running = || Ledger {
        closed: false,
        running: true,
    };
    let rt = runtime();
    let by = TokioInstant::now() + Duration::from_secs(5);
    let ready = |frame: String, ledger: Ledger| {
        let (p, _) = proxy(Some(status(&GuestReply::Ready(frame))), ledger);
        rt.block_on(p.readiness(&challenge, by))
    };
    let witness = ready(hello_ack(token), running()).expect("verified frame and running record");
    assert_eq!(witness.boot(), boot());
    assert!(
        ready(hello_ack(token), OPEN).is_none(),
        "ledger not running"
    );
    assert!(
        ready(hello_ack([0x43; 16]), running()).is_none(),
        "another challenge"
    );
    assert!(ready("zz".to_owned(), running()).is_none(), "not hex");
    let oversized = format!("{}{}", hello_ack(token), "00".repeat(READY_FRAME_MAX));
    assert!(ready(oversized, running()).is_none(), "oversized frame");
    // A witness the actor minted itself is no longer even representable on the wire.
    let forged = serde_json::to_vec(&serde_json::json!({
        "Ready": {"boot": boot(), "challenge_digest": vec![0_u8; 32]}
    }))
    .unwrap();
    let (p, _) = proxy(Some((Verb::Status, forged)), running());
    assert!(rt.block_on(p.readiness(&challenge, by)).is_none());
    let (p, _) = proxy(Some((Verb::Refused, Vec::new())), running());
    assert!(rt.block_on(p.readiness(&challenge, by)).is_none());
}

#[test]
fn forged_or_unconfirmed_dispositions_settle_no_release_and_clear_no_charge() {
    let rt = runtime();
    let by = TokioInstant::now() + Duration::from_secs(5);
    // The actor claims release, but the service ledger holds no closed record.
    let (p, _) = proxy(Some(status(&GuestReply::Released)), OPEN);
    assert!(rt.block_on(p.force_reap(boot(), by)).is_none());
    let (p, _) = proxy(Some(status(&GuestReply::Released)), OPEN);
    assert!(rt.block_on(p.recover(boot(), by)).is_none());
    // Evidence serialized by the actor is refused outright, even with a closed record.
    let closed = || Ledger {
        closed: true,
        running: false,
    };
    let forged = serde_json::to_vec(&serde_json::json!({"Released": {"boot": boot()}})).unwrap();
    let (p, _) = proxy(Some((Verb::Status, forged)), closed());
    assert!(rt.block_on(p.force_reap(boot(), by)).is_none());
    // Disposal settles only through the service's own storage custody, never the actor's word.
    let offline = OfflineTestVm::unstarted(boot().vm);
    let (p, _) = proxy(Some(status(&GuestReply::Disposed)), closed());
    assert!(rt.block_on(p.dispose(offline, by)).is_none());
    let forged = serde_json::to_vec(&serde_json::json!({"Disposed": {"vm": boot().vm}})).unwrap();
    let (p, _) = proxy(Some((Verb::Status, forged)), closed());
    assert!(rt.block_on(p.dispose(offline, by)).is_none());
    // Only the service ledger's closed record for exactly this boot mints release evidence.
    let (p, _) = proxy(Some(status(&GuestReply::Released)), closed());
    let ev = rt
        .block_on(p.force_reap(boot(), by))
        .expect("ledger closed");
    assert_eq!(ev.boot(), boot());
    let mut other = boot();
    other.boot_id = [9; 16];
    let (p, _) = proxy(Some(status(&GuestReply::Released)), closed());
    assert!(rt.block_on(p.recover(other, by)).is_none(), "another boot");
}

#[test]
fn a_lost_guest_link_drops_readiness_while_the_actor_stays_alive() {
    let rt = runtime();
    let (p, rpc) = proxy(None, OPEN);
    rt.block_on(async {
        let mut live = p.connect(boot());
        let still =
            tokio::time::timeout(Duration::from_millis(800), live.guest_connected.changed());
        assert!(still.await.is_err(), "connected while the link is up");
        assert!(
            rpc.polls.load(Ordering::SeqCst) >= 1,
            "the link is polled on the control lane"
        );
        rpc.link_up.store(false, Ordering::SeqCst);
        let lost = tokio::time::timeout(Duration::from_secs(5), live.guest_connected.changed());
        assert!(
            lost.await.expect("propagated promptly").is_err(),
            "sender dropped"
        );
    });
    assert!(rpc.alive(), "the actor never died");
    assert!(p.live.lock().unwrap().is_empty());
}

#[test]
fn guest_calls_bind_their_verb_and_carry_no_instant() {
    let call = GuestCall::Release {
        boot: boot(),
        force: true,
        budget_ms: 10,
    };
    assert_eq!(call.verb(), Verb::GuestForce);
    let json = serde_json::to_string(&call).unwrap();
    assert!(!json.contains("Instant") && json.contains("budget_ms"));
    assert!(serde_json::from_str::<GuestCall>("{\"Dispose\":{\"offline\":null}}").is_err());
}

/// A service ledger whose own permit for exactly `boot()` is cancellable; counts every attempt.
struct Cancellable(AtomicUsize);

impl LedgerView for Cancellable {
    fn closed(&self, _: &BootIdentity) -> bool {
        false
    }
    fn running(&self, _: &BootIdentity) -> bool {
        false
    }
    fn cancel_unreserved(&self, b: &BootIdentity, _: std::time::Instant) -> LocalCancel {
        self.0.fetch_add(1, Ordering::SeqCst);
        if *b == boot() {
            LocalCancel::Cancelled
        } else {
            LocalCancel::NotCancelled
        }
    }
}

struct AnyGrant;

impl GrantIssuer for AnyGrant {
    fn issue(&self, _: &BootIdentity, _: u8, _: u64) -> Option<[u8; 101]> {
        Some([0x5a; 101])
    }
}

/// The actor holds the Start request until the test lets it answer (a refusal); every other
/// guest call fails like a lost session.
struct HeldStart {
    entered: std::sync::mpsc::SyncSender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl ActorRpc for HeldStart {
    fn call(
        &self,
        verb: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)> {
        anyhow::ensure!(verb == Verb::GuestStart, "actor session lost");
        self.entered.send(())?;
        self.release.lock().unwrap().recv()?;
        Ok((Verb::Refused, Vec::new()))
    }
    fn control(&self, _: Verb, _: Scope, _: Vec<u8>, _: Duration) -> Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no control lane in this fixture")
    }
    fn alive(&self) -> bool {
        true
    }
}

/// Recovery seals the boot and never cancels its reservation permit while its Start transfer
/// is still outstanding at the actor, even after the caller gave up; a late Start of the sealed
/// boot refuses before any grant. Once the actor answered, cancellation is the release, and
/// only for the exact boot.
#[test]
fn start_rpc_held_then_drains() {
    let (entered, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release) = std::sync::mpsc::channel();
    let rpc = Arc::new(HeldStart {
        entered,
        release: Mutex::new(release),
    });
    let ledger = Arc::new(Cancellable(AtomicUsize::new(0)));
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let p = ActorBackendProxy::new(
        rpc,
        Arc::new(AnyGrant),
        (Arc::new(NoJournal), ledger.clone()),
        Arc::new(UnsettledStorage),
        clock,
    );
    let by = TokioInstant::now() + Duration::from_secs(10);
    std::thread::scope(|s| {
        let start = s.spawn(|| {
            let fence: DeliveryGuard = Arc::new(PassFence);
            runtime().block_on(p.start_guarded(boot(), by, fence))
        });
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the Start reached the actor");
        let rt = runtime();
        assert!(
            rt.block_on(p.recover(boot(), by)).is_none(),
            "Start outstanding"
        );
        assert!(rt.block_on(p.force_reap(boot(), by)).is_none());
        assert_eq!(
            ledger.0.load(Ordering::SeqCst),
            0,
            "no cancellation attempted"
        );
        let late: DeliveryGuard = Arc::new(PassFence);
        assert!(
            matches!(
                rt.block_on(p.start_guarded(boot(), by, late)),
                Guarded::Refused
            ),
            "a sealed boot takes no new Start transfer"
        );
        release_tx.send(()).unwrap();
        assert!(matches!(start.join().unwrap(), Guarded::Delivered(None)));
    });
    let rt = runtime();
    let mut other = boot();
    other.boot_id = [9; 16];
    assert!(rt.block_on(p.recover(other, by)).is_none(), "another boot");
    let ev = rt
        .block_on(p.recover(boot(), by))
        .expect("cancelled permit");
    assert_eq!(ev.boot(), boot());
    assert_eq!(ledger.0.load(Ordering::SeqCst), 2);
}
