//! Guest route: actor fence binding and the service proxy's own checks.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    mcp::vm::linux_test_run::{DeliveryFence, OwnedTestVm},
    service::linux_test_installed::clock::KernelClock,
};
use std::sync::atomic::{AtomicUsize, Ordering};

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
    fn alive(&self) -> bool {
        true
    }
}

struct NoJournal;

impl JournalServer for NoJournal {
    fn serve(&self, _: &Scope, _: &[u8]) -> Vec<u8> {
        Vec::new()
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

fn proxy(reply: Option<(Verb, Vec<u8>)>) -> (ActorBackendProxy, Arc<ScriptedRpc>) {
    let rpc = Arc::new(ScriptedRpc {
        calls: AtomicUsize::new(0),
        reply: Mutex::new(reply),
    });
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let proxy = ActorBackendProxy::new(
        rpc.clone(),
        Arc::new(UnissuedGrants),
        Arc::new(NoJournal),
        clock,
    );
    (proxy, rpc)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn guarded_start_without_an_issued_grant_refuses_before_any_request() {
    let (proxy, rpc) = proxy(Some((Verb::Status, b"\"Started\"".to_vec())));
    let fence: DeliveryGuard = Arc::new(PassFence);
    let by = TokioInstant::now() + Duration::from_secs(5);
    let rt = runtime();
    let started = rt.block_on(proxy.start_guarded(boot(), by, fence));
    assert!(matches!(started, Guarded::Refused));
    assert!(
        rt.block_on(proxy.start(boot(), by)).is_none(),
        "unguarded Start never transfers"
    );
    assert_eq!(rpc.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn readiness_witness_must_match_the_issued_challenge() {
    let token = [0x42; 16];
    let witness = |b: BootIdentity, digest: [u8; 32]| -> Vec<u8> {
        let w: ReadinessWitness =
            serde_json::from_value(serde_json::json!({"boot": b, "challenge_digest": digest}))
                .unwrap();
        serde_json::to_vec(&GuestReply::Ready(w)).unwrap()
    };
    let good: [u8; 32] = Sha256::digest(token).into();
    let mut other = boot();
    other.boot_id = [9; 16];
    let rt = runtime();
    let by = TokioInstant::now() + Duration::from_secs(5);
    let challenge = ReadinessChallenge::fixture(boot(), token);
    for (body, ok) in [
        (witness(boot(), good), true),
        (witness(boot(), [1; 32]), false),
        (witness(other, good), false),
    ] {
        let (proxy, _) = proxy(Some((Verb::Status, body)));
        assert_eq!(rt.block_on(proxy.readiness(&challenge, by)).is_some(), ok);
    }
    let (proxy, _) = proxy(Some((Verb::Refused, Vec::new())));
    assert!(rt.block_on(proxy.readiness(&challenge, by)).is_none());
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
