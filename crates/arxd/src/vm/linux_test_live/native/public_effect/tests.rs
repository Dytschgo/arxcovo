//! Actor public effect grants: per-poll checks, lease expiry, revoke drain and ACK reports.
#![forbid(unsafe_code)]

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    runtime::Builder,
};

use super::{
    super::{FencedStream, StopFenceRegistry, WriteFence},
    EffectKind, EffectReport, GRANT_WIRE, MAGIC, PublicEffects,
};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OwnedTestVm},
    vm::Id,
};

const EPOCH: u64 = 9;
const T0: u64 = 50_000;
const OP: Id = [0x0c; 16];
const PATIENCE: Duration = Duration::from_secs(5);

fn boot(b: u8) -> BootIdentity {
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

fn wire(id: u8, boot: &BootIdentity, kind: EffectKind, epoch: u64, deadline: u64) -> Vec<u8> {
    let mut out = vec![0; GRANT_WIRE];
    out[..4].copy_from_slice(MAGIC);
    out[4..20].fill(id);
    out[20..36].copy_from_slice(&boot.boot_id);
    out[36..52].copy_from_slice(&OP);
    out[52] = kind as u8;
    out[53..85].fill(0xd1);
    out[85..93].copy_from_slice(&epoch.to_le_bytes());
    out[93..101].copy_from_slice(&deadline.to_le_bytes());
    out
}

fn effects() -> (PublicEffects, Arc<AtomicU64>) {
    let now = Arc::new(AtomicU64::new(T0));
    let clock = Arc::clone(&now);
    let fx = PublicEffects::new(EPOCH, move || match clock.load(Ordering::SeqCst) {
        u64::MAX => Err(io::Error::other("clock failed")),
        now => Ok(now),
    })
    .unwrap();
    (fx, now)
}

fn refused(fence: &Arc<dyn WriteFence>) -> bool {
    fence
        .acquire()
        .is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

/// Waits (bounded) until a revoke running elsewhere has closed the table. A lock-only read:
/// probing a fence could take a real in-flight token and race its drop against the revoke.
fn await_revoked(fx: &PublicEffects) {
    let started = Instant::now();
    while !fx.state().revoked {
        assert!(
            started.elapsed() < PATIENCE,
            "revoke never closed the table"
        );
        thread::yield_now();
    }
}

#[test]
fn start_fence_unbound_refuses_go_and_cont() {
    let (fx, _) = effects();
    let (b, other) = (boot(0x10), boot(0x20));
    let registry = StopFenceRegistry::default();
    registry
        .bind_start(b, fx.fence(&b, OP, EffectKind::Start))
        .unwrap();
    let start = registry.take_start(b).unwrap();
    // No grant: the Exec Go `sendmsg` and every `cont` poll are refused.
    assert!(refused(&start) && refused(&start));
    // Neither another kind nor another boot satisfies the start fence.
    assert!(fx.accept(&wire(1, &b, EffectKind::Stop, EPOCH, T0 + 2_000)));
    assert!(fx.accept(&wire(2, &other, EffectKind::Start, EPOCH, T0 + 2_000)));
    assert!(refused(&start));
    assert!(fx.accept(&wire(3, &b, EffectKind::Start, EPOCH, T0 + 2_000)));
    drop(start.acquire().unwrap());

    // Post-`Started` stop slot: a fence without a live grant transfers zero bytes.
    let (fx, _) = effects();
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let (near, mut far) = duplex(64);
    let mut stream = FencedStream::new(near, b, registry.clone());
    registry.open(b, None).unwrap();
    registry.refuse_writes(b);
    registry
        .bind(
            b,
            fx.fence(&b, OP, EffectKind::Stop),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    rt.block_on(async {
        let err = stream.write_all(b"system_powerdown").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(fx.accept(&wire(4, &b, EffectKind::Stop, EPOCH, T0 + 2_000)));
        stream.write_all(b"quit").await.unwrap();
        drop(stream);
        let mut seen = Vec::new();
        far.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"quit");
    });
    assert_eq!(
        fx.revoke(EPOCH, PATIENCE),
        Some(vec![([4; 16], EffectReport::Delivered)])
    );
}

#[test]
fn grant_lease_expires_without_actor_contact() {
    let (fx, now) = effects();
    let b = boot(0x30);
    let stop = fx.fence(&b, OP, EffectKind::Stop);
    assert!(fx.accept(&wire(5, &b, EffectKind::Stop, EPOCH, T0 + 2_000)));
    drop(stop.acquire().unwrap());
    // The lease lapses on the monotonic clock alone: no renewal, no revoke.
    now.store(T0 + 2_000, Ordering::SeqCst);
    assert!(refused(&stop));
    assert!(!fx.accept(&wire(5, &b, EffectKind::Stop, EPOCH, T0 + 2_000)));
    // A renewal is accepted only with a later deadline and the same binding.
    assert!(fx.accept(&wire(5, &b, EffectKind::Stop, EPOCH, T0 + 4_000)));
    drop(stop.acquire().unwrap());
    assert!(!fx.accept(&wire(5, &b, EffectKind::Start, EPOCH, T0 + 4_000)));
    assert!(!fx.accept(&wire(5, &boot(0x40), EffectKind::Stop, EPOCH, T0 + 4_000)));
    // Malformed or foreign wire forms are refused.
    let good = wire(6, &b, EffectKind::Stop, EPOCH, T0 + 4_000);
    let mut forged: Vec<Vec<u8>> = vec![
        wire(6, &b, EffectKind::Stop, EPOCH + 1, T0 + 4_000),
        good[..GRANT_WIRE - 1].to_vec(),
        [good.as_slice(), &[0]].concat(),
    ];
    for (at, value) in [(0, b'X'), (52, 9), (4, 0)] {
        let mut bad = good.clone();
        bad[at] = value;
        if at == 4 {
            bad[4..20].fill(0);
        }
        forged.push(bad);
    }
    let mut no_digest = good.clone();
    no_digest[53..85].fill(0);
    forged.push(no_digest);
    assert!(forged.iter().all(|w| !fx.accept(w)));
    assert!(PublicEffects::new(0, || Ok(T0)).is_none());
}

#[test]
fn failed_clock_refuses_accept_and_every_poll() {
    let (fx, now) = effects();
    let b = boot(0x70);
    let stop = fx.fence(&b, OP, EffectKind::Stop);
    assert!(fx.accept(&wire(9, &b, EffectKind::Stop, EPOCH, T0 + 2_000)));
    now.store(u64::MAX, Ordering::SeqCst);
    // A clock error is never mapped to a value: the held grant and a new one both refuse.
    assert!(refused(&stop));
    assert!(!fx.accept(&wire(10, &b, EffectKind::Stop, EPOCH, T0 + 4_000)));
    now.store(T0, Ordering::SeqCst);
    drop(stop.acquire().unwrap());
    assert_eq!(fx.state().inflight, 0);
}

#[test]
fn revoke_waits_for_inflight_actor_write() {
    let (fx, _) = effects();
    let b = boot(0x50);
    let stop = fx.fence(&b, OP, EffectKind::Stop);
    assert!(fx.accept(&wire(7, &b, EffectKind::Stop, EPOCH, T0 + 2_000)));
    let token = stop.acquire().unwrap();
    assert_eq!(fx.revoke(EPOCH + 1, PATIENCE), None, "another epoch");
    // A bounded revoke with a write still in flight sends no ACK.
    assert_eq!(fx.revoke(EPOCH, Duration::from_millis(150)), None);
    let (tx, rx) = mpsc::channel();
    let revoker = fx.clone();
    let worker = thread::spawn(move || tx.send(revoker.revoke(EPOCH, PATIENCE)).unwrap());
    await_revoked(&fx);
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "the ACK waits for in-flight to drain"
    );
    drop(token);
    let ack = rx.recv_timeout(PATIENCE).unwrap();
    worker.join().unwrap();
    assert_eq!(ack, Some(vec![([7; 16], EffectReport::Uncertain)]));
    assert!(refused(&stop));
    assert!(!fx.accept(&wire(8, &b, EffectKind::Stop, EPOCH, T0 + 2_000)));
}

#[test]
fn effect_after_close_is_reported_uncertain_and_charged() {
    let (fx, _) = effects();
    let b = boot(0x60);
    let (start, stop) = (
        fx.fence(&b, OP, EffectKind::Start),
        fx.fence(&b, OP, EffectKind::Stop),
    );
    for (id, kind) in [
        (0xa1, EffectKind::Start),
        (0xa2, EffectKind::Stop),
        (0xa3, EffectKind::Clone),
    ] {
        assert!(fx.accept(&wire(id, &b, kind, EPOCH, T0 + 2_000)));
    }
    // Completed before the revoke: delivered. In flight across it: uncertain.
    drop(start.acquire().unwrap());
    let token = stop.acquire().unwrap();
    let revoker = fx.clone();
    let worker = thread::spawn(move || revoker.revoke(EPOCH, PATIENCE));
    await_revoked(&fx);
    drop(token);
    let ack = worker.join().unwrap().unwrap();
    assert_eq!(
        ack,
        vec![
            ([0xa1; 16], EffectReport::Delivered),
            ([0xa2; 16], EffectReport::Uncertain),
            ([0xa3; 16], EffectReport::Delivered),
        ]
    );
    // Every grant was reported once; a second revoke reports nothing new.
    assert_eq!(fx.revoke(EPOCH, PATIENCE), Some(vec![]));
}
