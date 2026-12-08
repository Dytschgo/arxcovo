//! Endpoint lease, retirement and pidfd-only containment tests.
#![forbid(unsafe_code)]

use std::{
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};

use rustix::{fs as rfs, io::Errno};
use tokio::io::AsyncWriteExt;

use super::super::{
    AttemptKey, ChildClosureReceipt, EndpointObservationStage as Stage, EndpointSlot,
    InstalledIssuer,
};
use crate::vm::{linux_cgroup_spawn::WaitOutcome, linux_test_admission::Refusal};

mod fixture;
use fixture::fid;
pub(in crate::vm) use fixture::{Fx, connect, fixture, register, spawn_sleep};

fn is_eof(peer: &mut UnixStream) -> bool {
    matches!(peer.read(&mut [0u8; 8]), Ok(0))
}
/// Simulates the reap closing the issuer's metadata descriptors.
fn close_slot(fx: &Fx) {
    let mut reg = fx.issuer.registry.lock().unwrap();
    reg.endpoints.remove(&fx.key);
}
/// Polls the one-WNOHANG-probe reap up to a bounded deadline.
fn reap(issuer: &InstalledIssuer, key: AttemptKey) -> ChildClosureReceipt {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match issuer.wait_and_retire(key, deadline) {
            Ok(r) => return r,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("reap: {e:?}"),
        }
    }
}

#[test]
fn lease_is_one_shot_and_requires_connected_live_child() {
    let fx = fixture();
    let (issuer, b, key, net) = (&fx.issuer, &fx.binding, fx.key, Some(Refusal::Network));
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    let slot = EndpointSlot::Connecting;
    issuer.registry.lock().unwrap().endpoints.insert(key, slot);
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    let _peers = connect(&fx, fx.key);
    let mut other = fx.binding.subject;
    other.boot_nonce = [0x42; 16];
    let wrong = AttemptKey::from_subject(other);
    assert_eq!(issuer.lease_endpoints(b, wrong).err(), net);
    fx.state.lock().unwrap().live_child = false;
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    fx.state.lock().unwrap().live_child = true;
    let (leases, retirement) = issuer.lease_endpoints(b, key).unwrap();
    let derived = issuer.derive_endpoints(b).unwrap();
    let want = (key, (derived.monitor, derived.guest));
    assert_eq!((retirement.key(), retirement.endpoints()), want);
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    drop(leases);
    assert!(retirement.retired() && issuer.lease_endpoints(b, key).is_err());
    issuer.forget_lease(key);
    assert!(issuer.lease_endpoints(b, key).is_ok());
}

#[test]
fn async_lease_drop_closes_io_fd_before_retirement() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let fx = fixture();
    let (_qp, mut gp) = connect(&fx, fx.key);
    let (leases, retirement) = fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap();
    let mut guest = {
        let _ctx = rt.enter();
        leases.guest.into_async().unwrap()
    };
    rt.block_on(guest.write_all(b"hello")).unwrap();
    let mut got = [0u8; 5];
    gp.read_exact(&mut got).unwrap();
    let fd = guest.inner.as_raw_fd();
    let held = fid(&rfs::fstat(&guest.inner).unwrap());
    drop(leases.monitor);
    assert!(!retirement.retired() && &got == b"hello");
    drop(guest);
    assert!(retirement.retired());
    // The number is gone, or was reused by an unrelated descriptor.
    let path = format!("/proc/self/fd/{fd}");
    let now = rfs::statat(rfs::CWD, &path, rfs::AtFlags::empty());
    assert!(now.map_or_else(|e| e == Errno::NOENT, |st| fid(&st) != held));
    // Converting outside a runtime fails but still closes and retires.
    let fx = fixture();
    let _peers = connect(&fx, fx.key);
    let (leases, retirement) = fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap();
    drop(leases.monitor);
    assert!(leases.guest.into_async().is_err() && retirement.retired());
}

#[test]
fn peer_sees_eof_only_after_lease_and_metadata_close() {
    let fx = fixture();
    let (mut qp, mut gp) = connect(&fx, fx.key);
    let (leases, retirement) = fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap();
    // The issuer still proves both connected peers and the child while leased.
    let (b, k, issuer) = (&fx.binding, fx.key, &fx.issuer);
    assert!(issuer.endpoints(b, Stage::Connected, k).is_ok() && issuer.child(b, k).is_ok());
    (&leases.monitor.stream).write_all(b"qmp").unwrap();
    let mut got = [0u8; 3];
    qp.read_exact(&mut got).unwrap();
    drop(leases);
    assert!(retirement.retired() && &got == b"qmp");
    // The peer-proof originals stay pinned in the Connected slot until the reap.
    assert!(!fx.issuer.endpoint_slot_closed(fx.key).unwrap());
    assert!(!is_eof(&mut qp) && !is_eof(&mut gp));
    close_slot(&fx);
    assert!(is_eof(&mut qp) && is_eof(&mut gp));
    assert_eq!(
        issuer.endpoints(b, Stage::Connected, k).err(),
        Some(Refusal::Network)
    );
    fx.state.lock().unwrap().child_leaf = None;
    assert_eq!(issuer.child(b, k).err(), Some(Refusal::Child));
}

#[test]
fn endpoint_slot_closed_turns_true_only_after_wait_and_retire() {
    let fx = fixture();
    let child = spawn_sleep(fx.key.spawn_attempt_id(), "30");
    register(&fx.issuer, &fx.binding, Some(child));
    let (mut qp, _gp) = connect(&fx, fx.key);
    drop(fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap());
    // A live child cannot be reaped, so the metadata slot persists.
    let early = fx.issuer.wait_and_retire(fx.key, Instant::now());
    assert_eq!(early.err(), Some(Refusal::CleanupUnconfirmed));
    assert!(!fx.issuer.endpoint_slot_closed(fx.key).unwrap() && !is_eof(&mut qp));
    fx.issuer.signal_registered(fx.key).unwrap();
    reap(&fx.issuer, fx.key);
    assert!(fx.issuer.endpoint_slot_closed(fx.key).unwrap() && is_eof(&mut qp));
}

#[test]
fn signal_registered_uses_original_pidfd_only() {
    let fx = fixture();
    let (issuer, key, lost) = (&fx.issuer, fx.key, Some(Refusal::CleanupUnconfirmed));
    // A registered entry without a held handle cannot be signalled by number.
    assert_eq!(issuer.signal_registered(key).err(), lost);
    let mut other = fx.binding.subject;
    other.boot_nonce = [0x43; 16];
    let unknown = AttemptKey::from_subject(other);
    assert_eq!(issuer.signal_registered(unknown).err(), lost);
    let child = spawn_sleep(key.spawn_attempt_id(), "30");
    register(issuer, &fx.binding, Some(child));
    issuer.signal_registered(key).unwrap();
    let (rk, _, _, outcome) = reap(issuer, key).parts();
    assert!(rk == key && matches!(outcome, WaitOutcome::Killed(_)));
    // Reaped: the entry is gone, so a late signal refuses instead of guessing.
    assert_eq!(issuer.signal_registered(key).err(), lost);
}
