//! Dormant `NativeGuestCustody`: the A1 one-shot start fence, the per-boot
//! stop-fence slots, the fenced monitor stream and the real `LiveBackend`
//! over it (refusals, no restart, nothing charged). No guest is launched;
//! post-birth bridge paths need a delegated host (**unverified on real
//! hardware**).
#![forbid(unsafe_code)]

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    runtime::{Builder, Runtime},
    time::Instant,
};

use super::{
    super::{Custody, LiveBackend, Release, worker::Request},
    FencedStream, NativeGuestCustody, StopFenceRegistry, WriteFence,
};
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, GracefulStop, OfflineTestVm, OwnedTestVm, TestVmLiveBackend,
    },
    service::application::tests::private_temp,
    store::vm::VmStore,
    vm::linux_test_admission::{
        Binding, Refusal, Result,
        native::{FenceParts, GuestMediaSource, ledger::ReleaseRouteKind},
        owner_custody::transfer_tests::fixture,
    },
};

#[derive(Default)]
struct Counting {
    acquired: AtomicU32,
    refuse: AtomicBool,
}

impl WriteFence for Counting {
    fn acquire(&self) -> io::Result<Box<dyn Send>> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        self.acquired.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(()))
    }
}

/// Media that refuses everything and never disposes.
struct NoMedia;

impl GuestMediaSource for NoMedia {
    fn held_immutable(
        &self,
        _: &Binding,
        _: crate::vm::linux_test_admission::VerityRole,
    ) -> Result<(
        crate::vm::linux_test_admission::HeldImmutable,
        std::fs::File,
    )> {
        Err(Refusal::GateClosed)
    }
    fn birth_media(
        &self,
        _: &Binding,
    ) -> Result<crate::vm::linux_test_admission::native::GuestMedia> {
        Err(Refusal::GateClosed)
    }
    fn launcher(&self, _: &Binding) -> Result<(std::fs::File, Vec<std::ffi::CString>)> {
        Err(Refusal::GateClosed)
    }
    fn dispose(&self, _: &OfflineTestVm) -> Result<bool> {
        Ok(false)
    }
}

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

fn runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

type Composed = (
    NativeGuestCustody,
    StopFenceRegistry,
    Arc<VmStore>,
    tempfile::TempDir,
);

/// The dormant production composition over the real issuer fixture.
fn custody(rt: &Runtime) -> Composed {
    let (dir, fx) = (private_temp(), fixture());
    let store = Arc::new(VmStore::open(dir.path(), 1_800_000_000_000).unwrap());
    let handle = Arc::clone(&store);
    let parts = FenceParts::dormant(fx.issuer, handle, [0x11; 16], "owner-local".into()).unwrap();
    let _entered = rt.enter();
    let (custody, fences) = NativeGuestCustody::open(parts, Arc::new(NoMedia)).unwrap();
    (custody, fences, store, dir)
}

/// Durable guest attempts (charged or not) in the custody's store.
fn attempts(store: &VmStore) -> i64 {
    let sql = "SELECT count(*) FROM linux_test_guest_attempt_v1";
    store
        .read_only(|db| Ok(db.query_row(sql, [], |r| r.get(0))?))
        .unwrap()
}

fn request() -> (Request, super::super::worker::Revoke) {
    Request::new(Instant::now() + Duration::from_secs(5))
}

#[test]
fn start_fence_unbound_refuses_go_and_cont() {
    let rt = runtime();
    let (mut custody, fences, _store, _dir) = custody(&rt);
    let (request, _revoke) = request();
    // Unbound: the operation's request carries no start fence, so the Exec
    // effect guard refuses the Go `sendmsg` (see the gates tests).
    let b = boot(0x10);
    let key = fixture().key;
    let scope = NativeGuestCustody::scope(
        &request,
        ReleaseRouteKind::Force,
        fences.take_start(b),
        (b, key),
    );
    assert!(scope.start.is_none());
    assert!(scope.context.is_none(), "no registered link, no context");
    // No live slot exists before a confirmed handoff: every monitor write
    // (including `cont`) is refused with no bytes transferred.
    let (near, mut far) = duplex(64);
    let mut stream = FencedStream::new(near, b, fences.clone());
    rt.block_on(async {
        let wrote = stream.write_all(b"{\"execute\":\"cont\"}").await;
        assert_eq!(wrote.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        drop(stream);
        let mut seen = Vec::new();
        far.read_to_end(&mut seen).await.unwrap();
        assert!(seen.is_empty());
    });
    // A dormant custody refuses start, consuming a bound start fence.
    let start = Arc::new(Counting::default());
    fences.bind_start(b, start.clone()).unwrap();
    assert!(custody.start(b, &request).is_none());
    assert!(fences.take_start(b).is_none());
    assert_eq!(start.acquired.load(Ordering::SeqCst), 0);
    assert!(!custody.release(b, Release::Force, &request));
}

#[test]
fn start_fence_is_one_shot_and_never_binds_over_a_live_boot() {
    let fences = StopFenceRegistry::default();
    let b = boot(0x20);
    let fence: Arc<dyn WriteFence> = Arc::new(Counting::default());
    fences.bind_start(b, Arc::clone(&fence)).unwrap();
    assert_eq!(
        fences.bind_start(b, Arc::clone(&fence)),
        Err(Refusal::Binding)
    );
    assert!(fences.take_start(b).is_some());
    assert!(fences.take_start(b).is_none());
    fences.open(b, None).unwrap();
    assert_eq!(fences.bind_start(b, fence), Err(Refusal::Binding));
}

#[test]
fn stop_fence_binds_once_and_only_after_the_handoff() {
    let fences = StopFenceRegistry::default();
    let b = boot(0x30);
    let fence: Arc<dyn WriteFence> = Arc::new(Counting::default());
    assert_eq!(fences.bind(b, Arc::clone(&fence)), Err(Refusal::Binding));
    fences.open(b, None).unwrap();
    assert_eq!(fences.open(b, None), Err(Refusal::Binding));
    // Still negotiating under the fence's own guard.
    assert_eq!(fences.bind(b, Arc::clone(&fence)), Err(Refusal::Binding));
    fences.refuse_writes(b);
    fences.bind(b, Arc::clone(&fence)).unwrap();
    assert_eq!(fences.bind(b, Arc::clone(&fence)), Err(Refusal::Binding));
    fences.close(b);
    assert_eq!(fences.bind(b, fence), Err(Refusal::Binding));
}

#[test]
fn fenced_stream_refuses_by_default_and_guards_each_poll_when_bound() {
    let rt = runtime();
    let fences = StopFenceRegistry::default();
    let b = boot(0x40);
    let (near, mut far) = duplex(256);
    let mut stream = FencedStream::new(near, b, fences.clone());
    let fence = Arc::new(Counting::default());
    rt.block_on(async {
        fences.open(b, None).unwrap();
        stream.write_all(b"negotiate").await.unwrap();
        fences.refuse_writes(b);
        let refused = stream.write_all(b"x").await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(stream.flush().await.is_err() && stream.shutdown().await.is_err());
        // Reads are never fenced.
        far.write_all(b"event").await.unwrap();
        let mut got = [0; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"event");
        fences.bind(b, fence.clone()).unwrap();
        stream.write_all(b"quit").await.unwrap();
        assert!(fence.acquired.load(Ordering::SeqCst) >= 1);
        fence.refuse.store(true, Ordering::SeqCst);
        assert!(stream.write_all(b"y").await.is_err());
        let mut seen = [0; 13];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"negotiatequit");
    });
}

#[test]
fn live_backend_composes_the_dormant_native_custody() {
    let rt = runtime();
    let (custody, _fences, _store, _dir) = custody(&rt);
    let backend = LiveBackend::new(custody).unwrap();
    drop(backend);
}

#[test]
fn live_backend_over_the_dormant_custody_refuses_every_effect_and_charges_nothing() {
    let rt = runtime();
    let (custody, fences, store, _dir) = custody(&rt);
    let backend = LiveBackend::new(custody).unwrap();
    let by = || Instant::now() + Duration::from_secs(5);
    let (late, b) = (boot(0x50), boot(0x60));
    let (early, start) = (Arc::new(Counting::default()), Arc::new(Counting::default()));
    fences.bind_start(late, early.clone()).unwrap();
    fences.bind_start(b, start.clone()).unwrap();
    rt.block_on(async {
        // A caller whose cutoff already passed never dispatches the start.
        assert!(backend.start(late, Instant::now()).await.is_none());
        // Refused at reserve; the one-shot start fence is consumed unused.
        assert!(backend.start(b, by()).await.is_none());
        assert!(fences.take_start(b).is_none());
        // The exact boot never restarts, even with a fresh start fence.
        fences.bind_start(b, start.clone()).unwrap();
        assert!(backend.start(b, by()).await.is_none());
        // Nothing live: graceful needs a reap; force and recover settle nothing.
        let graceful = backend.graceful_stop(b, by()).await;
        assert!(matches!(graceful, GracefulStop::NeedsReap));
        assert!(backend.force_reap(b, by()).await.is_none());
        assert!(backend.recover(b, by()).await.is_none());
    });
    let acquired = |f: &Counting| f.acquired.load(Ordering::SeqCst);
    assert_eq!((acquired(&early), acquired(&start)), (0, 0));
    // Never dispatched: the late boot's fence is still bound, unused.
    assert!(fences.take_start(late).is_some());
    assert_eq!(attempts(&store), 0);
}
