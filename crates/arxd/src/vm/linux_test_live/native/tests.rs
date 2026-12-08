//! Dormant `NativeGuestCustody`: the A1 one-shot start fence, the per-boot
//! stop-fence slots and the fenced monitor stream. No guest is launched.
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
    mcp::vm::linux_test_run::{BootIdentity, OfflineTestVm, OwnedTestVm},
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

/// The dormant production composition over the real issuer fixture.
fn custody(rt: &Runtime) -> (NativeGuestCustody, StopFenceRegistry, tempfile::TempDir) {
    let (dir, fx) = (private_temp(), fixture());
    let store = Arc::new(VmStore::open(dir.path(), 1_800_000_000_000).unwrap());
    let parts = FenceParts::dormant(fx.issuer, store, [0x11; 16], "owner-local".into()).unwrap();
    let _entered = rt.enter();
    let (custody, fences) = NativeGuestCustody::open(parts, Arc::new(NoMedia)).unwrap();
    (custody, fences, dir)
}

fn request() -> (Request, super::super::worker::Revoke) {
    Request::new(Instant::now() + Duration::from_secs(5))
}

#[test]
fn start_fence_unbound_refuses_go_and_cont() {
    let rt = runtime();
    let (mut custody, fences, _dir) = custody(&rt);
    let (request, _revoke) = request();
    // Unbound: the operation's request carries no start fence, so the Exec
    // effect guard refuses the Go `sendmsg` (see the gates tests).
    let b = boot(0x10);
    let scope = NativeGuestCustody::scope(&request, ReleaseRouteKind::Force, fences.take_start(b));
    assert!(scope.start.is_none());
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
    fences.open(b).unwrap();
    assert_eq!(fences.bind_start(b, fence), Err(Refusal::Binding));
}

#[test]
fn stop_fence_binds_once_and_only_after_the_handoff() {
    let fences = StopFenceRegistry::default();
    let b = boot(0x30);
    let fence: Arc<dyn WriteFence> = Arc::new(Counting::default());
    assert_eq!(fences.bind(b, Arc::clone(&fence)), Err(Refusal::Binding));
    fences.open(b).unwrap();
    assert_eq!(fences.open(b), Err(Refusal::Binding));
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
        fences.open(b).unwrap();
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
    let (custody, _fences, _dir) = custody(&rt);
    let backend = LiveBackend::new(custody).unwrap();
    drop(backend);
}
