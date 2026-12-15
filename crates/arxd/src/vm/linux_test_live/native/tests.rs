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

/// A stop operation's cutoff well ahead.
fn cut() -> std::time::Instant {
    std::time::Instant::now() + Duration::from_secs(5)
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
    assert_eq!(
        fences.bind(b, Arc::clone(&fence), cut()),
        Err(Refusal::Binding)
    );
    fences.open(b, None).unwrap();
    assert_eq!(fences.open(b, None), Err(Refusal::Binding));
    // Still negotiating under the fence's own guard.
    assert_eq!(
        fences.bind(b, Arc::clone(&fence), cut()),
        Err(Refusal::Binding)
    );
    fences.refuse_writes(b);
    fences.bind(b, Arc::clone(&fence), cut()).unwrap();
    assert_eq!(
        fences.bind(b, Arc::clone(&fence), cut()),
        Err(Refusal::Binding)
    );
    fences.close(b);
    assert_eq!(fences.bind(b, fence, cut()), Err(Refusal::Binding));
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
        fences.bind(b, fence.clone(), cut()).unwrap();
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

/// A monitor writer whose first write and first flush poll return `Pending`; it counts
/// every poll that reaches it.
#[derive(Default)]
struct Stall {
    writes: AtomicU32,
    flushes: AtomicU32,
}

struct StallWriter(Arc<Stall>);

impl tokio::io::AsyncWrite for StallWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        b: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.0.writes.fetch_add(1, Ordering::SeqCst) {
            0 => std::task::Poll::Pending,
            _ => std::task::Poll::Ready(Ok(b.len())),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.0.flushes.fetch_add(1, Ordering::SeqCst) {
            0 => std::task::Poll::Pending,
            _ => std::task::Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// ADR 0101 A.6 (D2-2 C4): a graceful-stop write or flush poll left `Pending` takes the
/// stop operation's section again on its repoll. Withdrawn in between (census loss or a
/// supervisor revocation), the repoll refuses before the inner stream sees it; untouched,
/// it completes. The public effect fence is still taken first on every poll.
#[test]
fn a_pending_stop_write_or_flush_is_refused_once_withdrawn_before_its_repoll() {
    use crate::service::linux_test_installed::peer::{
        registered::install_test_link, use_time::tests::TestLink,
    };
    use std::{pin::Pin, task::Poll};
    use tokio::io::AsyncWrite;

    for (salt, flush, withdraw) in [
        (0x50_u8, false, Some(false)),
        (0x52, true, Some(true)),
        (0x54, false, None),
        (0x56, true, None),
    ] {
        let link = TestLink::new();
        let _installed = install_test_link(link.clone());
        let b = boot(salt);
        let fences = StopFenceRegistry::default();
        fences
            .open(b, Some(link.operation([salt; 16], cut())))
            .unwrap();
        fences.refuse_writes(b);
        let public = Arc::new(Counting::default());
        fences.bind(b, public.clone(), cut()).unwrap();
        let stall = Arc::new(Stall::default());
        let mut stream = FencedStream::new(StallWriter(Arc::clone(&stall)), b, fences.clone());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut poll = |stream: &mut FencedStream<StallWriter>| -> Poll<io::Result<()>> {
            if flush {
                Pin::new(stream).poll_flush(&mut cx)
            } else {
                Pin::new(stream)
                    .poll_write(&mut cx, b"system_powerdown")
                    .map_ok(drop)
            }
        };
        let reached = |s: &Stall| {
            if flush {
                s.flushes.load(Ordering::SeqCst)
            } else {
                s.writes.load(Ordering::SeqCst)
            }
        };
        assert!(poll(&mut stream).is_pending(), "{salt:#x}");
        assert_eq!(reached(&stall), 1, "{salt:#x}");
        match withdraw {
            Some(true) => assert_eq!(
                link.revoke(),
                crate::service::linux_test_installed::peer::generation::Revoked::Acknowledged
            ),
            Some(false) => link.census_passes(0),
            None => {}
        }
        let repoll = poll(&mut stream);
        if withdraw.is_some() {
            let Poll::Ready(Err(refused)) = repoll else {
                panic!("{salt:#x}: the repoll was not refused");
            };
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{salt:#x}");
            assert_eq!(
                reached(&stall),
                1,
                "{salt:#x}: the repoll reached the stream"
            );
        } else {
            assert!(matches!(repoll, Poll::Ready(Ok(()))), "{salt:#x}");
            assert_eq!(reached(&stall), 2, "{salt:#x}");
        }
        // The public fence was taken first on both polls.
        assert_eq!(public.acquired.load(Ordering::SeqCst), 2, "{salt:#x}");
    }
}

/// Without a registered link the stop poll needs no operation, but with one a stop bound
/// before any start operation was recorded carries none, and every poll refuses.
#[test]
fn a_registered_stop_without_its_start_operation_writes_nothing() {
    use crate::service::linux_test_installed::peer::{
        registered::install_test_link, use_time::tests::TestLink,
    };
    let rt = runtime();
    let link = TestLink::new();
    let _installed = install_test_link(link.clone());
    let b = boot(0x58);
    let fences = StopFenceRegistry::default();
    fences.open(b, None).unwrap();
    fences.refuse_writes(b);
    let public = Arc::new(Counting::default());
    fences.bind(b, public.clone(), cut()).unwrap();
    let (near, mut far) = duplex(64);
    let mut stream = FencedStream::new(near, b, fences.clone());
    rt.block_on(async {
        let refused = stream.write_all(b"system_powerdown").await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        drop(stream);
        let mut seen = Vec::new();
        far.read_to_end(&mut seen).await.unwrap();
        assert!(seen.is_empty());
    });
}
