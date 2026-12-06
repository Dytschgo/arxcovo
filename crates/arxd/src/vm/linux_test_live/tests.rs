mod ledger;

use std::{
    sync::{Arc, Mutex, mpsc as blocking},
    time::Duration,
};

use arx_guest::protocol::{
    PROTOCOL_VERSION, Request as GuestRequest, Response, ScriptExecution, read_frame, write_frame,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufStream, DuplexStream, duplex, split},
    runtime::Handle,
    sync::oneshot,
    time::timeout,
};

use super::*;
use crate::{
    mcp::vm::linux_test_run::{OwnedTestVm, ReleaseDisposition, ReleaseReceipt},
    vm::{
        linux_test_admission::tests::{BridgeSession, ReadinessCase},
        paths::ArtifactPin,
        qemu_distribution::EnrolledLinuxDistribution,
    },
};

use ledger::{CleanupGap, Ledger, Proof};

const GREETING: &str = concat!(
    "{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":4},",
    "\"package\":\"\"},\"capabilities\":[]}}\n"
);
const RECEIPT: &[u8] = br#"{
    "distribution":"qemu-11.1.4-1-arch-linux-x86_64",
    "package":"qemu-system-x86",
    "package_release":"11.1.4-1",
    "machine":"pc-q35-11.1",
    "accelerator":"kvm"
}"#;

#[derive(Clone, Copy)]
enum StopReply {
    Guest,
    Host,
    WrongReason,
    WrongId,
    Wait,
}

#[derive(Default)]
struct Calls {
    starts: Vec<BootIdentity>,
    ready: Vec<BootIdentity>,
    released: Vec<(BootIdentity, Release)>,
}

struct Fixture {
    handle: Handle,
    qmp: Option<DuplexStream>,
    guest: Option<DuplexStream>,
    calls: Arc<Mutex<Calls>>,
    ledger: Ledger,
    session: Option<BridgeSession>,
    readiness_case: ReadinessCase,
    start_gate: Option<ReplyGate>,
    ready_gate: Option<ReplyGate>,
}

struct ReplyGate {
    reached: oneshot::Sender<()>,
    resume: blocking::Receiver<()>,
}

impl ReplyGate {
    fn new() -> (Self, oneshot::Receiver<()>, blocking::Sender<()>) {
        let (reached, waiting) = oneshot::channel();
        let (proceed, resume) = blocking::channel();
        (Self { reached, resume }, waiting, proceed)
    }

    fn wait(self) {
        self.reached.send(()).unwrap();
        self.resume.recv_timeout(Duration::from_secs(5)).unwrap();
    }
}

impl Custody for Fixture {
    fn start(&mut self, boot: BootIdentity, request: &Request) -> Option<Started> {
        self.calls.lock().unwrap().starts.push(boot);
        if !request.open() || !self.ledger.intent(boot) {
            return None;
        }
        let (reader, writer) = split(Box::new(self.qmp.take()?) as Stream);
        let distribution = EnrolledLinuxDistribution::from_receipt(
            Some(ArtifactPin {
                size: u64::try_from(RECEIPT.len()).unwrap(),
                sha256: <sha2::Sha256 as sha2::Digest>::digest(RECEIPT).into(),
            }),
            RECEIPT,
        )?;
        let qmp = self.handle.block_on(async {
            let mut qmp =
                Qmp::handshake_with_distribution(reader, writer, request.cancel(), distribution)
                    .await
                    .ok()?;
            qmp.observe_kvm_prelaunch(request.cancel(), request.deadline())
                .await
                .ok()?;
            qmp.release_test_vm_hold(request.cancel(), request.deadline(), || {
                request
                    .open()
                    .then_some(())
                    .ok_or(crate::vm::qmp::ChannelError::Refused)
            })
            .await
            .ok()?;
            Some(qmp)
        })?;
        self.session = Some(BridgeSession::start(boot));
        self.ledger.acquired(boot);
        if let Some(gate) = self.start_gate.take() {
            gate.wait();
        }
        Some(Started {
            qmp,
            guest: Box::new(self.guest.take()?),
        })
    }

    fn ready(&mut self, ack: ReadinessWitness, observed: Instant, request: &Request) -> bool {
        if !request.open() {
            return false;
        }
        self.calls.lock().unwrap().ready.push(ack.boot());
        let approved =
            self.session
                .as_mut()
                .unwrap()
                .ready(ack, observed.into_std(), self.readiness_case);
        if let Some(gate) = self.ready_gate.take() {
            gate.wait();
        }
        approved
    }

    fn release(&mut self, boot: BootIdentity, how: Release, request: &Request) -> bool {
        self.calls.lock().unwrap().released.push((boot, how));
        request.open() && self.ledger.release(boot, how)
    }

    fn dispose(&mut self, offline: OfflineTestVm, request: &Request) -> bool {
        request.open() && self.ledger.dispose(offline)
    }
}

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

fn by() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn fixture(reply: StopReply) -> (Fixture, DuplexStream) {
    let (qmp, peer) = duplex(4096);
    let (guest, agent) = duplex(4096);
    tokio::spawn(qmp_peer(peer, reply));
    (
        Fixture {
            handle: Handle::current(),
            qmp: Some(qmp),
            guest: Some(guest),
            calls: Arc::default(),
            ledger: Ledger::new(),
            session: None,
            readiness_case: ReadinessCase::Running,
            start_gate: None,
            ready_gate: None,
        },
        agent,
    )
}

impl Fixture {
    fn backend(self) -> (LiveBackend<Self>, Arc<Mutex<Calls>>, Ledger) {
        let calls = Arc::clone(&self.calls);
        let ledger = self.ledger.clone();
        (LiveBackend::new(self).unwrap(), calls, ledger)
    }
}

async fn qmp_peer(io: DuplexStream, reply: StopReply) {
    let mut io = BufStream::new(io);
    io.write_all(GREETING.as_bytes()).await.unwrap();
    io.flush().await.unwrap();
    let mut continues = 0;
    loop {
        let mut line = String::new();
        if io.read_line(&mut line).await.unwrap() == 0 {
            return;
        }
        let command: serde_json::Value = serde_json::from_str(&line).unwrap();
        let result = match command["execute"].as_str().unwrap() {
            "query-status" => serde_json::json!({"running":false,"status":"prelaunch"}),
            "query-accelerators" => serde_json::json!({"enabled":"kvm","present":["kvm"]}),
            "cont" => {
                continues += 1;
                assert_eq!(continues, 1);
                serde_json::json!({})
            }
            "qmp_capabilities" | "system_powerdown" => serde_json::json!({}),
            _ => panic!("unexpected QMP command"),
        };
        if command["execute"] == "system_powerdown" {
            assert_eq!(continues, 1);
            if matches!(reply, StopReply::Wait) {
                assert_eq!(
                    io.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
                return;
            }
            let reason = if matches!(reply, StopReply::WrongReason) {
                "host-qmp-quit"
            } else {
                "guest-shutdown"
            };
            let event = format!(
                "{{\"event\":\"SHUTDOWN\",\"data\":{{\"guest\":{},\"reason\":\"{reason}\"}}}}\n",
                !matches!(reply, StopReply::Host),
            );
            io.write_all(event.as_bytes()).await.unwrap();
        }
        let id = if command["execute"] == "system_powerdown" && matches!(reply, StopReply::WrongId)
        {
            serde_json::json!(999)
        } else {
            command["id"].clone()
        };
        let response = format!("{{\"return\":{result},\"id\":{id}}}\n");
        io.write_all(response.as_bytes()).await.unwrap();
        io.flush().await.unwrap();
    }
}

async fn reply_to_hello(io: &mut DuplexStream, stale: bool) {
    let mut prefix = [0; 4];
    io.read_exact(&mut prefix).await.unwrap();
    let length = usize::try_from(u32::from_be_bytes(prefix)).unwrap();
    let mut frame = prefix.to_vec();
    frame.resize(4 + length, 0);
    io.read_exact(&mut frame[4..]).await.unwrap();
    let GuestRequest::Hello { challenge, .. } = read_frame(&mut frame.as_slice()).unwrap().unwrap()
    else {
        panic!("expected one hello");
    };
    let mut reply = Vec::new();
    write_frame(
        &mut reply,
        &Response::HelloAck {
            version: PROTOCOL_VERSION,
            challenge: if stale {
                hex::encode([7; 16])
            } else {
                challenge
            },
            script_execution: ScriptExecution::Available,
        },
    )
    .unwrap();
    io.write_all(&reply).await.unwrap();
}

#[tokio::test]
async fn readiness_is_bound_to_the_full_boot_and_withdrawn_on_disconnect() {
    let (fixture, mut agent) = fixture(StopReply::Guest);
    let (backend, calls, _ledger) = fixture.backend();
    let boot = boot();
    let mut live = backend.start(boot, by()).await.unwrap();
    let wrong = BootIdentity {
        vm: OwnedTestVm {
            claim: [6; 16],
            ..boot.vm
        },
        ..boot
    };
    let foreign = ReadinessChallenge::fixture(wrong, [9; 16]);
    assert!(backend.readiness(&foreign, by()).await.is_none());
    let challenge = ReadinessChallenge::fixture(boot, [9; 16]);
    let (ready, ()) = tokio::join!(
        backend.readiness(&challenge, by()),
        reply_to_hello(&mut agent, false)
    );
    assert_eq!(ready.unwrap().boot(), boot);
    assert_eq!(calls.lock().unwrap().ready, [boot]);
    drop(agent);
    assert!(
        timeout(Duration::from_secs(2), live.guest_connected.changed())
            .await
            .unwrap()
            .is_err()
    );
    assert!(backend.readiness(&challenge, by()).await.is_none());
}

#[tokio::test]
async fn stale_challenge_never_reaches_the_running_check() {
    let (fixture, mut agent) = fixture(StopReply::Guest);
    let (backend, calls, _ledger) = fixture.backend();
    let boot = boot();
    let mut live = backend.start(boot, by()).await.unwrap();
    let challenge = ReadinessChallenge::fixture(boot, [9; 16]);
    let (ready, ()) = tokio::join!(
        backend.readiness(&challenge, by()),
        reply_to_hello(&mut agent, true)
    );
    assert!(ready.is_none());
    assert!(calls.lock().unwrap().ready.is_empty());
    assert!(
        timeout(Duration::from_secs(2), live.guest_connected.changed())
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn only_guest_shutdown_reaches_graceful_closure_and_incomplete_closure_escalates() {
    for (reply, graceful_calls) in [
        (StopReply::Guest, 1),
        (StopReply::Host, 0),
        (StopReply::WrongReason, 0),
        (StopReply::WrongId, 0),
    ] {
        let (fixture, _agent) = fixture(reply);
        let (backend, calls, ledger) = fixture.backend();
        let boot = boot();
        backend.start(boot, by()).await.unwrap();
        assert!(matches!(
            backend
                .graceful_stop(boot, Instant::now() + Duration::from_millis(200))
                .await,
            GracefulStop::NeedsReap
        ));
        assert_eq!(calls.lock().unwrap().released.len(), graceful_calls);
        ledger.prove(boot, Proof::Closed);
        let released = backend.force_reap(boot, by()).await.unwrap();
        assert_eq!(released.boot(), boot);
        assert_eq!(backend.recover(boot, by()).await, Some(released));
    }
}

#[tokio::test]
async fn dropping_a_consuming_powerdown_leaves_attributable_force_custody() {
    let (fixture, _agent) = fixture(StopReply::Wait);
    let (backend, calls, ledger) = fixture.backend();
    let boot = boot();
    backend.start(boot, by()).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), backend.graceful_stop(boot, by()))
            .await
            .is_err()
    );
    assert!(calls.lock().unwrap().released.is_empty());
    ledger.prove(boot, Proof::Closed);
    assert_eq!(backend.force_reap(boot, by()).await.unwrap().boot(), boot);
}

#[tokio::test]
async fn recovering_an_unknown_boot_cannot_use_a_different_claim_or_in_memory_absence() {
    let (fixture, _agent) = fixture(StopReply::Guest);
    let (backend, _calls, ledger) = fixture.backend();
    let boot = boot();
    assert!(backend.recover(boot, by()).await.is_none());
    backend.start(boot, by()).await.unwrap();
    let wrong = BootIdentity {
        vm: OwnedTestVm {
            generation: [8; 16],
            ..boot.vm
        },
        ..boot
    };
    assert!(backend.recover(wrong, by()).await.is_none());
    ledger.prove(boot, Proof::Closed);
    assert!(backend.force_reap(boot, by()).await.is_some());
}

#[tokio::test]
async fn failed_guest_monitor_join_reaches_custody_and_retries_without_rejoining() {
    for how in [Release::Graceful, Release::Force, Release::Recover] {
        let (fixture, _agent) = fixture(StopReply::Guest);
        let (backend, calls, ledger) = fixture.backend();
        let boot = boot();
        let mut live = backend.start(boot, by()).await.unwrap();
        {
            let entry = backend.entry(boot, false).unwrap();
            entry.lock().await.guest.as_ref().unwrap().abort();
        }
        assert!(
            timeout(Duration::from_secs(2), live.guest_connected.changed())
                .await
                .unwrap()
                .is_err()
        );

        let first_result = backend.release(boot, by(), how).await;
        let first_calls = calls.lock().unwrap().released.clone();
        let transports_closed = {
            let entry = backend.entry(boot, false).unwrap();
            let entry = entry.lock().await;
            entry.guest.is_none() && entry.qmp.is_none()
        };

        ledger.prove(boot, Proof::Closed);
        let released = backend.release(boot, by(), how).await.unwrap();
        assert!(first_result.is_none());
        assert_eq!(first_calls, [(boot, how)]);
        assert!(transports_closed);
        assert_eq!(released.boot(), boot);
        assert_eq!(backend.recover(boot, by()).await, Some(released));
        assert_eq!(calls.lock().unwrap().released, [(boot, how), (boot, how)]);
    }
}

#[tokio::test]
async fn released_boot_cannot_dispatch_start_again() {
    let (fixture, _agent) = fixture(StopReply::Guest);
    let (backend, calls, ledger) = fixture.backend();
    let boot = boot();
    backend.start(boot, by()).await.unwrap();
    ledger.prove(boot, Proof::Closed);
    let released = backend.force_reap(boot, by()).await.unwrap();
    assert!(backend.start(boot, by()).await.is_none());
    assert_eq!(backend.recover(boot, by()).await, Some(released));
    assert_eq!(backend.force_reap(boot, by()).await, Some(released));
    assert!(matches!(
        backend.graceful_stop(boot, by()).await,
        GracefulStop::NeedsReap
    ));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.starts, [boot]);
    assert_eq!(calls.released, [(boot, Release::Force)]);
}

#[tokio::test]
async fn running_check_and_watchdog_refusals_withhold_the_witness() {
    for case in [
        ReadinessCase::RefusedRunningCheck,
        ReadinessCase::ExpiredWatchdog,
    ] {
        let (mut fixture, mut agent) = fixture(StopReply::Guest);
        fixture.readiness_case = case;
        let (backend, calls, _ledger) = fixture.backend();
        let boot = boot();
        let mut live = backend.start(boot, by()).await.unwrap();
        let challenge = ReadinessChallenge::fixture(boot, [9; 16]);
        let (ready, ()) = tokio::join!(
            backend.readiness(&challenge, by()),
            reply_to_hello(&mut agent, false)
        );
        assert!(ready.is_none(), "{case:?}");
        assert_eq!(calls.lock().unwrap().ready, [boot]);
        assert!(
            timeout(Duration::from_secs(2), live.guest_connected.changed())
                .await
                .unwrap()
                .is_err()
        );
    }
}

#[tokio::test]
async fn renewed_watchdog_authorizes_a_witness_only_while_the_guest_is_connected() {
    for disconnect in [false, true] {
        let (mut fixture, mut agent) = fixture(StopReply::Guest);
        let (gate, reached, proceed) = ReplyGate::new();
        fixture.ready_gate = Some(gate);
        let (backend, calls, _ledger) = fixture.backend();
        let boot = boot();
        let mut live = backend.start(boot, by()).await.unwrap();
        let challenge = ReadinessChallenge::fixture(boot, [9; 16]);
        let mut readiness = Box::pin(backend.readiness(&challenge, by()));
        tokio::select! {
            result = &mut readiness => panic!("published before custody replied: {result:?}"),
            () = async {
                reply_to_hello(&mut agent, false).await;
                reached.await.unwrap();
            } => {}
        }
        assert_eq!(calls.lock().unwrap().ready, [boot]);
        if disconnect {
            drop(agent);
            assert!(
                timeout(Duration::from_secs(2), live.guest_connected.changed())
                    .await
                    .unwrap()
                    .is_err()
            );
        }
        proceed.send(()).unwrap();
        assert_eq!(
            readiness.await.map(ReadinessWitness::boot),
            (!disconnect).then_some(boot)
        );
    }
}

#[tokio::test]
async fn graceful_release_requires_matching_qmp_and_exact_custody_closure() {
    let (fixture, _agent) = fixture(StopReply::Guest);
    let (backend, calls, ledger) = fixture.backend();
    let boot = boot();
    backend.start(boot, by()).await.unwrap();
    ledger.prove(boot, Proof::Closed);
    let GracefulStop::Released(released) = backend.graceful_stop(boot, by()).await else {
        panic!("guest shutdown and exact closure should release");
    };
    assert_eq!(released.boot(), boot);
    assert!(
        matches!(backend.graceful_stop(boot, by()).await, GracefulStop::Released(replayed) if replayed == released)
    );
    assert_eq!(backend.recover(boot, by()).await, Some(released));
    assert_eq!(calls.lock().unwrap().released, [(boot, Release::Graceful)]);
    assert!(ledger.charged(boot));
}

#[tokio::test]
async fn cold_recovery_settles_exact_boot_after_lost_start_reply_or_non_acquisition() {
    for acquired in [false, true] {
        let (mut original, mut agent) = fixture(StopReply::Guest);
        let ledger = original.ledger.clone();
        let boot = boot();
        if acquired {
            let (gate, reached, proceed) = ReplyGate::new();
            original.start_gate = Some(gate);
            let (backend, calls, _) = original.backend();
            let mut start = Box::pin(backend.start(boot, by()));
            tokio::select! {
                _ = &mut start => panic!("start replied before the simulated loss"),
                result = reached => result.unwrap(),
            }
            drop(start);
            proceed.send(()).unwrap();
            assert!(
                timeout(Duration::from_secs(2), agent.read_u8())
                    .await
                    .unwrap()
                    .is_err()
            );
            assert_eq!(calls.lock().unwrap().starts, [boot]);
        } else {
            // A committed intent can precede acquisition of any transport or child.
            assert!(ledger.intent(boot));
            drop(original);
        }

        let (mut restarted, _agent) = fixture(StopReply::Guest);
        restarted.ledger = ledger.clone();
        let (backend, calls, _) = restarted.backend();
        let wrong = BootIdentity {
            boot_id: [7; 16],
            ..boot
        };
        assert!(backend.recover(wrong, by()).await.is_none());
        assert!(backend.recover(boot, by()).await.is_none());
        ledger.prove(
            boot,
            if acquired {
                Proof::Closed
            } else {
                Proof::NeverAcquired
            },
        );
        let recovered = backend.recover(boot, by()).await.unwrap();
        assert_eq!(recovered.boot(), boot);
        assert!(backend.start(boot, by()).await.is_none());
        assert_eq!(backend.recover(boot, by()).await, Some(recovered));
        assert!(
            calls.lock().unwrap().released.as_slice()
                == [
                    (wrong, Release::Recover),
                    (boot, Release::Recover),
                    (boot, Release::Recover),
                ]
        );
        assert!(calls.lock().unwrap().starts.is_empty());
        assert!(ledger.charged(boot));
    }
}

#[tokio::test]
async fn ttl_storage_release_requires_the_exact_offline_generation_and_settled_claim() {
    let (fixture, _agent) = fixture(StopReply::Guest);
    let (backend, _, ledger) = fixture.backend();
    let boot = boot();
    backend.start(boot, by()).await.unwrap();
    ledger.prove(boot, Proof::Closed);
    let release = ReleaseReceipt {
        evidence: backend.force_reap(boot, by()).await.unwrap(),
        disposition: ReleaseDisposition::Forced,
    };
    let offline = OfflineTestVm::fixture(boot.vm, release);
    for gap in [
        CleanupGap::StillLive,
        CleanupGap::NoFence,
        CleanupGap::UnsyncedAbsence,
        CleanupGap::ClaimUnsettled,
    ] {
        ledger.cleanup(boot, Some(gap));
        assert!(backend.dispose(offline, by()).await.is_none());
        assert!(ledger.charged(boot));
    }
    ledger.cleanup(boot, None);
    let wrong = OwnedTestVm {
        generation: [8; 16],
        ..boot.vm
    };
    assert!(
        backend
            .dispose(OfflineTestVm::fixture(wrong, release), by())
            .await
            .is_none()
    );
    let wrong = OwnedTestVm {
        claim: [9; 16],
        ..boot.vm
    };
    assert!(
        backend
            .dispose(OfflineTestVm::fixture(wrong, release), by())
            .await
            .is_none()
    );
    assert!(ledger.charged(boot));
    let verified = StorageRelease::verified(boot.vm, true, true);
    assert_eq!(backend.dispose(offline, by()).await, verified);
    assert_eq!(backend.dispose(offline, by()).await, verified);
    assert!(!ledger.charged(boot));
}
