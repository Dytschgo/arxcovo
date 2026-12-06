use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use arx_guest::protocol::{
    PROTOCOL_VERSION, Request as GuestRequest, Response, ScriptExecution, read_frame, write_frame,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufStream, DuplexStream, duplex, split},
    runtime::Handle,
    time::timeout,
};

use super::*;
use crate::{
    mcp::vm::linux_test_run::OwnedTestVm,
    vm::{paths::ArtifactPin, qemu_distribution::EnrolledLinuxDistribution},
};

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
    Wait,
}

#[derive(Default)]
struct Calls {
    started: Vec<BootIdentity>,
    ready: Vec<BootIdentity>,
    released: Vec<(BootIdentity, Release)>,
}

struct Fixture {
    handle: Handle,
    qmp: Option<DuplexStream>,
    guest: Option<DuplexStream>,
    calls: Arc<Mutex<Calls>>,
}

impl Custody for Fixture {
    fn start(&mut self, boot: BootIdentity, request: &Request) -> Option<Started> {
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
        self.calls.lock().unwrap().started.push(boot);
        Some(Started {
            qmp,
            guest: Box::new(self.guest.take()?),
        })
    }

    fn ready(&mut self, ack: ReadinessWitness, _: Instant, request: &Request) -> bool {
        if !request.open() {
            return false;
        }
        self.calls.lock().unwrap().ready.push(ack.boot());
        true
    }

    fn release(&mut self, boot: BootIdentity, how: Release, _: &Request) -> bool {
        let mut calls = self.calls.lock().unwrap();
        if !calls.started.contains(&boot) {
            return false;
        }
        calls.released.push((boot, how));
        how != Release::Graceful
    }

    fn dispose(&mut self, _: OfflineTestVm, _: &Request) -> bool {
        false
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

fn fixture(reply: StopReply) -> (LiveBackend<Fixture>, DuplexStream, Arc<Mutex<Calls>>) {
    let (qmp, peer) = duplex(4096);
    let (guest, agent) = duplex(4096);
    let calls = Arc::new(Mutex::new(Calls::default()));
    tokio::spawn(qmp_peer(peer, reply));
    let backend = LiveBackend::new(Fixture {
        handle: Handle::current(),
        qmp: Some(qmp),
        guest: Some(guest),
        calls: Arc::clone(&calls),
    })
    .unwrap();
    (backend, agent, calls)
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
        let response = format!("{{\"return\":{result},\"id\":{}}}\n", command["id"]);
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
    let (backend, mut agent, calls) = fixture(StopReply::Guest);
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
    let (backend, mut agent, calls) = fixture(StopReply::Guest);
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
    ] {
        let (backend, _agent, calls) = fixture(reply);
        let boot = boot();
        backend.start(boot, by()).await.unwrap();
        assert!(matches!(
            backend
                .graceful_stop(boot, Instant::now() + Duration::from_millis(200))
                .await,
            GracefulStop::NeedsReap
        ));
        assert_eq!(calls.lock().unwrap().released.len(), graceful_calls);
        let released = backend.force_reap(boot, by()).await.unwrap();
        assert_eq!(released.boot(), boot);
        assert_eq!(backend.recover(boot, by()).await, Some(released));
    }
}

#[tokio::test]
async fn dropping_a_consuming_powerdown_leaves_attributable_force_custody() {
    let (backend, _agent, calls) = fixture(StopReply::Wait);
    let boot = boot();
    backend.start(boot, by()).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), backend.graceful_stop(boot, by()))
            .await
            .is_err()
    );
    assert!(calls.lock().unwrap().released.is_empty());
    assert_eq!(backend.force_reap(boot, by()).await.unwrap().boot(), boot);
}

#[tokio::test]
async fn recovering_an_unknown_boot_cannot_use_a_different_claim_or_in_memory_absence() {
    let (backend, _agent, _) = fixture(StopReply::Guest);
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
    assert!(backend.force_reap(boot, by()).await.is_some());
}
