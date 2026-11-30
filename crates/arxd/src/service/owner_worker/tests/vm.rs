//! ADR 0086 PR 5: VM requests bound to the verified launch's lease, driven
//! through the real broker against a scripted peer.
use super::execution::{Response, began, command, settings, setup};
use super::*;
use crate::service::owner_worker::{
    dispatch,
    surface::{Failure, OwnerExecution, VmFailure},
    vm::{VM_REPLY_FRAME, VmOperation, VmOutput},
};
use serde_json::{Value, json};
use tokio::time::timeout;

const PRINCIPAL: &str = "fixture-agent";

pub(super) fn vm_settings() -> Settings {
    Settings {
        vm_config: Some(r"C:\owner\vm.json".into()),
        ..settings()
    }
}
fn catalog(vm: Option<&str>) -> VmOperation {
    VmOperation::Catalog {
        vm: vm.map(str::to_owned),
    }
}
fn tool(name: &str, arguments: &Value) -> VmOperation {
    VmOperation::Tool {
        principal: PRINCIPAL.into(),
        name: name.into(),
        arguments: arguments.as_object().unwrap().clone(),
    }
}
fn row(id: &str, snapshots: usize) -> Value {
    json!({"id":id,"template":"0f".repeat(16),"guest":"ubuntu_x86_64","state":"running",
        "expires_at_ms":1_700_000_000_000_i64,"cpus":2,"memory":2_147_483_648_u64,"disk":42,
        "snapshots":(0..snapshots).map(|n| json!({"id":format!("{n:032x}"),
            "created_at_ms":1_700_000_000_000_i64,"size":4096})).collect::<Vec<_>>()})
}
fn catalog_reply(rows: &[Value]) -> Value {
    json!({"vm":{"catalog":{"vms":rows,"truncated":false}}})
}
fn tool_reply(ok: bool, value: &Value) -> Value {
    json!({"vm":{"tool":{"ok":ok,"value":value}}})
}

/// A service surface attached to the scripted supervisor.
fn surface(supervisor: &Supervisor) -> Arc<OwnerExecution> {
    let owner = Arc::new(OwnerExecution::new(vm_settings()));
    owner.attach(supervisor.client());
    owner
}

/// The broker re-offers its idle slot after each reply; a caller that asks in
/// between is refused `Busy` (never queued). Sequential tests retry that.
async fn settled(owner: &OwnerExecution, operation: VmOperation) -> Result<VmOutput, VmFailure> {
    loop {
        match owner.vm(operation.clone()).await {
            Err(VmFailure {
                failure: Failure::Worker(Refusal::Busy),
                ..
            }) => tokio::time::sleep(Duration::from_millis(5)).await,
            result => return result,
        }
    }
}

fn spawn_vm(
    owner: &Arc<OwnerExecution>,
    operation: VmOperation,
) -> tokio::task::JoinHandle<Result<VmOutput, VmFailure>> {
    let owner = owner.clone();
    tokio::spawn(async move { owner.vm(operation).await })
}

fn refused(result: Result<VmOutput, VmFailure>) -> (Refusal, bool) {
    match result {
        Err(VmFailure {
            failure: Failure::Worker(reason),
            dispatched,
        }) => (reason, dispatched),
        other => panic!("expected a worker refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn vm_requests_refuse_without_an_armed_verified_worker_and_never_reach_it() {
    // No broker attached: absent, never a service-side VM fallback.
    let alone = OwnerExecution::new(vm_settings());
    assert_eq!(
        refused(alone.vm(catalog(None)).await),
        (Refusal::OwnerSessionAbsent, false)
    );
    // A verified worker without the installed-service proof stays disarmed.
    let (fake, supervisor, mut state) = setup(false).await;
    let owner = surface(&supervisor);
    for operation in [catalog(None), tool("vm_catalog", &json!({}))] {
        assert_eq!(
            refused(owner.vm(operation).await),
            (Refusal::DispatchUnverified, false)
        );
    }
    // Logoff publishes Absent: the specific reason, still nothing sent.
    fake.sessions.lock().unwrap().0.clear();
    state_becomes(&mut state, |s| matches!(s, WorkerState::Absent(_))).await;
    assert_eq!(
        refused(owner.vm(catalog(None)).await),
        (Refusal::OwnerSessionAbsent, false)
    );
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn armed_vm_replies_are_relayed_only_as_validated_inert_data() {
    let (fake, supervisor, _) = setup(true).await;
    let owner = surface(&supervisor);
    let id = "1a".repeat(16);
    *fake.exchange.vm_reply.lock().unwrap() = Some(catalog_reply(&[row(&id, 2)]));
    let request = spawn_vm(&owner, catalog(Some(&id)));
    began(&fake).await;
    fake.exchange.permit.notify_one();
    let Ok(VmOutput::Catalog { vms, truncated }) = request.await.unwrap() else {
        panic!("catalog reply expected");
    };
    assert!(!truncated);
    let dashboard = vms.into_iter().next().unwrap().into_dashboard().unwrap();
    assert_eq!(hex::encode(dashboard.id), id);
    assert_eq!((dashboard.state, dashboard.snapshots.len()), ("running", 2));

    for (ok, value) in [
        (true, json!({"vms":[],"next_cursor":null})),
        (false, json!({"reason":"not_found"})),
        (
            false,
            json!({"reason":"cleanup_unconfirmed","retryable":true,"retry_after_ms":30000}),
        ),
    ] {
        *fake.exchange.vm_reply.lock().unwrap() = Some(tool_reply(ok, &value));
        let request = {
            let owner = owner.clone();
            tokio::spawn(async move { settled(&owner, tool("vm_list", &json!({}))).await })
        };
        began(&fake).await;
        fake.exchange.permit.notify_one();
        let Ok(VmOutput::Tool {
            ok: relayed,
            value: relayed_value,
        }) = request.await.unwrap()
        else {
            panic!("tool reply expected");
        };
        assert_eq!((relayed, Value::Object(relayed_value)), (ok, value));
    }
    // The worker received exactly the forwarded operations, with the
    // authenticated principal; nothing else crossed the pipe.
    let operations = std::mem::take(&mut *fake.exchange.operations.lock().unwrap());
    assert_eq!(operations.len(), 4);
    assert_eq!(operations[0], Operation::Vm(catalog(Some(&id))));
    assert_eq!(operations[3], Operation::Vm(tool("vm_list", &json!({}))));
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

#[tokio::test]
async fn every_revocation_trigger_refuses_in_flight_vm_work_and_discards_late_replies() {
    for (trigger, reason) in [
        ("logoff", Refusal::OwnerSessionAbsent),
        ("session_switch", Refusal::SessionMismatch),
        ("new_logon", Refusal::StaleGeneration),
        ("logon_sid", Refusal::StaleGeneration),
        ("exit", Refusal::WorkerExited),
        ("pipe", Refusal::WorkerExited),
        ("stop_restart", Refusal::OwnerSessionAbsent),
        ("abort", Refusal::WorkerExited),
    ] {
        let (fake, supervisor, _) = setup(true).await;
        let owner = surface(&supervisor);
        let lease = supervisor.client().capability().unwrap();
        *fake.exchange.vm_reply.lock().unwrap() =
            Some(tool_reply(true, &json!({"vm":{"id":"2b".repeat(16)}})));
        let request = spawn_vm(
            &owner,
            tool(
                "vm_start",
                &json!({"vm_id":"2b".repeat(16),"request_id":"3c".repeat(16)}),
            ),
        );
        began(&fake).await;
        match trigger {
            "logoff" => fake.sessions.lock().unwrap().0.clear(),
            "session_switch" => {
                fake.tokens.lock().unwrap().insert(3, owner_facts(3));
                let mut sessions = fake.sessions.lock().unwrap();
                sessions.0.push(Session {
                    id: 3,
                    active: true,
                });
                sessions.1 = 3;
            }
            "new_logon" => fake.token_mut(2, |facts| facts.authentication += 1),
            "logon_sid" => {
                fake.profile.store(false, Ordering::SeqCst);
                fake.token_mut(2, |facts| facts.logon = "S-1-5-5-0-9999".into());
            }
            "exit" => fake.children.lock().unwrap()[0].store(false, Ordering::SeqCst),
            "pipe" => *fake.exchange.response.lock().unwrap() = Response::Disconnect,
            "stop_restart" => supervisor.stop(),
            "abort" => supervisor.abort(),
            _ => unreachable!(),
        }
        if trigger != "pipe" {
            // Give the revocation time to land, then let the worker answer:
            // its late reply must never reach the caller.
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        fake.exchange.permit.notify_one();
        let result = timeout(Duration::from_secs(2), request)
            .await
            .unwrap()
            .unwrap();
        // The request was on the pipe: the caller learns it was dispatched.
        assert_eq!(refused(result), (reason, true), "{trigger}");
        assert_eq!(lease.check(), Err(reason), "{trigger}");
        // A runtime loss ended the launch by Job termination before any
        // stop. A stop or abort that cut the in-flight VM request without
        // the shutdown handshake can never be a clean drain.
        let expected = if matches!(trigger, "stop_restart" | "abort") {
            Drain::VmUnconfirmed
        } else {
            Drain::Clean
        };
        assert_eq!(
            supervisor.drain(Duration::from_secs(1)).await,
            expected,
            "{trigger}"
        );
        assert_eq!(fake.alive(), 0, "{trigger}");
        // A new launch has a new lease; the old one stays revoked and the
        // new worker receives nothing queued from the old generation.
        let (fresh, restarted, _) = setup(true).await;
        assert_ne!(lease, restarted.client().capability().unwrap());
        assert_eq!(
            lease
                .execute(
                    vm_settings(),
                    Operation::Vm(catalog(None)),
                    Shutdown::default()
                )
                .await,
            Err(reason),
            "{trigger}"
        );
        assert_eq!(restarted.drain(Duration::from_secs(1)).await, Drain::Clean);
        assert_eq!(fresh.exchange.received.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_reply_that_arrives_after_revocation_is_discarded_by_the_lease() {
    let authority = dispatch::Authority::new(true);
    let mut offer = authority.offer();
    let lease = authority.lease.clone();
    let mut pending = lease
        .submit(
            vm_settings(),
            Operation::Vm(catalog(None)),
            dispatch::Cancellation::default(),
        )
        .unwrap();
    // One rendezvous: a second request is refused, never queued.
    assert!(matches!(
        lease.submit(
            vm_settings(),
            Operation::Vm(catalog(None)),
            dispatch::Cancellation::default()
        ),
        Err(Refusal::Busy)
    ));
    let call = offer.try_recv().unwrap();
    call.dispatched.store(true, Ordering::SeqCst);
    lease.revoke(Refusal::StaleGeneration);
    let late = protocol::Output::Vm(VmOutput::Catalog {
        vms: Vec::new(),
        truncated: false,
    });
    assert!(call.reply.send(Ok(Ok(late))).is_ok());
    assert_eq!(pending.result(&lease).await, Err(Refusal::StaleGeneration));
    assert!(pending.dispatched());
    assert!(matches!(
        lease.submit(
            vm_settings(),
            Operation::Vm(catalog(None)),
            dispatch::Cancellation::default()
        ),
        Err(Refusal::StaleGeneration)
    ));
}

#[tokio::test]
async fn malformed_oversized_and_mismatched_vm_replies_revoke_the_launch() {
    let id = "4d".repeat(16);
    let cases: Vec<(&str, Response, Value, VmOperation)> = vec![
        (
            "sequence",
            Response::WrongSequence,
            catalog_reply(&[]),
            catalog(None),
        ),
        (
            "unknown_field",
            Response::UnknownField,
            catalog_reply(&[]),
            catalog(None),
        ),
        (
            "oversize",
            Response::Oversize,
            catalog_reply(&[]),
            catalog(None),
        ),
        (
            "row_field",
            Response::Success,
            catalog_reply(&[{
                let mut r = row(&id, 0);
                r["path"] = json!(r"C:\owner\state");
                r
            }]),
            catalog(None),
        ),
        (
            "wrong_vm",
            Response::Success,
            catalog_reply(&[row(&"5e".repeat(16), 0)]),
            catalog(Some(&id)),
        ),
        (
            "kind",
            Response::Success,
            catalog_reply(&[]),
            tool("vm_list", &json!({})),
        ),
        (
            "ok_key",
            Response::Success,
            tool_reply(true, &json!({"ok":false})),
            tool("vm_list", &json!({})),
        ),
        (
            "refusal_shape",
            Response::Success,
            tool_reply(false, &json!({"reason":"not_found","handle":7})),
            tool("vm_list", &json!({})),
        ),
        (
            "too_many_snapshots",
            Response::Success,
            catalog_reply(&[row(&id, super::super::vm::CATALOG_SNAPSHOTS + 1)]),
            catalog(None),
        ),
    ];
    for (label, response, reply, operation) in cases {
        let (fake, supervisor, _) = setup(true).await;
        let owner = surface(&supervisor);
        let lease = supervisor.client().capability().unwrap();
        *fake.exchange.response.lock().unwrap() = response;
        *fake.exchange.vm_reply.lock().unwrap() = Some(reply);
        let request = spawn_vm(&owner, operation);
        began(&fake).await;
        fake.exchange.permit.notify_one();
        let (reason, dispatched) = refused(request.await.unwrap());
        assert_eq!(reason, Refusal::Protocol, "{label}");
        assert!(dispatched, "{label}");
        assert_eq!(lease.check(), Err(Refusal::Protocol), "{label}");
        assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    }
}

#[tokio::test]
async fn the_larger_vm_reply_bound_applies_only_to_vm_operations() {
    // A full page: the most rows and restore points one reply carries.
    let rows: Vec<Value> = (0..super::super::vm::CATALOG_VMS)
        .map(|n| row(&format!("{n:032x}"), super::super::vm::CATALOG_SNAPSHOTS))
        .collect();
    let reply = catalog_reply(&rows);
    let size = serde_json::to_vec(&reply).unwrap().len();
    assert!(
        size > protocol::REPLY_FRAME && size + 1024 < VM_REPLY_FRAME,
        "{size}"
    );
    let (fake, supervisor, _) = setup(true).await;
    let owner = surface(&supervisor);
    *fake.exchange.vm_reply.lock().unwrap() = Some(reply);
    let request = spawn_vm(&owner, catalog(None));
    began(&fake).await;
    fake.exchange.permit.notify_one();
    let Ok(VmOutput::Catalog { vms, .. }) = request.await.unwrap() else {
        panic!("a full catalog page is accepted");
    };
    assert_eq!(vms.len(), super::super::vm::CATALOG_VMS);
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);

    // The execution bound is unchanged: one byte past 128 KiB refuses.
    let (fake, supervisor, _) = setup(true).await;
    let lease = supervisor.client().capability().unwrap();
    *fake.exchange.response.lock().unwrap() = Response::Sized(protocol::REPLY_FRAME + 1);
    let request = tokio::spawn({
        let lease = lease.clone();
        async move {
            lease
                .execute(settings(), command(), Shutdown::default())
                .await
        }
    });
    began(&fake).await;
    fake.exchange.permit.notify_one();
    assert_eq!(request.await.unwrap(), Err(Refusal::Protocol));
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
}

#[tokio::test]
async fn a_vm_request_during_a_command_is_busy_and_never_queued() {
    let (fake, supervisor, _) = setup(true).await;
    let owner = surface(&supervisor);
    let lease = supervisor.client().capability().unwrap();
    let command_call = tokio::spawn({
        let lease = lease.clone();
        async move {
            lease
                .execute(settings(), command(), Shutdown::default())
                .await
        }
    });
    began(&fake).await;
    assert_eq!(
        refused(owner.vm(catalog(None)).await),
        (Refusal::Busy, false)
    );
    fake.exchange.permit.notify_one();
    assert!(command_call.await.unwrap().unwrap().is_ok());
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 1);
}

/// The service half never opens the owner's VM state, loads the owner's VM
/// config or calls DPAPI: those names appear only in the worker's VM host.
#[test]
fn the_service_surfaces_never_reach_vm_state_or_dpapi() {
    let service = [
        ("mcp.rs", include_str!("../../../mcp.rs")),
        (
            "dashboard/read.rs",
            include_str!("../../../dashboard/read.rs"),
        ),
        (
            "service/application.rs",
            include_str!("../../application.rs"),
        ),
        ("owner_worker.rs", include_str!("../../owner_worker.rs")),
        ("owner_worker/dispatch.rs", include_str!("../dispatch.rs")),
        ("owner_worker/surface.rs", include_str!("../surface.rs")),
        ("owner_worker/vm.rs", include_str!("../vm.rs")),
    ];
    for (file, source) in service {
        for forbidden in [
            "VmHost",
            "Supervisor::open",
            "DashboardCatalog::open",
            "ForegroundConfig::load",
            "CryptUnprotectData",
            "CryptProtectData",
            "compose_secrets",
            "open_vault",
        ] {
            assert!(!source.contains(forbidden), "{file} contains {forbidden}");
        }
    }
    let host = include_str!("../vm_host.rs");
    assert!(host.contains("ForegroundConfig::load") && host.contains("Supervisor::open"));
}

/// Review finding (PR 5): the service never treats a stop as clean while the
/// worker may host VMs and has not confirmed a clean teardown. A forced or
/// unconfirmed report, or no reply at all after VM work (an abrupt loss), is
/// `VmUnconfirmed`; the Job still releases the worker either way.
#[tokio::test]
async fn hosted_vm_teardown_must_be_reported_clean_for_a_clean_drain() {
    use super::super::vm::Teardown;
    use super::execution::ShutdownReply;
    for (reply, expected) in [
        (ShutdownReply::Clean, Drain::Clean),
        (
            ShutdownReply::Report(Teardown::Forced),
            Drain::VmUnconfirmed,
        ),
        (
            ShutdownReply::Report(Teardown::Unconfirmed),
            Drain::VmUnconfirmed,
        ),
        // Abrupt loss: no answer. The Job termination fallback releases it.
        (ShutdownReply::Silent, Drain::VmUnconfirmed),
    ] {
        let (fake, supervisor, _) = setup(true).await;
        *fake.exchange.shutdown.lock().unwrap() = reply;
        let owner = surface(&supervisor);
        *fake.exchange.vm_reply.lock().unwrap() = Some(catalog_reply(&[]));
        let request = spawn_vm(&owner, catalog(None));
        began(&fake).await;
        fake.exchange.permit.notify_one();
        assert!(request.await.unwrap().is_ok(), "{reply:?}");
        assert_eq!(
            supervisor.drain(Duration::from_secs(2)).await,
            expected,
            "{reply:?}"
        );
        assert_eq!(fake.alive(), 0, "{reply:?}: the Job released the worker");
    }
}

/// An execution-only launch hosts no VM: PR 3's semantics stand, and only a
/// teardown the worker itself reports forced or unconfirmed fails the drain.
#[tokio::test]
async fn a_launch_without_vm_work_keeps_the_confirmed_release_semantics() {
    use super::super::vm::Teardown;
    use super::execution::ShutdownReply;
    for (reply, expected) in [
        (ShutdownReply::Silent, Drain::Clean),
        (
            ShutdownReply::Report(Teardown::Forced),
            Drain::VmUnconfirmed,
        ),
    ] {
        let (fake, supervisor, _) = setup(true).await;
        *fake.exchange.shutdown.lock().unwrap() = reply;
        assert_eq!(
            supervisor.drain(Duration::from_secs(2)).await,
            expected,
            "{reply:?}"
        );
        assert_eq!(fake.alive(), 0, "{reply:?}");
        assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 0);
    }
}

/// A launch that hosted VM work, idle and answered: the next heartbeat runs.
async fn hosted_launch() -> (Arc<Fake>, Supervisor, watch::Receiver<WorkerState>) {
    let (fake, supervisor, state) = setup(true).await;
    let owner = surface(&supervisor);
    *fake.exchange.vm_reply.lock().unwrap() = Some(catalog_reply(&[]));
    let request = spawn_vm(&owner, catalog(None));
    began(&fake).await;
    fake.exchange.permit.notify_one();
    assert!(request.await.unwrap().is_ok());
    (fake, supervisor, state)
}

/// Review finding (PR 5, round 2): the stop can arrive while a heartbeat is
/// on the wire, after `Ping` was written and before its `Pong` was read. The
/// worker answers in order, so that `Pong` precedes `shutdown_ok`. The broker
/// settles it by kind and sequence within the shutdown bound and still reads
/// the healthy worker's clean teardown, instead of taking the `Pong` as no
/// acknowledgement and terminating the Job under a guest mid checked stop.
#[tokio::test]
async fn a_late_pong_in_flight_at_stop_never_cuts_short_a_hosted_shutdown() {
    let (fake, supervisor, mut state) = hosted_launch().await;
    fake.exchange.hold_pong.store(true, Ordering::SeqCst);
    timeout(Duration::from_secs(2), fake.exchange.pinged.notified())
        .await
        .expect("the next heartbeat's Ping arrived and its Pong is held");
    let drain = tokio::spawn(supervisor.drain(Duration::from_secs(2)));
    // The broker observed the stop with the heartbeat outstanding: it left
    // the heartbeat and is in (or entering) the shutdown exchange.
    state_becomes(&mut state, |s| matches!(s, WorkerState::Absent(_))).await;
    fake.exchange.pong_permit.notify_one();
    assert_eq!(
        drain.await.unwrap(),
        Drain::Clean,
        "the late Pong is settled, then the clean teardown is read"
    );
    assert_eq!(fake.alive(), 0);
}

/// A `Pong` with no heartbeat outstanding is never the shutdown reply, nor
/// skipped as one: a hosted launch then has no confirmed teardown.
#[tokio::test]
async fn an_uncorrelated_pong_is_no_shutdown_acknowledgement() {
    use super::execution::ShutdownReply;
    let (fake, supervisor, _) = hosted_launch().await;
    *fake.exchange.shutdown.lock().unwrap() = ShutdownReply::StrayPongFirst;
    assert_eq!(
        supervisor.drain(Duration::from_secs(2)).await,
        Drain::VmUnconfirmed
    );
    assert_eq!(fake.alive(), 0);
}

#[tokio::test]
async fn a_hosted_launch_rejects_an_ack_with_a_missing_or_reordered_pong() {
    use super::execution::ShutdownReply;
    for mode in [ShutdownReply::MissingPong, ShutdownReply::AckBeforePong] {
        let (fake, supervisor, mut state) = hosted_launch().await;
        *fake.exchange.shutdown.lock().unwrap() = mode;
        fake.exchange.hold_pong.store(true, Ordering::SeqCst);
        timeout(Duration::from_secs(2), fake.exchange.pinged.notified())
            .await
            .expect("heartbeat is outstanding");
        let drain = tokio::spawn(supervisor.drain(Duration::from_secs(2)));
        state_becomes(&mut state, |s| matches!(s, WorkerState::Absent(_))).await;
        fake.exchange.pong_permit.notify_one();
        assert_eq!(drain.await.unwrap(), Drain::VmUnconfirmed, "{mode:?}");
        assert_eq!(fake.alive(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_reader_requires_a_complete_frame_for_each_transition() {
    use super::super::vm::Teardown;
    let pong = ToService::Pong { seq: 7 };
    let wrong = ToService::Pong { seq: 6 };
    let ack = ToService::ShutdownOk {
        vm: Teardown::Clean,
    };
    let unrelated = ToService::Hello {
        nonce: String::new(),
    };

    for (outstanding, frames, expected) in [
        (None, vec![&ack], Some(Teardown::Clean)),
        (None, vec![&pong, &ack], None),
        (None, vec![&unrelated, &ack], None),
        (Some(7), vec![&pong, &ack], Some(Teardown::Clean)),
        (Some(7), vec![&ack], None),
        (Some(7), vec![&ack, &pong], None),
        (Some(7), vec![&wrong, &ack], None),
        (Some(7), vec![&unrelated, &ack], None),
        (Some(7), vec![&pong, &pong, &ack], None),
        (Some(7), vec![&pong, &unrelated, &ack], None),
    ] {
        let (mut peer, mut broker) = tokio::io::duplex(1024);
        for frame in &frames {
            write_frame(&mut peer, *frame).await.unwrap();
        }
        assert_eq!(
            read_shutdown_ack(&mut broker, outstanding).await.unwrap(),
            expected,
            "{outstanding:?} {frames:?}"
        );
    }

    // EOF, timeout and partial framing are terminal in either reader state.
    for outstanding in [None, Some(7)] {
        let frame = if outstanding.is_some() { &pong } else { &ack };
        let encoded = encode_frame(frame, MAX_FRAME).unwrap();
        for bytes in [&[][..], &encoded[..1], &encoded[..encoded.len() - 1]] {
            let (mut peer, mut broker) = tokio::io::duplex(1024);
            peer.write_all(bytes).await.unwrap();
            assert!(
                timeout(
                    Duration::from_secs(5),
                    read_shutdown_ack(&mut broker, outstanding)
                )
                .await
                .is_err()
            );
            drop(peer);
            let (mut peer, mut broker) = tokio::io::duplex(1024);
            peer.write_all(bytes).await.unwrap();
            drop(peer);
            assert_eq!(
                read_shutdown_ack(&mut broker, outstanding)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }
}
