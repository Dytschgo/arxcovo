use super::*;
use crate::{development::Request, store::Reason};
use serde_json::json;
use tokio::{sync::Notify, time::timeout};

#[derive(Clone, Copy, Default)]
pub(super) enum Response {
    #[default]
    Success,
    Disconnect,
    WrongSequence,
    UnknownField,
    Oversize,
    ExcessOutput,
    /// A reply of exactly this many bytes, within or past the bound in use.
    Sized(usize),
    /// The worker's typed failure after it took the request, for example a
    /// cleanup it could not confirm after the command ran.
    Typed(Reason),
}

/// How the scripted peer answers shutdown.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum ShutdownReply {
    /// `shutdown_ok` with a clean VM teardown.
    #[default]
    Clean,
    /// `shutdown_ok` with this VM teardown.
    Report(super::super::vm::Teardown),
    /// No reply: the worker is lost; only the service's Job close ends it.
    Silent,
    /// An uncorrelated `Pong` (no heartbeat outstanding), then a clean
    /// `shutdown_ok`: a ping reply is never the shutdown reply.
    StrayPongFirst,
    MissingPong,
    AckBeforePong,
}

#[derive(Default)]
pub(super) struct PeerControl {
    pub(super) started: Notify,
    pub(super) permit: Notify,
    pub(super) received: AtomicU32,
    pub(super) response: Mutex<Response>,
    /// Every operation the peer received, in order.
    pub(super) operations: Mutex<Vec<Operation>>,
    /// The `Ok` payload of the next VM reply, as wire JSON.
    pub(super) vm_reply: Mutex<Option<serde_json::Value>>,
    pub(super) shutdown: Mutex<ShutdownReply>,
    /// Holds the next `Pong` until `pong_permit`; `pinged` signals that the
    /// held `Ping` arrived.
    pub(super) hold_pong: AtomicBool,
    pub(super) pinged: Notify,
    pub(super) pong_permit: Notify,
}
impl PeerControl {
    pub(super) async fn run(&self, pipe: &mut DuplexStream, nonce: &Nonce) -> Result<(), Refusal> {
        self.serve(pipe, nonce).await.map_err(|_| Refusal::Protocol)
    }
    /// Answer one heartbeat, held until `pong_permit` when `hold_pong` is set.
    async fn pong(&self, pipe: &mut DuplexStream, seq: u64) -> io::Result<()> {
        if self.hold_pong.swap(false, Ordering::SeqCst) {
            self.pinged.notify_one();
            self.pong_permit.notified().await;
            let reply = *self.shutdown.lock().unwrap();
            match reply {
                ShutdownReply::MissingPong => return Ok(()),
                ShutdownReply::AckBeforePong => {
                    let ack = ToService::ShutdownOk {
                        vm: super::super::vm::Teardown::Clean,
                    };
                    let mut frames = encode_frame(&ack, MAX_FRAME)?;
                    frames.extend(encode_frame(&ToService::Pong { seq }, MAX_FRAME)?);
                    return pipe.write_all(&frames).await;
                }
                _ => {}
            }
        }
        write_frame(pipe, &ToService::Pong { seq }).await
    }
    async fn answer_shutdown(&self, pipe: &mut DuplexStream) -> io::Result<()> {
        let reply = *self.shutdown.lock().unwrap();
        let vm = match reply {
            ShutdownReply::Clean | ShutdownReply::MissingPong => super::super::vm::Teardown::Clean,
            ShutdownReply::AckBeforePong => return Ok(()),
            ShutdownReply::Report(teardown) => teardown,
            ShutdownReply::StrayPongFirst => {
                write_frame(pipe, &ToService::Pong { seq: u64::MAX }).await?;
                super::super::vm::Teardown::Clean
            }
            ShutdownReply::Silent => {
                let mut byte = [0];
                while pipe.read(&mut byte).await? > 0 {}
                return Ok(());
            }
        };
        write_frame(pipe, &ToService::ShutdownOk { vm }).await
    }
    async fn serve(&self, pipe: &mut DuplexStream, nonce: &Nonce) -> io::Result<()> {
        write_frame(
            pipe,
            &ToService::Hello {
                nonce: nonce.to_hex(),
            },
        )
        .await?;
        assert_eq!(read_frame::<ToWorker>(pipe).await?, ToWorker::HelloOk);
        loop {
            match read_bounded(pipe, protocol::REQUEST_FRAME).await? {
                ToWorker::Ping { seq } => self.pong(pipe, seq).await?,
                ToWorker::Shutdown => return self.answer_shutdown(pipe).await,
                ToWorker::Execute {
                    seq,
                    settings: offered,
                    operation,
                } => {
                    assert_eq!(offered.workspace, settings().workspace);
                    let vm = matches!(operation, Operation::Vm(_));
                    assert!(vm || operation == command());
                    self.operations.lock().unwrap().push(operation);
                    self.received.fetch_add(1, Ordering::SeqCst);
                    self.started.notify_one();
                    let mut byte = [0];
                    tokio::select! {
                        _ = pipe.read(&mut byte) => return Ok(()),
                        () = self.permit.notified() => {}
                    }
                    let response = *self.response.lock().unwrap();
                    if matches!(response, Response::Disconnect) {
                        return Ok(());
                    }
                    let bound = if vm {
                        super::super::vm::VM_REPLY_FRAME
                    } else {
                        protocol::REPLY_FRAME
                    };
                    if matches!(response, Response::Oversize) {
                        let length = u32::try_from(bound + 1).unwrap();
                        pipe.write_all(&length.to_le_bytes()).await?;
                        return Ok(());
                    }
                    if let Response::Sized(size) = response {
                        sized_reply(pipe, seq, size).await?;
                        continue;
                    }
                    if let Response::Typed(reason) = response {
                        let reply = json!({"executed":{"seq":seq,"result":{"Err":reason}}});
                        write_bounded(pipe, &reply, protocol::REPLY_FRAME).await?;
                        continue;
                    }
                    if vm {
                        let mut ok = self.vm_reply.lock().unwrap().clone().unwrap();
                        if matches!(response, Response::UnknownField) {
                            ok["vm"]["handle"] = json!(42);
                        }
                        let echoed = match response {
                            Response::WrongSequence => seq + 1,
                            _ => seq,
                        };
                        let reply = json!({"executed":{"seq":echoed,"result":{"Ok":ok}}});
                        write_bounded(pipe, &reply, bound).await?;
                        continue;
                    }
                    let mut reply = json!({"executed":{"seq":seq,"result":{"Ok":{"command":{
                        "execution_mode":"current_user",
                        "claim":crate::development::CURRENT_USER_CLAIM,
                        "dedicated":false, "stop_reason":"exited", "exit_code":0,
                        "cleanup_confirmed":true, "matches_current_user":true,
                        "stdout":"owner output", "stderr":"",
                        "stdout_dropped_bytes":0, "stderr_dropped_bytes":0
                    }}}}});
                    match response {
                        Response::WrongSequence => reply["executed"]["seq"] = json!(seq + 1),
                        Response::UnknownField => {
                            reply["executed"]["result"]["Ok"]["command"]["handle"] = json!(42);
                        }
                        Response::ExcessOutput => {
                            reply["executed"]["result"]["Ok"]["command"]["stdout"] =
                                json!("a".repeat(257));
                        }
                        _ => {}
                    }
                    write_bounded(pipe, &reply, protocol::REPLY_FRAME).await?;
                }
                ToWorker::HelloOk => panic!("unrequested handshake"),
            }
        }
    }
}

/// An execution reply padded to exactly `size` bytes of JSON.
async fn sized_reply(pipe: &mut DuplexStream, seq: u64, size: usize) -> io::Result<()> {
    let mut reply = json!({"executed":{"seq":seq,"result":{"Err":"unavailable"}},"pad":""});
    let base = serde_json::to_vec(&reply).unwrap().len();
    reply["pad"] = json!("a".repeat(size - base));
    let body = serde_json::to_vec(&reply).unwrap();
    assert_eq!(body.len(), size);
    pipe.write_all(&u32::try_from(size).unwrap().to_le_bytes())
        .await?;
    pipe.write_all(&body).await
}

pub(in crate::service) fn settings() -> Settings {
    Settings {
        workspace: "fixture-workspace".into(),
        environment: std::collections::BTreeMap::new(),
        limits: crate::development::Limits {
            memory_bytes: 512 * 1024 * 1024,
            pids: 16,
        },
        vm_config: None,
    }
}
pub(super) fn command() -> Operation {
    Operation::Run(Request {
        tool: "cargo".into(),
        args: vec!["--version".into()],
        cwd: String::new(),
        timeout_s: 10,
        output_bytes: 256,
    })
}

pub(super) async fn setup(armed: bool) -> (Arc<Fake>, Supervisor, watch::Receiver<WorkerState>) {
    let fake = Fake::owner_in(2);
    *fake.peer.lock().unwrap() = Peer::Executing;
    let (mut broker, mut state) = Broker::new(fake.clone(), OWNER.into(), fast());
    if armed {
        broker.arm_for_test();
    }
    let supervisor = Supervisor::spawn(broker, state.clone());
    state_becomes(&mut state, |s| matches!(s, WorkerState::Ready { .. })).await;
    (fake, supervisor, state)
}

fn start(
    lease: Lease,
) -> tokio::task::JoinHandle<Result<Result<protocol::Output, Reason>, Refusal>> {
    tokio::spawn(async move {
        lease
            .execute(settings(), command(), Shutdown::default())
            .await
    })
}

pub(super) async fn began(fake: &Fake) {
    timeout(Duration::from_secs(2), fake.exchange.started.notified())
        .await
        .unwrap();
}

#[tokio::test]
async fn verified_but_disarmed_workers_receive_no_execution() {
    let (fake, supervisor, _) = setup(false).await;
    assert_eq!(
        supervisor.client().capability(),
        Err(Refusal::DispatchUnverified)
    );
    assert_eq!(
        supervisor.client().dashboard_refusal(),
        Refusal::DashboardIsolation
    );
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn busy_refusal_never_queues_and_the_single_result_is_owner_data() {
    let (fake, supervisor, _) = setup(true).await;
    let lease = supervisor.client().capability().unwrap();
    let one = start(lease.clone());
    began(&fake).await;
    assert_eq!(
        lease
            .execute(settings(), command(), Shutdown::default())
            .await,
        Err(Refusal::Busy)
    );
    fake.exchange.permit.notify_one();
    let output = one.await.unwrap().unwrap().unwrap();
    let (value, outcome, metadata) = output.into_result(command().request());
    assert_eq!(value["stdout"], "owner output");
    assert_eq!(outcome, crate::store::Outcome::Succeeded);
    assert_eq!(
        metadata.identity_mode,
        Some(crate::store::IdentityMode::CurrentUser)
    );
    assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    assert_eq!(fake.exchange.received.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn malformed_replayed_oversized_and_over_budget_replies_revoke_the_launch() {
    for response in [
        Response::WrongSequence,
        Response::UnknownField,
        Response::Oversize,
        Response::ExcessOutput,
    ] {
        let (fake, supervisor, _) = setup(true).await;
        let lease = supervisor.client().capability().unwrap();
        *fake.exchange.response.lock().unwrap() = response;
        let request = start(lease.clone());
        began(&fake).await;
        fake.exchange.permit.notify_one();
        assert_eq!(request.await.unwrap(), Err(Refusal::Protocol));
        assert_eq!(lease.check(), Err(Refusal::Protocol));
        assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
    }
}

#[tokio::test]
async fn every_active_revocation_refuses_the_in_flight_call_and_its_lease() {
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
        let client = supervisor.client();
        let lease = client.capability().unwrap();
        let request = start(lease.clone());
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
                // Stop the replacement at pipe creation; the fake accepts
                // only the old SID in its DACL assertion.
                fake.profile.store(false, Ordering::SeqCst);
                fake.token_mut(2, |facts| facts.logon = "S-1-5-5-0-9999".into());
            }
            "exit" => fake.children.lock().unwrap()[0].store(false, Ordering::SeqCst),
            "pipe" => {
                *fake.exchange.response.lock().unwrap() = Response::Disconnect;
                fake.exchange.permit.notify_one();
            }
            "stop_restart" => supervisor.stop(),
            "abort" => supervisor.abort(),
            _ => unreachable!(),
        }
        assert_eq!(
            timeout(Duration::from_secs(2), request)
                .await
                .unwrap()
                .unwrap(),
            Err(reason),
            "{trigger}"
        );
        assert_eq!(lease.check(), Err(reason), "{trigger}");
        assert_eq!(supervisor.drain(Duration::from_secs(1)).await, Drain::Clean);
        assert_eq!(fake.alive(), 0, "{trigger}");
        assert_eq!(client.capability(), Err(Refusal::OwnerSessionAbsent));
        let (fresh, restarted, _) = setup(true).await;
        assert_ne!(lease, restarted.client().capability().unwrap());
        assert_eq!(
            lease
                .execute(settings(), command(), Shutdown::default())
                .await,
            Err(reason)
        );
        assert_eq!(restarted.drain(Duration::from_secs(1)).await, Drain::Clean);
        assert_eq!(
            fresh.exchange.received.load(Ordering::SeqCst),
            0,
            "{trigger}"
        );
    }
}
