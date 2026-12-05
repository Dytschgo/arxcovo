use super::*;
use crate::vm::{
    guest::GuestChannel,
    qemu_args::{GUEST_PORT_ID, QEMU_VERSION},
    qmp::{ChannelError, Qmp},
};
use arx_guest::{Request as GuestRequest, Response, ScriptExecution};
use tokio::{
    io::{ReadHalf, WriteHalf},
    sync::oneshot,
    time::{timeout, timeout_at},
};

type Monitor = Qmp<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

/// The held child and release evidence are simulated. Startup and pings use
/// the production codecs on the same two duplex endpoints for this writer.
struct FramedLaunch {
    alive: Arc<AtomicBool>,
    endpoints: Option<(DuplexStream, DuplexStream)>,
    live: Option<(Monitor, GuestChannel<DuplexStream>)>,
    guest_result: Option<oneshot::Sender<Result<(), ChannelError>>>,
    teardown: Arc<TeardownBarrier>,
    proof: Option<Observed>,
}

impl LiveLaunch for FramedLaunch {
    type Proof = Observed;

    async fn boot(
        &mut self,
        cancel: &Shutdown,
        boot_by: Instant,
        mut refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        self.check_live(&mut refresh)?;
        let (qmp, serial) = self.endpoints.take().unwrap();
        let (reader, writer) = tokio::io::split(qmp);
        timeout_at(boot_by.into(), async {
            let mut qmp = Qmp::handshake(reader, writer, cancel).await?;
            qmp.observe_kvm_prelaunch(cancel, boot_by.into()).await?;
            qmp.release_startup_hold(cancel, || self.check_live(&mut refresh).is_ok())
                .await?;

            let guest = GuestChannel::ready(serial, &mut qmp, cancel).await;
            let _ = self
                .guest_result
                .take()
                .unwrap()
                .send(guest.as_ref().map(|_| ()).map_err(|error| *error));
            self.live = Some((qmp, guest?));
            Ok::<(), ChannelError>(())
        })
        .await
        .map_err(|_| NativeRefusal::GuestEndpointUnverified)?
        .map_err(|_| NativeRefusal::GuestEndpointUnverified)
    }

    fn check_live(
        &self,
        refresh: impl FnOnce() -> Result<Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        if !self.alive.load(Ordering::SeqCst) {
            return Err(NativeRefusal::JobUnverified);
        }
        refresh().map(|_| ())
    }

    async fn ping(
        &mut self,
        cancel: &Shutdown,
        refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        let (_, guest) = self.live.as_mut().unwrap();
        guest
            .ping(cancel)
            .await
            .map_err(|_| NativeRefusal::GuestEndpointUnverified)?;
        self.check_live(refresh)
    }

    async fn run_script(
        &mut self,
        _authority: crate::vm::runtime::ScriptAuthority,
        _script: String,
        _timeout_s: u32,
        _deadline: Instant,
        _cancel: &Shutdown,
        _refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(arx_guest::ScriptStatus, Option<u32>), NativeRefusal> {
        panic!("the Start fixture received a script")
    }

    async fn stop(&mut self) -> (StopDisposition, Option<Observed>) {
        self.teardown.mark_entered();
        self.teardown.wait_release().await;
        drop(self.live.take());
        self.alive.store(false, Ordering::SeqCst);
        (StopDisposition::CleanRelease, self.proof.take())
    }
}

async fn framed_qmp_peer(stream: DuplexStream) {
    let [major, minor, micro] = QEMU_VERSION
        .split('.')
        .map(|part| part.parse::<u32>().unwrap())
        .collect::<Vec<_>>()[..]
    else {
        panic!("expected a three-part QEMU version");
    };
    let mut stream = BufReader::new(stream);
    let greeting = json!({
        "QMP":{"version":{"qemu":{"major":major,"minor":minor,"micro":micro},"package":""},"capabilities":[]}
    });
    stream
        .write_all(format!("{greeting}\r\n").as_bytes())
        .await
        .unwrap();
    let prelaunch = json!({"running":false,"status":"prelaunch"});
    for (id, (command, result)) in [
        ("qmp_capabilities", json!({})),
        (
            "query-accelerators",
            json!({"enabled":"kvm","present":["kvm","tcg"]}),
        ),
        ("query-status", prelaunch.clone()),
        ("query-status", prelaunch),
        ("cont", json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        let id = id + 1;
        assert_eq!(request, json!({"execute":command,"id":id}));
        let reply = json!({"return":result,"id":id});
        stream
            .write_all(format!("{reply}\r\n").as_bytes())
            .await
            .unwrap();
    }
    let open = json!({"event":"VSERPORT_CHANGE","data":{"id":GUEST_PORT_ID,"open":true}});
    stream
        .write_all(format!("{open}\r\n").as_bytes())
        .await
        .unwrap();
    // Keep the same endpoint open throughout the guest exchange.
    std::future::pending::<()>().await;
}

async fn read_guest_request(stream: &mut DuplexStream) -> Option<GuestRequest> {
    let length = stream.read_u32().await.ok()?;
    assert!((length as usize) <= arx_guest::MAX_FRAME);
    let mut frame = vec![0; length as usize + 4];
    frame[..4].copy_from_slice(&length.to_be_bytes());
    stream.read_exact(&mut frame[4..]).await.unwrap();
    arx_guest::read_frame(&mut frame.as_slice()).unwrap()
}

async fn send_guest_response(stream: &mut DuplexStream, response: Response) {
    let mut frame = Vec::new();
    arx_guest::write_frame(&mut frame, &response).unwrap();
    stream.write_all(&frame).await.unwrap();
}

async fn framed_guest_peer(
    mut stream: DuplexStream,
    hello: oneshot::Sender<String>,
    reply: oneshot::Receiver<String>,
) {
    let Some(GuestRequest::Hello { version, challenge }) = read_guest_request(&mut stream).await
    else {
        panic!("expected the guest's first request to be Hello");
    };
    if hello.send(challenge).is_err() {
        return;
    }
    let Ok(challenge) = reply.await else {
        return;
    };
    send_guest_response(
        &mut stream,
        Response::HelloAck {
            version,
            challenge,
            script_execution: ScriptExecution::Available,
        },
    )
    .await;
    while let Some(request) = read_guest_request(&mut stream).await {
        match request {
            GuestRequest::Ping { id } => {
                send_guest_response(&mut stream, Response::Pong { id }).await;
            }
            // A park longer than the retry interval may queue another Hello.
            // Only the test-controlled response above may answer readiness.
            GuestRequest::Hello { .. } => {}
            GuestRequest::RunScript { .. } => panic!("unexpected guest script"),
        }
    }
}

const TEST_BOUND: Duration = Duration::from_secs(20);

struct FramedRun {
    receipt: Value,
    target: Target,
    result: oneshot::Receiver<Result<(), ChannelError>>,
    cleanup: ComposedCleanup,
}

async fn start_parked(
    h: &Harness,
    client: &Client,
    vm: Id,
    scope: native::Scope,
    key: u64,
) -> (FramedRun, String, oneshot::Sender<String>) {
    let (qmp, peer_qmp) = tokio::io::duplex(1024);
    let (guest, peer_guest) = tokio::io::duplex(1024);
    let (send_hello, hello) = oneshot::channel();
    let (reply, receive_reply) = oneshot::channel();
    let (send_result, result) = oneshot::channel();
    let qmp_peer = tokio::spawn(framed_qmp_peer(peer_qmp));
    let guest_peer = tokio::spawn(framed_guest_peer(peer_guest, send_hello, receive_reply));
    let supervisor = h.supervisor();
    let cleanup = ComposedCleanup {
        start_gate: None,
        alive: Arc::new(AtomicBool::new(true)),
        teardown: Arc::new(TeardownBarrier::default()),
        supervisor: supervisor.clone(),
        peers: [qmp_peer.abort_handle(), guest_peer.abort_handle()],
    };
    let alive = cleanup.alive.clone();
    let teardown = cleanup.teardown.clone();
    let receipt = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run(
            supervisor,
            &Installation::fixture(),
            &start_request(vm, key),
            HOST,
            RESOURCES,
            move |supervisor, runtime, owner, start| {
                run_owned_fixture_worker(supervisor, runtime, owner, &start, scope, true, |proof| {
                    FramedLaunch {
                        alive,
                        endpoints: Some((qmp, guest)),
                        live: None,
                        guest_result: Some(send_result),
                        teardown,
                        proof: Some(proof),
                    }
                })
            },
        )
        .unwrap();
    let target = Target {
        vm,
        generation: scope.generation,
        epoch: parse_id(receipt["operation_id"].as_str().unwrap()).unwrap(),
    };

    // Receiving the fresh Hello proves the correlated cont reply was accepted.
    // The peer still holds the reply while the owner reads the durable receipt.
    let challenge = timeout(TEST_BOUND, hello)
        .await
        .expect("the owned launch did not reach guest Hello")
        .unwrap();
    let pending = start_status(client, &receipt).await;
    assert_eq!(pending["state"], "pending", "{pending}");
    assert_eq!(pending["vm_id"], hex::encode(vm), "{pending}");
    assert_eq!(
        unresolved_epoch(h, vm),
        Some((target.generation, target.epoch))
    );
    assert_eq!(writer_epoch(h, target.generation), (target.epoch, true));
    assert_eq!(assert_unready(client, vm).await["state"], "stopped");

    (
        FramedRun {
            receipt,
            target,
            result,
            cleanup,
        },
        challenge,
        reply,
    )
}

async fn start_status(client: &Client, receipt: &Value) -> Value {
    call(
        client,
        "vm_operation",
        json!({"operation_id":receipt["operation_id"]}),
    )
    .await
}

async fn assert_unready(client: &Client, vm: Id) -> Value {
    let status = call(client, "vm_get", json!({"vm_id":hex::encode(vm)})).await;
    assert_eq!(status["guest"], "ubuntu", "{status}");
    assert_eq!(status["ready"], false, "{status}");
    assert!(status.get("native_boot_witness").is_none(), "{status}");
    status
}

impl FramedRun {
    async fn assert_ready(&mut self, client: &Client) -> Id {
        assert_eq!(
            timeout(TEST_BOUND, &mut self.result)
                .await
                .unwrap()
                .unwrap(),
            Ok(())
        );
        let Target {
            vm,
            generation,
            epoch,
        } = self.target;
        // The receipt commits before publication. Wait for the actual owner
        // to publish without contending with its final ledger transaction.
        eventually("the owned witness to publish", || {
            self.cleanup
                .supervisor
                .native_runs
                .with_entry(vm, |run| run.is_some_and(|run| run.witnessed()))
                .unwrap_or(false)
        })
        .await;
        let status = call(client, "vm_get", json!({"vm_id":hex::encode(vm)})).await;
        assert_eq!(status["guest"], "ubuntu", "{status}");
        assert_running_witness(client, &status, vm, generation, epoch).await
    }

    async fn wait_teardown(&self) {
        timeout(TEST_BOUND, self.cleanup.teardown.wait_entered())
            .await
            .expect("the owned worker did not enter teardown");
    }

    async fn release(self, h: &Harness) {
        let Target {
            vm,
            generation,
            epoch,
        } = self.target;
        self.cleanup.teardown.release();
        eventually("the owned run slot to be released", || {
            h.supervisor()
                .native_runs
                .with_entry(vm, |owner| owner.is_none())
                .unwrap_or(false)
        })
        .await;
        assert!(!self.cleanup.alive.load(Ordering::SeqCst));
        assert_eq!(unresolved_epoch(h, vm), None);
        assert_eq!(
            h.supervisor()
                .controller
                .active_release_epoch(vm, false)
                .unwrap(),
            Some((generation, epoch))
        );
    }

    async fn stop(self, h: &Harness, client: &Client, number: u64) {
        let vm = self.target.vm;
        let stop = call(
            client,
            "vm_stop",
            json!({"vm_id":hex::encode(vm),"request_id":key(number)}),
        )
        .await;
        assert_eq!(stop["ok"], true, "{stop}");
        self.wait_teardown().await;
        assert_unready(client, vm).await;
        self.release(h).await;
        let stop = terminal(client, &stop).await;
        assert_eq!(stop["state"], "succeeded", "{stop}");
        assert_eq!(assert_unready(client, vm).await["state"], "stopped");
    }
}

#[tokio::test]
async fn composed_ubuntu_start_rejects_the_prior_boot_ack() {
    let mut h = Harness::start(false, false).await;
    let client = h.client(0).await;
    let (vm, _, _, scope) = bound_clone_for_recipe(&h, &client, RECIPE.0).await;

    let (mut first, first_hello, reply) = start_parked(&h, &client, vm, scope, 560).await;
    assert!(reply.send(first_hello.clone()).is_ok());
    first.assert_ready(&client).await;
    let first_status = start_status(&client, &first.receipt).await;
    first.stop(&h, &client, 561).await;

    let (mut second, second_hello, reply) = start_parked(&h, &client, vm, scope, 562).await;
    assert_ne!(first_status["operation_id"], second.receipt["operation_id"]);
    assert!(
        first_hello != second_hello,
        "the restart reused the first challenge"
    );
    assert!(reply.send(first_hello).is_ok());
    assert_eq!(
        timeout(TEST_BOUND, &mut second.result)
            .await
            .unwrap()
            .unwrap(),
        Err(ChannelError::Unexpected)
    );
    second.wait_teardown().await;
    assert_unready(&client, vm).await;
    assert_eq!(
        start_status(&client, &second.receipt).await["state"],
        "pending"
    );
    let second_receipt = second.receipt.clone();
    second.release(&h).await;
    assert_eq!(
        start_status(&client, &second_receipt).await["state"],
        "interrupted"
    );
    assert_eq!(assert_unready(&client, vm).await["state"], "recovering");
    assert_eq!(start_status(&client, &first_status).await, first_status);
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn composed_ubuntu_start_restarts_the_same_clone_with_a_fresh_witness() {
    let mut h = Harness::start(false, false).await;
    let client = h.client(0).await;
    let other = h.client(1).await;
    let (vm, _, _, scope) = bound_clone_for_recipe(&h, &client, RECIPE.0).await;

    let (mut first, first_hello, reply) = start_parked(&h, &client, vm, scope, 564).await;
    assert!(reply.send(first_hello.clone()).is_ok());
    let first_witness = first.assert_ready(&client).await;
    let first_status = start_status(&client, &first.receipt).await;
    first.stop(&h, &client, 565).await;

    let (mut second, second_hello, reply) = start_parked(&h, &client, vm, scope, 566).await;
    assert_ne!(first_status["operation_id"], second.receipt["operation_id"]);
    assert!(
        first_hello != second_hello,
        "the restart reused the first challenge"
    );
    assert!(reply.send(second_hello).is_ok());
    let second_witness = second.assert_ready(&client).await;
    assert_ne!(first_witness, second_witness);
    let foreign = call(&other, "vm_get", json!({"vm_id":hex::encode(vm)})).await;
    assert_eq!(foreign["ok"], false, "{foreign}");
    assert!(foreign.get("native_boot_witness").is_none());
    let second_status = start_status(&client, &second.receipt).await;
    second.stop(&h, &client, 567).await;
    assert_eq!(start_status(&client, &first_status).await, first_status);
    assert_eq!(start_status(&client, &second_status).await, second_status);
    assert_admission_closed(&h);
    drop((client, other));
    let _ = h.shutdown().await;
}
