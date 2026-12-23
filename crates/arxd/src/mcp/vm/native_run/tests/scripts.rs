use super::*;

#[path = "scripts/contention.rs"]
mod contention;

// ---- 7c 14: scripts on the owned channel, cancelled by stop ----

/// Script bytes that must never reach the ledger, a receipt or a read.
const CANARY: &str = "canary-7c14-0f3a";

/// What the duplex guest service saw and did.
#[derive(Default)]
struct GuestControl {
    scripts: Mutex<Vec<(String, u32)>>,
    challenges: Mutex<Vec<String>>,
    /// A script ending in " hold" parks here until released.
    held: TeardownBarrier,
    replied: AtomicBool,
    /// While set, each periodic ping parks until released or cancelled.
    hold_pings: AtomicBool,
    ping_hold: TeardownBarrier,
}

impl GuestControl {
    fn received(&self) -> Vec<(String, u32)> {
        self.scripts.lock().unwrap().clone()
    }
}

/// The real guest wire protocol over a duplex pipe. The script's last word
/// picks the reply: `exit 7`, `timeout`, `hold`, `drop` (close the channel),
/// `garbage` (a malformed frame), anything else exits 0.
async fn script_guest(mut stream: DuplexStream, control: Arc<GuestControl>) {
    use arx_guest::{Request, Response, ScriptExecution, ScriptStatus};
    while let Ok(length) = stream.read_u32().await {
        if length as usize > arx_guest::MAX_FRAME {
            return;
        }
        let mut payload = vec![0; length as usize + 4];
        payload[..4].copy_from_slice(&length.to_be_bytes());
        if stream.read_exact(&mut payload[4..]).await.is_err() {
            return;
        }
        let Ok(Some(request)) = arx_guest::read_frame::<Request>(&mut payload.as_slice()) else {
            return;
        };
        let response = match request {
            Request::Hello { version, challenge } => {
                control.challenges.lock().unwrap().push(challenge.clone());
                Response::HelloAck {
                    version,
                    challenge,
                    script_execution: ScriptExecution::Available,
                }
            }
            Request::Ping { id } => Response::Pong { id },
            Request::RunScript {
                id,
                script,
                timeout_s,
            } => {
                control
                    .scripts
                    .lock()
                    .unwrap()
                    .push((script.clone(), timeout_s));
                let (status, exit_code) = match script.rsplit(' ').next() {
                    Some("hold") => {
                        control.held.mark_entered();
                        control.held.wait_release().await;
                        (ScriptStatus::Exited, Some(0))
                    }
                    Some("7") => (ScriptStatus::Exited, Some(7)),
                    Some("timeout") => (ScriptStatus::TimedOut, None),
                    Some("drop") => return,
                    Some("garbage") => {
                        let junk = br#"{"not":"a guest response"}"#;
                        let mut frame = u32::try_from(junk.len()).unwrap().to_be_bytes().to_vec();
                        frame.extend_from_slice(junk);
                        let _ = stream.write_all(&frame).await;
                        std::future::pending::<()>().await;
                        return;
                    }
                    _ => (ScriptStatus::Exited, Some(0)),
                };
                control.replied.store(true, Ordering::SeqCst);
                Response::ScriptResult {
                    id,
                    status,
                    exit_code,
                }
            }
        };
        let mut frame = Vec::new();
        if arx_guest::write_frame(&mut frame, &response).is_err()
            || stream.write_all(&frame).await.is_err()
        {
            return;
        }
    }
}

/// Starts the guest port the real readiness handshake waits for.
async fn script_qmp(stream: DuplexStream) {
    let [major, minor, micro] = crate::vm::qemu_args::QEMU_VERSION
        .split('.')
        .map(|part| part.parse::<u32>().unwrap())
        .collect::<Vec<_>>()[..]
    else {
        unreachable!("pinned QEMU version is major.minor.micro");
    };
    let mut peer = BufReader::new(stream);
    let greeting = json!({"QMP":{"version":{"qemu":{"major":major,"minor":minor,"micro":micro},"package":""},"capabilities":[]}});
    if peer
        .get_mut()
        .write_all(format!("{greeting}\n").as_bytes())
        .await
        .is_err()
    {
        return;
    }
    let mut line = String::new();
    while peer.read_line(&mut line).await.is_ok_and(|read| read > 0) {
        let Ok(command) = serde_json::from_str::<Value>(&line) else {
            return;
        };
        line.clear();
        let result = match command["execute"].as_str() {
            Some("query-status") => json!({"status":"prelaunch","running":false}),
            Some(_) => json!({}),
            None => return,
        };
        if send(&mut peer, json!({"return":result,"id":command["id"]}))
            .await
            .is_err()
        {
            return;
        }
        if command["execute"] == "cont" {
            let open = json!({"event":"VSERPORT_CHANGE","data":{"id":crate::vm::qemu_args::GUEST_PORT_ID,"open":true}});
            if send(&mut peer, open).await.is_err() {
                return;
            }
        }
    }
}

/// A known fixture child whose guest channel passed the real readiness
/// handshake. Its script exchange observes neither cancellation nor the
/// worker deadline, as if blocked in pipe I/O, so only the owner's own
/// bounds can end it early.
/// After the first verified ping, periodic pings check liveness only, so
/// the test's authenticated reads never contend with a monitor sample.
struct ScriptLaunch {
    alive: Arc<AtomicBool>,
    pings: Arc<AtomicUsize>,
    channel: GuestChannel<DuplexStream>,
    _qmp: Monitor,
    control: Arc<GuestControl>,
    teardown: Arc<TeardownBarrier>,
    proof: Option<Observed>,
}

impl LiveLaunch for ScriptLaunch {
    type Proof = Observed;

    async fn boot(
        &mut self,
        _cancel: &Shutdown,
        _boot_by: Instant,
        mut refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        refresh().map(|_| ())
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
        let refused = NativeRefusal::GuestEndpointUnverified;
        if self.control.hold_pings.load(Ordering::SeqCst) {
            self.control.ping_hold.mark_entered();
            tokio::select! {
                () = cancel.cancelled() => return Err(refused),
                () = self.control.ping_hold.wait_release() => {}
            }
        }
        if self.pings.load(Ordering::SeqCst) == 0 {
            self.channel.ping(cancel).await.map_err(|_| refused)?;
            self.check_live(refresh)?;
        } else if !self.alive.load(Ordering::SeqCst) {
            return Err(NativeRefusal::JobUnverified);
        }
        self.pings.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn run_script(
        &mut self,
        _authority: crate::vm::runtime::ScriptAuthority,
        script: String,
        timeout_s: u32,
        _deadline: Instant,
        _cancel: &Shutdown,
        _refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(arx_guest::ScriptStatus, Option<u32>), NativeRefusal> {
        self.channel
            .run_script(&Shutdown::default(), script, timeout_s)
            .await
            .map_err(|_| NativeRefusal::GuestEndpointUnverified)
    }

    async fn stop(&mut self) -> (StopDisposition, Option<Observed>) {
        self.teardown.mark_entered();
        self.teardown.wait_release().await;
        let proof = self.proof.take();
        let disposition = if proof.is_some() {
            StopDisposition::CleanRelease
        } else {
            StopDisposition::ChargedQuarantine
        };
        (disposition, proof)
    }
}

/// One installed run serving scripts through the real start adapter,
/// worker and owned loop, with real authenticated MCP requests.
struct ScriptRun {
    vm: Id,
    epoch: Id,
    scope: native::Scope,
    owner: Arc<native_run::Run>,
    control: Arc<GuestControl>,
    alive: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    teardown: Arc<TeardownBarrier>,
    finished: Arc<AtomicBool>,
    witness: Value,
    args: Value,
    _cleanup: ComposedCleanup,
}

impl Drop for ScriptRun {
    /// Frees any held reply or ping before the composed cleanup aborts the
    /// peers, releases teardown and, on a panic, fences the supervisor.
    fn drop(&mut self) {
        self.control.held.release();
        self.control.ping_hold.release();
    }
}

impl ScriptRun {
    fn script(&self, number: u64, script: &str, timeout_s: u32) -> Value {
        json!({"vm_id":self.args["vm_id"], "request_id":key(number),
            "script":format!("{CANARY} {script}"), "timeout_s":timeout_s})
    }

    fn admit_script(
        &self,
        controller: &Controller,
        number: u64,
        script: &str,
        timeout: u32,
    ) -> (PendingOperation, Value) {
        let script = format!("{CANARY} {script}");
        let request = Request {
            principal: "alpha",
            vm: self.vm,
            request_id: RequestId::parse(&key(number)).unwrap(),
            operation: Operation::Script {
                script: &script,
                timeout_seconds: timeout.into(),
            },
            disk: DiskClaim::default(),
        };
        let Admission::Admitted(worker) = controller
            .admit_native_script(
                &Installation::fixture(),
                &request,
                self.owner.target(),
                HOST,
                RESOURCES,
            )
            .unwrap()
        else {
            panic!("script admission refused")
        };
        let receipt = json!({"ok":true,
            "operation_id":hex::encode(worker.admitted().unwrap().operation)});
        (worker, receipt)
    }

    fn stop(&self, number: u64) -> Value {
        json!({"vm_id":self.args["vm_id"], "request_id":key(number)})
    }

    async fn settled(&self, at_least: usize) {
        eventually("the script receipt to settle", || {
            self.owner.scripts_settled() >= at_least
        })
        .await;
    }

    async fn teardown_entered(&self) {
        let entered =
            tokio::time::timeout(Duration::from_secs(15), self.teardown.wait_entered()).await;
        assert!(entered.is_ok(), "teardown never started");
    }

    async fn released(&self, h: &Harness, supervisor: &Supervisor) {
        self.teardown.release();
        eventually("the worker to finish", || {
            self.finished.load(Ordering::SeqCst)
        })
        .await;
        eventually("the run slot to be released", || {
            supervisor
                .native_runs
                .with_entry(self.vm, |owner| owner.is_none())
                .unwrap_or(false)
        })
        .await;
        assert_eq!(unresolved_epoch(h, self.vm), None);
        assert_eq!(
            supervisor
                .controller
                .active_release_epoch(self.vm, false)
                .unwrap(),
            Some((self.scope.generation, self.epoch))
        );
    }
}

async fn prepare_script_launch(supervisor: &Arc<Supervisor>) -> (ScriptLaunch, ComposedCleanup) {
    assert!(
        supervisor
            .native_scripts
            .set(native_run::NativeScripts {
                installation: Installation::fixture(),
                host: Arc::new(|| HOST),
                resources: RESOURCES,
            })
            .is_ok()
    );
    let control = Arc::new(GuestControl::default());
    let (host, peer) = tokio::io::duplex(4096);
    let (serial, guest) = tokio::io::duplex(8192);
    let qmp_peer = tokio::spawn(script_qmp(peer));
    let guest_peer = tokio::spawn(script_guest(guest, control.clone()));
    let alive = Arc::new(AtomicBool::new(true));
    let teardown = Arc::new(TeardownBarrier::default());
    let cleanup = ComposedCleanup {
        start_gate: None,
        alive: alive.clone(),
        teardown: teardown.clone(),
        supervisor: supervisor.clone(),
        peers: [qmp_peer.abort_handle(), guest_peer.abort_handle()],
    };
    let ready = Shutdown::default();
    let (read, write) = split(host);
    let mut qmp = Qmp::handshake(read, write, &ready).await.unwrap();
    qmp.release_startup_hold(&ready, || true).await.unwrap();
    let channel = GuestChannel::ready(serial, &mut qmp, &ready).await.unwrap();
    let launch = ScriptLaunch {
        alive,
        pings: Arc::new(AtomicUsize::new(0)),
        channel,
        _qmp: qmp,
        control,
        teardown,
        proof: None,
    };
    (launch, cleanup)
}

async fn script_run(h: &Harness, client: &Client, number: u64) -> ScriptRun {
    let (vm, slots, pins, scope) = bound_clone(h, client).await;
    let supervisor = h.supervisor().clone();
    let (launch, cleanup) = prepare_script_launch(&supervisor).await;
    let alive = launch.alive.clone();
    let control = launch.control.clone();
    let ping_count = launch.pings.clone();
    let teardown = launch.teardown.clone();
    let finished = Arc::new(AtomicBool::new(false));
    let worker_finished = finished.clone();
    let revoked = Arc::new(AtomicBool::new(false));
    let selection_revoked = revoked.clone();
    let started = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run(
            &supervisor,
            &Installation::fixture(),
            &start_request(vm, number),
            HOST,
            RESOURCES,
            move |supervisor, runtime, owner, start| {
                let target = owner.target();
                supervisor.controller.native_store().transact(|db| {
                    native::recovery::record_job(db, scope, target.epoch, fixture_origin(scope))
                })?;
                let mut launch = launch;
                launch.proof = Some(Observed {
                    target,
                    scope,
                    slots,
                    pins,
                    clean: true,
                });
                let authorize = FixtureAuthorizer {
                    controller: &supervisor.controller,
                    revoked: &selection_revoked,
                };
                let revoked = || selection_revoked.load(Ordering::SeqCst);
                runtime.block_on(owner.live(
                    supervisor,
                    &start.worker,
                    &mut launch,
                    &authorize,
                    revoked,
                    async |proof: Observed| {
                        owner
                            .settle_with(
                                supervisor,
                                || Ok(()),
                                |(), receipt| {
                                    supervisor.controller.native_store().try_native_transaction(
                                        |db| {
                                            native::release::commit(db, &proof, receipt, || {
                                                supervisor.controller.native_clock()
                                            })
                                            .map(|_| ())
                                        },
                                    )
                                },
                            )
                            .await
                    },
                ))?;
                worker_finished.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
    let epoch = parse_id(started["operation_id"].as_str().unwrap()).unwrap();
    // Ready after the validated handshake, the start commit and one verified
    // ping. The wait reads only atomics while the worker samples the store.
    eventually("a verified ping", || {
        assert!(
            !teardown.has_entered() && !finished.load(Ordering::SeqCst),
            "the worker entered teardown before its first ping"
        );
        ping_count.load(Ordering::SeqCst) >= 1
    })
    .await;
    let owner = supervisor
        .native_runs
        .with_entry(vm, crate::mcp::vm::owned_worker::clone_entry)
        .unwrap()
        .unwrap();
    let (args, witness) = read_ready_script_witness(client, vm, epoch).await;
    ScriptRun {
        vm,
        epoch,
        scope,
        owner,
        control,
        alive,
        revoked,
        teardown,
        finished,
        witness,
        args,
        _cleanup: cleanup,
    }
}

async fn read_ready_script_witness(client: &Client, vm: Id, epoch: Id) -> (Value, Value) {
    let args = json!({"vm_id":hex::encode(vm)});
    let status = call(client, "vm_get", args.clone()).await;
    assert_eq!(status["ready"], true, "{status}");
    assert_eq!(
        status["native_boot_witness"]["operation_id"],
        hex::encode(epoch)
    );
    (args, status["native_boot_witness"].clone())
}

async fn operation(client: &Client, receipt: &Value) -> Value {
    call(
        client,
        "vm_operation",
        json!({"operation_id":receipt["operation_id"]}),
    )
    .await
}

/// Every stored text or blob value, so a raw script, nonce or witness can
/// be ruled out of the whole ledger.
fn ledger_contains(h: &Harness, needle: &[u8]) -> bool {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            let tables: Vec<String> = db
                .prepare("SELECT name FROM sqlite_master WHERE type='table'")?
                .query_map([], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            for table in tables {
                let mut statement = db.prepare(&format!("SELECT * FROM \"{table}\""))?;
                let columns = statement.column_count();
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    for column in 0..columns {
                        let (rusqlite::types::ValueRef::Text(bytes)
                        | rusqlite::types::ValueRef::Blob(bytes)) = row.get_ref(column)?
                        else {
                            continue;
                        };
                        if bytes.windows(needle.len()).any(|window| window == needle) {
                            return Ok(true);
                        }
                    }
                }
            }
            Ok(false)
        })
        .unwrap()
}

async fn finish_script_test(mut h: Harness, clients: Vec<Client>, run: ScriptRun) {
    drop(run);
    assert_admission_closed(&h);
    drop(clients);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn owned_scripts_keep_typed_results_and_the_witness_without_leaking_bytes() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 520).await;
    let cases = [
        ("exit 0", 30, "succeeded", json!(0), "exited"),
        ("exit 7", 45, "failed", json!(7), "exited"),
        ("timeout", 2, "failed", Value::Null, "timed_out"),
    ];
    let mut receipts = Vec::new();
    for (number, (script, timeout, state, code, status)) in (530..).zip(cases.clone()) {
        let args = run.script(number, script, timeout);
        let before = run.owner.scripts_settled();
        let receipt = call(&client, "vm_run_script", args.clone()).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        run.settled(before + 1).await;
        let settled = operation(&client, &receipt).await;
        assert_eq!(settled["action"], "run_script", "{settled}");
        assert_eq!(settled["state"], state, "{settled}");
        assert_eq!(settled["script_status"], status, "{settled}");
        assert_eq!(
            settled.get("exit_code").cloned().unwrap_or(Value::Null),
            code,
            "{settled}"
        );
        assert!(
            settled.get("reason").is_none() || state == "failed",
            "{settled}"
        );
        // The channel stayed verified, so the same witness stays published.
        let current = call(&client, "vm_get", run.args.clone()).await;
        assert_eq!(current["ready"], true, "{current}");
        assert_eq!(current["native_boot_witness"], run.witness);
        for read in [&receipt, &settled, &current] {
            assert!(
                !read.to_string().contains(CANARY),
                "script bytes leaked: {read}"
            );
        }
        receipts.push((args, receipt));
    }
    // Each exchange carried exactly the admitted bytes and timeout, once.
    let expected: Vec<_> = cases
        .iter()
        .map(|(script, timeout, ..)| (format!("{CANARY} {script}"), *timeout))
        .collect();
    assert_eq!(run.control.received(), expected);
    // A same-request replay returns the original receipt with no exchange.
    let settled = run.owner.scripts_settled();
    for (args, receipt) in &receipts {
        assert_eq!(call(&client, "vm_run_script", args.clone()).await, *receipt);
    }
    assert_eq!(run.control.received().len(), 3);
    assert_eq!(run.owner.scripts_settled(), settled);
    // No raw script, challenge nonce or witness reaches the ledger.
    let witness = parse_id(run.witness["witness_id"].as_str().unwrap()).unwrap();
    let challenges = run.control.challenges.lock().unwrap().clone();
    assert!(!challenges.is_empty());
    assert!(!ledger_contains(&h, CANARY.as_bytes()));
    assert!(!ledger_contains(&h, &witness));
    assert!(!ledger_contains(&h, hex::encode(witness).as_bytes()));
    for challenge in challenges {
        assert!(!ledger_contains(&h, challenge.as_bytes()));
    }
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn owner_stop_interrupts_a_paused_script_before_its_timeout_and_stops_cleanly() {
    // Without a reply only the interrupt bound ends the exchange; a reply
    // that lands after the stop cannot replace the receipt the stop settled.
    for reply_after_stop in [false, true] {
        let h = windows_harness();
        let client = h.client(0).await;
        let other = h.client(1).await;
        let run = script_run(&h, &client, 540).await;
        let supervisor = h.supervisor().clone();
        let args = run.script(541, "hold", 60);
        let receipt = call(&client, "vm_run_script", args.clone()).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        let held =
            tokio::time::timeout(Duration::from_secs(20), run.control.held.wait_entered()).await;
        assert!(held.is_ok(), "the guest never received the script");
        // In flight: the witness stays, a replay returns the same receipt and
        // a competing script or foreign stop is refused, all without a
        // second exchange.
        assert_eq!(
            call(&client, "vm_get", run.args.clone()).await["ready"],
            true
        );
        assert_eq!(call(&client, "vm_run_script", args.clone()).await, receipt);
        let competing = call(&client, "vm_run_script", run.script(542, "exit 0", 30)).await;
        assert_eq!(competing["ok"], false, "{competing}");
        assert_eq!(call(&other, "vm_stop", run.stop(543)).await["ok"], false);
        assert_eq!(
            call(&client, "vm_get", run.args.clone()).await["ready"],
            true
        );

        let stopped_at = Instant::now();
        let stop = call(&client, "vm_stop", run.stop(544)).await;
        assert_eq!(stop["ok"], true, "{stop}");
        // Withdrawn at stop admission, while the exchange is still blocked.
        let stopping = call(&client, "vm_get", run.args.clone()).await;
        assert_eq!(stopping["ready"], false, "{stopping}");
        assert!(stopping.get("native_boot_witness").is_none());
        assert_eq!(call(&client, "vm_stop", run.stop(545)).await["ok"], false);
        assert_eq!(call(&client, "vm_stop", run.stop(544)).await, stop);
        if reply_after_stop {
            run.control.held.release();
        }
        let entered = tokio::time::timeout_at(
            (stopped_at + Duration::from_secs(3)).into(),
            run.teardown.wait_entered(),
        )
        .await;
        assert!(
            entered.is_ok(),
            "teardown exceeded the 2 s interrupt bound with 1 s tolerance"
        );
        assert_eq!(run.control.replied.load(Ordering::SeqCst), reply_after_stop);
        // While teardown is blocked: still unready, and the in-flight
        // script settled with the stop as unknown, with no guest result.
        let blocked = call(&client, "vm_get", run.args.clone()).await;
        assert_eq!(blocked["ready"], false, "{blocked}");
        assert!(blocked.get("native_boot_witness").is_none());
        let script = operation(&client, &receipt).await;
        assert_eq!(script["state"], "failed", "{script}");
        assert_eq!(script["reason"], "execution_unknown", "{script}");
        assert!(script.get("script_status").is_none(), "{script}");
        assert!(!run.finished.load(Ordering::SeqCst));
        run.released(&h, &supervisor).await;
        let settled = terminal(&client, &stop).await;
        assert_eq!(settled["state"], "succeeded", "{settled}");
        assert_eq!(
            vm_state(&h, run.vm),
            1,
            "the owner stop did not stop cleanly"
        );
        assert_eq!(run.control.received().len(), 1);
        drop(supervisor);
        finish_script_test(h, vec![client, other], run).await;
    }
}

#[tokio::test]
async fn stop_or_loss_settles_a_queued_script_that_never_reached_the_guest() {
    for (number, by_stop) in [(550, true), (555, false)] {
        let h = windows_harness();
        let client = h.client(0).await;
        let run = script_run(&h, &client, number).await;
        let supervisor = h.supervisor().clone();
        run.control.hold_pings.store(true, Ordering::SeqCst);
        let parked = tokio::time::timeout(
            Duration::from_secs(20),
            run.control.ping_hold.wait_entered(),
        )
        .await;
        assert!(parked.is_ok(), "the run never parked in a ping");
        // The loop is busy in its ping, so the admitted script stays queued.
        let receipt = call(
            &client,
            "vm_run_script",
            run.script(number + 1, "exit 0", 30),
        )
        .await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        let stop = if by_stop {
            let stop = call(&client, "vm_stop", run.stop(number + 2)).await;
            assert_eq!(stop["ok"], true, "{stop}");
            Some(stop)
        } else {
            // The child is lost; the parked ping returns and finds it gone.
            run.alive.store(false, Ordering::SeqCst);
            run.control.ping_hold.release();
            None
        };
        run.teardown_entered().await;
        let script = operation(&client, &receipt).await;
        assert_eq!(script["state"], "failed", "stop={by_stop}: {script}");
        assert_eq!(script["reason"], "cancelled", "stop={by_stop}: {script}");
        assert!(
            run.control.received().is_empty(),
            "a queued script reached the guest"
        );
        assert_eq!(
            call(&client, "vm_get", run.args.clone()).await["ready"],
            false
        );
        run.released(&h, &supervisor).await;
        if let Some(stop) = stop {
            assert_eq!(terminal(&client, &stop).await["state"], "succeeded");
            assert_eq!(vm_state(&h, run.vm), 1);
        } else {
            assert_eq!(vm_state(&h, run.vm), 3);
        }
        drop(supervisor);
        finish_script_test(h, vec![client], run).await;
    }
}

#[tokio::test]
async fn a_script_result_after_revocation_loses_to_the_terminal_cutoff() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 620).await;
    let supervisor = h.supervisor().clone();
    let receipt = call(&client, "vm_run_script", run.script(621, "hold", 30)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    let held = tokio::time::timeout(Duration::from_secs(20), run.control.held.wait_entered()).await;
    assert!(held.is_ok(), "the guest never received the script");
    // The selection is revoked after the exchange's last sample; the guest's
    // successful reply then arrives and must not count.
    run.revoked.store(true, Ordering::SeqCst);
    run.control.held.release();
    run.teardown_entered().await;
    assert!(run.control.replied.load(Ordering::SeqCst));
    let script = operation(&client, &receipt).await;
    assert_eq!(script["state"], "interrupted", "{script}");
    assert_eq!(script["reason"], "execution_unknown", "{script}");
    assert!(script.get("script_status").is_none(), "{script}");
    assert_eq!(
        call(&client, "vm_get", run.args.clone()).await["ready"],
        false
    );
    run.released(&h, &supervisor).await;
    assert_eq!(vm_state(&h, run.vm), 3);
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn transport_loss_during_a_script_withdraws_before_teardown_and_reaches_recovery() {
    for (number, fault) in [(560, "drop"), (570, "garbage")] {
        let h = windows_harness();
        let client = h.client(0).await;
        let run = script_run(&h, &client, number).await;
        let supervisor = h.supervisor().clone();
        let receipt = call(&client, "vm_run_script", run.script(number + 1, fault, 30)).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        run.teardown_entered().await;
        let lost = call(&client, "vm_get", run.args.clone()).await;
        assert_eq!(lost["ready"], false, "{fault}: {lost}");
        assert!(lost.get("native_boot_witness").is_none());
        let script = operation(&client, &receipt).await;
        assert_eq!(script["state"], "interrupted", "{fault}: {script}");
        assert_eq!(script["reason"], "execution_unknown", "{fault}: {script}");
        assert!(script.get("script_status").is_none(), "{script}");
        assert_eq!(
            vm_state(&h, run.vm),
            3,
            "{fault}: a lost channel must enter recovery"
        );
        assert_eq!(
            unresolved_epoch(&h, run.vm),
            Some((run.scope.generation, run.epoch))
        );
        assert!(!run.finished.load(Ordering::SeqCst));
        run.released(&h, &supervisor).await;
        assert_eq!(run.control.received().len(), 1);
        drop(supervisor);
        finish_script_test(h, vec![client], run).await;
    }
}

const FAIL_SCRIPT_RECEIPT: &str =
    "CREATE TRIGGER fail_script BEFORE UPDATE OF status ON vm_operations
    WHEN NEW.action=2 BEGIN SELECT RAISE(ABORT,'fixture receipt failure'); END";

fn sql(h: &Harness, batch: &str) {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            db.execute_batch(batch)?;
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn failed_script_receipt_keeps_its_typed_result_until_the_ledger_settles_it() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 580).await;
    sql(&h, FAIL_SCRIPT_RECEIPT);
    let receipt = call(&client, "vm_run_script", run.script(581, "exit 7", 30)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    run.settled(1).await;
    // The first settlement failed; the receipt is kept, not dropped, and the
    // still-verified channel keeps its witness.
    assert_eq!(operation(&client, &receipt).await["state"], "pending");
    assert_eq!(
        call(&client, "vm_get", run.args.clone()).await["ready"],
        true
    );
    run.settled(2).await;
    assert_eq!(operation(&client, &receipt).await["state"], "pending");
    sql(&h, "DROP TRIGGER fail_script");
    let settled = await_operation(&client, &receipt, Duration::from_secs(20)).await;
    assert_eq!(settled["state"], "failed", "{settled}");
    assert_eq!(settled["script_status"], "exited", "{settled}");
    assert_eq!(settled["exit_code"], 7, "{settled}");
    // Retrying the receipt never repeats the guest exchange.
    assert_eq!(run.control.received().len(), 1);
    assert_eq!(
        call(&client, "vm_get", run.args.clone()).await["ready"],
        true
    );
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn a_failed_receipt_retry_past_its_deadline_starts_teardown() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 582).await;
    let supervisor = h.supervisor().clone();
    sql(&h, FAIL_SCRIPT_RECEIPT);
    let receipt = call(&client, "vm_run_script", run.script(583, "exit 7", 1)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    let after_admission = tokio::time::Instant::now();
    run.settled(1).await;
    assert_eq!(operation(&client, &receipt).await["state"], "pending");
    assert!(run.owner.witnessed());

    // Keep the already-started exchange parked through the cutoff. On
    // resuming, the retry itself must enter teardown before another exchange.
    run.control.hold_pings.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(3), run.control.ping_hold.wait_entered())
        .await
        .unwrap();
    tokio::time::sleep_until(after_admission + Duration::from_secs(6)).await;
    sql(&h, "DROP TRIGGER fail_script");
    run.control.ping_hold.release();
    let entered = tokio::time::timeout(Duration::from_secs(2), run.teardown.wait_entered()).await;
    assert!(entered.is_ok(), "the deadline retry did not start teardown");
    assert!(!run.owner.witnessed());
    let script = operation(&client, &receipt).await;
    assert_eq!(script["state"], "interrupted", "{script}");
    assert_eq!(script["reason"], "execution_unknown", "{script}");
    assert!(script.get("exit_code").is_none(), "{script}");
    run.released(&h, &supervisor).await;
    assert_eq!(vm_state(&h, run.vm), 3);
    assert_eq!(run.control.received().len(), 1);
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

async fn hold_script_store(
    supervisor: Arc<Supervisor>,
) -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (held, entered) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let holding = tokio::task::spawn_blocking(move || {
        supervisor
            .controller
            .native_store()
            .transact(|_| {
                held.send(()).unwrap();
                let _ = wait.recv_timeout(Duration::from_secs(10));
                Ok(())
            })
            .unwrap();
    });
    entered.await.unwrap();
    (release, holding)
}

#[tokio::test]
async fn a_mismatched_queued_script_keeps_its_witness_during_store_contention() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 660).await;
    let supervisor = h.supervisor().clone();

    run.control.hold_pings.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(3), run.control.ping_hold.wait_entered())
        .await
        .unwrap();
    let (worker, receipt) = run.admit_script(&supervisor.controller, 661, "exit 0", 30);
    assert!(
        run.owner
            .enqueue(native_run::ScriptJob {
                worker,
                script: format!("{CANARY} exit 7"),
                timeout_s: 30,
            })
            .is_ok()
    );

    let (release, holding) = hold_script_store(supervisor.clone()).await;
    run.control.ping_hold.release();
    let attempted = tokio::time::timeout(Duration::from_secs(3), run.settled(1)).await;
    let witnessed = run.owner.witnessed();
    let started = run.teardown.has_entered();
    drop(release);
    holding.await.unwrap();
    assert!(
        attempted.is_ok(),
        "the held store mutex delayed the refusal"
    );
    assert!(
        witnessed,
        "store contention withdrew a healthy run's witness"
    );
    assert!(!started, "store contention triggered teardown");

    let refused = await_operation(&client, &receipt, Duration::from_secs(5)).await;
    assert_eq!(refused["state"], "failed", "{refused}");
    assert_eq!(refused["reason"], "cancelled", "{refused}");
    let status = call(&client, "vm_get", run.args.clone()).await;
    assert_eq!(status["ready"], true, "{status}");
    assert_eq!(status["native_boot_witness"], run.witness);
    assert!(!run.teardown.has_entered());
    assert!(run.control.received().is_empty());
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

/// A reader holding the store at the owner's retry instant, such as a
/// client polling the receipt, defers settlement only briefly. The store
/// is freed right after a refused retry; the receipt settles inside that
/// window instead of at the next ping a period later.
#[tokio::test]
async fn a_contended_script_receipt_settles_in_the_next_free_store_window() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 662).await;
    let supervisor = h.supervisor().clone();

    run.control.hold_pings.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(3), run.control.ping_hold.wait_entered())
        .await
        .unwrap();
    let (worker, receipt) = run.admit_script(&supervisor.controller, 663, "exit 0", 30);
    assert!(
        run.owner
            .enqueue(native_run::ScriptJob {
                worker,
                script: format!("{CANARY} exit 7"),
                timeout_s: 30,
            })
            .is_ok()
    );
    let (release, holding) = hold_script_store(supervisor.clone()).await;
    run.control.ping_hold.release();
    // Two refused attempts under the hold: the dispatch and one retry.
    let refused = tokio::time::timeout(Duration::from_secs(3), run.settled(2)).await;
    let attempts = run.owner.scripts_settled();
    drop(release);
    holding.await.unwrap();
    assert!(refused.is_ok(), "the held store delayed the refusal");
    let retried = tokio::time::timeout(Duration::from_millis(500), run.settled(attempts + 1)).await;
    assert!(retried.is_ok(), "settlement waited for the next ping");
    let settled = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let read = operation(&client, &receipt).await;
            if read["state"] != "pending" {
                return read;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the receipt settled in the free window");
    assert_eq!(settled["state"], "failed", "{settled}");
    assert_eq!(settled["reason"], "cancelled", "{settled}");
    assert!(run.owner.witnessed());
    assert!(!run.teardown.has_entered());
    assert!(run.control.received().is_empty());
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn a_held_store_connection_cannot_delay_script_loss_teardown() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 584).await;
    let supervisor = h.supervisor().clone();
    let receipt = call(&client, "vm_run_script", run.script(585, "hold", 60)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    tokio::time::timeout(Duration::from_secs(3), run.control.held.wait_entered())
        .await
        .unwrap();
    let (release, holding) = hold_script_store(supervisor.clone()).await;
    // The owner's final monitor sample refuses while the connection mutex
    // is held. Teardown must start before this other thread releases it.
    run.control.held.release();
    let started = tokio::time::timeout(Duration::from_secs(2), run.teardown.wait_entered()).await;
    drop(release);
    holding.await.unwrap();
    assert!(started.is_ok(), "the held store mutex delayed teardown");
    assert!(!run.owner.witnessed());
    assert_eq!(operation(&client, &receipt).await["state"], "pending");
    run.released(&h, &supervisor).await;
    let script = operation(&client, &receipt).await;
    assert_eq!(script["state"], "interrupted", "{script}");
    assert_eq!(script["reason"], "execution_unknown", "{script}");
    assert_eq!(vm_state(&h, run.vm), 3);
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn a_script_receipt_write_fault_preserves_the_owner_stop_and_starts_teardown() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 586).await;
    let supervisor = h.supervisor().clone();
    let receipt = call(&client, "vm_run_script", run.script(587, "hold", 60)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    tokio::time::timeout(Duration::from_secs(3), run.control.held.wait_entered())
        .await
        .unwrap();
    sql(&h, FAIL_SCRIPT_RECEIPT);
    let args = run.stop(588);
    let stop = call(&client, "vm_stop", args.clone()).await;
    assert_eq!(stop["ok"], true, "{stop}");
    let entered = tokio::time::timeout(Duration::from_secs(3), run.teardown.wait_entered()).await;
    assert!(
        entered.is_ok(),
        "the receipt write fault suppressed owner cancellation"
    );
    assert!(!run.owner.witnessed());
    assert_eq!(call(&client, "vm_stop", args).await, stop);
    let competing = call(&client, "vm_stop", run.stop(589)).await;
    assert_eq!(competing["ok"], false, "{competing}");
    let stop = operation(&client, &stop).await;
    assert_eq!(stop["state"], "interrupted", "{stop}");
    assert_eq!(stop["reason"], "cleanup_unconfirmed", "{stop}");
    assert_eq!(operation(&client, &receipt).await["state"], "pending");
    assert_eq!(
        unresolved_epoch(&h, run.vm),
        Some((run.scope.generation, run.epoch))
    );

    sql(&h, "DROP TRIGGER fail_script");
    run.released(&h, &supervisor).await;
    let script = operation(&client, &receipt).await;
    assert_eq!(script["state"], "failed", "{script}");
    assert_eq!(script["reason"], "execution_unknown", "{script}");
    assert_eq!(vm_state(&h, run.vm), 3);
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn pending_cap_counts_the_script_replaced_by_an_authenticated_stop() {
    for (number, in_flight) in [(645, true), (650, false)] {
        let h = windows_harness();
        let client = h.client(0).await;
        let run = script_run(&h, &client, number).await;
        let supervisor = h.supervisor().clone();
        let script = if in_flight {
            let script = call(&client, "vm_run_script", run.script(number + 1, "hold", 60)).await;
            assert_eq!(script["ok"], true, "{script}");
            tokio::time::timeout(Duration::from_secs(3), run.control.held.wait_entered())
                .await
                .unwrap();
            Some(script)
        } else {
            None
        };
        supervisor.controller.native_store().transact(|db| {
            for _ in 0..store::MAX_CALLER_PENDING - i64::from(in_flight) {
                db.execute(
                    "INSERT INTO activity(principal,actor,vm,action,started_ms)
                     VALUES('capfixture','agent',randomblob(16),2,0)",
                    [],
                )?;
                db.execute(
                    "INSERT INTO vm_operations(principal,request_key,vm,action,activity_id,valid_through_ms)
                     SELECT principal,randomblob(16),vm,action,id,0 FROM activity WHERE id=last_insert_rowid()",
                    [],
                )?;
            }
            assert_eq!(store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?,
                store::MAX_CALLER_PENDING);
            Ok(())
        }).unwrap();
        let args = run.stop(number + 2);
        let stop = call(&client, "vm_stop", args.clone()).await;
        if let Some(script) = script {
            assert_eq!(stop["ok"], true, "{stop}");
            assert_eq!(
                operation(&client, &script).await["reason"],
                "execution_unknown"
            );
        } else {
            assert_eq!(stop["reason"], "pending_full", "{stop}");
            assert!(run.owner.witnessed());
        }
        sql(
            &h,
            "DELETE FROM vm_operations WHERE principal='capfixture';
                 DELETE FROM activity WHERE principal='capfixture'",
        );
        let stop = if in_flight {
            stop
        } else {
            call(&client, "vm_stop", args).await
        };
        assert_eq!(stop["ok"], true, "{stop}");
        run.teardown_entered().await;
        run.released(&h, &supervisor).await;
        assert_eq!(terminal(&client, &stop).await["state"], "succeeded");
        drop(supervisor);
        finish_script_test(h, vec![client], run).await;
    }
}

#[tokio::test]
async fn revocation_of_a_queued_script_withdraws_on_authorization_refusal() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 655).await;
    let supervisor = h.supervisor().clone();
    run.control.hold_pings.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(3), run.control.ping_hold.wait_entered())
        .await
        .unwrap();
    let receipt = call(&client, "vm_run_script", run.script(656, "exit 0", 60)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    run.revoked.store(true, Ordering::SeqCst);
    run.control.ping_hold.release();
    let entered = tokio::time::timeout(Duration::from_secs(2), run.teardown.wait_entered()).await;
    assert!(
        entered.is_ok(),
        "refused authorization left the revoked run serving"
    );
    assert!(!run.owner.witnessed());
    assert!(run.control.received().is_empty());
    let script = operation(&client, &receipt).await;
    assert_eq!(script["state"], "failed", "{script}");
    assert_eq!(script["reason"], "cancelled", "{script}");
    run.released(&h, &supervisor).await;
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn failed_loss_receipt_cannot_strand_the_withdrawn_teardown() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 590).await;
    let supervisor = h.supervisor().clone();
    sql(&h, FAIL_SCRIPT_RECEIPT);
    let receipt = call(&client, "vm_run_script", run.script(591, "drop", 30)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    run.teardown_entered().await;
    // The loss receipt could not settle, so the ledger still reads running:
    // only the owner's withdrawal at loss detection keeps the witness off.
    assert_eq!(vm_state(&h, run.vm), 2);
    let lost = call(&client, "vm_get", run.args.clone()).await;
    assert_eq!(lost["ready"], false, "{lost}");
    assert!(lost.get("native_boot_witness").is_none());
    assert_eq!(operation(&client, &receipt).await["state"], "pending");
    assert!(!run.finished.load(Ordering::SeqCst));
    // The release keeps retrying behind the failing ledger, then settles both
    // the release and the pending receipt once the ledger recovers.
    run.teardown.release();
    sql(&h, "DROP TRIGGER fail_script");
    run.released(&h, &supervisor).await;
    let script = operation(&client, &receipt).await;
    assert_eq!(script["state"], "interrupted", "{script}");
    assert_eq!(vm_state(&h, run.vm), 3);
    assert_eq!(run.control.received().len(), 1);
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn dispatch_refuses_mismatched_or_stale_script_bindings_without_an_exchange() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 600).await;
    let supervisor = h.supervisor().clone();
    let controller = &supervisor.controller;
    let dispatch = async |worker, script: &str, timeout_s| {
        let before = run.owner.scripts_settled();
        let job = native_run::ScriptJob {
            worker,
            script: format!("{CANARY} {script}"),
            timeout_s,
        };
        assert!(run.owner.enqueue(job).is_ok());
        run.settled(before + 1).await;
    };
    // Changed bytes or timeout at dispatch are refused before the guest.
    for (number, sent, timeout) in [(601, "exit 7", 30), (602, "exit 0", 31)] {
        let (worker, receipt) = run.admit_script(controller, number, "exit 0", 30);
        dispatch(worker, sent, timeout).await;
        let refused = operation(&client, &receipt).await;
        assert_eq!(refused["state"], "failed", "{refused}");
        assert_eq!(refused["reason"], "cancelled", "{refused}");
        assert!(
            run.control.received().is_empty(),
            "a mismatched script reached the guest"
        );
        assert_eq!(
            call(&client, "vm_get", run.args.clone()).await["ready"],
            true
        );
    }
    // Positive control on the same direct path.
    let (worker, receipt) = run.admit_script(controller, 603, "exit 0", 30);
    dispatch(worker, "exit 0", 30).await;
    assert_eq!(operation(&client, &receipt).await["state"], "succeeded");
    assert_eq!(run.control.received().len(), 1);
    // A writer epoch replaced after admission is stale at dispatch.
    let (worker, receipt) = run.admit_script(controller, 604, "exit 0", 30);
    controller
        .native_store()
        .transact(|db| store::snapshot::invalidate_release(db, run.vm, [44; 16]))
        .unwrap();
    dispatch(worker, "exit 0", 30).await;
    assert!(
        !run.owner.witnessed(),
        "the replaced writer kept its witness"
    );
    run.teardown_entered().await;
    let stale = operation(&client, &receipt).await;
    assert_eq!(stale["state"], "failed", "{stale}");
    assert_eq!(stale["reason"], "cancelled", "{stale}");
    assert_eq!(run.control.received().len(), 1);
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn a_script_admitted_as_its_run_is_lost_is_settled_not_stranded() {
    let h = windows_harness();
    let client = h.client(0).await;
    let run = script_run(&h, &client, 610).await;
    let supervisor = h.supervisor().clone();
    let script = format!("{CANARY} exit 0");
    let request = Request {
        principal: "alpha",
        vm: run.vm,
        request_id: RequestId::parse(&key(611)).unwrap(),
        operation: Operation::Script {
            script: &script,
            timeout_seconds: 30,
        },
        disk: DiskClaim::default(),
    };
    let Admission::Admitted(worker) = supervisor
        .controller
        .admit_native_script(
            &Installation::fixture(),
            &request,
            run.owner.target(),
            HOST,
            RESOURCES,
        )
        .unwrap()
    else {
        panic!("script admission refused")
    };
    let receipt =
        json!({"ok":true, "operation_id":hex::encode(worker.admitted().unwrap().operation)});
    // The route admits and hands off under the foreground gate, which a stop
    // also takes; only a loss can end the run in between.
    run.alive.store(false, Ordering::SeqCst);
    run.teardown_entered().await;
    let job = native_run::ScriptJob {
        worker,
        script,
        timeout_s: 30,
    };
    let Err(job) = run.owner.enqueue(job) else {
        panic!("an ended run queued a script")
    };
    // The route's hand-off failure path settles the receipt it admitted.
    run.owner
        .settle_script(&supervisor, job.worker, native_run::Settlement::Cancelled);
    let settled = operation(&client, &receipt).await;
    assert_eq!(settled["state"], "failed", "{settled}");
    assert_eq!(settled["reason"], "cancelled", "{settled}");
    assert!(run.control.received().is_empty());
    run.released(&h, &supervisor).await;
    assert_eq!(vm_state(&h, run.vm), 3);
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn a_script_past_its_admitted_deadline_withdraws_and_tears_down() {
    // A 1 s script is admitted with a 1 s + 5 s worker deadline while the
    // run is busy in a ping, so its exchange starts late. Either its typed
    // reply would land after that deadline, or its authorization expires in
    // the queue. Both receipts can only settle as unconfirmed, so the run
    // must withdraw and tear down at the deadline instead of serving on.
    for (number, held_past_deadline) in [(630, false), (635, true)] {
        let h = windows_harness();
        let client = h.client(0).await;
        let run = script_run(&h, &client, number).await;
        let supervisor = h.supervisor().clone();
        run.control.hold_pings.store(true, Ordering::SeqCst);
        let parked = tokio::time::timeout(
            Duration::from_secs(20),
            run.control.ping_hold.wait_entered(),
        )
        .await;
        assert!(parked.is_ok(), "the run never parked in a ping");
        let receipt = call(&client, "vm_run_script", run.script(number + 1, "hold", 1)).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        // The worker deadline is at most 6 s after this instant.
        let admitted = tokio::time::Instant::now();
        let deadline = admitted + Duration::from_secs(6);
        if held_past_deadline {
            tokio::time::sleep_until(deadline + Duration::from_secs(1)).await;
            assert!(!run.teardown.has_entered());
            run.control.ping_hold.release();
        } else {
            // Dispatch at +4 s: the exchange's own 6 s bound would run to
            // +10 s, past the worker deadline at +6 s.
            tokio::time::sleep_until(admitted + Duration::from_secs(4)).await;
            run.control.ping_hold.release();
            let held =
                tokio::time::timeout(Duration::from_secs(1), run.control.held.wait_entered()).await;
            assert!(held.is_ok(), "the guest never received the script");
        }
        // Teardown starts at the deadline, well before the exchange's own
        // bound at +10 s, without any read prompting it.
        let entered = tokio::time::timeout_at(
            admitted + Duration::from_secs(9),
            run.teardown.wait_entered(),
        )
        .await;
        assert!(
            entered.is_ok(),
            "held={held_past_deadline}: the run served on past the deadline"
        );
        assert!(!run.control.replied.load(Ordering::SeqCst));
        let blocked = call(&client, "vm_get", run.args.clone()).await;
        assert_eq!(blocked["ready"], false, "{blocked}");
        assert!(blocked.get("native_boot_witness").is_none());
        let script = operation(&client, &receipt).await;
        assert_eq!(
            script["state"], "interrupted",
            "held={held_past_deadline}: {script}"
        );
        assert!(script.get("script_status").is_none(), "{script}");
        let reason = if held_past_deadline {
            "cancelled"
        } else {
            "execution_unknown"
        };
        assert_eq!(script["reason"], reason, "{script}");
        assert_eq!(
            run.control.received().len(),
            usize::from(!held_past_deadline)
        );
        run.released(&h, &supervisor).await;
        assert_eq!(vm_state(&h, run.vm), 3);
        drop(supervisor);
        finish_script_test(h, vec![client], run).await;
    }
}
