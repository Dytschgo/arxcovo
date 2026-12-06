use super::*;

#[path = "composed_start/framed.rs"]
mod framed;

/// A known fixture child: a liveness flag stands in for the process and its
/// Job, and duplex QMP and guest peers answer like the real endpoints.
struct FixtureLaunch {
    alive: Arc<AtomicBool>,
    booted: Arc<AtomicBool>,
    pings: Arc<AtomicUsize>,
    qmp: BufReader<DuplexStream>,
    guest: BufReader<DuplexStream>,
    teardown: Arc<TeardownBarrier>,
    proof: Option<Observed>,
}

const QMP_CONT: &str = r#"{"execute":"cont"}"#;
const QMP_RETURN: &str = r#"{"return":{}}"#;

async fn fixture_exchange(
    stream: &mut BufReader<DuplexStream>,
    send: Option<&str>,
    expect: &str,
) -> Result<(), NativeRefusal> {
    let refused = NativeRefusal::GuestEndpointUnverified;
    if let Some(line) = send {
        stream
            .write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|_| refused)?;
    }
    let mut line = String::new();
    match stream.read_line(&mut line).await {
        Ok(read) if read > 0 && line.trim() == expect => Ok(()),
        _ => Err(refused),
    }
}

impl LiveLaunch for FixtureLaunch {
    type Proof = Observed;

    async fn boot(
        &mut self,
        cancel: &Shutdown,
        _boot_by: Instant,
        mut refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        refresh()?;
        fixture_exchange(&mut self.qmp, Some(QMP_CONT), QMP_RETURN).await?;
        fixture_exchange(&mut self.guest, None, "READY").await?;
        if cancel.is_cancelled() {
            return Err(NativeRefusal::GuestEndpointUnverified);
        }
        refresh()?;
        self.booted.store(true, Ordering::SeqCst);
        Ok(())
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
        _cancel: &Shutdown,
        refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        fixture_exchange(&mut self.guest, Some("PING"), "PONG").await?;
        self.check_live(refresh)?;
        self.pings.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// The line fixture has no script channel.
    async fn run_script(
        &mut self,
        _authority: crate::vm::runtime::ScriptAuthority,
        _script: String,
        _timeout_s: u32,
        _deadline: Instant,
        _cancel: &Shutdown,
        _refresh: impl FnMut() -> Result<Instant, NativeRefusal>,
    ) -> Result<(arx_guest::ScriptStatus, Option<u32>), NativeRefusal> {
        Err(NativeRefusal::GuestEndpointUnverified)
    }

    async fn stop(&mut self) -> (StopDisposition, Option<Observed>) {
        self.teardown.mark_entered();
        self.teardown.wait_release().await;
        let proof = self.proof.take();
        let disposition = match &proof {
            Some(proof) if proof.clean => StopDisposition::CleanRelease,
            Some(_) => StopDisposition::DirtyRelease,
            None => StopDisposition::ChargedQuarantine,
        };
        (disposition, proof)
    }
}

async fn qmp_peer(stream: DuplexStream) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    while stream.read_line(&mut line).await.is_ok_and(|read| read > 0) {
        if line.trim() == QMP_CONT
            && stream
                .write_all(format!("{QMP_RETURN}\n").as_bytes())
                .await
                .is_err()
        {
            return;
        }
        line.clear();
    }
}

/// Reports ready, answers exactly one ping, then holds the channel silent
/// until it is aborted. A second ping parks without sampling the store, so
/// the test's own reads cannot contend with the live monitor.
async fn guest_peer(stream: DuplexStream) {
    let mut stream = BufReader::new(stream);
    if stream.write_all(b"READY\n").await.is_err() {
        return;
    }
    let mut line = String::new();
    if stream.read_line(&mut line).await.is_ok_and(|read| read > 0)
        && line.trim() == "PING"
        && stream.write_all(b"PONG\n").await.is_ok()
    {
        std::future::pending::<()>().await;
    }
}

struct ComposedWorkerInput {
    worker_gate: std::sync::mpsc::Receiver<()>,
    scope: native::Scope,
    launch: FixtureLaunch,
    worker_finished: Arc<AtomicBool>,
}

fn run_composed_fixture_worker(
    supervisor: &Supervisor,
    runtime: &tokio::runtime::Runtime,
    owner: &crate::mcp::vm::native_run::Run,
    start: &crate::mcp::vm::native_run::Start,
    input: ComposedWorkerInput,
) -> anyhow::Result<()> {
    let ComposedWorkerInput {
        worker_gate,
        scope,
        mut launch,
        worker_finished,
    } = input;
    // The worker owns its slot but waits until the replay is checked,
    // so the test's store reads cannot race the live monitor.
    if worker_gate.recv().is_err() {
        return Ok(());
    }
    run_owned_fixture_worker(supervisor, runtime, owner, start, scope, false, |proof| {
        launch.proof = Some(proof);
        launch
    })?;
    worker_finished.store(true, Ordering::SeqCst);
    Ok(())
}

fn run_owned_fixture_worker<L: LiveLaunch<Proof = Observed>>(
    supervisor: &Supervisor,
    runtime: &tokio::runtime::Runtime,
    owner: &native_run::Run,
    start: &native_run::Start,
    scope: native::Scope,
    clean: bool,
    fixture: impl FnOnce(Observed) -> L,
) -> anyhow::Result<()> {
    let target = owner.target();
    supervisor.controller.native_store().transact(|db| {
        native::recovery::record_job(db, scope, target.epoch, fixture_origin(scope))
    })?;
    let (slots, pins) = start.active.pair;
    let mut launch = fixture(Observed {
        target,
        scope,
        slots,
        pins,
        clean,
    });
    let revoked = AtomicBool::new(false);
    let authorize = FixtureAuthorizer {
        controller: &supervisor.controller,
        revoked: &revoked,
    };
    runtime.block_on(owner.live(
        supervisor,
        &start.worker,
        &mut launch,
        &authorize,
        || false,
        async |proof: Observed| {
            owner
                .settle_with(
                    supervisor,
                    || Ok(()),
                    |(), receipt| {
                        supervisor
                            .controller
                            .native_store()
                            .try_native_transaction(|db| {
                                native::release::commit(db, &proof, receipt, || {
                                    supervisor.controller.native_clock()
                                })
                                .map(|_| ())
                            })
                    },
                )
                .await
        },
    ))
}

async fn assert_running_witness(
    client: &Client,
    status: &Value,
    vm: Id,
    generation: Id,
    epoch: Id,
) -> Id {
    assert_eq!(status["state"], "running", "{status}");
    assert_eq!(status["ready"], true, "{status}");
    let witness = &status["native_boot_witness"];
    assert_eq!(witness["source"], "guest_ready_handshake");
    assert_eq!(witness["vm_id"], hex::encode(vm));
    assert_eq!(witness["generation"], hex::encode(generation));
    assert_eq!(witness["operation_id"], hex::encode(epoch));
    let witness_id = parse_id(witness["witness_id"].as_str().unwrap()).unwrap();
    assert_ne!(witness_id, epoch);
    assert_ne!(witness_id, [0; 16]);
    let start = call(
        client,
        "vm_operation",
        json!({"operation_id":hex::encode(epoch)}),
    )
    .await;
    assert_eq!(start["state"], "succeeded", "{start}");
    assert_eq!(start["vm_id"], hex::encode(vm), "{start}");
    witness_id
}

async fn assert_composed_loss_withdrawal_and_fence(
    h: &Harness,
    supervisor: &Arc<Supervisor>,
    client: &Client,
    ids: (Id, Id, Id),
    flags: (&AtomicBool, &AtomicBool, &TeardownBarrier),
    guest: tokio::task::JoinHandle<()>,
) {
    let (vm, generation, epoch) = ids;
    let (alive, finished, teardown) = flags;
    let args = json!({"vm_id":hex::encode(vm)});
    alive.store(false, Ordering::SeqCst);
    guest.abort();
    assert!(
        tokio::time::timeout(Duration::from_secs(20), teardown.wait_entered())
            .await
            .is_ok(),
        "teardown never started after the child was lost"
    );
    let lost = call(client, "vm_get", args.clone()).await;
    assert_eq!(lost["ready"], false, "{lost}");
    assert!(lost.get("native_boot_witness").is_none());
    assert!(!finished.load(Ordering::SeqCst));
    assert_eq!(unresolved_epoch(h, vm), Some((generation, epoch)));
    supervisor.fence();
    teardown.release();

    eventually("the worker to finish", || finished.load(Ordering::SeqCst)).await;
    eventually("the run slot to be released", || {
        supervisor
            .native_runs
            .with_entry(vm, |owner| owner.is_none())
            .unwrap_or(false)
    })
    .await;
    assert_eq!(unresolved_epoch(h, vm), None);
    assert!(
        supervisor.forced_release(),
        "the TEST release overlapped drain"
    );
    assert_eq!(
        supervisor
            .controller
            .active_release_epoch(vm, false)
            .unwrap(),
        Some((generation, epoch))
    );
    assert_eq!(
        vm_state(h, vm),
        3,
        "an unreceipted release hands the VM to recovery"
    );
    assert_eq!(
        call(client, "vm_get", args).await,
        json!({"ok":false,"reason":"shutdown"})
    );
}

fn assert_composed_replay_matches(
    h: &Harness,
    supervisor: &Arc<Supervisor>,
    vm: Id,
    started: &Value,
) {
    let operations = operation_count(h);
    let replay = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run(
            supervisor,
            &Installation::fixture(),
            &start_request(vm, 508),
            HOST,
            RESOURCES,
            |_, _, _, _| panic!("a replay reached a worker"),
        )
        .unwrap();
    assert_eq!(&replay, started);
    assert_eq!(operation_count(h), operations);
}

#[tokio::test]
async fn composed_start_replays_publishes_after_ping_and_withdraws_on_loss() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let (vm, _, _, scope) = bound_clone(&h, &client).await;
    let supervisor = h.supervisor().clone();
    let (launch_qmp, peer_qmp) = tokio::io::duplex(1024);
    let (launch_guest, peer_guest) = tokio::io::duplex(1024);
    let qmp = tokio::spawn(qmp_peer(peer_qmp));
    let guest = tokio::spawn(guest_peer(peer_guest));
    let alive = Arc::new(AtomicBool::new(true));
    let (booted, ping_count) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    let teardown = Arc::new(TeardownBarrier::default());
    let (release_worker, worker_gate) = std::sync::mpsc::channel::<()>();
    let mut cleanup = ComposedCleanup {
        start_gate: Some(release_worker),
        alive: alive.clone(),
        teardown: teardown.clone(),
        supervisor: supervisor.clone(),
        peers: [qmp.abort_handle(), guest.abort_handle()],
    };
    let launch = FixtureLaunch {
        alive: alive.clone(),
        booted: booted.clone(),
        pings: ping_count.clone(),
        qmp: BufReader::new(launch_qmp),
        guest: BufReader::new(launch_guest),
        teardown: teardown.clone(),
        proof: None,
    };
    let finished = Arc::new(AtomicBool::new(false));
    let worker_finished = finished.clone();
    let started = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run(
            &supervisor,
            &Installation::fixture(),
            &start_request(vm, 508),
            HOST,
            RESOURCES,
            move |supervisor, runtime, owner, start| {
                run_composed_fixture_worker(
                    supervisor,
                    runtime,
                    owner,
                    &start,
                    ComposedWorkerInput {
                        worker_gate,
                        scope,
                        launch,
                        worker_finished,
                    },
                )
            },
        )
        .unwrap();
    let epoch = parse_id(started["operation_id"].as_str().unwrap()).unwrap();
    assert_composed_replay_matches(&h, &supervisor, vm, &started);
    cleanup.release_worker();

    eventually("a successful ping", || {
        if ping_count.load(Ordering::SeqCst) >= 1 {
            return true;
        }
        assert!(
            !teardown.has_entered() && !finished.load(Ordering::SeqCst),
            "the worker entered teardown before its first ping (booted={})",
            booted.load(Ordering::SeqCst),
        );
        false
    })
    .await;
    assert!(booted.load(Ordering::SeqCst));
    assert!(!teardown.has_entered());
    let status = call(&client, "vm_get", json!({"vm_id":hex::encode(vm)})).await;
    assert_running_witness(&client, &status, vm, scope.generation, epoch).await;

    // The child is lost while teardown is blocked: the read stays unready.
    assert_composed_loss_withdrawal_and_fence(
        &h,
        &supervisor,
        &client,
        (vm, scope.generation, epoch),
        (&alive, &finished, &teardown),
        guest,
    )
    .await;
    drop(cleanup);
    assert_admission_closed(&h);
    drop((supervisor, client));
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn composed_start_restarted_before_creation_reaches_the_real_recovery_commit() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let (vm, slots, pins, scope) = bound_clone(&h, &client).await;
    let supervisor = h.supervisor().clone();
    let (resume, parked) = std::sync::mpsc::channel::<()>();
    let started = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run(
            &supervisor,
            &Installation::fixture(),
            &start_request(vm, 509),
            HOST,
            RESOURCES,
            move |_, _, _, _| {
                // The process ends after admission, before the creation edge.
                let _ = parked.recv();
                Ok(())
            },
        )
        .unwrap();
    let epoch = parse_id(started["operation_id"].as_str().unwrap()).unwrap();
    let target = Target {
        vm,
        generation: scope.generation,
        epoch,
    };
    assert_eq!(writer_epoch(&h, scope.generation), (epoch, false));
    resume.send(()).unwrap();
    eventually("the run slot to be released", || {
        supervisor
            .native_runs
            .with_entry(vm, |owner| owner.is_none())
            .unwrap_or(false)
    })
    .await;
    drop((supervisor, client));
    let _ = h.shutdown().await;

    let mut h = h.reopen(|fixture| fixture.windows_recipe = true).await;
    let client = h.client(0).await;
    let reopened = call(&client, "vm_get", json!({"vm_id":hex::encode(vm)})).await;
    assert_eq!(reopened["ready"], false, "{reopened}");
    assert!(reopened.get("native_boot_witness").is_none());
    let supervisor = h.supervisor();
    assert_eq!(vm_state(&h, vm), 3, "startup recovery did not claim the VM");
    assert_eq!(unresolved_epoch(&h, vm), Some((scope.generation, epoch)));
    let store = supervisor.controller.native_store();
    let cleanup: i64 = store
        .transact(|db| {
            Ok(db.query_row(
                "SELECT cleanup_id FROM vm_instances WHERE id=?1",
                [vm],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let kind = crate::vm::reaper::CleanupKind::Recovery {
        vm,
        activity_id: cleanup,
    };
    let origin = fixture_origin(scope);
    let observed = Observed {
        target,
        scope,
        slots,
        pins,
        clean: true,
    };
    let mut created = None;
    assert!(supervisor.reap_native_run(vm, &mut || {
        store
            .try_native_transaction(|db| {
                let expected = native::recovery::orphan(db, kind, origin)?
                    .ok_or_else(|| anyhow::anyhow!("no exact orphan"))?;
                created = Some(expected.created);
                native::recovery::commit(db, kind, origin, &expected, &observed, || {
                    supervisor.controller.native_clock()
                })
            })
            .is_ok()
    }));
    assert_eq!(created, Some(false));
    assert_eq!(unresolved_epoch(&h, vm), None);
    assert_eq!(
        supervisor
            .controller
            .active_release_epoch(vm, false)
            .unwrap(),
        Some((scope.generation, epoch))
    );
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}
