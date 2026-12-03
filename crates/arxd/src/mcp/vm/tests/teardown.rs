#[tokio::test]
async fn stalled_boot_join_keeps_later_expiry_turns_unconfirmed() {
    use crate::vm::{reaper::CleanupKind, runtime::ReaperRuntime};
    for force in [false, true] {
        let root = crate::service::application::tests::private_temp();
        let fixture = Fixture::new(root.path(), Default::default());
        let vm = [7; 16];
        let mut boot = Boot::start(&Shutdown::default()).await.unwrap();
        // A running blocking task cannot be aborted. Hold this join across
        // the stop deadline, even on the forced path.
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, hold) = std::sync::mpsc::channel();
        let (finished, joined) = tokio::sync::oneshot::channel();
        let original = std::mem::replace(
            &mut boot.guest,
            tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                let _ = hold.recv();
                let _ = finished.send(());
                Ok(())
            }),
        );
        started.await.unwrap();
        fixture
            .live
            .lock()
            .unwrap()
            .boots
            .insert(vm, Slot::Idle(Box::new(boot)));
        let reaper = fixture.reaper();
        tokio::task::spawn_blocking(move || {
            let work = CleanupWork {
                kind: CleanupKind::Expiry { vm, activity_id: 1 },
                pending_worker: None,
                snapshot_phase: None,
                artifacts: Vec::new(),
                accounted: false,
                release_only: true,
            };
            let deadline = Instant::now() + Duration::from_millis(20);
            let result = if force {
                reaper.force_reap(&work, deadline)
            } else {
                reaper.graceful_stop(&work, deadline)
            };
            assert_eq!(result, runtime::StopDisposition::ChargedQuarantine);
            let later = Instant::now() + Duration::from_secs(1);
            assert!(matches!(
                reaper.quiesce(&work, later),
                runtime::Quiesced::Unconfirmed
            ));
            assert_eq!(
                reaper.force_reap(&work, later),
                runtime::StopDisposition::ChargedQuarantine
            );
        })
        .await
        .unwrap();
        release.send(()).unwrap();
        joined.await.unwrap();
        original.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn running_test_expiry_force_reaps_without_disposing_media_then_reconciles_pairs_active_last()
{
    let mut h = Harness::start_configured(false, false, true, |fixture| {
        fixture.snapshot_test_media = true;
    })
    .await;
    let a = h.client(0).await;
    let ubu_build = call(
        &a,
        "vm_template_build",
        json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(2600)}),
    )
    .await;
    h.hold_build.notify_one();
    let ubu_tpl = terminal(&a, &ubu_build).await["template_id"].clone();
    let web_tpl = terminal(
        &a,
        &call(
            &a,
            "vm_template_build",
            json!({"recipe_id":hex::encode(WEB_RECIPE_ID),"request_id":key(2601)}),
        )
        .await,
    )
    .await["template_id"]
        .clone();

    let run_clone = call(
        &a,
        "vm_create",
        json!({"template_id":ubu_tpl,"request_id":key(2602),"ttl_s":60}),
    )
    .await;
    let vm_run = terminal(&a, &run_clone).await["vm_id"].clone();
    let vm_run_id = parse_id(vm_run.as_str().unwrap()).unwrap();
    let sib_test = terminal(
        &a,
        &call(
            &a,
            "vm_create",
            json!({"template_id":ubu_tpl,"request_id":key(2603),"ttl_s":600}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();
    let sib_static = terminal(
        &a,
        &call(
            &a,
            "static_vm_create",
            json!({"name":"exp-sib-static","template_id":web_tpl,"request_id":key(2604)}),
        )
        .await,
    )
    .await["vm_id"]
        .clone();
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_snapshot_create",
                json!({"vm_id":sib_static,"request_id":key(2605)}),
            )
            .await,
        )
        .await["state"],
        "succeeded"
    );

    let snap1 = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm_run,"request_id":key(2606)}),
        )
        .await,
    )
    .await["snapshot_id"]
        .clone();
    let snap2 = terminal(
        &a,
        &call(
            &a,
            "vm_snapshot_create",
            json!({"vm_id":vm_run,"request_id":key(2607)}),
        )
        .await,
    )
    .await["snapshot_id"]
        .clone();

    // Start vm_run and force expiry through force_reap (joining peer+guest).
    assert_eq!(
        terminal(
            &a,
            &call(
                &a,
                "vm_start",
                json!({"vm_id":vm_run,"request_id":key(2608)})
            )
            .await,
        )
        .await["state"],
        "succeeded"
    );
    h.fixture(|f| {
        f.live.lock().unwrap().force_reap_only.insert(vm_run_id);
    });

    let active_paths = fixture_pair_paths(&h, &vm_run, true);
    let sib_test_paths = fixture_pair_paths(&h, &sib_test, true);
    let sib_static_paths = fixture_pair_paths(&h, &sib_static, true);
    let snap_paths = |snap: &Value| -> [std::path::PathBuf; 2] {
        let sid = parse_id(snap.as_str().unwrap()).unwrap();
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| {
                let mut stmt = db.prepare(
                    "SELECT a.role,a.object_key FROM vm_restore_points p
                         JOIN vm_artifacts a ON a.generation_id=p.generation
                         WHERE p.id=?1 ORDER BY a.role",
                )?;
                let files = stmt
                    .query_map([sid], |row| {
                        Ok(h.media.join(format!(
                            "{}-{}",
                            row.get::<_, String>(0)?,
                            hex::encode(row.get::<_, Id>(1)?)
                        )))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(files.try_into().expect("snapshot pair"))
            })
            .unwrap()
    };
    let snap1_paths = snap_paths(&snap1);
    let snap2_paths = snap_paths(&snap2);
    let golden_paths: [std::path::PathBuf; 2] = {
        let tpl_id = parse_id(ubu_tpl.as_str().unwrap()).unwrap();
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| {
                let mut stmt = db.prepare(
                    "SELECT a.role,a.object_key FROM vm_build_intents b
                         JOIN vm_generations g ON g.build_id=b.id AND g.active=1
                         JOIN vm_artifacts a ON a.generation_id=g.id
                         WHERE b.template_id=?1 ORDER BY a.role",
                )?;
                let files = stmt
                    .query_map([tpl_id], |row| {
                        Ok(h.media.join(format!(
                            "{}-{}",
                            row.get::<_, String>(0)?,
                            hex::encode(row.get::<_, Id>(1)?)
                        )))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(files.try_into().expect("golden pair"))
            })
            .unwrap()
    };
    let deadline = run_clone["expires_at_ms"].as_i64().unwrap();
    h.now.store(deadline, Ordering::Relaxed);

    // Sweep 1: release-only force_reap joins boot without disposing active media,
    // then disposes exactly ONE non-active snapshot pair.
    h.sweep().await;
    assert!(!h.fixture(|f| f.ready(vm_run_id)));
    assert!(active_paths.iter().all(|p| p.exists()));
    let s1_alive = snap1_paths.iter().all(|p| p.exists());
    let s2_alive = snap2_paths.iter().all(|p| p.exists());
    assert_ne!(s1_alive, s2_alive, "exactly one snapshot pair disposed");
    assert_eq!(
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| crate::store::vm::count(db, "SELECT count(*) FROM vm_tombstones", []))
            .unwrap(),
        0
    );

    // Sweep 2: disposes the second non-active snapshot pair; active still kept.
    h.sweep().await;
    assert!(active_paths.iter().all(|p| p.exists()));
    assert!(snap1_paths.iter().all(|p| !p.exists()));
    assert!(snap2_paths.iter().all(|p| !p.exists()));
    assert_eq!(
        h.supervisor()
            .controller
            .store_for_test()
            .transact(|db| crate::store::vm::count(db, "SELECT count(*) FROM vm_tombstones", []))
            .unwrap(),
        0
    );

    // Sweep 3: disposes active pair LAST and writes the tombstone.
    h.sweep().await;
    assert!(active_paths.iter().all(|p| !p.exists()));
    assert_eq!(
        call(&a, "vm_get", json!({"vm_id":vm_run})).await["state"],
        "expired"
    );
    h.supervisor()
        .controller
        .store_for_test()
        .transact(|db| {
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_tombstones WHERE id=?1",
                    [vm_run_id]
                )?,
                1
            );
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_snapshot_reconciliation
                         WHERE vm=?1 AND cause='expiry_point' AND expiry_activity IS NOT NULL",
                    [vm_run_id]
                )?,
                2
            );
            Ok(())
        })
        .unwrap();

    // Sibling TEST, sibling static (+ backup), and golden remain untouched.
    assert!(golden_paths.iter().all(|p| p.exists()));
    assert!(sib_test_paths.iter().all(|p| p.exists()));
    assert!(sib_static_paths.iter().all(|p| p.exists()));
    assert_eq!(
        call(&a, "vm_snapshot_list", json!({"vm_id":sib_static})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(a);
    h.shutdown().await.unwrap();
}

#[tokio::test]
async fn fatal_listener_failure_drains_and_drain_failure_takes_precedence() {
    // Both orderings: the listener failure wins the select, or an
    // interrupt wins after the listener failed. The fatal category is
    // kept either way; an unresolved drain still takes precedence.
    for (fail_cancelled, interrupt_on_close, category) in [
        (false, false, "server-listener"),
        (true, false, "server-drain-unconfirmed"),
        (false, true, "server-listener"),
        (true, true, "server-drain-unconfirmed"),
    ] {
        let mut h = Harness::start(fail_cancelled, interrupt_on_close).await;
        let a = h.client(0).await;
        let build = call(
            &a,
            "vm_template_build",
            json!({"recipe_id":hex::encode(RECIPE.0),"request_id":key(1)}),
        )
        .await;
        assert_eq!(build["ok"], true, "{build}");
        // The outstanding worker is held when the listener fails.
        h.trip.notify_one();
        let result = h.server.take().unwrap().await.unwrap();
        assert_eq!(result.unwrap_err().to_string(), category);
        let operation =
            Id::try_from(hex::decode(build["operation_id"].as_str().unwrap()).unwrap()).unwrap();
        let status = h
            .supervisor()
            .controller
            .operation_status("alpha", operation)
            .unwrap()
            .unwrap();
        // A build cancelled before it touched storage settles as failed
        // with confirmed cleanup (4c2a `cancel_untouched_build`).
        assert_eq!(
            (status.state, status.cleanup),
            (Status::Failed, Some("confirmed"))
        );
        assert!(call_after_close(&a).await, "admission survived the failure");
    }
}

/// The supervisor side of a stall (dispatch, sweep or recovery): signals
/// entry, blocks its blocking-pool thread until released (by send or by
/// dropping the sender), and signals completion when the stalled work
/// returns on any path.
pub(super) struct StallHook {
    entered: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
    completed: tokio::sync::oneshot::Sender<()>,
}

pub(super) struct Completed(Option<tokio::sync::oneshot::Sender<()>>);

impl Drop for Completed {
    fn drop(&mut self) {
        if let Some(completed) = self.0.take() {
            let _ = completed.send(());
        }
    }
}

impl StallHook {
    pub(super) fn enter(self) -> Completed {
        let _ = self.entered.send(());
        let _ = self.release.recv();
        Completed(Some(self.completed))
    }
}

/// The test side. Dropping it releases the stall on every test outcome.
struct Stall {
    entered: tokio::sync::oneshot::Receiver<()>,
    release: Option<std::sync::mpsc::Sender<()>>,
    completed: tokio::sync::oneshot::Receiver<()>,
}

impl Stall {
    fn install(slot: &Mutex<Option<StallHook>>) -> Self {
        let (entered, entered_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let (completed, completed_rx) = tokio::sync::oneshot::channel();
        *slot.lock().unwrap() = Some(StallHook {
            entered,
            release: release_rx,
            completed,
        });
        Self {
            entered: entered_rx,
            release: Some(release),
            completed: completed_rx,
        }
    }

    async fn entered(&mut self) {
        tokio::time::timeout(Duration::from_secs(5), &mut self.entered)
            .await
            .expect("stalled work was never entered")
            .unwrap();
    }

    fn not_entered(&mut self) -> bool {
        matches!(
            self.entered.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        )
    }

    /// Release the stalled work and wait until it returned.
    async fn release_and_join(mut self) {
        drop(self.release.take());
        tokio::time::timeout(Duration::from_secs(5), &mut self.completed)
            .await
            .expect("released work did not complete")
            .unwrap();
    }
}

struct Never;

impl local::Acceptor for Never {
    type Stream = DuplexStream;
    async fn accept(&mut self) -> Result<Option<DuplexStream>> {
        std::future::pending().await
    }
}

pub(crate) fn idle_supervisor(temp: &tempfile::TempDir) -> Arc<Supervisor> {
    Supervisor::new(
        temp.path(),
        VmPolicy::default(),
        ForegroundClock { utc: None },
        None,
        NativeRefusal::Disabled,
        None,
    )
    .unwrap()
}

/// Serve with an idle listener, interrupt at once and return the
/// teardown result, which must arrive well within the outer bound.
async fn interrupted_teardown(supervisor: &Arc<Supervisor>) -> String {
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        local::serve_vm_profile_within(
            Never,
            Arc::new(Config::default()),
            supervisor.clone(),
            async { Ok(()) },
            Duration::from_millis(200),
        ),
    )
    .await
    .expect("teardown outlived its stage bounds");
    assert!(started.elapsed() < Duration::from_secs(3));
    result.unwrap_err().to_string()
}

#[tokio::test]
async fn stalled_final_recovery_is_bounded() {
    let temp = crate::service::application::tests::private_temp();
    let supervisor = idle_supervisor(&temp);
    // Directly: the stage returns at its deadline, not when work ends.
    let mut stall = Stall::install(&supervisor.stall_recovery);
    supervisor.close();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        supervisor.recover(Duration::from_millis(50)),
    )
    .await
    .expect("final recovery outlived its bound");
    assert_eq!(result.unwrap_err().to_string(), "VM recovery unconfirmed");
    stall.entered().await;
    stall.release_and_join().await;

    // Composed: a stalled recovery makes the whole teardown unconfirmed.
    let temp = crate::service::application::tests::private_temp();
    let supervisor = idle_supervisor(&temp);
    let mut stall = Stall::install(&supervisor.stall_recovery);
    assert_eq!(
        interrupted_teardown(&supervisor).await,
        "server-drain-unconfirmed"
    );
    stall.entered().await;
    stall.release_and_join().await;
}

#[tokio::test]
async fn stuck_close_gate_cannot_hold_teardown_or_reach_recovery() {
    let temp = crate::service::application::tests::private_temp();
    let supervisor = idle_supervisor(&temp);
    let mut stall = Stall::install(&supervisor.stall_recovery);
    let (locked, held) = std::sync::mpsc::channel();
    let (unlock, release) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let supervisor = supervisor.clone();
        move || {
            let _gate = supervisor.gate.lock().unwrap();
            locked.send(()).unwrap();
            let _ = release.recv();
        }
    });
    held.recv().unwrap();
    let result = interrupted_teardown(&supervisor).await;
    assert_eq!(result, "server-drain-unconfirmed");
    assert!(
        stall.not_entered(),
        "recovery ran past an unresolved close barrier"
    );
    drop(unlock);
    holder.join().unwrap();
    drop(stall);
}

/// Failure-path bound for a one-worker runtime whose own timers would stop
/// if the scheduler were blocked: a thread that releases the stall only if
/// the test has not disarmed it within the bound. The success path never
/// waits on it.
struct Watchdog {
    disarm: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<bool>,
}

impl Watchdog {
    fn arm(release: std::sync::mpsc::Sender<()>) -> Self {
        let (disarm, disarmed) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let fired = matches!(
                disarmed.recv_timeout(Duration::from_secs(4)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            );
            drop(release);
            fired
        });
        Self { disarm, thread }
    }

    /// Disarm, release the stall and report whether the bound fired.
    fn disarm(self) -> bool {
        let _ = self.disarm.send(());
        self.thread.join().unwrap()
    }
}

/// With a single Tokio worker, a dispatch stalled inside the gate (as on
/// a stuck SQLite write) or a stalled periodic reaper turn must not stop
/// the teardown deadlines: the result is `server-drain-unconfirmed`
/// while the stall is still held.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn one_worker_stalled_dispatch_or_reaper_turn_cannot_hold_shutdown() {
    for reaper in [false, true] {
        let temp = crate::service::application::tests::private_temp();
        let supervisor = idle_supervisor(&temp);
        let ticks = reaper.then(|| {
            let (ticks, receiver) = TestTicks::channel();
            *supervisor.ticks.lock().unwrap() = Some(receiver);
            ticks
        });
        let mut stall = Stall::install(if reaper {
            &supervisor.stall_sweep
        } else {
            &supervisor.stall_dispatch
        });
        // Armed before the stall can be entered, so even a blocked sole
        // worker is released within the bound.
        let watchdog = Watchdog::arm(stall.release.take().unwrap());
        let endpoint = Endpoint {
            #[cfg(unix)]
            address: temp.path().join("vm.sock").to_str().unwrap().into(),
            #[cfg(windows)]
            address: format!(
                r"\\.\pipe\arxcovo-mcp-{}",
                hex::encode(crate::store::vm::new_id().unwrap())
            ),
            client_identity: local::vm_supervisor_identity().unwrap(),
        };
        let token = "a".repeat(64);
        let config = Arc::new(Config {
            agents: vec![Agent {
                principal: "alpha".into(),
                token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
            }],
            ..Config::default()
        });
        let (interrupt, interrupted) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(local::serve_vm_profile_within(
            Listener::bind(&endpoint).unwrap(),
            config,
            supervisor.clone(),
            async move {
                let _ = interrupted.await;
                Ok(())
            },
            Duration::from_millis(200),
        ));
        let call = match &ticks {
            Some(ticks) => {
                ticks.send(None).unwrap();
                None
            }
            None => {
                let stream =
                    local::connect_vm_fixture(&endpoint.address, &endpoint.client_identity, &token)
                        .await
                        .unwrap();
                let (read, write) = split(stream);
                let client: Client =
                    ().serve(AsyncRwTransport::new_client(read, write))
                        .await
                        .unwrap();
                Some(tokio::spawn(async move {
                    let _ = client.call_tool(request("vm_catalog", json!({}))).await;
                    client
                }))
            }
        };
        stall.entered().await;
        interrupt.send(()).unwrap();
        let result = server.await.unwrap();
        let fired = watchdog.disarm();
        assert!(
            !fired,
            "teardown waited for the stalled work (reaper={reaper})"
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "server-drain-unconfirmed",
            "reaper={reaper}"
        );
        stall.release_and_join().await;
        if let Some(call) = call {
            drop(call.await.unwrap());
        }
    }
}

/// After teardown the client's session is gone or refuses fresh work.
async fn call_after_close(client: &Client) -> bool {
    match client.call_tool(request("vm_catalog", json!({}))).await {
        Err(_) => true,
        Ok(result) => result.structured_content.unwrap()["reason"] == "shutdown",
    }
}
