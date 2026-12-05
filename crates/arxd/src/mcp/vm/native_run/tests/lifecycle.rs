use super::*;

#[path = "lifecycle/contention.rs"]
mod contention;

struct Starting {
    owner: Arc<native_run::Run>,
    worker: PendingOperation,
    registration: owned_worker::Registration<Arc<native_run::Run>>,
    observed: Observed,
}

async fn reserved(h: &Harness, client: &Client) -> Starting {
    let (vm, slots, pins, scope) = bound_clone(h, client).await;
    let supervisor = h.supervisor();
    let controller = &supervisor.controller;
    let before = Instant::now();
    let request = Request {
        principal: "alpha",
        vm,
        request_id: RequestId::parse(&key(502)).unwrap(),
        operation: Operation::Start,
        disk: DiskClaim::default(),
    };
    let (Admission::Admitted(worker), Some(_)) = controller
        .admit_native_start(&Installation::fixture(), &request, HOST, RESOURCES)
        .unwrap()
    else {
        panic!("scoped start refused")
    };
    assert!(worker.deadline() >= before + Duration::from_mins(6));
    let target = Target {
        vm,
        generation: scope.generation,
        epoch: worker.admitted().unwrap().operation,
    };
    // Start admission invalidates the previous release and installs its own
    // operation as the unresolved writer epoch of the exact generation.
    assert_eq!(
        unresolved_epoch(h, vm),
        Some((target.generation, target.epoch))
    );
    assert_eq!(controller.active_release_epoch(vm, false).unwrap(), None);
    // The same transaction records the exact never-created writer epoch.
    assert_eq!(writer_epoch(h, target.generation), (target.epoch, false));
    assert!(
        controller
            .native_run_current("alpha", target, false)
            .unwrap()
    );
    assert!(
        !controller
            .native_run_current("alpha", target, true)
            .unwrap()
    );
    let owner = Arc::new(native_run::Run::new("alpha", target));
    let registration = supervisor.native_runs.register(vm, owner.clone()).unwrap();
    let observed = Observed {
        target,
        scope,
        slots,
        pins,
        clean: true,
    };
    Starting {
        owner,
        worker,
        registration,
        observed,
    }
}

fn record_checked_creation(h: &Harness, observed: &Observed) {
    let origin = native::recovery::Origin {
        boot: [34; 32],
        database: FileIdentity {
            volume: observed.scope.production.volume,
            file: [35; 16],
        },
        lock: FileIdentity {
            volume: observed.scope.production.volume,
            file: [36; 16],
        },
    };
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            native::recovery::record_job(db, observed.scope, observed.target.epoch, origin)
        })
        .unwrap();
}

#[tokio::test]
async fn live_windows_witness_is_withdrawn_before_teardown_and_never_resurrected() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let other = h.client(1).await;
    let Starting {
        owner,
        worker,
        registration,
        observed,
    } = reserved(&h, &client).await;
    let target = observed.target;
    let args = json!({"vm_id":hex::encode(target.vm)});
    assert_eq!(call(&client, "vm_get", args.clone()).await["ready"], false);
    assert!(
        !owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    record_checked_creation(&h, &observed);
    assert!(
        !owner
            .commit_ready(h.supervisor(), &worker, || Some(target.epoch), || true)
            .await
    );
    assert!(
        !owner
            .commit_ready(h.supervisor(), &worker, || None, || true)
            .await
    );
    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );

    let status = call(&client, "vm_get", args.clone()).await;
    assert_eq!(status["ready"], true);
    assert_eq!(
        status["native_boot_witness"],
        json!({
            "source":"guest_ready_handshake","vm_id":args["vm_id"],
            "generation":hex::encode(target.generation),"operation_id":hex::encode(target.epoch),
            "witness_id":hex::encode([42; 16]),
        })
    );
    let foreign = call(&other, "vm_get", args.clone()).await;
    assert_eq!(foreign["ok"], false);
    assert!(foreign.get("native_boot_witness").is_none());

    // Drive the stalled teardown and the authenticated read on one task.
    let (entered, release) = (Notify::new(), Notify::new());
    let settled = std::cell::Cell::new(false);
    {
        let teardown = owner.settle_live(
            h.supervisor(),
            async || {
                entered.notify_one();
                release.notified().await;
                Some(())
            },
            async |()| {
                settled.set(true);
                Ok(())
            },
        );
        tokio::pin!(teardown);
        tokio::select! {
            _ = &mut teardown => panic!("stalled teardown finished before its release"),
            () = async {
                entered.notified().await;
                let stopped = call(&client, "vm_get", args.clone()).await;
                assert_eq!(stopped["ready"], false);
                assert!(stopped.get("native_boot_witness").is_none());
            } => {}
        }
        assert!(!settled.get());
        release.notify_one();
        teardown.await.unwrap();
    }
    assert!(settled.get());
    assert!(!owner.witnessed());

    // A new foreground owner registry over the same ledger has no witness.
    drop(registration);
    let reopened = call(&client, "vm_get", args).await;
    assert_eq!(reopened["ready"], false);
    assert!(reopened.get("native_boot_witness").is_none());
    assert_admission_closed(&h);
    drop((client, other));
    // The synthetic fixture has no real Job to release during drain.
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn exact_starting_stop_replays_and_signals_under_closed_admission() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let other = h.client(1).await;
    let Starting {
        owner,
        worker,
        registration: _registration,
        observed,
    } = reserved(&h, &client).await;
    let args = json!({"vm_id":hex::encode(observed.target.vm), "request_id":key(503)});
    let supervisor = h.supervisor();
    assert!(!owner.stop_signalled());
    assert_eq!(call(&other, "vm_stop", args.clone()).await["ok"], false);
    assert!(!owner.stop_signalled());
    supervisor.close();
    let stop = call(&client, "vm_stop", args.clone()).await;
    assert_eq!(stop["ok"], true, "{stop}");
    assert!(owner.stop_signalled());
    assert!(owner.retry_signalled().await);
    // A replay returns the same receipt and nudges the retrying owner.
    assert_eq!(call(&client, "vm_stop", args).await, stop);
    assert!(owner.retry_signalled().await);
    assert!(
        !owner
            .commit_ready(supervisor, &worker, || Some([42; 16]), || true)
            .await
    );
    let ctl = &supervisor.controller;
    ctl.native_store()
        .transact(|db| {
            let state: i64 = db.query_row(
                "SELECT status FROM vm_operations WHERE operation_id=?1",
                [observed.target.epoch],
                |r| r.get(0),
            )?;
            assert_eq!(state, Status::Interrupted.code());
            Ok(())
        })
        .unwrap();
    assert_admission_closed(&h);
    drop((client, other));
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn unsuccessful_start_commit_and_expired_or_replaced_epochs_cannot_project() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration: _registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    let target = observed.target;
    let args = json!({"vm_id":hex::encode(target.vm)});
    let ctl = &h.supervisor().controller;
    let trigger = "CREATE TRIGGER fail_start BEFORE UPDATE OF status ON vm_operations
        WHEN NEW.action=3 AND NEW.status=1 BEGIN SELECT RAISE(ABORT,'fixture commit failure'); END";
    ctl.native_store()
        .transact(|db| {
            db.execute_batch(trigger)?;
            Ok(())
        })
        .unwrap();
    assert!(
        !owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    assert!(ctl.native_run_current("alpha", target, false).unwrap());
    let failed = call(&client, "vm_get", args.clone()).await;
    assert_eq!(failed["ready"], false);
    assert!(failed.get("native_boot_witness").is_none());
    ctl.native_store()
        .transact(|db| {
            db.execute_batch("DROP TRIGGER fail_start")?;
            Ok(())
        })
        .unwrap();

    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([43; 16]), || true)
            .await
    );
    let expires = call(&client, "vm_get", args.clone()).await["expires_at_ms"]
        .as_i64()
        .unwrap();
    h.now.store(expires, Ordering::SeqCst);
    let after_expiry = call(&client, "vm_get", args.clone()).await;
    assert_eq!(after_expiry["ready"], false);
    assert!(after_expiry.get("native_boot_witness").is_none());
    assert!(owner.stop_signalled());
    // Moving the clock backward cannot resurrect an already withdrawn proof.
    h.now.store(expires - 1, Ordering::SeqCst);
    ctl.native_store()
        .transact(|db| store::snapshot::invalidate_release(db, target.vm, [44; 16]))
        .unwrap();
    let replaced = call(&client, "vm_get", args).await;
    assert_eq!(replaced["ready"], false);
    assert!(replaced.get("native_boot_witness").is_none());
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn idle_stop_and_stale_start_epoch_each_clear_ready() {
    for replace in [false, true] {
        let mut h = windows_harness().await;
        let client = h.client(0).await;
        let Starting {
            owner,
            worker,
            registration: _registration,
            observed,
        } = reserved(&h, &client).await;
        record_checked_creation(&h, &observed);
        assert!(
            owner
                .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
                .await
        );
        let target = observed.target;
        let args = json!({"vm_id":hex::encode(target.vm)});
        assert_eq!(call(&client, "vm_get", args.clone()).await["ready"], true);
        if replace {
            h.supervisor()
                .controller
                .native_store()
                .transact(|db| store::snapshot::invalidate_release(db, target.vm, [44; 16]))
                .unwrap();
        } else {
            let args = json!({"vm_id":args["vm_id"], "request_id":key(503)});
            let stop = call(&client, "vm_stop", args.clone()).await;
            assert_eq!(stop["ok"], true, "{stop}");
            assert_eq!(call(&client, "vm_stop", args).await, stop);
        }
        let stopping = call(&client, "vm_get", args).await;
        assert_eq!(stopping["ready"], false);
        assert!(stopping.get("native_boot_witness").is_none());
        assert!(owner.stop_signalled());
        assert_admission_closed(&h);
        drop(client);
        let _ = h.shutdown().await;
    }
}

#[tokio::test]
async fn ready_commit_waits_out_a_concurrent_dispatch_on_the_gate() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration: _registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    // A concurrent dispatch, such as a vm_get poll, holds the gate at the
    // moment the validated boot is ready to commit.
    let supervisor = h.supervisor().clone();
    let (locked, held) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _gate = supervisor.gate.lock().unwrap();
        locked.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
    });
    held.recv().unwrap();
    let waiting = Instant::now();
    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    assert!(waiting.elapsed() >= Duration::from_millis(100));
    holder.join().unwrap();
    let args = json!({"vm_id":hex::encode(observed.target.vm)});
    assert_eq!(call(&client, "vm_get", args).await["ready"], true);
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn ready_commit_resamples_a_child_lost_while_the_gate_was_busy() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration: _registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    // The final sample passes, then the child exits (or owner custody fails)
    // while a concurrent dispatch holds the gate. Loss lands before release.
    let supervisor = h.supervisor().clone();
    let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (locked, held) = std::sync::mpsc::channel();
    let holder = {
        let (supervisor, alive) = (supervisor.clone(), alive.clone());
        std::thread::spawn(move || {
            let _gate = supervisor.gate.lock().unwrap();
            locked.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            alive.store(false, Ordering::SeqCst);
        })
    };
    held.recv().unwrap();
    let samples = std::cell::Cell::new(0);
    let waiting = Instant::now();
    let committed = owner
        .commit_ready(
            &supervisor,
            &worker,
            || Some([42; 16]),
            || {
                samples.set(samples.get() + 1);
                alive.load(Ordering::SeqCst)
            },
        )
        .await;
    let waited = waiting.elapsed();
    holder.join().unwrap();
    assert!(!committed, "a witness was committed for an exited child");
    assert!(
        samples.get() >= 2,
        "the final observation was not refreshed after the gate wait"
    );
    assert!(
        waited < Duration::from_secs(5),
        "a lost child delayed teardown"
    );
    assert!(!owner.witnessed());
    let target = observed.target;
    supervisor
        .controller
        .native_store()
        .transact(|db| {
            let state: i64 = db.query_row(
                "SELECT status FROM vm_operations WHERE operation_id=?1",
                [target.epoch],
                |r| r.get(0),
            )?;
            assert_eq!(
                state,
                Status::Pending.code(),
                "the start succeeded for an exited child"
            );
            Ok(())
        })
        .unwrap();
    let status = call(&client, "vm_get", json!({"vm_id":hex::encode(target.vm)})).await;
    assert_eq!(status["ready"], false);
    assert!(status.get("native_boot_witness").is_none());
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

fn retry_high_water(h: &Harness) -> i64 {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            Ok(db.query_row("SELECT high_water_ms FROM vm_retry_clock", [], |r| r.get(0))?)
        })
        .unwrap()
}

fn operation_exists(h: &Harness, operation: Id) -> bool {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT count(*) FROM vm_operations WHERE operation_id=?1",
                [operation],
                |r| r.get::<_, i64>(0),
            )? == 1)
        })
        .unwrap()
}

#[tokio::test]
async fn start_behind_a_held_registration_is_busy_without_a_durable_write() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let (vm, _, _, scope) = bound_clone(&h, &client).await;
    let supervisor = h.supervisor();
    // A previous owner committed its clean release and still holds its
    // registration until its worker returns.
    let previous = Target {
        vm,
        generation: scope.generation,
        epoch: [61; 16],
    };
    let held = supervisor
        .native_runs
        .register(vm, Arc::new(native_run::Run::new("alpha", previous)))
        .unwrap();
    let released = supervisor
        .controller
        .active_release_epoch(vm, false)
        .unwrap();
    assert!(released.is_some());
    let operations = operation_count(&h);
    let busy = supervisor.gate.lock().unwrap().start_native_run(
        supervisor,
        &Installation::fixture(),
        &start_request(vm, 505),
        HOST,
        RESOURCES,
        |_, _, _, _| panic!("a refused start reached its worker"),
    );
    assert_eq!(busy.unwrap_err().0, "busy");
    // No fresh pending operation or writer epoch was committed.
    assert_eq!(operation_count(&h), operations);
    assert_eq!(
        supervisor
            .controller
            .active_release_epoch(vm, false)
            .unwrap(),
        released
    );
    assert_eq!(unresolved_epoch(&h, vm), None);

    // Once the previous owner returns, the same fresh request starts and its
    // parked worker owns the slot.
    drop(held);
    let (resume, parked) = std::sync::mpsc::channel::<()>();
    let started = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run(
            supervisor,
            &Installation::fixture(),
            &start_request(vm, 505),
            HOST,
            RESOURCES,
            move |_, _, _, _| {
                let _ = parked.recv();
                Ok(())
            },
        )
        .unwrap();
    assert!(unresolved_epoch(&h, vm).is_some());
    assert!(
        supervisor
            .native_runs
            .with_entry(vm, |owner| owner.is_some())
            .unwrap()
    );

    assert_occupied_slot_start_requests_leave_ledger_unchanged(&h, vm, &started);

    resume.send(()).unwrap();
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

fn assert_occupied_slot_start_requests_leave_ledger_unchanged(
    h: &Harness,
    vm: Id,
    started: &Value,
) {
    let supervisor = h.supervisor();
    // Insert an unrelated expired terminal operation and advance fake UTC
    // within the replay window. Occupied-slot replay and refusals must make
    // zero durable writes (no retry-clock advance and no expired-row pruning).
    let expired_op: Id = [91; 16];
    let expired_key: Id = [92; 16];
    let unrelated_vm: Id = [93; 16];
    supervisor.controller.native_store().transact(|db| {
        db.execute(
            "INSERT INTO activity(principal,vm,action,started_ms,finished_ms,terminal_order,status,actor)
             VALUES('beta',?1,3,?2,?2,(SELECT coalesce(max(terminal_order),0)+1 FROM activity),1,'agent')",
            params![unrelated_vm, UTC - 10_000],
        )?;
        let activity = db.last_insert_rowid();
        db.execute(
            "INSERT INTO vm_operations(principal,request_key,operation_id,vm,action,activity_id,
                valid_through_ms,status,binding_kind,subject_id)
             VALUES('beta',?1,?2,?3,3,?4,?5,1,'vm',?3)",
            params![expired_key, expired_op, unrelated_vm, activity, UTC - 1],
        )?;
        Ok(())
    }).unwrap();
    let operations = operation_count(h);
    let high_water_before = retry_high_water(h);
    h.now.store(UTC + 5_000, Ordering::SeqCst);

    // Exact replay returns the old receipt with zero durable writes.
    let replay = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run(
            supervisor,
            &Installation::fixture(),
            &start_request(vm, 505),
            HOST,
            RESOURCES,
            |_, _, _, _| panic!("a replay reached a worker"),
        )
        .unwrap();
    assert_eq!(&replay, started);
    assert_eq!(
        retry_high_water(h),
        high_water_before,
        "occupied-slot replay advanced vm_retry_clock"
    );
    assert_eq!(operation_count(h), operations);
    assert!(
        operation_exists(h, expired_op),
        "occupied-slot replay pruned an expired operation"
    );

    // Key collision (reusing the vm_create key 501) and stale key are refused
    // without advancing the retry clock or pruning unrelated rows.
    let collision = supervisor.gate.lock().unwrap().start_native_run(
        supervisor,
        &Installation::fixture(),
        &start_request(vm, 501),
        HOST,
        RESOURCES,
        |_, _, _, _| panic!("a colliding key reached a worker"),
    );
    assert_eq!(collision.unwrap_err().0, "key_collision");
    assert_eq!(retry_high_water(h), high_water_before);
    assert!(operation_exists(h, expired_op));

    let stale_req = Request {
        principal: "alpha",
        vm,
        request_id: RequestId::parse(&format!("{:016x}{:016x}", 1_u64, 599_u64)).unwrap(),
        operation: Operation::Start,
        disk: DiskClaim::default(),
    };
    let stale = supervisor.gate.lock().unwrap().start_native_run(
        supervisor,
        &Installation::fixture(),
        &stale_req,
        HOST,
        RESOURCES,
        |_, _, _, _| panic!("a stale key reached a worker"),
    );
    assert_eq!(stale.unwrap_err().0, "stale_key");
    assert_eq!(retry_high_water(h), high_water_before);
    assert!(operation_exists(h, expired_op));

    // Fresh valid key returns Busy while keeping both high_water_ms and the
    // unrelated expired terminal operation row intact.
    let fresh = supervisor.gate.lock().unwrap().start_native_run(
        supervisor,
        &Installation::fixture(),
        &start_request(vm, 506),
        HOST,
        RESOURCES,
        |_, _, _, _| panic!("a refused start reached its worker"),
    );
    assert_eq!(fresh.unwrap_err().0, "busy");
    assert_eq!(
        retry_high_water(h),
        high_water_before,
        "occupied-slot busy advanced vm_retry_clock"
    );
    assert_eq!(operation_count(h), operations);
    assert!(
        operation_exists(h, expired_op),
        "occupied-slot busy pruned an expired operation"
    );
}

fn cleanup_id(h: &Harness, vm: Id) -> Option<i64> {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT cleanup_id FROM vm_instances WHERE id=?1",
                [vm],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

fn operation_status(h: &Harness, operation: Id) -> i64 {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT status FROM vm_operations WHERE operation_id=?1",
                [operation],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

#[tokio::test]
async fn pre_entry_runtime_init_error_fences_epoch_and_releases_registration() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let (vm, _, _, scope) = bound_clone(&h, &client).await;
    let supervisor = h.supervisor().clone();
    let entered = Arc::new(AtomicBool::new(false));
    let worker_entered = entered.clone();
    let started = supervisor
        .gate
        .lock()
        .unwrap()
        .start_native_run_with(
            &supervisor,
            &Installation::fixture(),
            &start_request(vm, 510),
            HOST,
            RESOURCES,
            || Err(std::io::Error::other("injected pre-entry error")),
            || {},
            move |_, _, _, _| {
                worker_entered.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
    let epoch = parse_id(started["operation_id"].as_str().unwrap()).unwrap();
    eventually("the run slot to be released", || {
        supervisor
            .native_runs
            .with_entry(vm, |owner| owner.is_none())
            .unwrap_or(false)
    })
    .await;
    assert!(
        !entered.load(Ordering::SeqCst),
        "work closure ran despite pre-entry init failure"
    );
    assert_eq!(
        vm_state(&h, vm),
        3,
        "pre-entry runtime init error stranded the VM without fencing to recovery"
    );
    assert!(
        cleanup_id(&h, vm).is_some(),
        "pre-entry runtime init error left no recovery cleanup claim"
    );
    assert_eq!(
        operation_status(&h, epoch),
        Status::Interrupted.code(),
        "pre-entry runtime init error left the start operation pending"
    );
    assert_eq!(unresolved_epoch(&h, vm), Some((scope.generation, epoch)));
    assert_admission_closed(&h);
    drop((supervisor, client));
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn enqueue_refusal_with_transient_fence_failure_establishes_recovery_claim_promptly() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let (vm, _, _, scope) = bound_clone(&h, &client).await;
    let supervisor = h.supervisor().clone();
    let fault_supervisor = supervisor.clone();
    let refused = supervisor.gate.lock().unwrap().start_native_run_with(
        &supervisor,
        &Installation::fixture(),
        &start_request(vm, 511),
        HOST,
        RESOURCES,
        || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
        },
        move || {
            fault_supervisor
                .controller
                .native_store()
                .transact(|db| {
                    db.execute_batch(
                        "CREATE TRIGGER fail_pre_entry_fence BEFORE UPDATE OF state ON vm_instances
                         WHEN NEW.state=3
                         BEGIN SELECT RAISE(ABORT,'injected transient fence failure'); END;",
                    )?;
                    Ok(())
                })
                .unwrap();
            fault_supervisor.fence();
        },
        |_, _, _, _| panic!("a refused start reached its worker"),
    );
    assert_eq!(refused.unwrap_err().0, "shutdown");
    assert!(
        supervisor
            .native_runs
            .with_entry(vm, |owner| owner.is_none())
            .unwrap(),
        "enqueue refusal leaked its run registration"
    );
    let Some((generation, epoch)) = unresolved_epoch(&h, vm) else {
        panic!("expected committed unresolved start epoch after post-admit refusal");
    };
    assert_eq!(generation, scope.generation);
    assert_eq!(
        vm_state(&h, vm),
        1,
        "immediate fence trigger did not block the first fence attempt"
    );
    assert_eq!(cleanup_id(&h, vm), None);
    assert_eq!(operation_status(&h, epoch), Status::Pending.code());

    // Clear the transient fence write failure; the prompt bounded retry must
    // establish the recovery fence and claim without waiting for restart/expiry.
    supervisor
        .controller
        .native_store()
        .transact(|db| {
            db.execute_batch("DROP TRIGGER fail_pre_entry_fence")?;
            Ok(())
        })
        .unwrap();
    let fenced = tokio::time::timeout(Duration::from_secs(2), async {
        while vm_state(&h, vm) != 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        fenced.is_ok(),
        "bounded recovery retry failed to fence the epoch after transient write failure cleared"
    );
    assert_eq!(vm_state(&h, vm), 3);
    assert!(
        cleanup_id(&h, vm).is_some(),
        "recovery retry left no cleanup claim"
    );
    assert_eq!(
        operation_status(&h, epoch),
        Status::Interrupted.code(),
        "recovery retry left the start operation pending"
    );
    assert_eq!(unresolved_epoch(&h, vm), Some((scope.generation, epoch)));
    assert!(
        supervisor
            .native_runs
            .with_entry(vm, |owner| owner.is_none())
            .unwrap()
    );
    assert_admission_closed(&h);
    drop((supervisor, client));
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn reaper_wakes_a_live_owner_and_recovers_only_without_one() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        registration,
        observed,
        ..
    } = reserved(&h, &client).await;
    let vm = observed.target.vm;
    let supervisor = h.supervisor();
    let mut recovered = 0;
    assert!(!supervisor.reap_native_run(vm, &mut || {
        recovered += 1;
        true
    }));
    assert_eq!(recovered, 0, "the reaper competed with the live owner");
    assert!(
        owner.retry_signalled().await,
        "the reaper did not wake the owner's retry"
    );
    // A busy gate is unconfirmed custody for one sweep turn.
    {
        let _gate = supervisor.gate.lock().unwrap();
        assert!(!supervisor.reap_native_run(vm, &mut || {
            recovered += 1;
            true
        }));
    }
    assert_eq!(recovered, 0);
    drop(registration);
    // Without a worker, orphan recovery runs under a fence that excludes a
    // new run owner for the same VM.
    assert!(supervisor.reap_native_run(vm, &mut || {
        recovered += 1;
        supervisor.native_runs.register(vm, owner.clone()).is_err()
    }));
    assert_eq!(recovered, 1);
    let again = supervisor.native_runs.register(vm, owner.clone()).unwrap();
    drop(again);
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn expiry_ends_a_live_owner_and_waits_for_it_only_until_join_by() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    assert!(owner.witnessed());
    let vm = observed.target.vm;
    let supervisor = h.supervisor();
    // An owner still registered at join_by leaves the turn unconfirmed, but
    // its witness is gone and its live loop, boot or script is interrupted.
    let began = Instant::now();
    assert!(!supervisor.end_native_run(vm, began + Duration::from_millis(100)));
    assert!(began.elapsed() >= Duration::from_millis(100));
    assert!(!owner.witnessed(), "expiry left the live witness public");
    assert!(
        owner.stop_signalled(),
        "expiry did not interrupt the live run"
    );
    assert!(
        owner.retry_signalled().await,
        "expiry did not wake a retrying owner"
    );
    // The turn confirms as soon as the owner settles and leaves.
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(registration);
    });
    let began = Instant::now();
    assert!(supervisor.end_native_run(vm, began + Duration::from_secs(5)));
    assert!(began.elapsed() < Duration::from_secs(5));
    release.join().unwrap();
    assert!(supervisor.end_native_run(vm, Instant::now()));
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn release_settles_without_a_receipt_and_keeps_its_proof_across_store_failure() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        registration: _registration,
        observed,
        ..
    } = reserved(&h, &client).await;
    let vm = observed.target.vm;
    // Without a stop receipt the exact writer is fenced and the release still
    // commits. A failed commit keeps the same held proof for the next attempt.
    let (observations, commits) = (std::cell::Cell::new(0), std::cell::RefCell::new(Vec::new()));
    let proof = "held proof";
    owner
        .settle_with(
            h.supervisor(),
            || {
                observations.set(observations.get() + 1);
                Ok(proof)
            },
            |held, stop| {
                assert!(std::ptr::eq(*held, proof));
                commits.borrow_mut().push(stop.is_some());
                if commits.borrow().len() == 1 {
                    anyhow::bail!("database is locked");
                }
                Ok(())
            },
        )
        .await
        .unwrap();
    assert_eq!(observations.get(), 2);
    assert_eq!(*commits.borrow(), [false, false]);
    assert_eq!(
        vm_state(&h, vm),
        3,
        "an unreceipted release must fence its writer"
    );
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn release_after_owner_stop_carries_the_receipt_without_fencing() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        registration: _registration,
        observed,
        ..
    } = reserved(&h, &client).await;
    let vm = observed.target.vm;
    let args = json!({"vm_id":hex::encode(vm), "request_id":key(504)});
    assert_eq!(call(&client, "vm_stop", args).await["ok"], true);
    let commits = std::cell::RefCell::new(Vec::new());
    owner
        .settle_with(
            h.supervisor(),
            || Ok(()),
            |(), stop| {
                commits.borrow_mut().push(stop.is_some());
                Ok(())
            },
        )
        .await
        .unwrap();
    assert_eq!(*commits.borrow(), [true]);
    assert_eq!(
        vm_state(&h, vm),
        1,
        "a receipted stop must not enter recovery"
    );
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn retryable_release_rollback_keeps_the_on_time_stop_and_its_receipt() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration: _registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    let vm = observed.target.vm;
    let stop = call(
        &client,
        "vm_stop",
        json!({"vm_id":hex::encode(vm), "request_id":key(507)}),
    )
    .await;
    assert_eq!(stop["ok"], true, "{stop}");
    let ctl = &h.supervisor().controller;
    // A one-shot SQLite rollback of the first release attempt. The failure
    // clears before the owner retries with the same clean proof.
    let trigger = "CREATE TRIGGER fail_release BEFORE UPDATE OF disposition ON vm_snapshot_release
        BEGIN SELECT RAISE(ABORT,'fixture release rollback'); END";
    ctl.native_store()
        .transact(|db| {
            db.execute_batch(trigger)?;
            Ok(())
        })
        .unwrap();
    let attempts = std::cell::Cell::new(0);
    owner
        .settle_with(
            h.supervisor(),
            || Ok(()),
            |(), receipt| {
                attempts.set(attempts.get() + 1);
                assert!(receipt.is_some(), "the owner lost its stop receipt");
                let committed = ctl.native_store().try_native_transaction(|db| {
                    native::release::commit(db, &observed, receipt, || ctl.native_clock())
                        .map(|_| ())
                });
                match attempts.get() {
                    1 => {
                        assert!(committed.is_err(), "the fixture rollback did not fire");
                        assert_eq!(vm_state(&h, vm), 2, "the rollback changed the VM state");
                        ctl.native_store()
                            .transact(|db| {
                                db.execute_batch("DROP TRIGGER fail_release")?;
                                Ok(())
                            })
                            .unwrap();
                    }
                    2 => assert!(committed.is_ok(), "{committed:?}"),
                    _ => panic!("the clean release kept failing: {committed:?}"),
                }
                committed
            },
        )
        .await
        .unwrap();
    assert_eq!(attempts.get(), 2);
    // The second attempt released on time: stopped, clean and the original
    // stop receipt succeeded instead of being interrupted by a fence.
    assert_eq!(
        vm_state(&h, vm),
        1,
        "the retry interrupted the on-time stop"
    );
    assert_eq!(unresolved_epoch(&h, vm), None);
    assert_eq!(
        ctl.active_release_epoch(vm, false).unwrap(),
        Some((observed.target.generation, observed.target.epoch))
    );
    let settled = terminal(&client, &stop).await;
    assert_eq!(settled["state"], "succeeded", "{settled}");
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

struct ReleaseBarrierOnDrop(Arc<native_run::BlockingBarrier>);

impl Drop for ReleaseBarrierOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[tokio::test]
async fn retry_fence_serialized_with_concurrent_stop_admission_preserves_on_time_stop() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration: _registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    let vm = observed.target.vm;
    let ctl = &h.supervisor().controller;
    let barrier = native_run::BlockingBarrier::new();
    let _release_guard = ReleaseBarrierOnDrop(barrier.clone());
    owner.arm_stop_handoff_barrier(barrier.clone());
    let after_retry_fence = owner.arm_after_retry_fence();

    let attempts = std::cell::Cell::new(0);
    let stop = {
        let stop_fut = call(
            &client,
            "vm_stop",
            json!({"vm_id": hex::encode(vm), "request_id": key(512)}),
        );
        let settle_fut = owner.settle_with(
            h.supervisor(),
            || {
                let attempt = attempts.get() + 1;
                attempts.set(attempt);
                if attempt == 1 {
                    anyhow::bail!("injected transient release observation failure");
                }
                Ok(())
            },
            |(), receipt| {
                assert!(
                    receipt.is_some(),
                    "the owner did not receive the concurrently admitted stop"
                );
                ctl.native_store().try_native_transaction(|db| {
                    native::release::commit(db, &observed, receipt, || ctl.native_clock())
                        .map(|_| ())
                })
            },
        );
        tokio::pin!(stop_fut);
        tokio::pin!(settle_fut);
        // Pause stop admission under supervisor.gate right after SQLite records
        // the pending stop receipt and before owner.stop(stop) installs it.
        tokio::select! {
            res = &mut stop_fut => panic!("vm_stop completed before barrier release: {res}"),
            () = barrier.wait_entered() => {}
        }
        // Drive the owner through one transient failure and past wait_retry's
        // conditional fence check while stop admission still holds the gate.
        tokio::select! {
            _ = &mut settle_fut => panic!("settle_with completed before barrier release"),
            res = &mut stop_fut => panic!("vm_stop completed before barrier release: {res}"),
            res = after_retry_fence => res.unwrap(),
        }
        // Release stop admission so it installs StopReceipt, wakes the retrying
        // owner, and returns its pending receipt; then allow the clean release
        // to commit before the stop deadline.
        barrier.release();
        let (stop, settled) = tokio::join!(stop_fut, settle_fut);
        settled.unwrap();
        stop
    };

    assert_eq!(stop["ok"], true, "{stop}");
    assert_eq!(attempts.get(), 2);
    assert_eq!(
        vm_state(&h, vm),
        1,
        "retry fencing moved the VM to recovery instead of preserving the on-time stop"
    );
    assert_eq!(unresolved_epoch(&h, vm), None);
    assert_eq!(
        ctl.active_release_epoch(vm, false).unwrap(),
        Some((observed.target.generation, observed.target.epoch))
    );
    let settled = terminal(&client, &stop).await;
    assert_eq!(
        settled["state"], "succeeded",
        "retry fencing interrupted the concurrently admitted on-time stop: {settled}"
    );
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn teardown_retry_keeps_one_launch_and_is_woken_by_the_reaper() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration: _registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    let vm = observed.target.vm;
    let supervisor = h.supervisor();
    let (attempts, settled) = (std::cell::Cell::new(0), std::cell::Cell::new(None));
    let launch = "one owned launch";
    let started = Instant::now();
    owner
        .settle_live(
            supervisor,
            async || {
                assert!(
                    !owner.witnessed(),
                    "teardown started before the witness was withdrawn"
                );
                attempts.set(attempts.get() + 1);
                if attempts.get() == 1 {
                    // An incomplete release: the periodic reaper wakes the owner
                    // instead of competing for the same generation.
                    assert!(!supervisor.reap_native_run(vm, &mut || panic!("reaper competed")));
                    return None;
                }
                Some(launch)
            },
            async |proof| {
                settled.set(Some(proof));
                Ok(())
            },
        )
        .await
        .unwrap();
    assert_eq!(attempts.get(), 2);
    assert!(std::ptr::eq(settled.get().unwrap(), launch));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "retry waited instead of waking"
    );
    let args = json!({"vm_id":hex::encode(vm)});
    let status = call(&client, "vm_get", args).await;
    assert_eq!(status["ready"], false);
    assert!(status.get("native_boot_witness").is_none());
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn reopened_store_has_no_witness_and_reaches_orphan_recovery() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let Starting {
        owner,
        worker,
        registration,
        observed,
    } = reserved(&h, &client).await;
    record_checked_creation(&h, &observed);
    assert!(
        owner
            .commit_ready(h.supervisor(), &worker, || Some([42; 16]), || true)
            .await
    );
    let target = observed.target;
    let args = json!({"vm_id":hex::encode(target.vm)});
    assert_eq!(call(&client, "vm_get", args.clone()).await["ready"], true);
    // The process ends without settling its release.
    drop((registration, owner, worker, client));
    let _ = h.shutdown().await;
    let mut h = h.reopen(|fixture| fixture.windows_recipe = true).await;
    let client = h.client(0).await;
    let status = call(&client, "vm_get", args).await;
    assert_eq!(status["ready"], false, "{status}");
    assert!(status.get("native_boot_witness").is_none());
    let supervisor = h.supervisor();
    assert!(
        supervisor
            .native_runs
            .with_entry(target.vm, |owner| owner.is_none())
            .unwrap()
    );
    // The unresolved writer epoch stays durable for offline recovery.
    assert_eq!(
        unresolved_epoch(&h, target.vm),
        Some((target.generation, target.epoch))
    );
    assert!(
        !supervisor
            .controller
            .native_run_current("alpha", target, true)
            .unwrap()
    );
    let mut recovered = false;
    assert!(supervisor.reap_native_run(target.vm, &mut || {
        recovered = true;
        true
    }));
    assert!(recovered);
    assert_admission_closed(&h);
    drop(client);
    let _ = h.shutdown().await;
}
