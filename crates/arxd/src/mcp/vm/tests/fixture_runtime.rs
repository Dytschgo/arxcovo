/// The fixture's teardown authority for the 4c2b reaper. Release is
/// offline only when no fixture boot or worker holds the subject.
#[derive(Clone)]
pub(super) struct FixtureReaper {
    after_selection: Arc<Mutex<Option<StallHook>>>,
    live: Arc<Mutex<Live>>,
    live_changed: Arc<std::sync::Condvar>,
    handle: tokio::runtime::Handle,
    pub(super) custody: Arc<FixtureCustody>,
}

impl runtime::ReaperRuntime for FixtureReaper {
    fn quiesce(&self, work: &CleanupWork, deadline: Instant) -> runtime::Quiesced {
        let stall = self.after_selection.lock().unwrap().take();
        let _completed = stall.map(StallHook::enter);
        let mut live = self.live.lock().unwrap();
        let Some(vm) = work.kind.vm() else {
            return runtime::Quiesced::Offline;
        };
        if live.release_pending.contains(&vm) {
            return runtime::Quiesced::Unconfirmed;
        }
        if live.working.contains(&vm) {
            if matches!(work.kind, crate::vm::reaper::CleanupKind::Expiry { .. })
                && let Some(cancel) = live.snapshot_cancels.get(&vm)
            {
                cancel.cancel();
                let wait_until = deadline.min(Instant::now() + Duration::from_millis(500));
                while live.working.contains(&vm) {
                    let Some(remaining) = wait_until.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let (guard, timeout) = self.live_changed.wait_timeout(live, remaining).unwrap();
                    live = guard;
                    if timeout.timed_out() {
                        break;
                    }
                }
            }
            if live.working.contains(&vm) {
                return runtime::Quiesced::Unconfirmed;
            }
        }
        if live.boots.contains_key(&vm) {
            if matches!(work.kind, crate::vm::reaper::CleanupKind::Expiry { .. }) {
                runtime::Quiesced::OwnedTestJob
            } else {
                runtime::Quiesced::Unconfirmed
            }
        } else {
            runtime::Quiesced::Offline
        }
    }

    fn graceful_stop(&self, work: &CleanupWork, deadline: Instant) -> runtime::StopDisposition {
        let Some(vm) = work.kind.vm() else {
            return runtime::StopDisposition::ChargedQuarantine;
        };
        let boot = {
            let mut live = self.live.lock().unwrap();
            if live.force_reap_only.contains(&vm)
                || live.stuck.contains(&vm)
                || live.release_pending.contains(&vm)
            {
                return runtime::StopDisposition::ChargedQuarantine;
            }
            match live.boots.remove(&vm) {
                Some(Slot::Idle(boot)) => {
                    live.release_pending.insert(vm);
                    Some(*boot)
                }
                Some(slot) => {
                    live.boots.insert(vm, slot);
                    return runtime::StopDisposition::ChargedQuarantine;
                }
                None => None,
            }
        };
        let Some(boot) = boot else {
            return runtime::StopDisposition::CleanRelease;
        };
        let timeout = tokio::time::Instant::from_std(deadline);
        match self
            .handle
            .block_on(tokio::time::timeout_at(timeout, boot.stop()))
        {
            Ok(Ok(())) => {
                self.live.lock().unwrap().release_pending.remove(&vm);
                runtime::StopDisposition::CleanRelease
            }
            _ => runtime::StopDisposition::ChargedQuarantine,
        }
    }

    fn force_reap(&self, work: &CleanupWork, deadline: Instant) -> runtime::StopDisposition {
        let crate::vm::reaper::CleanupKind::Expiry { vm, .. } = work.kind else {
            return runtime::StopDisposition::ChargedQuarantine;
        };
        let boot = {
            let mut live = self.live.lock().unwrap();
            if live.stuck.contains(&vm) || live.release_pending.contains(&vm) {
                return runtime::StopDisposition::ChargedQuarantine;
            }
            match live.boots.remove(&vm) {
                Some(Slot::Idle(boot)) => {
                    live.release_pending.insert(vm);
                    Some(*boot)
                }
                Some(slot) => {
                    live.boots.insert(vm, slot);
                    return runtime::StopDisposition::ChargedQuarantine;
                }
                None => None,
            }
        };
        let Some(boot) = boot else {
            return runtime::StopDisposition::DirtyRelease;
        };
        let timeout = tokio::time::Instant::from_std(deadline);
        match self
            .handle
            .block_on(tokio::time::timeout_at(timeout, boot.force_release()))
        {
            Ok(Ok(())) => {
                self.live.lock().unwrap().release_pending.remove(&vm);
                runtime::StopDisposition::DirtyRelease
            }
            _ => runtime::StopDisposition::ChargedQuarantine,
        }
    }

    fn static_released(&self, vm: Id, _: Id, _: Instant) -> bool {
        let live = self.live.lock().unwrap();
        !live.release_pending.contains(&vm)
            && !live.boots.contains_key(&vm)
            && !live.working.contains(&vm)
            && !live.stuck.contains(&vm)
    }
}

type TickCompletion = Option<tokio::sync::oneshot::Sender<()>>;

/// Injected reaper turns for the supervised runner.
pub(super) struct TestTicks {
    requests: tokio::sync::mpsc::UnboundedReceiver<TickCompletion>,
    completed: TickCompletion,
}

impl TestTicks {
    fn channel() -> (tokio::sync::mpsc::UnboundedSender<TickCompletion>, Self) {
        let (send, requests) = tokio::sync::mpsc::unbounded_channel();
        (
            send,
            Self {
                requests,
                completed: None,
            },
        )
    }
}

impl ReaperTick for TestTicks {
    async fn next_tick(&mut self) -> bool {
        // The runner requests the next tick after publication and the
        // blocking custody sweep have both returned.
        if let Some(completed) = self.completed.take() {
            let _ = completed.send(());
        }
        let Some(completed) = self.requests.recv().await else {
            return false;
        };
        self.completed = completed;
        true
    }
}

type Pair = (PairSlots, [ArtifactEvidence; 2]);

/// A published healthy boot. Channel health (the slot exists) is distinct
/// from its one exchange slot (idle, or held by a script worker).
enum Slot {
    Idle(Box<Boot>),
    Exchanging,
}

#[derive(Default)]
struct Live {
    templates: HashMap<Id, Pair>,
    instances: HashMap<Id, Pair>,
    static_instances: HashMap<Id, (Pair, Arc<FixtureOrigin>)>,
    boots: HashMap<Id, Slot>,
    /// VMs with a registered, not yet joined fixture worker.
    working: HashSet<Id>,
    /// Per-VM scoped cancellation tokens for live snapshot copy workers.
    snapshot_cancels: HashMap<Id, Shutdown>,
    /// Static VMs whose boot release this fixture refuses to prove.
    stuck: HashSet<Id>,
    /// VMs whose next stop simulates a failed graceful powerdown followed
    /// by safe force-release (typed dirty disposition).
    dirty_stop: HashSet<Id>,
    /// A removed Boot remains charged until its peer and guest joins succeed.
    /// A timeout or failed join leaves the fixture unable to prove release.
    release_pending: HashSet<Id>,
    /// TEST VMs whose expiry graceful stop fails so force-reap must run.
    force_reap_only: HashSet<Id>,
    /// Last classified fixture boot failure for this VM. Cleared when a
    /// later start settles successfully.
    boot_failures: HashMap<Id, FixtureBootStage>,
}

/// Injected snapshot copy faults, consumed by the next snapshot copy.
#[derive(Clone, Copy)]
pub(super) enum SnapshotFault {
    FailBeforeCreate,
    FailAfterDiskIdentified,
    FailAfterDiskAttemptNoId,
    FailAfterVarsAttemptNoId,
    FailAfterFlushBeforeCommit,
    OrphanPanicAfterIdentified,
    OrphanPanicAfterDiskOnly,
    HoldBeforeCreate,
}

/// Injected static copy faults, consumed by the next static create.
#[derive(Clone, Copy)]
pub(super) enum StaticFault {
    /// The disk leaf is written, then the VARS copy fails. The worker
    /// disposes of its own identified disk only when `dispose` is set.
    AfterDisk { dispose: bool },
    /// The disk leaf is written and the VARS write is interrupted after
    /// creating a partial file whose identity is not captured.
    Interrupted,
    /// Both leaves are written, then the disk moves aside and an
    /// identical replacement takes its slot before the first boot.
    ReplaceBeforeBoot,
}

pub(super) struct Fixture {
    static_compose: bool,
    jobs: JoinSet<Result<()>>,
    snapshot_jobs: JoinSet<Result<()>>,
    live: Arc<Mutex<Live>>,
    live_changed: Arc<std::sync::Condvar>,
    handle: tokio::runtime::Handle,
    origins: Arc<Mutex<HashMap<Id, Arc<FixtureOrigin>>>>,
    artifacts: Artifacts,
    build_hold: Option<Arc<Notify>>,
    script_hold: Option<Arc<Notify>>,
    static_hold: Option<Arc<Notify>>,
    static_fault: Option<StaticFault>,
    windows_recipe: bool,
    pub(super) snapshot_test_media: bool,
    host: HostObservation,
    pub(super) host_observer: Option<Arc<dyn Fn() -> HostObservation + Send + Sync>>,
    pub(super) snapshot_hold: Option<(Arc<Notify>, Arc<Notify>)>,
    pub(super) snapshot_fault: Option<SnapshotFault>,
    pub(super) skip_restore_map_update: bool,
    /// A cancelled build worker reports failure, to witness drain errors.
    fail_cancelled: bool,
    failed: bool,
    snapshot_worker_failed: bool,
    /// Shared with each [`FixtureOrigin`]. Tests store milliseconds here
    /// to delay the TLS client before it connects. Zero does not wait.
    probe_delay_ms: Arc<AtomicU64>,
}

pub(super) struct FixtureDrain {
    jobs: JoinSet<Result<()>>,
    snapshot_jobs: JoinSet<Result<()>>,
    live: Arc<Mutex<Live>>,
    failed: bool,
}

impl FixtureDrain {
    pub(super) async fn join(mut self) -> Result<Self> {
        while let Some(result) = self.jobs.join_next().await {
            self.failed |= !matches!(result, Ok(Ok(())));
        }
        while let Some(result) = self.snapshot_jobs.join_next().await {
            self.failed |= !matches!(result, Ok(Ok(())));
        }
        ensure!(!self.failed, "fixture job failed");
        Ok(self)
    }

    /// Release idle boots once every worker holding a slot is joined.
    pub(super) async fn release(self) -> Result<()> {
        let (boots, release_pending) = {
            let mut live = self.live.lock().unwrap();
            (
                std::mem::take(&mut live.boots),
                !live.release_pending.is_empty(),
            )
        };
        for slot in boots.into_values() {
            if let Slot::Idle(boot) = slot {
                (*boot).release().await?;
            }
        }
        ensure!(!release_pending, "fixture boot release unconfirmed");
        Ok(())
    }
}

impl Fixture {
    fn new(root: &Path, origins: Arc<Mutex<HashMap<Id, Arc<FixtureOrigin>>>>) -> Self {
        Self {
            static_compose: false,
            jobs: JoinSet::new(),
            snapshot_jobs: JoinSet::new(),
            live: Arc::new(Mutex::new(Live::default())),
            live_changed: Arc::new(std::sync::Condvar::new()),
            handle: tokio::runtime::Handle::current(),
            origins,
            artifacts: Artifacts(Arc::new(FixtureCustody::open(root).unwrap())),
            build_hold: None,
            script_hold: None,
            static_hold: None,
            static_fault: None,
            windows_recipe: false,
            snapshot_test_media: false,
            host: HOST,
            host_observer: None,
            snapshot_hold: None,
            snapshot_fault: None,
            skip_restore_map_update: false,
            fail_cancelled: false,
            failed: false,
            snapshot_worker_failed: false,
            probe_delay_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn boot_failure_stage(&self, vm: Id) -> Option<&'static str> {
        self.live
            .lock()
            .unwrap()
            .boot_failures
            .get(&vm)
            .copied()
            .map(FixtureBootStage::label)
    }

    pub(super) fn ready(&self, vm: Id) -> bool {
        self.live.lock().unwrap().boots.contains_key(&vm)
    }

    pub(super) fn worker_active(&self, vm: Id) -> bool {
        self.live.lock().unwrap().working.contains(&vm)
    }

    pub(super) fn publish_origin(&self, vm: Id) -> Option<Origin> {
        let live = self.live.lock().unwrap();
        match live.boots.get(&vm) {
            Some(Slot::Idle(boot)) => boot.publish_origin.clone(),
            _ => None,
        }
    }

    fn watch_publication_origin(&self, vm: Id) -> (Origin, Shutdown) {
        let mut live = self.live.lock().unwrap();
        let Some(Slot::Idle(boot)) = live.boots.get_mut(&vm) else {
            panic!("expected settled static boot");
        };
        let origin = boot.publish_origin.as_mut().unwrap();
        let watch = Shutdown::default();
        origin.retired = crate::vm::runtime::publication::Retirement::on_route(watch.clone());
        (origin.clone(), watch)
    }

    pub(super) fn web_ready(&self, vm: Id) -> bool {
        let live = self.live.lock().unwrap();
        match live.boots.get(&vm) {
            Some(Slot::Idle(boot)) => boot.origin.as_ref().is_some_and(|claim| claim.verify()),
            Some(Slot::Exchanging) => live.static_instances.contains_key(&vm),
            None => false,
        }
    }

    pub(super) fn reaper(&self) -> FixtureReaper {
        FixtureReaper {
            after_selection: Default::default(),
            live: self.live.clone(),
            live_changed: self.live_changed.clone(),
            handle: self.handle.clone(),
            custody: self.artifacts.0.clone(),
        }
    }

    fn reap(&mut self) {
        while let Some(result) = self.jobs.try_join_next() {
            self.failed |= !matches!(result, Ok(Ok(())));
        }
        // Snapshot worker failures or panics are preserved for shutdown
        // evidence, while leaving same-process foreground SDK available
        // once the reaper reconciles the orphaned durable intent.
        while let Some(result) = self.snapshot_jobs.try_join_next() {
            self.snapshot_worker_failed |= !matches!(result, Ok(Ok(())));
        }
    }

    pub(super) fn take_jobs(&mut self) -> FixtureDrain {
        FixtureDrain {
            jobs: std::mem::take(&mut self.jobs),
            snapshot_jobs: std::mem::take(&mut self.snapshot_jobs),
            live: self.live.clone(),
            failed: self.failed || self.snapshot_worker_failed,
        }
    }

    pub(super) fn snapshot(
        &mut self,
        inventory: &VmInventory,
        action: i64,
        mutation: Mutation,
        mut route: Option<runtime::publication::SnapshotRoute>,
    ) -> Outcome<Value> {
        self.reap();
        let Mutation {
            key,
            id: vm,
            work: Work::Snapshot(request),
        } = mutation
        else {
            unreachable!("snapshot mutation");
        };
        if self.failed {
            return Err(STATE_UNAVAILABLE);
        }
        let controller = &inventory.supervisor.controller;
        let mut registry = self.live.lock().unwrap();
        if registry.release_pending.contains(&vm)
            || registry.working.contains(&vm)
            || registry.boots.contains_key(&vm)
        {
            return inventory.refuse(action, Some(vm), Refusal::SnapshotOfflineRequired.into());
        }
        if let Some(route) = route.as_mut()
            && let Some((generation, epoch)) = controller.active_release_epoch(vm, true)?
        {
            // Independent local-origin release proof: no fixture boot or
            // live origin listener exists for this exact generation/epoch.
            route.bind_origin_release(generation, epoch);
        }
        let (work, worker, operation) = match controller.admit_snapshot(
            &inventory.principal,
            key,
            vm,
            action,
            &request,
            route.as_ref(),
            self.host,
            RESOURCES,
        )? {
            Ok(work) => work,
            Err(reason) => return inventory.refuse(action, Some(vm), reason.into()),
        };
        if work.candidate.is_none() {
            let reaper = self.reaper();
            drop(registry);
            let controller = controller.clone();
            self.snapshot_jobs.spawn(async move {
                // Transient SQL settlement failures keep claims armed for
                // the periodic reaper to retry after backoff.
                let _ = controller.sweep_with(&reaper, &*reaper.custody);
                Ok(())
            });
        } else {
            let artifacts = self.artifacts.clone();
            let cancel = inventory.supervisor.cancel.clone();
            let vm_cancel = Shutdown::default();
            let controller = controller.clone();
            registry.working.insert(vm);
            registry.snapshot_cancels.insert(vm, vm_cancel.clone());
            let working = Working(self.live.clone(), self.live_changed.clone(), vm);
            let host = self.host;
            let host_observer = self
                .host_observer
                .clone()
                .unwrap_or_else(|| Arc::new(move || host));
            let hold = self.snapshot_hold.take();
            let fault = self.snapshot_fault.take();
            let skip_map_update = self.skip_restore_map_update;
            self.snapshot_jobs.spawn(async move {
                let _working = working;
                let copied = copy_fixture_snapshot(
                    &artifacts,
                    &controller,
                    &work,
                    &worker,
                    route.as_ref(),
                    host_observer,
                    hold,
                    fault,
                    &cancel,
                    &vm_cancel,
                )
                .await;
                match copied {
                    Ok(pair) if work.action == 6 && !skip_map_update => {
                        let mut live = _working.0.lock().unwrap();
                        if work.is_static {
                            if let Some((current, _)) = live.static_instances.get_mut(&vm) {
                                *current = pair;
                            }
                        } else {
                            live.instances.insert(vm, pair);
                        }
                    }
                    Err(leaves) => controller.fail_snapshot_copy(&worker, &work, leaves)?,
                    _ => {}
                }
                Ok(())
            });
        }
        Ok(receipt(operation.id, None))
    }

    pub(super) fn admit(
        &mut self,
        inventory: &VmInventory,
        action: i64,
        mutation: Mutation,
        digest: Option<[u8; 32]>,
    ) -> Outcome<Value> {
        self.reap();
        if self.failed {
            return Err(STATE_UNAVAILABLE);
        }
        if self.jobs.len() >= 8 {
            return inventory.refuse(action, mutation.vm(), Refusal::PendingFull.into());
        }
        if let Work::Script(..) = mutation.work {
            // The controller already proved a running owned generation
            // with no pending operation; this checks the live channel.
            match self.live.lock().unwrap().boots.get(&mutation.id) {
                Some(Slot::Idle(_)) => {}
                Some(Slot::Exchanging) => {
                    return inventory.refuse(action, mutation.vm(), Refusal::Busy.into());
                }
                None => return inventory.refuse(action, mutation.vm(), NOT_READY),
            }
        }
        let controller = inventory.supervisor.controller.clone();
        let cancel = inventory.supervisor.cancel.clone();
        let principal = &inventory.principal;
        let Mutation { key, id, work } = mutation;
        let live = self.live.clone();
        let artifacts = self.artifacts.clone();
        let mut registry = self.live.lock().unwrap();
        if registry.release_pending.contains(&id) {
            return inventory.refuse(action, Some(id), Refusal::CleanupUnconfirmed.into());
        }
        let (operation, vm) = match work {
            Work::Build => {
                let recipe = hex::encode(id);
                let web = id == WEB_RECIPE_ID
                    || inventory.supervisor.recipes[3].is_some_and(|(recipe, _)| recipe == id);
                let windows = id == Controller::windows_recipe_id();
                let snapshot_image = self.snapshot_test_media;
                let (retained, transient) = if web {
                    (WEB_RETAINED, WEB_TRANSIENT)
                } else if windows && snapshot_image {
                    (WEB_RETAINED, WINDOWS_TRANSIENT)
                } else if windows {
                    (RETAINED, WINDOWS_TRANSIENT)
                } else if snapshot_image {
                    (WEB_RETAINED, WEB_TRANSIENT)
                } else {
                    (RETAINED, TRANSIENT)
                };
                let spec = BuildRequest {
                    principal,
                    key,
                    recipe: &recipe,
                    digest: digest.ok_or(NOT_FOUND)?,
                    retained,
                    transient,
                };
                let (slots, worker, reference) =
                    match controller.admit_build(spec, HOST, RESOURCES, |template, slots| {
                        let (saved, [disk, vars]) = *registry.templates.get(&template)?;
                        if saved != slots {
                            return None;
                        }
                        artifacts.verify(slots.disk, disk).ok()?;
                        artifacts.verify(slots.vars, vars).ok()?;
                        Some([disk, vars])
                    })?? {
                        BuildAdmission::Fresh(slots, worker, reference) => {
                            (*slots, worker, reference)
                        }
                        BuildAdmission::Existing(reference) => {
                            return Ok(receipt(reference.id, None));
                        }
                    };
                let principal = principal.clone();
                let digest = spec.digest;
                let hold = self.build_hold.take();
                let fail_cancelled = self.fail_cancelled;
                self.jobs.spawn(async move {
                    if !released(hold, &cancel).await {
                        controller.fail_build(&worker, slots, true)?;
                        ensure!(!fail_cancelled, "fixture worker failed");
                        return Ok(());
                    }
                    let spec = BuildRequest {
                        principal: &principal,
                        key,
                        recipe: &recipe,
                        digest,
                        retained,
                        transient,
                    };
                    if windows {
                        let mut registry = live.lock().unwrap();
                        let sealed = controller.finish_windows_fixture_build(
                            spec,
                            (slots, worker, reference),
                            &|slot, bytes| {
                                if snapshot_image && slot == slots.pair.disk {
                                    artifacts.stage(slot, &fixture_qcow2())
                                } else {
                                    artifacts.stage(slot, bytes)
                                }
                            },
                            &|slot, proof| artifacts.verify(slot, proof),
                            &|slot, proof| artifacts.remove(slot, proof),
                        )?;
                        registry.templates.insert(slots.id, sealed);
                        return Ok(());
                    }
                    let [disk, vars, seed, overlay, verify_vars] = [
                        slots.pair.disk,
                        slots.pair.vars,
                        slots.seed,
                        slots.verification.disk,
                        slots.verification.vars,
                    ];
                    let mut proof = Vec::new();
                    for slot in [disk, vars, seed, overlay, verify_vars] {
                        let file = if (web || snapshot_image) && slot == disk {
                            artifacts.stage(slot, &fixture_qcow2())?
                        } else {
                            artifacts.write(slot)?
                        };
                        controller.build_evidence(
                            &worker,
                            slots.id,
                            &[(slot, None), (slot, Some(file))],
                        )?;
                        proof.push(file);
                    }
                    for (slot, file) in [seed, overlay, verify_vars].into_iter().zip(&proof[2..]) {
                        artifacts.remove(slot, *file)?;
                    }
                    let pair = [proof[0], proof[1]];
                    let mut registry = live.lock().unwrap();
                    ensure!(
                        controller.finish_build(&worker, slots, spec, pair)? == Status::Succeeded,
                        "fixture build interrupted"
                    );
                    registry.templates.insert(slots.id, (slots.pair, pair));
                    Ok(())
                });
                return Ok(receipt(reference.id, None));
            }
            Work::StaticCreate(ref name) => {
                use crate::vm::static_web::FullCopyReservation;
                let (golden, proof) = registry
                    .templates
                    .get(&id)
                    .copied()
                    .ok_or(STATE_UNAVAILABLE)?;
                let disk = FullCopyReservation {
                    qcow2_bytes: proof[0].pin.size,
                    qcow2_growth_bytes: 1 << 20,
                    vars_bytes: proof[1].pin.size,
                    staging_bytes: 65_536,
                    metadata_bytes: 4096,
                }
                .checked_claim()
                .ok_or(Fault::new("disk"))?;
                let binding = crate::store::vm::Binding {
                    principal,
                    key,
                    subject: static_subject(id, name),
                    action,
                };
                let (vm, slots, worker, reference) = match controller.admit_static(
                    binding,
                    name,
                    id,
                    (golden, proof),
                    (
                        WEB_DIGEST,
                        inventory
                            .supervisor
                            .static_selection()
                            .and_then(|selected| selected.fixture_evidence()),
                    ),
                    disk,
                    self.host,
                    RESOURCES,
                )? {
                    Ok(admitted) => admitted,
                    Err(reason) => return inventory.refuse(action, None, reason.into()),
                };
                let hold = self.static_hold.take();
                let fault = self.static_fault.take();
                let origins = self.origins.clone();
                let probe_delay_ms = self.probe_delay_ms.clone();
                self.jobs.spawn(async move {
                    let copied = if released(hold, &cancel).await {
                        copy_and_provision(
                            &artifacts,
                            (golden, proof),
                            slots,
                            fault,
                            &cancel,
                            probe_delay_ms,
                        )
                        .await
                    } else {
                        // Cancelled before any effect on the candidate.
                        Err(CopyFailure::untouched(FailureReason::Cancelled))
                    };
                    let outcome = copied
                        .as_ref()
                        .map(|(pair, _)| *pair)
                        .map_err(|failure| *failure);
                    let mut registry = live.lock().unwrap();
                    let status = controller.finish_static(&worker, slots, outcome)?;
                    if status == Status::Succeeded
                        && let Ok((pair, origin)) = copied
                    {
                        let origin = Arc::new(origin);
                        origins
                            .lock()
                            .unwrap()
                            .insert(slots.disk.generation, origin.clone());
                        registry
                            .static_instances
                            .insert(vm, ((slots, pair), origin));
                    }
                    Ok(())
                });
                return Ok(receipt(reference.id, None));
            }
            Work::Create(ttl) => {
                // The controller precheck proved the sealed template.
                let (golden, proof) = registry
                    .templates
                    .get(&id)
                    .copied()
                    .ok_or(STATE_UNAVAILABLE)?;
                artifacts.verify(golden.disk, proof[0])?;
                artifacts.verify(golden.vars, proof[1])?;
                let snapshot_image = self.snapshot_test_media;
                let request = Request {
                    principal,
                    request_id: key,
                    vm: [0; 16],
                    disk: if snapshot_image {
                        WEB_RETAINED
                    } else {
                        RETAINED
                    },
                    operation: Operation::Clone {
                        template: id,
                        lease_seconds: Some(ttl),
                    },
                };
                let (vm, slots, worker, reference) = match controller
                    .admit_linked_clone(request, HOST, RESOURCES, golden, proof)??
                {
                    CloneAdmission::Fresh(vm, slots, worker, reference) => {
                        (vm, slots, worker, reference)
                    }
                    CloneAdmission::Existing(reference) => {
                        return Ok(receipt(
                            reference.id,
                            controller
                                .operation_status(principal, reference.id)??
                                .expires_at_ms,
                        ));
                    }
                };
                let expires = controller
                    .operation_status(principal, reference.id)??
                    .expires_at_ms;
                self.jobs.spawn(async move {
                    let disk = if snapshot_image {
                        artifacts.stage(slots.disk, &fixture_snapshot_overlay(golden.disk))?
                    } else {
                        artifacts.write(slots.disk)?
                    };
                    let pair = [disk, artifacts.write(slots.vars)?];
                    let mut registry = live.lock().unwrap();
                    ensure!(
                        controller.finish_linked_clone(&worker, slots, Some(pair))?
                            == Status::Succeeded,
                        "fixture clone interrupted"
                    );
                    registry.instances.insert(vm, (slots, pair));
                    Ok(())
                });
                return Ok(receipt(reference.id, expires));
            }
            Work::Extend(ttl) => {
                let end = controller.extend_lease(principal, id, key, ttl)??;
                let replay = controller
                    .foreground_replay(principal, key, Subject::Vm(id), Action::Extend as i64)??
                    .ok_or(STATE_UNAVAILABLE)?;
                return Ok(receipt(replay.operation.id, Some(end)));
            }
            Work::Publish | Work::Unpublish | Work::Snapshot(_) => {
                unreachable!("separate mutation admission")
            }
            Work::Start => (Operation::Start, id),
            Work::Stop => (Operation::Stop, id),
            Work::Script(ref script, seconds) => (
                Operation::Script {
                    script,
                    timeout_seconds: u64::from(seconds),
                },
                id,
            ),
        };
        let request = Request {
            principal,
            request_id: key,
            vm,
            operation,
            disk: DiskClaim::default(),
        };
        if matches!(work, Work::Start) {
            if !controller
                .foreground_static_rows(principal, Some(vm), None, 1)?
                .is_empty()
            {
                // Always rehydrate the committed pair from durable custody
                // records, preserving host-side FixtureOrigin trust when
                // already loaded in this process.
                match controller.static_custody(principal, vm)? {
                    Some((slots, evidence, origin_generation)) => {
                        let origin = registry
                            .static_instances
                            .get(&vm)
                            .filter(|(_, existing)| existing.generation == origin_generation)
                            .map(|(_, existing)| existing.clone())
                            .or_else(|| {
                                self.origins
                                    .lock()
                                    .unwrap()
                                    .get(&origin_generation)
                                    .cloned()
                            })
                            .map(Ok)
                            .unwrap_or_else(|| {
                                let origin = Arc::new(FixtureOrigin::with_probe_delay(
                                    origin_generation,
                                    self.probe_delay_ms.clone(),
                                )?);
                                self.origins
                                    .lock()
                                    .unwrap()
                                    .insert(origin_generation, origin.clone());
                                Ok::<_, anyhow::Error>(origin)
                            })
                            .map_err(|_| STATE_UNAVAILABLE)?;
                        registry
                            .static_instances
                            .insert(vm, ((slots, evidence), origin));
                    }
                    None => {
                        return inventory.refuse(action, Some(vm), Refusal::NotReady.into());
                    }
                }
            } else if controller.has_test_generation(principal, vm)? {
                // Always rehydrate the committed TEST pair from durable
                // custody records so reopen or crash-after-commit never
                // bypasses paired file verification before boot.
                match controller.test_custody(principal, vm)? {
                    Some(pair) => {
                        registry.instances.insert(vm, pair);
                    }
                    None => {
                        return inventory.refuse(action, Some(vm), Refusal::NotReady.into());
                    }
                }
            }
        }
        let mut worker = match controller.admit(request, self.host, RESOURCES)? {
            Admission::Admitted(worker) => worker,
            Admission::Existing(prior) => {
                return Ok(receipt(
                    controller.foreground_operation_ref(principal, prior.activity_id)?,
                    None,
                ));
            }
            Admission::Refused(reason) => return Err(reason.into()),
        };
        let activity = worker.activity_id();
        let operation_id = controller.foreground_operation_ref(principal, activity)?;
        // Registered synchronously with the committed admission; the
        // guard leaves the reaper's offline proof closed until joined.
        registry.working.insert(vm);
        let working = Working(live.clone(), self.live_changed.clone(), vm);
        match work {
            Work::Start => {
                let controller = controller.clone();
                let static_pair = registry.static_instances.get(&vm).cloned();
                let test_pair = registry.instances.get(&vm).copied();
                let writer_epoch = operation_id;
                self.jobs.spawn(async move {
                    let _working = working;
                    let boot = match static_pair {
                        Some((pair, identity)) => {
                            Boot::start_static(&artifacts, pair, &identity, &cancel).await
                        }
                        None => {
                            let verified = test_pair
                                .map(|(slots, [disk, vars])| {
                                    artifacts.verify(slots.disk, disk)?;
                                    artifacts.verify(slots.vars, vars)
                                })
                                .transpose();
                            match verified {
                                Ok(_) => Boot::start(&cancel).await.map_err(|_| {
                                    FixtureBootFault::at(FixtureBootStage::QmpGuestReadiness)
                                }),
                                Err(_) => Err(FixtureBootFault::at(FixtureBootStage::ArtifactHold)),
                            }
                        }
                    };
                    match boot {
                        Ok(mut boot) => {
                            boot.writer_epoch = writer_epoch;
                            // Publish ready only if this worker's settlement
                            // won; a worker that lost to expiry or shutdown
                            // is reaped without a ready boot.
                            let settled = {
                                let mut registry = live.lock().unwrap();
                                let status = controller.finish(&worker, Completion::Succeeded)?;
                                if status == Status::Succeeded {
                                    registry.boot_failures.remove(&vm);
                                    registry.boots.insert(vm, Slot::Idle(Box::new(boot)));
                                    None
                                } else {
                                    Some(boot)
                                }
                            };
                            if let Some(boot) = settled {
                                boot.release().await?;
                            }
                        }
                        Err(fault) => {
                            {
                                let mut registry = live.lock().unwrap();
                                match fault.stage {
                                    Some(stage) => {
                                        registry.boot_failures.insert(vm, stage);
                                    }
                                    None => {
                                        registry.boot_failures.remove(&vm);
                                    }
                                }
                            }
                            controller.finish_with_cause(
                                &worker,
                                Completion::CleanupUnconfirmed,
                                Some(FailureReason::BootFailed),
                            )?;
                        }
                    }
                    Ok(())
                });
            }
            Work::Stop => {
                let boot = match registry.boots.remove(&vm) {
                    Some(Slot::Idle(boot)) => Some(*boot),
                    Some(Slot::Exchanging) | None => None,
                };
                let writer_epoch = boot.as_ref().map(|boot| boot.writer_epoch);
                let dirty = registry.dirty_stop.remove(&vm);
                if let Some(origin) = boot.as_ref().and_then(|boot| boot.publish_origin.as_ref()) {
                    origin.retired.retire();
                }
                let pair = registry
                    .static_instances
                    .get(&vm)
                    .map(|(pair, _)| *pair)
                    .or_else(|| registry.instances.get(&vm).copied());
                let supervisor = inventory.supervisor.clone();
                let controller = controller.clone();
                let selected_static = self.static_compose;
                self.jobs.spawn(async move {
                    let _working = working;
                    let local = supervisor.publisher.stop_local(Some(vm)).await;
                    if selected_static {
                        supervisor.publisher.retire_boot(&controller, vm).await?;
                    }
                    if dirty && let Some(boot) = boot {
                        boot.release().await?;
                        if local {
                            match pair.map(|pair| artifacts.released_pair(pair)).transpose() {
                                Ok(Some((held, pair))) => {
                                    let mut live = live.lock().unwrap();
                                    controller.finish_fixture_stop(
                                        &worker,
                                        vm,
                                        writer_epoch.unwrap_or([0; 16]),
                                        Some(pair),
                                        runtime::StopDisposition::DirtyRelease,
                                    )?;
                                    if let Some((current, _)) = live.static_instances.get_mut(&vm) {
                                        *current = pair;
                                    } else {
                                        live.instances.insert(vm, pair);
                                    }
                                    drop(held);
                                }
                                Ok(None) => {
                                    controller.finish_fixture_stop(
                                        &worker,
                                        vm,
                                        writer_epoch.unwrap_or([0; 16]),
                                        None,
                                        runtime::StopDisposition::DirtyRelease,
                                    )?;
                                }
                                Err(_) => {
                                    controller.finish_with_cause(
                                        &worker,
                                        Completion::CleanupUnconfirmed,
                                        Some(FailureReason::DirtyStop),
                                    )?;
                                }
                            }
                            return Ok(());
                        }
                        controller.finish_with_cause(
                            &worker,
                            Completion::CleanupUnconfirmed,
                            Some(FailureReason::DirtyStop),
                        )?;
                        anyhow::bail!("publication stop unconfirmed");
                    }
                    // A failed powerdown is a known dirty stop; a missing
                    // boot leaves the cause unknown.
                    let (completion, cause) = match boot {
                        Some(boot) => match boot.stop().await {
                            Ok(()) => (Completion::Succeeded, None),
                            Err(_) => (
                                Completion::CleanupUnconfirmed,
                                Some(FailureReason::DirtyStop),
                            ),
                        },
                        None => (Completion::CleanupUnconfirmed, None),
                    };
                    if local && completion == Completion::Succeeded {
                        match pair.map(|pair| artifacts.released_pair(pair)).transpose() {
                            Ok(Some((held, pair))) => {
                                let mut live = live.lock().unwrap();
                                if controller.finish_fixture_stop(
                                    &worker,
                                    vm,
                                    writer_epoch.unwrap_or([0; 16]),
                                    Some(pair),
                                    runtime::StopDisposition::CleanRelease,
                                )? == Status::Succeeded
                                {
                                    if let Some((current, _)) = live.static_instances.get_mut(&vm) {
                                        *current = pair;
                                    } else {
                                        live.instances.insert(vm, pair);
                                    }
                                }
                                drop(held);
                            }
                            Ok(None) => {
                                controller.finish_fixture_stop(
                                    &worker,
                                    vm,
                                    writer_epoch.unwrap_or([0; 16]),
                                    None,
                                    runtime::StopDisposition::CleanRelease,
                                )?;
                            }
                            Err(_) => {
                                controller.finish_with_cause(
                                    &worker,
                                    Completion::CleanupUnconfirmed,
                                    Some(FailureReason::CleanupUnconfirmed),
                                )?;
                            }
                        }
                    } else {
                        controller.finish_with_cause(&worker, completion, cause)?;
                    }
                    if local {
                        Ok(())
                    } else {
                        anyhow::bail!("publication stop unconfirmed")
                    }
                });
            }
            Work::Script(script, seconds) => {
                let Some(Slot::Idle(boot)) = registry.boots.insert(vm, Slot::Exchanging) else {
                    unreachable!("idle channel checked under the fixture gate");
                };
                let mut boot = *boot;
                let hold = self.script_hold.take();
                let supervisor = inventory.supervisor.clone();
                worker.extend_deadline_for_test(Duration::from_secs(6));
                let controller = controller.clone();
                self.jobs.spawn(async move {
                    let _working = working;
                    let result = if released(hold, &cancel).await {
                        boot.channel.run_script(&cancel, script, seconds).await.ok()
                    } else {
                        None
                    };
                    let result = result.and_then(|(status, code)| guest_result(status, code));
                    // A trustworthy result that won settlement returns the
                    // exchange slot; anything else retires the boot.
                    let retired = match result {
                        Some(result) => {
                            let mut registry = live.lock().unwrap();
                            let status = controller.finish_script(&worker, result)?;
                            if matches!(status, Status::Succeeded | Status::Failed) {
                                registry.boots.insert(vm, Slot::Idle(Box::new(boot)));
                                None
                            } else {
                                registry.boots.remove(&vm);
                                Some(boot)
                            }
                        }
                        None => {
                            // The guest result was lost: execution unknown.
                            live.lock().unwrap().boots.remove(&vm);
                            controller.finish_with_cause(
                                &worker,
                                Completion::CleanupUnconfirmed,
                                Some(FailureReason::ExecutionUnknown),
                            )?;
                            Some(boot)
                        }
                    };
                    if let Some(boot) = retired {
                        if let Some(origin) = &boot.publish_origin {
                            origin.retired.retire();
                        }
                        supervisor.publisher.stop_local(Some(vm)).await;
                        boot.release().await?;
                    }
                    Ok(())
                });
            }
            _ => unreachable!("handled before VM admission"),
        }
        Ok(receipt(
            controller.foreground_operation_ref(principal, activity)?,
            None,
        ))
    }
}
