#[cfg(all(windows, target_arch = "x86_64"))]
use super::selected_static;
#[cfg(test)]
use super::tests;
use super::{
    Connection, Controller, ForegroundClock, Gate, Id, NativeRefusal, Publication, Shutdown,
    Supervisor, VmInventory, VmRuntimeProfile, WEB_RECIPE_ID, compose, compose_backup, runtime,
};
use crate::{
    config::TestVms,
    vm::{MonotonicReaperTicks, VmController, VmPolicy, reaper, runtime::publication::Drained},
};
use ring::hmac;
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

impl Supervisor {
    pub(super) fn has_selected_test(&self) -> bool {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            self.selected_test.is_some()
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            false
        }
    }

    pub(crate) fn open(
        root: &Path,
        mut profile: TestVms,
        custody: Arc<crate::config::VmCustody>,
    ) -> anyhow::Result<Arc<Self>> {
        let reason = if !profile.enabled {
            NativeRefusal::Disabled
        } else if cfg!(all(windows, target_arch = "x86_64")) {
            NativeRefusal::QualificationMissing
        } else {
            NativeRefusal::UnsupportedPlatform
        };
        let policy = profile.policy();
        let recipe = profile.recipe()?;
        custody.verify()?;
        let static_enabled = profile.has_static_compose();
        let mut supervisor = Self::new(
            root,
            policy,
            ForegroundClock {
                #[cfg(test)]
                utc: None,
            },
            recipe,
            reason,
            profile.runtime.take(),
        )?;
        let state = Arc::get_mut(&mut supervisor)
            .ok_or_else(|| anyhow::anyhow!("VM supervisor shared before open"))?;
        #[cfg(all(windows, target_arch = "x86_64"))]
        if custody.has_compose_root() {
            *state
                .compose
                .secrets
                .get_mut()
                .map_err(|_| anyhow::anyhow!("Compose custody unavailable"))? = Some(Arc::new(
                crate::vm::compose_secrets::Dpapi::new(custody.clone()),
            ));
        }
        // The static enrollment transaction is bound to the selected recipe.
        if !static_enabled && !profile.compose_releases.is_empty() {
            let enrollments = std::mem::take(&mut profile.compose_releases)
                .into_iter()
                .map(compose::ReleaseInput::enroll)
                .collect::<anyhow::Result<Vec<_>>>()?;
            custody.verify()?;
            crate::store::vm::compose::enroll(state.controller.compose_store(), &enrollments)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if profile.enabled {
            state.install_test();
        }
        state.recipes[1] = Some((WEB_RECIPE_ID, None));
        state.recipes[2].get_or_insert((Controller::windows_recipe_id(), None));
        if static_enabled {
            #[cfg(all(windows, target_arch = "x86_64"))]
            let selected = state
                .selected_test
                .as_ref()
                .ok_or(state.native_refusal)
                .and_then(|m4| selected_static::SelectedStatic::open(&custody, m4));
            #[cfg(not(all(windows, target_arch = "x86_64")))]
            let selected = Err(NativeRefusal::UnsupportedPlatform);
            custody.verify()?;
            state.install_static_selection(selected)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            state.static_egress = profile.take_static_egress();
            if let Some(Ok(selection)) = &state.selected_static {
                selection.enroll_runtime(
                    state.controller.compose_store(),
                    &mut state.compose_backup,
                    &state.static_egress,
                    &mut profile,
                    &custody,
                )?;
            }
            state.static_private_routes = profile.take_static_private_routes();
        }
        state.custody = Some(custody);
        let gate = state
            .gate
            .get_mut()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        gate.allow_agent_public_sites = profile.allow_agent_public_sites;
        gate.publish_profile = profile.publication.map(Arc::from);
        Ok(supervisor)
    }

    pub(super) fn new(
        root: &Path,
        policy: VmPolicy,
        clock: ForegroundClock,
        recipe: Option<(Id, [u8; 32])>,
        native_refusal: NativeRefusal,
        runtime: Option<VmRuntimeProfile>,
    ) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(
            !recipe.is_some_and(|(id, _)| id == Controller::windows_recipe_id() || id == WEB_RECIPE_ID),
            "VM recipe ID conflicts with a built-in entry"
        );
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).map_err(|_| anyhow::anyhow!("cursor key unavailable"))?;
        let controller = Arc::new(VmController::open(root, policy, clock)?);
        let host_id = controller.foreground_host_id()?;
        Ok(Arc::new(Self {
            controller,
            gate: Mutex::new(Gate {
                closed: false,
                allow_agent_public_sites: false,
                publish_profile: None,
                publish_jobs: tokio::task::JoinSet::default(),
                compose_jobs: tokio::task::JoinSet::default(),
                test_workers: super::owned_worker::TestWorkers::default(),
                compose_active: Arc::default(),
                #[cfg(test)]
                fixture: None,
                #[cfg(test)]
                drained: None,
                #[cfg(test)]
                installed: None,
            }),
            #[cfg(all(windows, target_arch = "x86_64"))]
            native_runs: super::owned_worker::Registry::default(),
            #[cfg(all(windows, target_arch = "x86_64"))]
            selected_test: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            test_staging: super::owned_worker::Registry::default(),
            #[cfg(all(windows, target_arch = "x86_64"))]
            test_generations: crate::vm::qualification::GenerationGuards::default(),
            #[cfg(all(windows, target_arch = "x86_64"))]
            native_scripts: std::sync::OnceLock::default(),
            fenced: AtomicBool::new(false),
            forced_release: AtomicBool::new(false),
            cancel: Shutdown::default(),
            cursor_key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            host_id,
            recipes: [
                recipe.map(|(id, digest)| (id, Some(digest))),
                None,
                None,
                None,
            ],
            selected_static: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            static_runs: super::owned_worker::Registry::default(),
            #[cfg(all(windows, target_arch = "x86_64"))]
            static_private_routes: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            static_egress: crate::vm::public_egress::EgressSelection::default(),
            native_refusal,
            runtime,
            publisher: Publication::default(),
            compose: compose::Host::default(),
            compose_backup: compose_backup::BackupHost::default(),
            vault: std::sync::OnceLock::default(),
            vault_jobs: Mutex::default(),
            #[cfg(test)]
            vault_cleanup_waiting: Mutex::default(),
            #[cfg(test)]
            stall_vault_teardown: Mutex::default(),
            #[cfg(test)]
            stall_vault_acquisition: Mutex::default(),
            #[cfg(test)]
            vault_drain_waiting: Mutex::default(),
            stops: Mutex::default(),
            #[cfg(test)]
            stops_spawned: std::sync::atomic::AtomicUsize::default(),
            #[cfg(test)]
            drain_first_pass: Mutex::new(None),
            #[cfg(test)]
            ticks: Mutex::new(None),
            #[cfg(test)]
            hold: Mutex::new(None),
            #[cfg(test)]
            closed_connections: std::sync::atomic::AtomicUsize::default(),
            custody: None,
            #[cfg(test)]
            stall_recovery: Mutex::new(None),
            #[cfg(test)]
            stall_dispatch: Mutex::new(None),
            #[cfg(test)]
            stall_admission: Mutex::new(None),
            #[cfg(test)]
            stall_sweep: Mutex::new(None),
            #[cfg(test)]
            retire_static_after_lookup: AtomicBool::new(false),
            #[cfg(test)]
            retire_static_in_admission: AtomicBool::new(false),
            #[cfg(test)]
            stall_revoked: Mutex::new(None),
            #[cfg(test)]
            fatal_accept: Mutex::new(None),
        }))
    }

    /// The configured roots still denote the held directories.
    pub(crate) fn verify_roots(&self) -> anyhow::Result<()> {
        match &self.custody {
            Some(custody) => custody.verify(),
            None => anyhow::bail!("VM state root not pinned"),
        }
    }

    pub(crate) async fn wait_for_root_loss(&self) {
        match &self.custody {
            Some(custody) => custody.lost().await,
            None => std::future::pending().await,
        }
    }

    pub(crate) fn connection(self: &Arc<Self>, principal: String) -> Connection {
        Connection(VmInventory {
            supervisor: self.clone(),
            closed: Arc::new(AtomicBool::new(false)),
            principal,
        })
    }

    pub(super) fn lock(&self) -> anyhow::Result<std::sync::MutexGuard<'_, Gate>> {
        self.gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM supervisor unavailable"))
    }

    /// Fence fresh foreground admission at once, without taking any lock, and
    /// signal cancellation. Dispatch samples the fence inside the gate, so an
    /// admission that has not reached its commit refuses as `shutdown`.
    pub(crate) fn fence(&self) {
        self.fenced.store(true, Ordering::SeqCst);
        // The same transition seals publication producers: after it no
        // activation registers, no revocation records a stop obligation and
        // no first DNS transport write passes. It then signals cancellation.
        self.publisher.seal(&self.cancel);
    }

    /// Track every native launch and its checked release until settlement.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn track_release(&self) -> runtime::DrainRelease<'_> {
        runtime::DrainRelease::new(&self.cancel, &self.forced_release)
    }

    /// Whether any live run's shutdown-time checked stop was forced: the
    /// guest ignored or outlasted its powerdown, or its release needed Job
    /// termination or quarantine. Media custody then follows the run's stop
    /// disposition and recovery, never a clean release.
    pub(crate) fn forced_release(&self) -> bool {
        self.forced_release.load(Ordering::SeqCst)
    }

    /// The close barrier: fence, then close foreground admission, then
    /// controller admission. The same gate covers request cancellation
    /// sampling and the complete `SQLite` commit and worker registration, so
    /// once this returns every admitted operation is tracked.
    pub(crate) fn close(&self) {
        self.fence();
        if let Ok(mut gate) = self.gate.lock() {
            gate.closed = true;
        }
        // A failed close leaves the controller gate poisoned, which already
        // refuses every admission; teardown continues either way.
        let _ = self.controller.close_admission();
    }

    /// [`Supervisor::close`] off the async executor within `bound`. On expiry
    /// the barrier is unresolved: the caller reports an unconfirmed drain and
    /// the blocking close may still finish later.
    pub(crate) async fn close_within(self: &Arc<Self>, bound: Duration) -> anyhow::Result<()> {
        self.fence();
        let supervisor = self.clone();
        let mut task = tokio::task::spawn_blocking(move || supervisor.close());
        if let Ok(result) = tokio::time::timeout(bound, &mut task).await {
            Ok(result?)
        } else {
            // Cancels the close only if it has not started.
            task.abort();
            anyhow::bail!("VM admission close unconfirmed")
        }
    }

    /// Test-only acknowledgement of a fenced fatal accept; see the field.
    #[cfg(test)]
    pub(crate) async fn fatal_accept_observed(&self, stop: &Shutdown) {
        let ack = self.fatal_accept.lock().ok().and_then(|mut ack| ack.take());
        if let Some(ack) = ack {
            let _ = ack.send(());
            stop.cancelled().await;
        }
    }

    pub(super) fn candidate(&self) -> runtime::CandidateRuntime<'_> {
        runtime::CandidateRuntime::new(self.runtime.as_ref())
    }

    /// One bounded reaper turn before the listener is published.
    pub(crate) fn startup_sweep(&self) -> anyhow::Result<()> {
        self.sweep()
    }

    pub(super) fn sweep(&self) -> anyhow::Result<()> {
        #[cfg(test)]
        let _completed = self
            .stall_sweep
            .lock()
            .ok()
            .and_then(|mut stall| stall.take())
            .map(tests::StallHook::enter);
        #[cfg(test)]
        let fixture = self.lock()?.fixture.as_ref().map(tests::Fixture::reaper);
        #[cfg(test)]
        if let Some(reaper) = fixture {
            self.controller.sweep_with(&reaper, &*reaper.custody)?;
            return Ok(());
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(cleanup) = self.test_cleanup() {
            self.controller.sweep_with(&cleanup, &cleanup.custody)?;
            return Ok(());
        }
        self.controller.sweep_once(&self.candidate())?;
        Ok(())
    }

    /// The supervised periodic reaper; the caller cancels and joins it.
    ///
    /// Each turn is the same bounded sweep as the startup sweep, run on the
    /// blocking pool so controller locks and `SQLite` never occupy the
    /// scheduler that drives the teardown deadlines. A turn in progress is
    /// awaited before this returns, so the caller's bounded join covers it;
    /// on expiry the drain is unconfirmed while the turn finishes detached.
    pub(crate) async fn run_reaper(self: &Arc<Self>, stop: &Shutdown) -> anyhow::Result<()> {
        tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(()),
            _ = self.publication_turn() => {}
        }
        #[cfg(test)]
        if let Some(mut ticks) = self.ticks.lock().ok().and_then(|mut ticks| ticks.take()) {
            return self.reaper_turns(&mut ticks, stop).await;
        }
        self.reaper_turns(&mut MonotonicReaperTicks::default(), stop)
            .await
    }

    async fn reaper_turns(
        self: &Arc<Self>,
        ticks: &mut impl reaper::ReaperTick,
        stop: &Shutdown,
    ) -> anyhow::Result<()> {
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return Ok(()),
                more = ticks.next_tick() => {
                    if !more {
                        return Ok(());
                    }
                    tokio::select! {
                        biased;
                        () = stop.cancelled() => return Ok(()),
                        _ = self.publication_turn() => {}
                    }
                    let supervisor = self.clone();
                    let _ = tokio::task::spawn_blocking(move || supervisor.sweep()).await?;
                }
            }
        }
    }

    /// One reaper publication turn. Local ingress closes before any store
    /// write, and the durable intent survives a failed write, so a store or
    /// audit failure here is retried on the next tick instead of ending the
    /// reaper.
    async fn publication_turn(&self) -> bool {
        self.reap_stops();
        self.publisher
            .turn(&self.controller, &self.cancel)
            .await
            .is_ok()
    }

    /// Spawns runners for stop obligations a revocation already recorded.
    /// A runner only executes its obligation: a coalesced or stale runner
    /// finds it claimed or settled, and the final drain services any
    /// obligation whose runner never started.
    pub(super) fn spawn_stops(self: &Arc<Self>, generations: Vec<u64>) {
        if generations.is_empty() {
            return;
        }
        let Ok(mut stops) = self.stops.lock() else {
            return;
        };
        stops.reap(&self.publisher);
        for generation in generations {
            let supervisor = self.clone();
            stops.set.spawn(async move {
                supervisor.publisher.run_stop(generation).await;
            });
            #[cfg(test)]
            self.stops_spawned.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Records and drops completed stop runners.
    pub(super) fn reap_stops(&self) {
        if let Ok(mut stops) = self.stops.lock() {
            stops.reap(&self.publisher);
        }
    }

    /// Cancel and join every admitted worker and its terminal audit write.
    /// The caller has passed the close barrier, so no new worker can be
    /// registered.
    ///
    /// `Err` means the drain is not quiescent: a worker or stop did not
    /// finish, or local ingress is not confirmed down. `Ok` carries whether
    /// the publication then settled cleanly; custody recovery needs only
    /// quiescence.
    pub(crate) async fn drain_workers(&self, bound: Duration) -> anyhow::Result<Drained> {
        let deadline = tokio::time::Instant::now() + bound;
        let (mut publish_jobs, mut compose_jobs, test_workers) = {
            let mut gate = self.lock()?;
            (
                std::mem::take(&mut gate.publish_jobs),
                std::mem::take(&mut gate.compose_jobs),
                std::mem::take(&mut gate.test_workers),
            )
        };
        tokio::time::timeout_at(deadline, async {
            // Local stop only: registrations without a connector belong to
            // workers that have not joined yet. The outcome is decided below.
            self.publisher.stop_local(None).await;
            #[cfg(test)]
            if let Some(passed) = self
                .drain_first_pass
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
            {
                let _ = passed.send(());
            }
            // A worker that returned an error left its durable intent and
            // receipt for reconciliation, which the final turn below performs
            // and reports. A worker that did not finish is a lost completion.
            while let Some(job) = publish_jobs.join_next().await {
                self.publisher.record_join(&job);
            }
            // The fence sealed every stop producer, so the recorded obligations
            // are final: run those whose runner never started and wait for the
            // running ones. Remaining runners then find nothing to do.
            self.publisher.settle_stops().await;
            let mut stops = self
                .stops
                .lock()
                .map(|mut jobs| std::mem::take(&mut *jobs))
                .map_err(|_| anyhow::anyhow!("publication settlement unconfirmed"))?;
            while let Some(job) = stops.set.join_next().await {
                self.publisher.record_join(&job);
            }
            // A deferred stop may have confirmed what the first attempt could
            // not, so the final local state decides.
            let local = self.publisher.stop_local(None).await;
            anyhow::ensure!(
                local && !self.publisher.stop_unconfirmed(),
                "publication settlement unconfirmed"
            );
            while let Some(job) = compose_jobs.join_next().await {
                job??;
            }
            test_workers.join().await?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        #[cfg(test)]
        {
            let jobs = self.lock()?.fixture.as_mut().map(tests::Fixture::take_jobs);
            if let Some(jobs) = jobs {
                let drained = tokio::time::timeout_at(deadline, jobs.join()).await??;
                self.lock()?.drained = Some(drained);
            }
        }
        let vault_succeeded = self.drain_vault_jobs(deadline).await?;
        // Quiescent: every worker and stop joined and local ingress is down.
        // The final reconciliation decides the publication settlement; a
        // remote timeout or failure leaves the intent intact for startup
        // reconciliation and is reported as unconfirmed.
        let publication = self
            .publisher
            .finish(&self.controller, &self.cancel, deadline)
            .await;
        anyhow::ensure!(vault_succeeded, "vault drain unconfirmed");
        Ok(publication)
    }

    /// Final controller recovery, after the reaper and workers are joined,
    /// then one more custody turn. Unresolved custody, including build or
    /// staging quarantine and legacy uncertain rows, is an unconfirmed drain.
    ///
    /// The whole stage, including any fixture release, has one hard deadline.
    /// Running blocking work cannot be cancelled: on expiry this returns
    /// "VM recovery unconfirmed" while the detached task keeps the store and
    /// its lock until it finishes. The foreground executable then exits
    /// nonzero; an in-process caller must not treat the store as quiescent.
    pub(crate) async fn recover(self: &Arc<Self>, bound: Duration) -> anyhow::Result<()> {
        let deadline = tokio::time::Instant::now() + bound;
        let unconfirmed = || anyhow::anyhow!("VM recovery unconfirmed");
        #[cfg(test)]
        {
            let drained = self.lock()?.drained.take();
            if let Some(drained) = drained {
                tokio::time::timeout_at(deadline, drained.release())
                    .await
                    .map_err(|_| unconfirmed())??;
            }
        }
        #[cfg(test)]
        let stall = self
            .stall_recovery
            .lock()
            .ok()
            .and_then(|mut stall| stall.take());
        let supervisor = self.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            let _completed = stall.map(tests::StallHook::enter);
            supervisor.controller.recover_after_drain()?;
            supervisor.sweep()?;
            anyhow::ensure!(
                !supervisor.controller.foreground_custody_uncertain()?,
                "VM release unconfirmed"
            );
            Ok(())
        });
        if let Ok(result) = tokio::time::timeout_at(deadline, &mut task).await {
            result?
        } else {
            // Cancels the recovery only if it has not started.
            task.abort();
            Err(unconfirmed())
        }
    }
}

impl Drop for Supervisor {
    /// Production store users reach the store only through this supervisor,
    /// so the pinned root outlives them all.
    fn drop(&mut self) {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            self.native_scripts.take();
            self.selected_test.take();
        }
        debug_assert!(
            self.custody.is_none()
                || std::thread::panicking()
                || Arc::strong_count(&self.controller) == 1,
            "a VM store user outlived the pinned state root"
        );
    }
}
