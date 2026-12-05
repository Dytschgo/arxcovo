//! Checked process adapter for installer phases, installed health, and the
//! offline image helper. Scope recording and teardown stay on the shared
//! native launch path.

use super::health::{AdmittedProbe, HealthRun, HealthSession, run_health};
use super::{
    Artifact, Boot, BootRelease, Build, BuildRequest, BuildSlots, Clock, CopyAuthority,
    CustodyCheckpoints, Duration, Effects, FailureReason, Finalized, ForegroundQualification, GIB,
    GenerationGuards, HelperSettlement, InstallerReservation, InstallerSettlement, InstallerStage,
    Instant, JOB_CPU_RATE, LaunchRequest, LaunchTarget, LedgerCheckpoints, LedgerDisposal,
    LocalPath, NativeLaunch, NativeRefusal, PATH, PHASE, PairSlots, PendingOperation, Phase,
    PreparedHelper, ProductionWorkspace, Q, ReleasedGeneration, ScriptStatus, Shutdown,
    StagedInstaller, StartCreation, Status, StopDisposition, TEST_JOB_MEMORY, VmController,
    WorkspaceBinding, interrupted, launch, native,
};
use crate::vm::runtime::{DrainRelease, InstallerFailureReason};
use crate::vm::test_issuer::{Intent, NativeTarget, SelectedSource, TestIssuer};
use crate::vm::windows::qualification::recipe::BootReservation;

/// A held installed boot driven by the shared health runner.
struct CheckedHealth<'s, 'a> {
    launch: NativeLaunch<'a>,
    cancel: &'s Shutdown,
    fresh: &'s dyn Fn(Instant) -> Result<Instant, Q>,
    release: &'s DrainRelease<'s>,
    binding: WorkspaceBinding,
    pair: PairSlots,
}

impl<'a> HealthSession for CheckedHealth<'_, 'a> {
    type Release = ReleasedGeneration<'a>;

    fn scope(&self) -> (WorkspaceBinding, PairSlots) {
        (self.binding, self.pair)
    }

    async fn boot(&mut self, ready_by: Instant) -> Result<(), Q> {
        let fresh = self.fresh;
        match self
            .launch
            .boot(self.cancel, ready_by, move || fresh(ready_by))
            .await
        {
            Ok(()) => Ok(()),
            Err(reason) => {
                let (disposition, _) = self.launch.stop_generation(self.cancel, || true).await;
                self.release.checked(disposition);
                Err(reason)
            }
        }
    }

    async fn exchange(
        &mut self,
        probe: AdmittedProbe,
        by: Instant,
    ) -> Result<(ScriptStatus, Option<u32>), Q> {
        let (script, timeout_s) = probe.into_parts();
        let fresh = self.fresh;
        let result =
            Box::pin(
                self.launch
                    .exchange_script(script, timeout_s, by, self.cancel, move || fresh(by)),
            )
            .await;
        if result.is_err() {
            let (disposition, _) = self.launch.stop_generation(self.cancel, || true).await;
            self.release.checked(disposition);
        }
        result
    }

    async fn stop(self) -> Option<ReleasedGeneration<'a>> {
        let (disposition, proof) = self.launch.stop(self.cancel, || true).await;
        self.release.checked(disposition);
        proof
    }
}

/// A settled installer failure keeps its typed deadline or native refusal.
fn installer_refusal(reason: InstallerFailureReason) -> Q {
    match reason {
        InstallerFailureReason::Timeout => NativeRefusal::InstallerDeadlineExpired,
        InstallerFailureReason::Native(refusal) => refusal,
        InstallerFailureReason::Cancelled
        | InstallerFailureReason::Protocol(_)
        | InstallerFailureReason::ReleaseUnverified
        | InstallerFailureReason::ProcessFailed => PHASE,
    }
}

struct Checked<'a, S, C> {
    qualification: &'a ForegroundQualification,
    issuer: &'a TestIssuer<'a, S, C>,
    intent: &'a Intent<'a, S, C>,
    cwd: LocalPath,
    cancel: &'a Shutdown,
    cancelled: &'a dyn Fn() -> bool,
    limits: BuildRequest<'a>,
    release: &'a DrainRelease<'a>,
}

/// Refreshes the selection epoch for post-release and pre-seal checks, riding
/// out transient store-mutex contention without blocking past cancellation or
/// confirmed epoch revocation. Live-child monitors keep single nonblocking
/// samples by calling `issuer.refresh()` directly.
pub(super) fn refresh_pre_seal<S: SelectedSource, C: Clock>(
    issuer: &TestIssuer<'_, S, C>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Instant, Q> {
    crate::vm::test_issuer::retry_contended(
        cancelled,
        &|| issuer.epoch().effects_revoked(),
        || Q::QualificationMissing,
        || issuer.refresh(),
    )
}

impl<S: SelectedSource, C: Clock> Checked<'_, S, C> {
    async fn run_boot_phase<'w>(
        &self,
        mut launch: NativeLaunch<'w>,
        workspace: &'w ProductionWorkspace,
        target: (
            PairSlots,
            crate::vm::qualification_record::RecipeIdentity,
            Phase,
        ),
        deadlines: (Instant, Instant),
    ) -> Result<(ReleasedGeneration<'w>, Option<Finalized>), Q> {
        let (pair, recipe, phase) = target;
        let (ready_by, cutoff) = deadlines;
        let cancel = self.cancel;
        let cancelled = || cancel.is_cancelled();
        let fresh = |by: Instant| -> Result<Instant, Q> {
            launch::check_preparation(by, &cancelled)?;
            let captured = self.issuer.refresh()?;
            launch::check_preparation(by, &cancelled)?;
            Ok(captured)
        };
        match phase {
            Phase::Install(_) => match launch
                .run_installer(cancel, || fresh(cutoff), || true)
                .await
            {
                Ok(InstallerSettlement::Released {
                    generation,
                    finalization,
                }) => {
                    self.release.checked(StopDisposition::CleanRelease);
                    Ok((generation, finalization.map(Finalized::Native)))
                }
                Ok(InstallerSettlement::Failed { failure, .. }) => {
                    self.release.checked(failure.recovery);
                    Err(installer_refusal(failure.reason))
                }
                Err(reason) => {
                    let (disposition, _) = launch.stop(cancel, || true).await;
                    self.release.checked(disposition);
                    Err(reason)
                }
            },
            Phase::Health(health_phase) => {
                // Boot readiness has its own budget. Probe selection and the
                // guest exchange are bounded by the phase cutoff.
                let session = CheckedHealth {
                    launch,
                    cancel,
                    fresh: &fresh,
                    binding: workspace.binding(),
                    pair,
                    release: self.release,
                };
                let run = HealthRun {
                    recipe,
                    windows: self.qualification.evidence().recipes.windows,
                    phase: health_phase,
                    ready_by,
                    cutoff,
                    cancelled: &cancelled,
                };
                let release = Box::pin(run_health(session, run, |validation| {
                    self.qualification.windows_health(recipe, validation)
                }))
                .await?;
                Ok((release, None))
            }
        }
    }

    async fn hold_boot_launch<'a>(
        &'a self,
        workspace: &'a ProductionWorkspace,
        &(pair, recipe, installer): &(
            crate::vm::qualification::StartPair,
            crate::vm::qualification_record::RecipeIdentity,
            Option<InstallerStage>,
        ),
        qualified: &'a crate::vm::windows::qualification::recipe::QualifiedBoot<'a>,
        plan: crate::vm::qemu_args::CommandPlan<'a>,
        ready_by: Instant,
        cancelled: &'a dyn Fn() -> bool,
    ) -> Result<NativeLaunch<'a>, Q> {
        let check = |by| launch::check_preparation(by, cancelled);
        let fresh = |by: Instant| -> Result<Instant, Q> {
            check(by)?;
            let captured = self.issuer.refresh()?;
            check(by)?;
            Ok(captured)
        };
        let permit = self.intent.launch(
            workspace.binding(),
            &LaunchTarget {
                plan: &plan,
                writer_epoch: workspace.binding().generation,
                cwd: qualified.cwd(),
                pair: Some(pair.slots),
                installer,
                recipe: Some(recipe),
                helper: None,
                memory: TEST_JOB_MEMORY,
                cpu_rate: JOB_CPU_RATE,
            },
        )?;
        let launch = NativeLaunch::hold(
            self.qualification,
            LaunchRequest {
                plan,
                boot_inputs: Some(qualified),
                cwd: qualified.cwd(),
                workspace,
                writer_epoch: workspace.binding().generation,
                pair: Some(pair),
                installer,
                helper_target: None,
                memory: TEST_JOB_MEMORY,
                cpu_rate: JOB_CPU_RATE,
                prepare_by: ready_by,
                cancelled,
            },
            permit,
            || fresh(ready_by),
        );
        match launch {
            Ok(launch) => {
                self.release.launched();
                Ok(launch)
            }
            Err(mut refusal) => {
                if refusal.creation() != StartCreation::NeverCreated {
                    self.release.launched();
                    let _ = refusal
                        .settle_created(tokio::time::Instant::now() + Duration::from_secs(2))
                        .await;
                }
                Err(refusal.reason())
            }
        }
    }
}

impl<S: SelectedSource, C: Clock> Effects for Checked<'_, S, C> {
    fn fresh(&self) -> Result<Instant, Q> {
        refresh_pre_seal(self.issuer, self.cancelled)
    }

    fn stage<'w>(
        &self,
        reservation: InstallerReservation<'w>,
        ledger: &dyn CustodyCheckpoints,
    ) -> Result<StagedInstaller<'w>, Q> {
        self.qualification
            .stage_installer(reservation, ledger, self.cancelled, |target| {
                let bound = if target.slot.role == "seed" {
                    self.limits.transient.staging
                } else {
                    self.limits.retained.images
                };
                if target.content.size > bound {
                    return Err(Q::DiskCeilingUnverified);
                }
                self.intent.stage(&target)?.consume(&target)
            })
    }

    fn image(&self) -> Result<Artifact, Q> {
        self.qualification.helper_image()
    }

    async fn helper<'w>(
        &'w self,
        prepared: &'w PreparedHelper<'w, '_>,
        image: &'w Artifact,
        backing: Option<(&Artifact, &[u8])>,
        size: u64,
        ceiling: u64,
    ) -> HelperSettlement<'w> {
        let plan = prepared.staging().and_then(|target| {
            crate::vm::qemu_img::create(prepared.lease(), image, &target, backing, size, ceiling)
                .map_err(|_| Q::DiskCeilingUnverified)
        });
        let launch = plan.and_then(|plan| {
            let permit = self.intent.launch(
                prepared.workspace().binding(),
                &prepared.launch_target(&plan, &self.cwd),
            )?;
            Ok((plan, permit))
        });
        match launch {
            Ok((plan, permit)) => {
                prepared
                    .run(
                        self.qualification,
                        plan,
                        &self.cwd,
                        permit,
                        self.cancel,
                        self.cancelled,
                        || self.issuer.refresh(),
                    )
                    .await
            }
            Err(reason) => HelperSettlement::quarantined(Err(reason)),
        }
    }

    fn authorize_copy(
        &self,
        pair: PairSlots,
        content: crate::vm::paths::ArtifactPin,
    ) -> Result<CopyAuthority, Q> {
        self.intent
            .copy_verification(pair, content)?
            .consume(pair.vars, content)
    }

    async fn boot<'w>(
        &self,
        request: Boot<'_>,
        workspace: &'w ProductionWorkspace,
    ) -> Result<BootRelease<'w>, Q> {
        let Boot {
            workspace: source,
            pair,
            recipe,
            phase,
            staged,
            backing,
            vars,
            cutoff,
        } = request;
        if source.binding() != workspace.binding() {
            return Err(PATH);
        }
        let installer = match phase {
            Phase::Install(stage) => Some(stage),
            Phase::Health(_) => None,
        };
        let qualified = self.qualification.prepare_boot(BootReservation {
            workspace,
            recipe,
            phase: installer.map(InstallerStage::phase),
            pair: pair.slots,
            identities: pair.evidence.map(|file| file.identity),
            backing,
            staged,
            vars_content: vars.as_ref().map(|handoff| handoff.content),
        })?;
        let planner = qualified.planner();
        let plan = planner.plan()?;
        let cancel = self.cancel;
        let cancelled = || cancel.is_cancelled();
        let check = |by| launch::check_preparation(by, &cancelled);
        let ready_by = if installer.is_some() {
            cutoff
        } else {
            cutoff.min(Instant::now() + crate::vm::guest::GUEST_READY_BUDGET)
        };
        let launch = self
            .hold_boot_launch(
                workspace,
                &(pair, recipe, installer),
                &qualified,
                plan,
                ready_by,
                &cancelled,
            )
            .await?;
        // The held launch now excludes writers from a pinned VARS copy until
        // QEMU opens it after resume.
        drop(vars);
        let (release, finalized) = self
            .run_boot_phase(
                launch,
                workspace,
                (pair.slots, recipe, phase),
                (ready_by, cutoff),
            )
            .await?;
        check(cutoff)?;
        self.fresh()?;
        check(cutoff)?;
        Ok(BootRelease {
            release: release.for_build(workspace, pair)?,
            phase: installer.map(InstallerStage::phase),
            finalized,
        })
    }
}

impl ForegroundQualification {
    /// Runs an already-admitted build. Installation of the issuer and the
    /// entry point that admits native production requests land in chunk 16.
    #[allow(clippy::too_many_arguments, reason = "one admitted build's inputs")]
    pub(crate) async fn build_test_golden<'q, S: SelectedSource, C: Clock>(
        &'q self,
        controller: &VmController<C>,
        issuer: &'q TestIssuer<'q, S, C>,
        worker: &PendingOperation,
        slots: BuildSlots,
        request: BuildRequest<'_>,
        guards: &GenerationGuards,
        (cancel, release): (&Shutdown, &DrainRelease<'_>),
    ) -> anyhow::Result<Status> {
        let ledger = LedgerCheckpoints {
            store: controller.native_store(),
            origin: native::Origin::Build,
        };
        let disposal = LedgerDisposal {
            store: controller.native_store(),
        };
        let prepared = (|| {
            let refused = |error: Q| anyhow::anyhow!("TEST build refused: {error:?}");
            let intent = issuer
                .intent(
                    worker,
                    NativeTarget {
                        generation: slots.pair.disk.generation,
                        writer_epoch: None,
                    },
                    cancel,
                )
                .map_err(refused)?;
            let recipe = intent.build_recipe().ok_or_else(|| refused(PHASE))?;
            let cwd = self.command_cwd().map_err(refused)?;
            let primary = self
                .reserve_workspace(slots.pair.disk.generation, &ledger)
                .map_err(refused)?;
            Ok::<_, anyhow::Error>((intent, recipe, cwd, primary))
        })();
        let (intent, recipe, cwd, primary) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                // A cancelled or expired preparation has no proven cause.
                let cause = (!interrupted(controller, worker, cancel, worker.deadline()))
                    .then_some(FailureReason::StagingFailed);
                controller.fail_build_with(worker, slots, false, cause)?;
                return Err(error);
            }
        };
        let cancelled = || cancel.is_cancelled();
        let effects = Checked {
            qualification: self,
            issuer,
            intent: &intent,
            cwd,
            cancel,
            cancelled: &cancelled,
            limits: request,
            release,
        };
        let build = Build {
            controller,
            worker,
            request,
            slots,
            recipe,
            ledger: &ledger,
            disposal: self.disposal(&disposal, guards),
            cancel,
            size: if request.recipe == hex::encode(VmController::<C>::windows_recipe_id()) {
                40 * GIB
            } else {
                24 * GIB
            },
            owner: self.held.token.account.0,
        };
        Box::pin(build.run(&effects, primary, || {
            self.reserve_workspace(slots.verification.disk.generation, &ledger)
        }))
        .await
    }
}
