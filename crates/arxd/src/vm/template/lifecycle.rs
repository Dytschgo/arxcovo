use super::{RecipeError, UbuntuAssets, UbuntuRecipe, ubuntu::DETACHED_HEALTH, windows};
use crate::vm::{
    ArtifactEvidence, BuildAdmission, BuildRequest, BuildSlots, Clock, CloneAdmission,
    FailureReason, HostObservation, Id, OperationRef, PairSlots, PendingOperation, Refusal,
    Request, Resources, Status, VmController,
    paths::ArtifactPin,
    runtime::{CandidateRuntime, InstallerFailure, NativeRefusal, StopDisposition},
};
use arx_guest::protocol::ScriptStatus;
use sha2::{Digest, Sha256};
use std::time::Duration;

const HEALTH_TIMEOUT_S: u32 = 30;
const INSTALL_TIMEOUT: Duration = Duration::from_secs(60 * 60);

enum Seed {
    Ubuntu(Vec<u8>),
    Windows(Vec<u8>, windows::PreparedWindows),
}

impl Seed {
    fn prepare(
        recipe: &UbuntuRecipe,
        assets: UbuntuAssets<'_>,
        id: Id,
        guest: &[u8],
    ) -> Result<Self, RecipeError> {
        let mut bytes = Vec::new();
        recipe.write_seed(assets, id, guest, &mut bytes)?;
        Ok(Self::Ubuntu(bytes))
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Ubuntu(bytes) | Self::Windows(bytes, _) => bytes,
        }
    }

    fn check_binding(&self, spec: &BuildRequest<'_>) -> Result<(), Failure> {
        match self {
            Self::Windows(_, prepared)
                if spec.recipe == hex::encode(windows::catalog_id())
                    && spec.digest == prepared.digest =>
            {
                Ok(())
            }
            Self::Ubuntu(_) if spec.recipe != hex::encode(windows::catalog_id()) => Ok(()),
            _ => Err(Failure::Seed(RecipeError::Unqualified)),
        }
    }

    fn prepare_windows(
        recipe: &windows::WindowsRecipe<'_>,
        assets: windows::WindowsAssets<'_>,
        guest: &[u8],
    ) -> Result<Self, RecipeError> {
        let mut bytes = Vec::new();
        let prepared = recipe.write_test_seed(assets, guest, &mut bytes)?;
        Ok(Self::Windows(bytes, prepared))
    }

    fn pin(&self) -> ArtifactPin {
        ArtifactPin {
            size: self.bytes().len() as u64,
            sha256: Sha256::digest(self.bytes()).into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Pair {
    disk: ArtifactEvidence,
    vars: ArtifactEvidence,
}

impl Pair {
    fn fits(self, images: u64) -> bool {
        self.disk.pin.size > 0
            && self.vars.pin.size > 0
            && self.disk.identity != self.vars.identity
            && self
                .disk
                .pin
                .size
                .checked_add(self.vars.pin.size)
                .is_some_and(|size| size <= images)
    }

    fn evidence(self) -> [ArtifactEvidence; 2] {
        [self.disk, self.vars]
    }
}

#[derive(Debug)]
pub(super) struct Golden {
    id: Id,
    slots: PairSlots,
    files: Pair,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LinkedSlot {
    Verification(PairSlots),
    Clone(Id, PairSlots),
}

#[derive(Debug)]
pub(super) struct Linked {
    slot: LinkedSlot,
    files: Pair,
    backing: ArtifactEvidence,
}

impl Linked {
    fn matches(&self, golden: &Golden, slot: LinkedSlot, images: u64) -> bool {
        self.slot == slot
            && self.backing == golden.files.disk
            && self.files.fits(images)
            && self.files.vars.pin == golden.files.vars.pin
            && [self.files.disk.identity, self.files.vars.identity]
                .iter()
                .all(|id| *id != golden.files.disk.identity && *id != golden.files.vars.identity)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Boot(Id);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Readiness {
    ScriptChannel,
    PingOnly,
    Timeout,
    WrongPeer,
}

impl Failure {
    /// The closed cause a failed staged build records. Store, policy and
    /// interruption failures have no proven guest-side cause.
    fn cause(&self, stage: FailureReason) -> Option<FailureReason> {
        match self {
            Self::Stop(_) => Some(FailureReason::DirtyStop),
            Self::Health | Self::Readiness(_) | Self::ReusedBoot => {
                Some(FailureReason::HealthFailed)
            }
            Self::Seed(_) => Some(FailureReason::StagingFailed),
            Self::Media
            | Self::ChangedPair
            | Self::Installer { .. }
            | Self::InstallerDeadline(_) => Some(stage),
            Self::GeneralizationUnverified => Some(FailureReason::SealFailed),
            Self::Native(_) | Self::Refused(_) | Self::Store(_) | Self::Interrupted => None,
        }
    }
}

#[derive(Debug)]
pub(super) enum Failure {
    Native(NativeRefusal),
    Refused(Refusal),
    Store(anyhow::Error),
    Seed(RecipeError),
    Media,
    ChangedPair,
    ReusedBoot,
    Readiness(Readiness),
    Health,
    GeneralizationUnverified,
    Installer {
        report: InstallerFailure,
        observed_at: tokio::time::Instant,
    },
    InstallerDeadline(InstallerFailure),
    Stop(StopDisposition),
    Interrupted,
}

impl Failure {
    /// Preserve installer recovery evidence while projecting the existing
    /// public refusal for absolute expiry.
    fn native_refusal(&self) -> Option<NativeRefusal> {
        match self {
            Self::Native(reason) => Some(*reason),
            Self::InstallerDeadline(_) => Some(NativeRefusal::InstallerDeadlineExpired),
            _ => None,
        }
    }
}

/// Trust boundary for storage and process effects. Implementations must
/// establish custody, observe fixed budgets, and retain resources if an
/// operation fails without proving release. No adapter issues a native lease.
pub(super) trait TemplateRuntime {
    /// Create fresh backing-less disk, private VARS and read-only CIDATA
    /// in the reserved generation, under the supplied byte limits. Return
    /// the CIDATA pin from a bounded reread through its custody handle.
    fn stage(
        &mut self,
        slots: BuildSlots,
        spec: &BuildRequest<'_>,
        seed: &[u8],
    ) -> Result<ArtifactEvidence, Failure>;
    /// Attach the installer and CIDATA, then observe poweroff and release.
    fn install(
        &mut self,
        slots: BuildSlots,
        timeout: Duration,
    ) -> Result<(Boot, StopDisposition), Failure>;
    /// Reopen the backing-less candidate at its final generation paths and
    /// verify the image, role, identity, size and digest of both files.
    fn capture_golden(&mut self, slots: PairSlots, images: u64) -> Result<Pair, Failure>;
    /// Create a fresh overlay with explicit qcow2 backing at the pinned
    /// golden disk and copy VARS into a distinct writable file. Return
    /// the verified immediate backing, with no other chain or data file.
    fn link(&mut self, golden: &Golden, slot: LinkedSlot, images: u64) -> Result<Linked, Failure>;
    /// Fresh child, serial endpoint and installed boot with only this pair.
    fn boot_detached(&mut self, pair: &Linked) -> Result<Boot, Failure>;
    /// ScriptChannel requires verified peer custody and a boot-local v1
    /// Hello echo advertising script support within GUEST_READY_BUDGET.
    fn ready(&mut self, boot: Boot) -> Result<Readiness, Failure>;
    fn health(
        &mut self,
        boot: Boot,
        script: &str,
        seconds: u32,
    ) -> Result<(ScriptStatus, Option<u32>), Failure>;
    fn stop(&mut self, boot: Boot) -> StopDisposition;
    /// Setup has the fixed OS, seed and driver media attached. Finalize
    /// has only the candidate pair. Both run through QMP without a guest
    /// script channel, and return only after release has been resolved.
    /// An installer report carries the time its reason was observed,
    /// before any independent recovery wait.
    fn windows_installer(
        &mut self,
        _slots: BuildSlots,
        _stage: crate::vm::runtime::InstallerStage,
    ) -> Result<(Boot, crate::vm::runtime::InstallerPhase), Failure> {
        Err(Failure::Native(NativeRefusal::InstallerPhaseUnavailable))
    }
    /// Read the at-rest candidate's SOFTWARE hive and Setup State.ini
    /// through a bounded read-only view of this exact released pair.
    /// The adapter verifies custody and both artifact pins across the read.
    fn windows_offline_setup_state(
        &mut self,
        slots: PairSlots,
        files: Pair,
        deadline: tokio::time::Instant,
    ) -> Result<windows::OfflineSetupState, Failure> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(released) = self.windows_released_pair() {
            let (registry, state_ini) = released
                .observe(slots, files.evidence(), deadline.into_std())
                .map_err(|_| Failure::GeneralizationUnverified)?;
            return Ok(windows::OfflineSetupState::from_released_pair(
                registry, state_ini,
            ));
        }
        let _ = (slots, files, deadline);
        Err(Failure::GeneralizationUnverified)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn windows_released_pair(&self) -> Option<&crate::vm::windows::offline_read::ReleasedPair> {
        None
    }
    /// Launch with media detached and establish boot-local readiness by
    /// the deadline. If startup fails before handing back a boot handle,
    /// the adapter is responsible for teardown or charged quarantine.
    fn windows_installed(
        &mut self,
        _target: windows::InstalledTarget,
        _deadline: tokio::time::Instant,
    ) -> Result<(Boot, Readiness), Failure> {
        Err(Failure::Native(NativeRefusal::InstallerPhaseUnavailable))
    }
    fn windows_health(
        &mut self,
        _boot: Boot,
        _script: &str,
        _deadline: tokio::time::Instant,
    ) -> Result<(ScriptStatus, Option<u32>), Failure> {
        Err(Failure::Native(NativeRefusal::InstallerPhaseUnavailable))
    }
    /// An expired deadline still requires teardown, with the runtime's
    /// independent recovery budget and dirty/quarantined disposition.
    fn windows_stop(&mut self, _boot: Boot, _deadline: tokio::time::Instant) -> StopDisposition {
        StopDisposition::ChargedQuarantine
    }
    /// Remove only the attributable, released CIDATA and verification pair.
    /// Keep the captured golden pair protected at its final paths.
    fn discard_transients(&mut self, slots: BuildSlots) -> Result<(), Failure>;
}

enum Installer<'a> {
    Candidate(&'a CandidateRuntime<'a>),
    #[cfg(test)]
    Fixture(&'a mut dyn TemplateRuntime),
}

impl<'a> Installer<'a> {
    fn admit(self) -> Result<&'a mut dyn TemplateRuntime, Failure> {
        match self {
            Self::Candidate(candidate) => candidate
                .template_installer()
                .map(|closed| match closed {})
                .map_err(Failure::Native),
            #[cfg(test)]
            Self::Fixture(runtime) => Ok(runtime),
        }
    }
}

struct Lifecycle<'a, C> {
    controller: &'a VmController<C>,
    host: HostObservation,
    resources: Resources,
}

#[derive(Debug)]
enum BuildResult {
    Created(Box<Golden>, OperationRef),
    Existing(OperationRef),
}

#[derive(Debug)]
enum CloneResult {
    Created(Box<Linked>, OperationRef),
    Existing(OperationRef),
}

enum InstalledCandidate<'a> {
    Ubuntu(Boot),
    Windows(windows::WindowsBuild<'a>),
}

impl<C: Clock> Lifecycle<'_, C> {
    fn build(
        &self,
        installer: Installer<'_>,
        spec: BuildRequest<'_>,
        prepare: impl FnOnce(Id) -> Result<Seed, RecipeError>,
    ) -> Result<BuildResult, Failure> {
        let runtime = installer.admit()?;
        let admitted = match self
            .controller
            .admit_build(spec, self.host, self.resources, |_, pair| {
                runtime
                    .capture_golden(pair, spec.retained.images)
                    .ok()
                    .map(Pair::evidence)
            })
            .map_err(Failure::Store)?
            .map_err(Failure::Refused)?
        {
            BuildAdmission::Fresh(slots, worker, operation) => (*slots, worker, operation),
            BuildAdmission::Existing(operation) => return Ok(BuildResult::Existing(operation)),
        };
        Self::finish_reserved_build(self.controller, runtime, spec, admitted, prepare)
    }

    fn finish_reserved_build(
        controller: &VmController<C>,
        runtime: &mut dyn TemplateRuntime,
        spec: BuildRequest<'_>,
        (slots, worker, mut operation): (BuildSlots, PendingOperation, OperationRef),
        prepare: impl FnOnce(Id) -> Result<Seed, RecipeError>,
    ) -> Result<BuildResult, Failure> {
        let seed = prepare(slots.id).map_err(Failure::Seed).and_then(|seed| {
            if seed.bytes().len() as u64 > spec.transient.staging {
                return Err(Failure::Refused(Refusal::Disk));
            }
            seed.check_binding(&spec)?;
            Ok(seed)
        });
        if seed.is_err() {
            controller
                .fail_build(&worker, slots, true)
                .map_err(Failure::Store)?;
        }
        let seed = seed?;
        let evidence = |entries: &[_]| {
            controller
                .build_evidence(&worker, slots.id, entries)
                .map_err(Failure::Store)
        };
        // Media faults before a clean install are staging failures;
        // afterwards they fail the golden's capture and seal.
        let stage = std::cell::Cell::new(FailureReason::StagingFailed);
        let built = (|| {
            let staged = runtime.stage(slots, &spec, seed.bytes())?;
            if staged.pin != seed.pin() {
                return Err(Failure::Media);
            }
            evidence(&[
                (slots.seed, None),
                (slots.seed, Some(staged)),
                (slots.pair.disk, None),
                (slots.pair.vars, None),
            ])?;
            let mut installed = match &seed {
                Seed::Windows(_, prepared) => InstalledCandidate::Windows(
                    windows::WindowsBuild::install(runtime, slots, &prepared.image)?,
                ),
                Seed::Ubuntu(_) => {
                    let (boot, stop) = runtime.install(slots, INSTALL_TIMEOUT)?;
                    clean(stop)?;
                    InstalledCandidate::Ubuntu(boot)
                }
            };
            stage.set(FailureReason::SealFailed);

            let files = runtime.capture_golden(slots.pair, spec.retained.images)?;
            if !files.fits(spec.retained.images) {
                return Err(Failure::Media);
            }
            evidence(&[
                (slots.pair.disk, Some(files.disk)),
                (slots.pair.vars, Some(files.vars)),
            ])?;
            let golden = Golden {
                id: slots.id,
                slots: slots.pair,
                files,
            };
            if let InstalledCandidate::Windows(build) = &mut installed {
                build.attest_generalization(runtime, slots.pair, files)?;
            }
            let slot = LinkedSlot::Verification(slots.verification);
            let linked = runtime.link(&golden, slot, spec.transient.images)?;
            if !linked.matches(&golden, slot, spec.transient.images) {
                return Err(Failure::Media);
            }
            evidence(&[
                (slots.verification.disk, None),
                (slots.verification.vars, None),
                (slots.verification.disk, Some(linked.files.disk)),
                (slots.verification.vars, Some(linked.files.vars)),
            ])?;
            match &mut installed {
                InstalledCandidate::Ubuntu(boot) => verify_detached(runtime, &linked, *boot)?,
                InstalledCandidate::Windows(build) => {
                    build.verify(runtime, slots.verification)?;
                }
            }
            runtime.discard_transients(slots)?;
            unchanged(runtime, &golden, spec.retained.images)?;
            if let InstalledCandidate::Windows(build) = installed {
                build.check_seal()?;
            }
            Ok(golden)
        })();
        if let Err(failure) = &built {
            controller
                .fail_build_with(&worker, slots, false, failure.cause(stage.get()))
                .map_err(Failure::Store)?;
        }
        let golden = built?;
        let status = controller
            .finish_build(&worker, slots, spec, golden.files.evidence())
            .map_err(Failure::Store)?;
        if status != Status::Succeeded {
            return Err(Failure::Interrupted);
        }
        operation.receipt.status = status;
        Ok(BuildResult::Created(Box::new(golden), operation))
    }

    fn linked_clone(
        &self,
        runtime: &mut dyn TemplateRuntime,
        golden: &Golden,
        request: Request<'_>,
    ) -> Result<CloneResult, Failure> {
        let images = request.disk.images;
        let (vm, slots, pending, mut operation) = match self
            .controller
            .admit_linked_clone(
                request,
                self.host,
                self.resources,
                golden.slots,
                golden.files.evidence(),
            )
            .map_err(Failure::Store)?
            .map_err(Failure::Refused)?
        {
            CloneAdmission::Fresh(vm, slots, pending, operation) => (vm, slots, pending, operation),
            CloneAdmission::Existing(receipt) => return Ok(CloneResult::Existing(receipt)),
        };
        let slot = LinkedSlot::Clone(vm, slots);
        let linked = (|| {
            let golden_bytes = golden.files.disk.pin.size + golden.files.vars.pin.size;
            unchanged(runtime, golden, golden_bytes)?;
            let pair = runtime.link(golden, slot, images)?;
            if !pair.matches(golden, slot, images) {
                return Err(Failure::Media);
            }
            unchanged(runtime, golden, golden_bytes)?;
            Ok(pair)
        })();
        let status = self
            .controller
            .finish_linked_clone_with(
                &pending,
                slots,
                match &linked {
                    Ok(pair) => Ok(pair.files.evidence()),
                    Err(failure) => Err(failure.cause(FailureReason::CloneFailed)),
                },
            )
            .map_err(Failure::Store)?;
        let pair = linked?;
        if status != Status::Succeeded {
            return Err(Failure::Interrupted);
        }
        operation.receipt.status = status;
        Ok(CloneResult::Created(Box::new(pair), operation))
    }
}

pub(super) fn clean(stop: StopDisposition) -> Result<(), Failure> {
    if stop != StopDisposition::CleanRelease {
        return Err(Failure::Stop(stop));
    }
    Ok(())
}

fn unchanged(
    runtime: &mut dyn TemplateRuntime,
    golden: &Golden,
    images: u64,
) -> Result<(), Failure> {
    if runtime.capture_golden(golden.slots, images)? != golden.files {
        return Err(Failure::ChangedPair);
    }
    Ok(())
}

fn verify_detached(
    runtime: &mut dyn TemplateRuntime,
    pair: &Linked,
    installed: Boot,
) -> Result<(), Failure> {
    let boot = runtime.boot_detached(pair)?;
    let checked = (|| {
        if boot == installed {
            return Err(Failure::ReusedBoot);
        }
        let ready = runtime.ready(boot)?;
        if ready != Readiness::ScriptChannel {
            return Err(Failure::Readiness(ready));
        }
        if runtime.health(boot, DETACHED_HEALTH, HEALTH_TIMEOUT_S)?
            != (ScriptStatus::Exited, Some(0))
        {
            return Err(Failure::Health);
        }
        Ok(())
    })();
    clean(runtime.stop(boot))?;
    checked
}

#[cfg(test)]
mod foreground_fixture {
    use super::*;
    use crate::vm::{
        ArtifactSlot,
        runtime::{InstallerPhase, InstallerStage},
    };
    use tokio::time::Instant;

    type WriteSlot<'a> = &'a dyn Fn(ArtifactSlot, &[u8]) -> anyhow::Result<ArtifactEvidence>;
    type CheckSlot<'a> = &'a dyn Fn(ArtifactSlot, ArtifactEvidence) -> anyhow::Result<()>;

    fn prepare_seed() -> Result<Seed, RecipeError> {
        let recipe = windows::WindowsRecipe {
            pins: Some(windows::tests::fixture()),
        };
        windows::tests::with_assets(|assets, guest| Seed::prepare_windows(&recipe, assets, guest))
    }

    impl<C: Clock> VmController<C> {
        pub(crate) fn windows_fixture_digest() -> [u8; 32] {
            let Seed::Windows(_, prepared) = prepare_seed().expect("fixture recipe") else {
                unreachable!("fixture recipe is Windows");
            };
            prepared.digest
        }

        pub(crate) fn finish_windows_fixture_build(
            &self,
            spec: BuildRequest<'_>,
            admitted: (BuildSlots, PendingOperation, OperationRef),
            write: WriteSlot<'_>,
            verify: CheckSlot<'_>,
            remove: CheckSlot<'_>,
        ) -> anyhow::Result<(PairSlots, [ArtifactEvidence; 2])> {
            let mut runtime = Runtime {
                slots: admitted.0,
                write,
                verify,
                remove,
                seed: None,
                candidate: None,
                verification: None,
                sequence: 0,
                active: None,
            };
            let outcome =
                Lifecycle::finish_reserved_build(self, &mut runtime, spec, admitted, |_| {
                    prepare_seed()
                });
            match outcome {
                Ok(BuildResult::Created(golden, _)) => Ok((golden.slots, golden.files.evidence())),
                Err(Failure::Store(error)) => Err(error),
                _ => anyhow::bail!("Windows fixture build did not seal"),
            }
        }
    }

    // Uses the MCP fixture's held-file custody and the template lifecycle's
    // real durable settlement. The boot observations are synthetic.
    struct Runtime<'a> {
        slots: BuildSlots,
        write: WriteSlot<'a>,
        verify: CheckSlot<'a>,
        remove: CheckSlot<'a>,
        seed: Option<ArtifactEvidence>,
        candidate: Option<Pair>,
        verification: Option<Pair>,
        sequence: u8,
        active: Option<Boot>,
    }

    impl Runtime<'_> {
        fn pair(&self, slots: PairSlots, disk: &[u8]) -> Result<Pair, Failure> {
            Ok(Pair {
                disk: (self.write)(slots.disk, disk).map_err(Failure::Store)?,
                vars: (self.write)(slots.vars, b"vars").map_err(Failure::Store)?,
            })
        }

        fn boot(&mut self, deadline: Instant) -> Result<Boot, Failure> {
            if Instant::now() >= deadline {
                return Err(Failure::Native(NativeRefusal::InstallerDeadlineExpired));
            }
            assert!(self.active.is_none());
            self.sequence += 1;
            Ok(Boot([self.sequence; 16]))
        }
    }

    impl TemplateRuntime for Runtime<'_> {
        fn stage(
            &mut self,
            slots: BuildSlots,
            _: &BuildRequest<'_>,
            seed: &[u8],
        ) -> Result<ArtifactEvidence, Failure> {
            assert_eq!(slots, self.slots);
            let held = (self.write)(slots.seed, seed).map_err(Failure::Store)?;
            self.seed = Some(held);
            self.candidate = Some(self.pair(slots.pair, b"candidate disk")?);
            Ok(held)
        }

        fn install(
            &mut self,
            _: BuildSlots,
            _: Duration,
        ) -> Result<(Boot, StopDisposition), Failure> {
            unreachable!("Windows fixture used Ubuntu installer")
        }

        fn capture_golden(&mut self, slots: PairSlots, _: u64) -> Result<Pair, Failure> {
            assert!(self.active.is_none());
            assert_eq!(slots, self.slots.pair);
            assert!(self.sequence >= 3);
            let pair = self.candidate.expect("staged candidate");
            (self.verify)(slots.disk, pair.disk).map_err(Failure::Store)?;
            (self.verify)(slots.vars, pair.vars).map_err(Failure::Store)?;
            Ok(pair)
        }

        fn link(&mut self, golden: &Golden, slot: LinkedSlot, _: u64) -> Result<Linked, Failure> {
            assert_eq!(slot, LinkedSlot::Verification(self.slots.verification));
            let files = self.pair(self.slots.verification, &golden.files.disk.pin.sha256)?;
            self.verification = Some(files);
            Ok(Linked {
                slot,
                files,
                backing: golden.files.disk,
            })
        }

        fn boot_detached(&mut self, _: &Linked) -> Result<Boot, Failure> {
            unreachable!("Windows fixture used Ubuntu detached boot")
        }

        fn ready(&mut self, _: Boot) -> Result<Readiness, Failure> {
            unreachable!("Windows fixture used Ubuntu readiness")
        }

        fn health(
            &mut self,
            _: Boot,
            _: &str,
            _: u32,
        ) -> Result<(ScriptStatus, Option<u32>), Failure> {
            unreachable!("Windows fixture used Ubuntu health")
        }

        fn stop(&mut self, boot: Boot) -> StopDisposition {
            assert_eq!(self.active.take(), Some(boot));
            StopDisposition::CleanRelease
        }

        fn windows_installer(
            &mut self,
            slots: BuildSlots,
            stage: InstallerStage,
        ) -> Result<(Boot, InstallerPhase), Failure> {
            assert_eq!(slots, self.slots);
            assert!(matches!(
                (self.sequence, stage.phase()),
                (0, InstallerPhase::WindowsSetup) | (2, InstallerPhase::WindowsFinalize)
            ));
            let boot = self.boot(stage.deadline())?;
            let observed_at = Instant::now();
            stage
                .complete(Ok(()), StopDisposition::CleanRelease, false)
                .map_err(|report| Failure::Installer {
                    report,
                    observed_at,
                })?;
            Ok((boot, stage.phase()))
        }

        fn windows_offline_setup_state(
            &mut self,
            slots: PairSlots,
            files: Pair,
            _: Instant,
        ) -> Result<windows::OfflineSetupState, Failure> {
            assert_eq!(self.sequence, 3);
            assert_eq!(Some(files), self.candidate);
            assert_eq!(self.capture_golden(slots, u64::MAX)?, files);
            Ok(windows::OfflineSetupState {
                registry: "IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE".to_owned(),
                state_ini: "IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE".to_owned(),
            })
        }

        fn windows_installed(
            &mut self,
            target: windows::InstalledTarget,
            deadline: Instant,
        ) -> Result<(Boot, Readiness), Failure> {
            let expected = match self.sequence {
                1 => windows::InstalledTarget::Readiness(self.slots.pair),
                3 => windows::InstalledTarget::Verification(self.slots.verification),
                _ => panic!("Windows fixture boot sequence"),
            };
            assert_eq!(target, expected);
            let boot = self.boot(deadline)?;
            self.active = Some(boot);
            Ok((boot, Readiness::ScriptChannel))
        }

        fn windows_health(
            &mut self,
            boot: Boot,
            script: &str,
            _: Instant,
        ) -> Result<(ScriptStatus, Option<u32>), Failure> {
            assert_eq!(self.active, Some(boot));
            let phase = if self.sequence == 2 {
                "$true"
            } else {
                "$false"
            };
            assert!(script.starts_with(&format!("$validation = {phase}\n")));
            Ok((ScriptStatus::Exited, Some(0)))
        }

        fn windows_stop(&mut self, boot: Boot, _: Instant) -> StopDisposition {
            self.stop(boot)
        }

        fn discard_transients(&mut self, slots: BuildSlots) -> Result<(), Failure> {
            assert!(self.active.is_none());
            assert_eq!(slots, self.slots);
            let verify = self.verification.expect("staged verification pair");
            for (slot, evidence) in [
                (slots.seed, self.seed.expect("staged seed")),
                (slots.verification.disk, verify.disk),
                (slots.verification.vars, verify.vars),
            ] {
                (self.remove)(slot, evidence).map_err(Failure::Store)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
