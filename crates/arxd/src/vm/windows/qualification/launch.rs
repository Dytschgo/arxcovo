//! Private construction boundary for the deferred TEST recipe collectors.
#![allow(dead_code, reason = "recipe collectors wire this entry in PR 2")]

mod windows_recipe;
pub(super) use windows_recipe::run_windows;

use super::{
    ArtifactPin, ArtifactRole, Baseline, BootFailure, BootIo, BootOutcome, CheckedLaunchCore,
    CommandPlan, Deserialize, Duration, File, FileIdentity, GIB, Held, InstallerStage, Instant,
    Invalidation, JOB_CPU_RATE, LaunchCreation, LaunchInputs, LocalPath, NativeRefusal,
    OUTER_FLOOR, PathPin, PipeInput, PipeOutput, PlanKind, Read, ReleaseImage, SerialGuest,
    SerialName, Shutdown, StopDisposition, Taken, WitnessTargets, allocated_under, file_identity,
    host_dns_servers, inventory, io, listing_bounded, local, network, offline_read, qualification,
    sink, test, wait,
};
#[cfg(test)]
use super::{JOB_MEMORY_BYTES, StockLaunch, assert_admission_closed, open_test_epoch};
use std::future::Future;

pub(super) struct HeldAsset {
    pub(super) pin: PathPin,
    pub(super) expected: ArtifactPin,
}

impl HeldAsset {
    pub(super) fn open(
        enrollment: Option<&ReleaseImage>,
        evidence: &LocalPath,
        limit: u64,
    ) -> Result<Self, NativeRefusal> {
        let missing = NativeRefusal::InstallerPhaseUnavailable;
        let input = enrollment.ok_or(missing)?;
        let path = local(&input.path)?;
        if path.overlaps(evidence) {
            return Err(NativeRefusal::PathCustodyUnverified);
        }
        let mut digest = [0; 32];
        hex::decode_to_slice(&input.sha256, &mut digest).map_err(|_| missing)?;
        let expected = ArtifactPin {
            size: input.size,
            sha256: digest,
        };
        let mut pin = PathPin::open(&path, false, false)?;
        pin.verify_content(expected, limit).map_err(|_| missing)?;
        Ok(Self { pin, expected })
    }

    pub(super) fn overlaps(&self, path: &LocalPath) -> bool {
        self.pin.path.overlaps(path)
    }

    pub(super) fn read(&self) -> Result<Vec<u8>, NativeRefusal> {
        use std::io::{Seek, SeekFrom};
        let reason = NativeRefusal::InstallerPhaseUnavailable;
        inventory::binding(&self.pin)?;
        let mut file = &self.pin.leaf;
        file.seek(SeekFrom::Start(0)).map_err(|_| reason)?;
        let mut bytes = Vec::new();
        file.take(self.expected.size + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| reason)?;
        if !matches!(
            self.expected.verify(bytes.as_slice(), self.expected.size),
            Ok(true)
        ) {
            return Err(reason);
        }
        Ok(bytes)
    }

    fn stage_setup_vars(
        &self,
        workspace: &QualifiedWorkspace,
    ) -> Result<(crate::vm::paths::Artifact, PathPin), NativeRefusal> {
        let failure = NativeRefusal::InstallerPhaseUnavailable;
        let bytes = self.read()?;
        let mut copy = workspace.stage_bytes("setup-vars.fd", &bytes)?;
        copy.verify_content(self.expected, super::super::MAX_SETUP_VARS_BYTES)?;
        let artifact =
            crate::vm::paths::Artifact::new(ArtifactRole::WindowsSetupVars, copy.path.clone())
                .map_err(|_| failure)?
                .with_identity(copy.identity)
                .with_pin(self.expected);
        Ok((artifact, copy))
    }
}

/// Run- and generation-bound ownership of a disposable workspace and its
/// exclusive slot file. Replaces bare mutable paths on the native launch edge.
#[derive(Clone, Copy)]
pub(in crate::vm::windows) struct WorkspaceCustody<'a> {
    run: [u8; 16],
    generation: u64,
    root: &'a PathPin,
    slot: &'a File,
}

impl<'a> WorkspaceCustody<'a> {
    pub(in crate::vm::windows) fn production(
        root: &'a PathPin,
        slot: &'a File,
    ) -> Result<Self, NativeRefusal> {
        let custody = Self {
            run: [0; 16],
            generation: 0,
            root,
            slot,
        };
        custody.verify()?;
        Ok(custody)
    }

    pub(super) fn new(
        run: [u8; 16],
        generation: u64,
        root: &'a PathPin,
        slot: &'a File,
    ) -> Result<Self, NativeRefusal> {
        let custody = NativeRefusal::PathCustodyUnverified;
        if run == [0; 16] || generation == 0 {
            return Err(custody);
        }
        qualification::inventory::binding(root)?;
        let (slot_id, _) = file_identity(slot, false).map_err(|_| custody)?;
        if slot_id.volume != root.identity.volume {
            return Err(custody);
        }
        Ok(Self {
            run,
            generation,
            root,
            slot,
        })
    }

    pub(in crate::vm::windows) fn verify(&self) -> Result<(), NativeRefusal> {
        let custody = NativeRefusal::PathCustodyUnverified;
        qualification::inventory::binding(self.root)?;
        let (root_id, _) = file_identity(&self.root.leaf, true).map_err(|_| custody)?;
        let (slot_id, _) = file_identity(self.slot, false).map_err(|_| custody)?;
        if root_id != self.root.identity || slot_id.volume != self.root.identity.volume {
            return Err(custody);
        }
        Ok(())
    }

    pub(in crate::vm::windows) fn volume(&self) -> u64 {
        self.root.identity.volume
    }

    pub(in crate::vm::windows) fn path(&self) -> &LocalPath {
        &self.root.path
    }
}

/// Authorizes one checked launch attempt for this run and generation.
struct QualifierPlanPermit {
    run: [u8; 16],
    generation: u64,
}

impl QualifierPlanPermit {
    fn check(
        self,
        run: [u8; 16],
        generation: u64,
        kind: PlanKind,
        has_offline_lease: bool,
    ) -> Result<(), NativeRefusal> {
        if run != self.run
            || generation != self.generation
            || has_offline_lease
            || !matches!(
                kind,
                PlanKind::Boot
                    | PlanKind::InstallerBoot(_)
                    | PlanKind::Inspect
                    | PlanKind::QualifierCreate
            )
        {
            return Err(NativeRefusal::QualificationMissing);
        }
        Ok(())
    }
}

struct QualifierLaunch<'a> {
    core: CheckedLaunchCore<'a>,
}

struct QualifiedWorkspace {
    root: PathPin,
    charge: File,
    run: [u8; 16],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetDigest {
    size: u64,
    sha256: String,
}

impl QualifiedWorkspace {
    fn hold(
        &self,
        generation: u64,
    ) -> Result<(WorkspaceCustody<'_>, QualifierPlanPermit), NativeRefusal> {
        let custody = WorkspaceCustody::new(self.run, generation, &self.root, &self.charge)?;
        Ok((
            custody,
            QualifierPlanPermit {
                run: self.run,
                generation,
            },
        ))
    }

    fn clean(self, expected: &[(&str, FileIdentity)]) -> Result<(), NativeRefusal> {
        let reason = NativeRefusal::DiskCeilingUnverified;
        for &(name, id) in expected {
            sink::discard_owned(&self.root.leaf, name, id).map_err(|_| reason)?;
        }
        if !listing_bounded(
            &self.root.leaf,
            16,
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .is_ok_and(|rows| rows.is_empty())
        {
            return Err(reason);
        }
        sink::discard(&self.charge).map_err(|_| reason)
    }
}

/// Only the held full-TEST baseline supplies this projection in production.
/// The recipe area is deliberately distinct from the sacrificial trial area.
struct HeldRecipeScope<'a> {
    full_test: bool,
    run: [u8; 16],
    bundle: Option<&'a inventory::Bundle>,
    recipe_root: Option<&'a PathPin>,
}

impl<'a> HeldRecipeScope<'a> {
    fn from_baseline(baseline: &'a Baseline) -> Self {
        let held = &baseline.held;
        Self {
            full_test: held.full_test,
            run: baseline.run(),
            bundle: held.bundle.as_ref(),
            recipe_root: held.scope.as_ref().map(|scope| &scope.recipe.root),
        }
    }
}

impl<'a> QualifierLaunch<'a> {
    fn hold<T>(
        permit: QualifierPlanPermit,
        baseline: &HeldRecipeScope<'a>,
        inputs: LaunchInputs<'a, 'a>,
        at_create: impl FnOnce(LaunchInputs<'a, 'a>) -> Result<T, NativeRefusal>,
    ) -> Result<T, NativeRefusal> {
        permit.check(
            inputs.workspace.run,
            inputs.workspace.generation,
            inputs.plan.kind(),
            inputs.plan.offline_lease().is_some(),
        )?;
        if !baseline.full_test
            || baseline.run != inputs.workspace.run
            || !baseline
                .bundle
                .is_some_and(|b| std::ptr::eq(b, inputs.bundle))
            || !baseline.recipe_root.is_some_and(|root| {
                root.path != *inputs.workspace.path()
                    && root.path.contains(inputs.workspace.path())
                    && root.identity.volume == inputs.workspace.volume()
            })
        {
            return Err(NativeRefusal::QualificationMissing);
        }
        at_create(inputs)
    }

    fn prepare(
        permit: QualifierPlanPermit,
        baseline: &'a Baseline,
        inputs: LaunchInputs<'a, 'a>,
        refresh: impl FnOnce() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(Self, PipeOutput, PipeInput), NativeRefusal> {
        Self::hold(
            permit,
            &HeldRecipeScope::from_baseline(baseline),
            inputs,
            |inputs| {
                let (core, (read, write), ()) = CheckedLaunchCore::hold_checked(
                    &baseline.held.token,
                    inputs,
                    |_| Ok((refresh()?, ())),
                    || Ok(()),
                )
                .map_err(|failure| {
                    // Retain the separate qualifier's bounded teardown wait.
                    if let LaunchCreation::Created(child) = &failure.creation {
                        let _ = wait(&child.child.process, 2_000);
                    }
                    failure.reason
                })?;
                Ok((Self { core }, read, write))
            },
        )
    }
}

impl QualifiedWorkspace {
    fn claim(baseline: &Baseline, label: &str, peak: u64) -> Result<Self, NativeRefusal> {
        use std::io::Write;
        let reason = NativeRefusal::DiskCeilingUnverified;
        let root = &baseline.held.scope.as_ref().ok_or(reason)?.recipe.root;
        inventory::binding(root)?;
        recipe_live(baseline, peak, 0)?;
        let mut charge =
            sink::create_hidden(&root.leaf, ".arx-recipes-charge").map_err(|_| reason)?;
        charge
            .write_all(&baseline.run())
            .and_then(|()| charge.sync_all())
            .map_err(|_| reason)?;
        let path = root
            .path
            .join(&format!("recipe-{label}-{}", hex::encode(baseline.run())))
            .map_err(|_| reason)?;
        let workspace = PathPin::pin(&path, true, true, true).map_err(|_| reason)?;
        if workspace.identity.volume != root.identity.volume
            || !sink::held_private(&workspace.leaf, baseline.held.token.account.0)
        {
            return Err(NativeRefusal::PathCustodyUnverified);
        }
        Ok(Self {
            root: workspace,
            charge,
            run: baseline.run(),
        })
    }

    fn stage_bytes(&self, name: &str, bytes: &[u8]) -> Result<PathPin, NativeRefusal> {
        use std::io::Write;
        let path = self
            .root
            .path
            .join(name)
            .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
        let file = PathPin::create(&path)?;
        (&file.leaf)
            .write_all(bytes)
            .and_then(|()| file.leaf.sync_all())
            .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
        let id = file.identity;
        drop(file);
        let reopened = PathPin::open(&path, false, true)?;
        (reopened.identity == id)
            .then_some(reopened)
            .ok_or(NativeRefusal::PathCustodyUnverified)
    }
}

fn recipe_live(baseline: &Baseline, peak: u64, allocated: u64) -> Result<Instant, NativeRefusal> {
    use super::capacity::{MountManager, held_free, still_bound};
    let reason = NativeRefusal::DiskCeilingUnverified;
    let captured = baseline.paused_live()?;
    let held = &baseline.held;
    let scope = held.scope.as_ref().ok_or(reason)?;
    scope.verify_backings(&held.backing)?;
    let free = held_free(&scope.recipe.root.leaf)?;
    let outer = held_free(&held.volumes[1].root)?;
    let trial = match &baseline.observations().limits {
        Taken::Observed(observed) => &observed.result,
        Taken::Refused { .. } => return Err(reason),
    };
    if free.total != scope.recipe.limits.inner_total_bytes
        || peak > scope.recipe.limits.disk_budget_bytes
        || allocated > peak
        || free.caller.min(free.total_available) < peak.saturating_sub(allocated)
        || outer.caller.min(outer.total_available) < OUTER_FLOOR
        || !still_bound(&MountManager, &scope.recipe.volume)
        || !still_bound(&MountManager, &held.volumes[1])
        || !scope.aggregate_reservation_within_cap(trial, 0)
    {
        return Err(reason);
    }
    held.test_ram_policy.check_live()?;
    Ok(captured)
}

pub(super) fn artifact(
    role: ArtifactRole,
    pin: &PathPin,
) -> Result<crate::vm::paths::Artifact, NativeRefusal> {
    let artifact = crate::vm::paths::Artifact::new(role, pin.path.clone())
        .map_err(|_| NativeRefusal::PathCustodyUnverified)?
        .with_identity(pin.identity);
    Ok(match pin.verified_content {
        Some(expected) => artifact.with_pin(expected),
        None => artifact,
    })
}

fn bound_pin(path: &LocalPath, held: &PathPin, limit: u64) -> Result<PathPin, NativeRefusal> {
    let mut pin = PathPin::open(path, false, false)?;
    if pin.identity != held.identity {
        return Err(NativeRefusal::PathCustodyUnverified);
    }
    pin.verify_content(
        held.verified_content
            .ok_or(NativeRefusal::DistributionUnverified)?,
        limit,
    )?;
    Ok(pin)
}

fn hash_at_rest(
    pin: &mut PathPin,
    limit: u64,
    deadline: Instant,
) -> Result<ArtifactPin, NativeRefusal> {
    hash_at_rest_until(pin, limit, deadline, &|| false)
}

pub(super) fn check_preparation(
    deadline: Instant,
    stop: &dyn Fn() -> bool,
) -> Result<(), NativeRefusal> {
    if stop() || Instant::now() >= deadline {
        return Err(NativeRefusal::PathCustodyUnverified);
    }
    Ok(())
}

pub(super) fn hash_at_rest_until(
    pin: &mut PathPin,
    limit: u64,
    deadline: Instant,
    stop: &dyn Fn() -> bool,
) -> Result<ArtifactPin, NativeRefusal> {
    pin.verified_content = None;
    check_preparation(deadline, stop)?;
    inventory::binding(pin)?;
    let expected = hash_held(&pin.leaf, limit, deadline, stop)?;
    inventory::binding(pin)?;
    check_preparation(deadline, stop)?;
    pin.verified_content = Some(expected);
    Ok(expected)
}

pub(super) fn hash_held(
    file: &File,
    limit: u64,
    deadline: Instant,
    stop: &dyn Fn() -> bool,
) -> Result<ArtifactPin, NativeRefusal> {
    use sha2::{Digest, Sha256};
    use std::io::{Seek, SeekFrom};
    let reason = NativeRefusal::PathCustodyUnverified;
    check_preparation(deadline, stop)?;
    let size = file.metadata().map_err(|_| reason)?.len();
    if !(1..=limit).contains(&size) {
        return Err(reason);
    }
    let mut reader = file;
    reader.seek(SeekFrom::Start(0)).map_err(|_| reason)?;
    let mut digest = Sha256::new();
    let mut work = vec![0; 256 << 10];
    let mut remaining = size;
    while remaining != 0 {
        check_preparation(deadline, stop)?;
        let len = usize::try_from(remaining)
            .unwrap_or(work.len())
            .min(work.len());
        let count = reader.read(&mut work[..len]).map_err(|_| reason)?;
        if count == 0 {
            return Err(reason);
        }
        digest.update(&work[..count]);
        remaining -= count as u64;
    }
    check_preparation(deadline, stop)?;
    if reader.read(&mut [0]).map_err(|_| reason)? != 0 {
        return Err(reason);
    }
    check_preparation(deadline, stop)?;
    Ok(ArtifactPin {
        size,
        sha256: digest.finalize().into(),
    })
}

pub(super) fn header(pin: &PathPin) -> Result<Vec<u8>, NativeRefusal> {
    use std::io::{Seek, SeekFrom};
    let reason = NativeRefusal::PathCustodyUnverified;
    let mut bytes = vec![0; crate::vm::qemu_img::CLUSTER];
    let mut file = &pin.leaf;
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_exact(&mut bytes))
        .map_err(|_| reason)?;
    Ok(bytes)
}

struct RecipeCommands<'a> {
    baseline: &'a Baseline,
    workspace: &'a QualifiedWorkspace,
    bundle: &'a inventory::Bundle,
    cwd: LocalPath,
    peak: u64,
    cancel: &'a Shutdown,
    deadline: tokio::time::Instant,
}

impl RecipeCommands<'_> {
    fn live(&self) -> Result<Instant, NativeRefusal> {
        if self.cancel.is_cancelled() || tokio::time::Instant::now() >= self.deadline {
            return Err(NativeRefusal::InstallerDeadlineExpired);
        }
        let allocated = allocated_under(
            &self.workspace.root.path,
            self.workspace.root.identity.volume,
            16,
        )?;
        recipe_live(self.baseline, self.peak, allocated)
    }

    fn command<'a>(
        &'a self,
        plan: CommandPlan<'a>,
        pins: Vec<PathPin>,
        generation: u64,
        installer: Option<InstallerStage>,
        finalization_slots: Option<crate::vm::PairSlots>,
    ) -> Result<(QualifierLaunch<'a>, BootIo), NativeRefusal> {
        let (workspace, permit) = self.workspace.hold(generation)?;
        let (launch, read, write) = QualifierLaunch::prepare(
            permit,
            self.baseline,
            LaunchInputs {
                plan,
                cwd: &self.cwd,
                workspace,
                bundle: self.bundle,
                memory: usize::try_from(6 * GIB).expect("GiB fits in usize"),
                cpu_rate: JOB_CPU_RATE,
                installer,
                finalization_slots,
                pins,
            },
            || self.live(),
        )?;
        Ok((launch, (read, write)))
    }

    async fn make_disk(
        &self,
        name: &str,
        size: u64,
        backing: Option<PathPin>,
        generation: u64,
    ) -> Result<(PathPin, FileIdentity), NativeRefusal> {
        use crate::vm::qemu_args::qualifier_create;
        let reason = NativeRefusal::PathCustodyUnverified;
        self.live()?;
        let path = self.workspace.root.path.join(name).map_err(|_| reason)?;
        let image = self
            .bundle
            .root
            .path
            .join("qemu-img.exe")
            .map_err(|_| reason)?;
        let image = PathPin::open(&image, false, false)?;
        let staging = self.workspace.stage_bytes(name, &[])?;
        let identity = staging.identity;
        let image_arg = artifact(ArtifactRole::QemuImg, &image)?;
        let staging_arg = artifact(ArtifactRole::Staging, &staging)?;
        let golden = backing
            .as_ref()
            .map(|pin| artifact(ArtifactRole::Golden, pin))
            .transpose()?;
        let backing_header = backing.as_ref().map(header).transpose()?;
        let plan = qualifier_create(
            &image_arg,
            &staging_arg,
            golden.as_ref().zip(backing_header.as_deref()),
            size,
            self.peak,
        )
        .map_err(|_| reason)?;
        let pins = [image, staging].into_iter().chain(backing).collect();
        let (mut launch, io) = self.command(plan, pins, generation, None, None)?;
        let helper_deadline = self
            .deadline
            .min(tokio::time::Instant::now() + Duration::from_secs(30));
        let (result, release) = launch
            .core
            .helper(io, self.cancel, helper_deadline, || self.live(), || true)
            .await;
        drop(launch);
        if release != StopDisposition::CleanRelease {
            return Err(NativeRefusal::JobUnverified);
        }
        result?;
        let pin = PathPin::open(&path, false, true)?;
        if pin.identity != identity {
            return Err(reason);
        }
        Ok((pin, identity))
    }

    async fn inspect_golden(
        &self,
        golden: &PathPin,
        size: u64,
        generation: u64,
    ) -> Result<(), NativeRefusal> {
        let reason = NativeRefusal::PathCustodyUnverified;
        let image_path = self
            .bundle
            .root
            .path
            .join("qemu-img.exe")
            .map_err(|_| reason)?;
        let image = PathPin::open(&image_path, false, false)?;
        let image_arg = artifact(ArtifactRole::QemuImg, &image)?;
        let golden_arg = artifact(ArtifactRole::Golden, golden)?;
        let plan = crate::vm::qemu_args::golden_info(&image_arg, &golden_arg, &header(golden)?)
            .map_err(|_| reason)?;
        let pins = vec![image, bound_pin(&golden.path, golden, self.peak)?];
        let (mut launch, io) = self.command(plan, pins, generation, None, None)?;
        let deadline = self
            .deadline
            .min(tokio::time::Instant::now() + Duration::from_secs(30));
        let (output, release) = launch
            .core
            .helper(io, self.cancel, deadline, || self.live(), || true)
            .await;
        if release != StopDisposition::CleanRelease {
            return Err(reason);
        }
        crate::vm::qemu_img::parse_info(&output?, &golden.path, size, self.peak, None)
            .map(|_| ())
            .map_err(|_| reason)
    }
}

pub(super) fn stock_asset(
    bundle: &inventory::Bundle,
    name: &str,
    max: u64,
    deadline: Instant,
) -> Result<PathPin, NativeRefusal> {
    let reason = NativeRefusal::DistributionUnverified;
    let path = name
        .split('/')
        .try_fold(bundle.root.path.clone(), |parent, child| parent.join(child))
        .map_err(|_| reason)?;
    let mut target = PathPin::open(&path, false, false)?;
    if target.identity != bundle.identity(name)? {
        return Err(reason);
    }
    hash_at_rest(&mut target, max, deadline)?;
    Ok(target)
}

pub(super) fn held_bytes(pin: &PathPin, limit: u64) -> Result<Vec<u8>, NativeRefusal> {
    use std::io::{Seek, SeekFrom};
    let reason = NativeRefusal::PathCustodyUnverified;
    let mut file = &pin.leaf;
    file.seek(SeekFrom::Start(0)).map_err(|_| reason)?;
    super::read_bounded(file, limit).map_err(|_| reason)
}

struct BootFiles {
    disk: PathPin,
    vars: PathPin,
    backing: Option<PathPin>,
    media: Vec<(ArtifactRole, PathPin)>,
}

impl RecipeCommands<'_> {
    async fn drive_active_boot(
        &self,
        mut active: QualifierLaunch<'_>,
        io: BootIo,
        serial: &SerialName,
        check: impl for<'a> FnOnce(
            &'a mut SerialGuest,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), NativeRefusal>> + 'a>,
        >,
    ) -> Result<Option<offline_read::ReleasedPair>, NativeRefusal> {
        let reason = NativeRefusal::InstallerPhaseUnavailable;
        let running = Box::pin(self.watch(async {
            Ok(active
                .core
                .boot(
                    Some((&self.baseline.held.token, serial)),
                    io,
                    self.cancel,
                    || self.live(),
                    || true,
                )
                .await)
        }))
        .await;
        match running {
            Ok(Ok(BootOutcome::InstallerReleased(pair, _))) => Ok(pair),
            Ok(Ok(BootOutcome::Installed(channel))) => {
                let (qmp, mut guest) = *channel;
                let tested = self.watch(check(&mut guest)).await;
                drop(guest);
                let released = active
                    .core
                    .stop(tested.as_ref().ok().map(|()| qmp), self.cancel, || true)
                    .await;
                if released != StopDisposition::CleanRelease {
                    return Err(reason);
                }
                tested?;
                Ok(None)
            }
            Ok(Err(BootFailure::Native(error))) | Err(error) => {
                active.core.stop(None, self.cancel, || true).await;
                Err(error)
            }
            Ok(Err(BootFailure::Installer(error, _))) => {
                if error.recovery == StopDisposition::ChargedQuarantine {
                    return Err(NativeRefusal::PathCustodyUnverified);
                }
                Err(reason)
            }
        }
    }

    async fn install_or_boot(
        &self,
        files: BootFiles,
        stage: Option<InstallerStage>,
        finalization_slots: Option<crate::vm::PairSlots>,
        generation: u64,
        check: impl for<'a> FnOnce(
            &'a mut SerialGuest,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), NativeRefusal>> + 'a>,
        >,
    ) -> Result<Option<offline_read::ReleasedPair>, NativeRefusal> {
        use crate::vm::qemu_args::{BootPurpose, BootRecipe};
        use crate::vm::runtime::InstallerPhase;
        use ArtifactRole as A;

        let reason = NativeRefusal::InstallerPhaseUnavailable;
        let BootFiles {
            disk,
            vars,
            backing,
            media,
        } = files;
        let data_path = self.bundle.root.path.join("share").map_err(|_| reason)?;
        let image_path = self
            .bundle
            .root
            .path
            .join("qemu-system-x86_64.exe")
            .map_err(|_| reason)?;
        let data = PathPin::open(&data_path, true, false)?;
        let image = PathPin::open(&image_path, false, false)?;
        let code = stock_asset(
            self.bundle,
            "share/edk2-x86_64-code.fd",
            16 << 20,
            self.deadline.into_std(),
        )?;
        let image_arg = artifact(A::Qemu, &image)?;
        let data_arg = artifact(A::Data, &data)?;
        let code_arg = artifact(A::FirmwareCode, &code)?;
        let vars_arg = artifact(
            if stage.is_some_and(|s| s.phase() == InstallerPhase::WindowsSetup) {
                A::WindowsSetupVars
            } else {
                A::Vars
            },
            &vars,
        )?;
        let disk_arg = artifact(
            if stage.is_some() {
                A::TestInstallDisk
            } else {
                A::GuestDisk
            },
            &disk,
        )?;
        let disk_header = header(&disk)?;
        let backing_arg = backing
            .as_ref()
            .map(|pin| artifact(A::Golden, pin))
            .transpose()?;
        let backing_header = backing.as_ref().map(header).transpose()?;
        let media_args: Vec<_> = media
            .iter()
            .map(|(role, pin)| artifact(*role, pin))
            .collect::<Result<_, _>>()?;
        let boot = match (stage.map(InstallerStage::phase), media_args.as_slice()) {
            (Some(InstallerPhase::UbuntuInstall), [iso, seed, kernel, initrd]) => {
                BootPurpose::UbuntuInstall {
                    iso,
                    cidata: seed,
                    kernel,
                    initrd,
                }
            }
            (Some(InstallerPhase::WindowsSetup), [iso, answer, drivers]) => {
                BootPurpose::WindowsSetup {
                    iso,
                    answer,
                    drivers,
                }
            }
            (Some(InstallerPhase::WindowsFinalize), []) => BootPurpose::WindowsFinalize,
            (None, []) => BootPurpose::Installed,
            _ => return Err(reason),
        };
        let serial = SerialName::generate().map_err(|_| reason)?;
        let recipe = BootRecipe {
            image: &image_arg,
            data: &data_arg,
            firmware: &code_arg,
            vars: &vars_arg,
            disk: &disk_arg,
            disk_header: &disk_header,
            backing: backing_arg.as_ref(),
            backing_header: backing_header.as_deref(),
            serial: &serial,
            boot,
            ram_mib: 4096,
            vcpus: 2,
        };
        let plan = recipe.plan().map_err(|_| reason)?;
        let pins = [image, data, code, vars, disk]
            .into_iter()
            .chain(backing)
            .chain(media.into_iter().map(|(_, pin)| pin))
            .collect();
        let (active, io) = self.command(plan, pins, generation, stage, finalization_slots)?;
        self.drive_active_boot(active, io, &serial, check).await
    }

    async fn watch<T>(
        &self,
        operation: impl Future<Output = Result<T, NativeRefusal>>,
    ) -> Result<T, NativeRefusal> {
        tokio::pin!(operation);
        loop {
            self.live()?;
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(NativeRefusal::InstallerDeadlineExpired),
                () = tokio::time::sleep_until(self.deadline) => return Err(NativeRefusal::InstallerDeadlineExpired),
                value = &mut operation => return value,
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }
}

/// Native recipe and its installed endpoint project to separate rows.
pub struct RecipeProbe {
    pub recipe: crate::vm::qualification_record::Observation,
    pub endpoint: crate::vm::qualification_record::Observation,
}

fn asset_pin(expected: ArtifactPin) -> crate::vm::AssetPin {
    crate::vm::AssetPin {
        length: expected.size,
        sha256: expected.sha256,
    }
}

pub(super) fn content(pin: &PathPin) -> Result<ArtifactPin, NativeRefusal> {
    pin.verified_content
        .ok_or(NativeRefusal::DistributionUnverified)
}

fn open_material(
    path: &LocalPath,
    expected: Option<FileIdentity>,
    mutable: bool,
) -> Result<PathPin, NativeRefusal> {
    let pin = PathPin::open(path, false, mutable)?;
    if expected.is_some_and(|identity| identity != pin.identity) {
        return Err(NativeRefusal::PathCustodyUnverified);
    }
    Ok(pin)
}

async fn verify_ubuntu_installed_overlay(
    commands: &RecipeCommands<'_>,
    workspace: &QualifiedWorkspace,
    input: &super::test::NetworkInputs,
    disk_path: &LocalPath,
    golden: &mut PathPin,
    golden_vars: &mut PathPin,
    pinned: (ArtifactPin, ArtifactPin),
) -> Result<(FileIdentity, FileIdentity, [u8; 16]), NativeRefusal> {
    use crate::vm::template::{UBUNTU_DETACHED_HEALTH, installed_witness_script};
    use arx_guest::protocol::ScriptStatus;
    const DISK: u64 = 24 * GIB;
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let (pinned_disk, pinned_vars) = pinned;
    commands.inspect_golden(golden, DISK, 5).await?;
    let (overlay, overlay_id) = commands
        .make_disk(
            "ubuntu-verify.qcow2",
            DISK,
            Some(bound_pin(disk_path, golden, DISK + GIB)?),
            3,
        )
        .await?;
    let verify_vars =
        workspace.stage_bytes("ubuntu-verify-vars.fd", &held_bytes(golden_vars, 16 << 20)?)?;
    let verify_vars_id = verify_vars.identity;
    let backing = bound_pin(disk_path, golden, DISK + GIB)?;
    let mut nonce = [0; 16];
    let mut boot_identity = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| reason)?;
    getrandom::fill(&mut boot_identity).map_err(|_| reason)?;
    let (witnesses, targets) = super::network::Witnesses::prepare(&input.witnesses, nonce)
        .await
        .map_err(|_| reason)?;
    let script = installed_witness_script(nonce, &targets).map_err(|_| reason);
    let isolated = match script {
        Ok(script) => {
            let signal = commands.cancel.clone();
            Box::pin(commands.install_or_boot(
                BootFiles {
                    disk: overlay,
                    vars: verify_vars,
                    backing: Some(backing),
                    media: vec![],
                },
                None,
                None,
                4,
                |guest| {
                    Box::pin(async move {
                        let execute = |payload: &str| payload.to_owned();
                        if guest
                            .run_script(&signal, execute(UBUNTU_DETACHED_HEALTH), 30)
                            .await
                            != Ok((ScriptStatus::Exited, Some(0)))
                            || guest.run_script(&signal, script, 30).await
                                != Ok((ScriptStatus::Exited, Some(0)))
                            || guest
                                .run_script(&signal, execute("/usr/bin/sleep 60"), 2)
                                .await
                                != Ok((ScriptStatus::TimedOut, None))
                            || guest.run_script(&signal, execute("exit 7"), 5).await
                                != Ok((ScriptStatus::Exited, Some(7)))
                        {
                            return Err(NativeRefusal::GuestEndpointUnverified);
                        }
                        Ok(())
                    })
                },
            ))
            .await
            .map(|_| ())
        }
        Err(error) => Err(error),
    };
    let observed = witnesses.settle().await.map_err(|_| reason)?;
    isolated?;
    if observed != 0
        || !host_dns_servers().is_ok_and(|resolvers| input.witnesses.valid(&resolvers))
        || hash_at_rest(golden, DISK + GIB, commands.deadline.into_std())? != pinned_disk
        || hash_at_rest(golden_vars, 16 << 20, commands.deadline.into_std())? != pinned_vars
    {
        return Err(NativeRefusal::NetworkFenceUnverified);
    }
    Ok((overlay_id, verify_vars_id, boot_identity))
}

async fn install_ubuntu_golden_pair(
    commands: &RecipeCommands<'_>,
    workspace: &QualifiedWorkspace,
    input: &super::test::NetworkInputs,
    vars_seed: &PathPin,
    budget: &crate::vm::runtime::InstallerBudget,
    seed_bytes: &[u8],
) -> Result<
    (
        (LocalPath, FileIdentity),
        (LocalPath, FileIdentity),
        FileIdentity,
    ),
    NativeRefusal,
> {
    use crate::vm::runtime::InstallerPhase;
    use sha2::{Digest, Sha256};

    const DISK: u64 = 24 * GIB;
    const LIMIT: Duration = Duration::from_mins(65);
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let [iso, kernel, initrd] = &input.media;
    let staged = workspace.stage_bytes("ubuntu-cidata.iso", seed_bytes)?;
    let (seed_id, seed_path) = (staged.identity, staged.path.clone());
    drop(staged);
    let mut seed = open_material(&seed_path, Some(seed_id), false)?;
    let seeded = hash_at_rest(&mut seed, 40 << 20, commands.deadline.into_std())?;
    if seeded.sha256 != <[u8; 32]>::from(Sha256::digest(seed_bytes)) {
        return Err(reason);
    }
    let vars = workspace.stage_bytes("ubuntu-vars.fd", &held_bytes(vars_seed, 16 << 20)?)?;
    let (vars_id, vars_path) = (vars.identity, vars.path.clone());
    let (disk, disk_id) = commands.make_disk("ubuntu.qcow2", DISK, None, 1).await?;
    let disk_path = disk.path.clone();
    let stage = budget
        .stage(InstallerPhase::UbuntuInstall, LIMIT)
        .ok_or(reason)?;
    Box::pin(commands.install_or_boot(
        BootFiles {
            disk,
            vars,
            backing: None,
            media: vec![
                (
                    ArtifactRole::UbuntuInstallIso,
                    bound_pin(&iso.path, iso, 8 * GIB)?,
                ),
                (ArtifactRole::UbuntuCidata, seed),
                (
                    ArtifactRole::UbuntuKernel,
                    bound_pin(&kernel.path, kernel, 64 << 20)?,
                ),
                (
                    ArtifactRole::UbuntuInitrd,
                    bound_pin(&initrd.path, initrd, 512 << 20)?,
                ),
            ],
        },
        Some(stage),
        None,
        2,
        |_| Box::pin(async { Err(NativeRefusal::InstallerPhaseMismatch) }),
    ))
    .await?;
    Ok(((disk_path, disk_id), (vars_path, vars_id), seed_id))
}

pub(super) fn load_stock_firmware_assets(
    bundle: &inventory::Bundle,
    deadline: std::time::Instant,
) -> Result<(PathPin, PathPin, PathPin), NativeRefusal> {
    let firmware = stock_asset(bundle, "share/edk2-x86_64-code.fd", 16 << 20, deadline)?;
    let vars_seed = stock_asset(bundle, "share/edk2-i386-vars.fd", 16 << 20, deadline)?;
    let receipt = stock_asset(bundle, "RECEIPT.txt", 16 << 10, deadline)?;
    Ok((firmware, vars_seed, receipt))
}

pub(super) async fn run_ubuntu(
    baseline: &Baseline,
    cancel: &Shutdown,
) -> Result<RecipeProbe, NativeRefusal> {
    use crate::vm::qualification_record::Observation;
    use crate::vm::runtime::{InstallerBudget, InstallerRecipe};

    const DISK: u64 = 24 * GIB;
    const PEAK: u64 = 51 * GIB;
    const LIMIT: Duration = Duration::from_mins(65);
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let held = &baseline.held;
    if !held.full_test {
        return Err(NativeRefusal::QualificationMissing);
    }
    let input = held.network.as_ref().ok_or(reason)?;
    let guest = held.ubuntu_guest.as_ref().map_err(|reason| *reason)?;
    let bundle = held.bundle.as_ref().ok_or(reason)?;
    let budget = InstallerBudget::start(InstallerRecipe::Ubuntu);
    let deadline = budget.clip(LIMIT);
    let workspace = QualifiedWorkspace::claim(baseline, "ubuntu", PEAK)?;
    let cwd = held.trial.path.join("paused-cwd").map_err(|_| reason)?;
    let commands = RecipeCommands {
        baseline,
        workspace: &workspace,
        bundle,
        cwd,
        peak: PEAK,
        cancel,
        deadline,
    };
    commands.live()?;

    let [iso, kernel, initrd] = &input.media;
    let (firmware, vars_seed, receipt) = load_stock_firmware_assets(bundle, deadline.into_std())?;
    let (identity, seed_bytes) = prepare_ubuntu(
        [iso, kernel, initrd],
        [&firmware, &vars_seed, &receipt],
        guest,
        baseline.run(),
    )?;
    commands.live()?;

    let ((disk_path, disk_id), (vars_path, vars_id), seed_id) = install_ubuntu_golden_pair(
        &commands,
        &workspace,
        input,
        &vars_seed,
        &budget,
        &seed_bytes,
    )
    .await?;

    let mut golden = open_material(&disk_path, Some(disk_id), false)?;
    let mut golden_vars = open_material(&vars_path, Some(vars_id), false)?;
    let pinned_disk = hash_at_rest(&mut golden, DISK + GIB, deadline.into_std())?;
    let pinned_vars = hash_at_rest(&mut golden_vars, 16 << 20, deadline.into_std())?;
    let (overlay_id, verify_vars_id, boot_identity) = verify_ubuntu_installed_overlay(
        &commands,
        &workspace,
        input,
        &disk_path,
        &mut golden,
        &mut golden_vars,
        (pinned_disk, pinned_vars),
    )
    .await?;
    drop((golden, golden_vars));
    workspace.clean(&[
        ("ubuntu.qcow2", disk_id),
        ("ubuntu-vars.fd", vars_id),
        ("ubuntu-cidata.iso", seed_id),
        ("ubuntu-verify.qcow2", overlay_id),
        ("ubuntu-verify-vars.fd", verify_vars_id),
    ])?;
    Ok(RecipeProbe {
        recipe: Observation::UbuntuRecipeVerified {
            recipe: identity,
            offline_installer: true,
            pinned_seed: true,
            detached_health: true,
            pair_unchanged: true,
            installed_isolation: true,
        },
        endpoint: Observation::TestInstalledEndpoint {
            recipe: identity,
            boot_identity,
            live_job_and_same_peer: true,
            nonce_bound_script: true,
            script_contained: true,
            clean_stop: true,
        },
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WindowsEnrollment {
    iso: ReleaseImage,
    driver_medium: ReleaseImage,
    driver_files: [[ReleaseImage; 3]; 3],
    driver_receipt: ReleaseImage,
    guest: ReleaseImage,
    provisioner: AssetDigest,
    winpe_driver_letter: u8,
    index: u32,
    name: String,
    edition_id: String,
    build: String,
    language: String,
    architecture: String,
    esd: bool,
}

pub(super) struct WindowsInputs {
    config: WindowsEnrollment,
    pub(super) iso: HeldAsset,
    pub(super) driver_medium: HeldAsset,
    driver_files: [[HeldAsset; 3]; 3],
    driver_receipt: HeldAsset,
    guest: HeldAsset,
}

impl WindowsInputs {
    pub(super) fn open(
        config: Option<WindowsEnrollment>,
        evidence: &LocalPath,
        scope: &test::Scope,
    ) -> Result<Self, NativeRefusal> {
        let reason = NativeRefusal::InstallerPhaseUnavailable;
        let config = config.ok_or(reason)?;
        let held = |input, cap| {
            let asset = HeldAsset::open(Some(input), evidence, cap)?;
            if asset.overlaps(&scope.recipe.root.path) {
                return Err(NativeRefusal::PathCustodyUnverified);
            }
            Ok(asset)
        };
        let iso = held(&config.iso, 32 * GIB)?;
        let driver_medium = held(&config.driver_medium, 2 * GIB)?;
        let driver_receipt = held(&config.driver_receipt, 256 << 10)?;
        let guest = held(&config.guest, 32 << 20)?;
        let rows: [Result<[HeldAsset; 3], NativeRefusal>; 3] =
            config.driver_files.each_ref().map(|row| {
                let [inf, cat, sys] = row;
                Ok([
                    held(inf, 32 << 20)?,
                    held(cat, 32 << 20)?,
                    held(sys, 32 << 20)?,
                ])
            });
        let [storage, serial, network] = rows;
        let driver_files = [storage?, serial?, network?];
        let mut ids = [
            iso.pin.identity,
            driver_medium.pin.identity,
            driver_receipt.pin.identity,
            guest.pin.identity,
        ]
        .to_vec();
        for file in driver_files.iter().flatten() {
            if ids.contains(&file.pin.identity) {
                return Err(reason);
            }
            ids.push(file.pin.identity);
        }
        Ok(Self {
            config,
            iso,
            driver_medium,
            driver_files,
            driver_receipt,
            guest,
        })
    }

    fn prepare(
        &self,
        firmware: &PathPin,
        stock_vars: &PathPin,
        stock_receipt: &PathPin,
    ) -> Result<(crate::vm::template::windows::PreparedWindows, Vec<u8>), NativeRefusal> {
        use crate::vm::template::windows::{
            Edition, InstallImage, WindowsAssets, WindowsPins, WindowsRecipe,
        };
        use std::io::{Seek, SeekFrom};
        let reason = NativeRefusal::InstallerPhaseUnavailable;
        let c = &self.config;
        let edition = Edition {
            index: c.index,
            name: &c.name,
            id: &c.edition_id,
            build: &c.build,
            language: &c.language,
            architecture: &c.architecture,
            container: if c.esd {
                InstallImage::Esd
            } else {
                InstallImage::Wim
            },
        };
        let mut provisioner = [0; 32];
        hex::decode_to_slice(&c.provisioner.sha256, &mut provisioner).map_err(|_| reason)?;
        let recipe = WindowsRecipe {
            pins: Some(WindowsPins {
                iso: asset_pin(self.iso.expected),
                edition,
                driver_medium: asset_pin(self.driver_medium.expected),
                driver_files: self
                    .driver_files
                    .each_ref()
                    .map(|row| row.each_ref().map(|file| asset_pin(file.expected))),
                driver_receipt: asset_pin(self.driver_receipt.expected),
                winpe_driver_letter: c.winpe_driver_letter,
                guest: asset_pin(self.guest.expected),
                provisioner: crate::vm::AssetPin {
                    length: c.provisioner.size,
                    sha256: provisioner,
                },
                firmware_code: asset_pin(content(firmware)?),
                firmware_vars: asset_pin(content(stock_vars)?),
                qemu_receipt: asset_pin(content(stock_receipt)?),
            }),
        };
        let mut drivers = self
            .driver_files
            .each_ref()
            .map(|row| row.each_ref().map(|file| &file.pin.leaf));
        for handle in drivers.iter_mut().flatten() {
            handle.seek(SeekFrom::Start(0)).map_err(|_| reason)?;
        }
        let mut iso = &self.iso.pin.leaf;
        let mut driver_medium = &self.driver_medium.pin.leaf;
        let mut firmware_code = &firmware.leaf;
        let mut firmware_vars = &stock_vars.leaf;
        for handle in [
            &mut iso,
            &mut driver_medium,
            &mut firmware_code,
            &mut firmware_vars,
        ] {
            handle.seek(SeekFrom::Start(0)).map_err(|_| reason)?;
        }
        let mut bytes = Vec::new();
        let prepared = recipe
            .write_test_seed(
                WindowsAssets {
                    iso: &mut iso,
                    edition,
                    driver_medium: &mut driver_medium,
                    driver_files: drivers
                        .each_mut()
                        .map(|row| row.each_mut().map(|file| file as &mut dyn Read)),
                    driver_receipt: &self.driver_receipt.read()?,
                    firmware_code: &mut firmware_code,
                    firmware_vars: &mut firmware_vars,
                    qemu_receipt: &held_bytes(stock_receipt, 16 << 10)?,
                },
                &self.guest.read()?,
                &mut bytes,
            )
            .map_err(|_| reason)?;
        Ok((prepared, bytes))
    }
}

pub(super) fn ubuntu_test_recipe(pins: &[ArtifactPin; 7]) -> crate::vm::UbuntuRecipe {
    use crate::vm::UbuntuRecipe;
    use sha2::{Digest, Sha256};
    let [
        iso,
        kernel,
        initrd,
        guest,
        firmware_code,
        firmware_vars,
        qemu_receipt,
    ] = *pins;
    UbuntuRecipe {
        iso: Some(asset_pin(iso)),
        kernel: Some(asset_pin(kernel)),
        initrd: Some(asset_pin(initrd)),
        guest: Some(asset_pin(guest)),
        service: Some(asset_pin(ArtifactPin {
            size: UbuntuRecipe::SERVICE.len() as u64,
            sha256: Sha256::digest(UbuntuRecipe::SERVICE).into(),
        })),
        finalize: Some(asset_pin(ArtifactPin {
            size: UbuntuRecipe::FINALIZE.len() as u64,
            sha256: Sha256::digest(UbuntuRecipe::FINALIZE).into(),
        })),
        nocloud_schema: Some(UbuntuRecipe::NOCLOUD_PROFILE_PIN),
        firmware_code: Some(asset_pin(firmware_code)),
        firmware_vars: Some(asset_pin(firmware_vars)),
        qemu_receipt: Some(asset_pin(qemu_receipt)),
    }
}

fn ubuntu_identity(
    pins: &[ArtifactPin; 7],
) -> Result<crate::vm::qualification_record::RecipeIdentity, NativeRefusal> {
    let sha = ubuntu_test_recipe(pins)
        .test_recipe_digest()
        .map_err(|_| NativeRefusal::InstallerPhaseUnavailable)?;
    Ok(crate::vm::qualification_record::RecipeIdentity {
        recipe_id: sha[..16].try_into().expect("digest prefix"),
        recipe_sha256: sha,
    })
}

pub(super) fn prepare_ubuntu(
    [iso, kernel, initrd]: [&PathPin; 3],
    [firmware, vars, receipt]: [&PathPin; 3],
    guest: &HeldAsset,
    generation: crate::vm::Id,
) -> Result<(crate::vm::qualification_record::RecipeIdentity, Vec<u8>), NativeRefusal> {
    use crate::vm::UbuntuAssets;
    use std::io::{Seek, SeekFrom};
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let pins = [
        content(iso)?,
        content(kernel)?,
        content(initrd)?,
        guest.expected,
        content(firmware)?,
        content(vars)?,
        content(receipt)?,
    ];
    let [
        mut iso,
        mut kernel,
        mut initrd,
        mut firmware,
        mut vars,
        mut receipt,
    ] = [iso, kernel, initrd, firmware, vars, receipt].map(|pin| &pin.leaf);
    for source in [
        &mut iso,
        &mut kernel,
        &mut initrd,
        &mut firmware,
        &mut vars,
        &mut receipt,
    ] {
        source.seek(SeekFrom::Start(0)).map_err(|_| reason)?;
    }
    let mut bytes = Vec::new();
    ubuntu_test_recipe(&pins)
        .write_test_seed(
            UbuntuAssets {
                iso: Some(&mut iso),
                kernel: Some(&mut kernel),
                initrd: Some(&mut initrd),
                firmware_code: Some(&mut firmware),
                firmware_vars: Some(&mut vars),
                qemu_receipt: Some(&mut receipt),
            },
            generation,
            &guest.read()?,
            &mut bytes,
        )
        .map_err(|_| reason)?;
    Ok((ubuntu_identity(&pins)?, bytes))
}

pub struct RecipeProjection {
    pub(super) install_media: [u8; 32],
    pub(super) recipes: crate::vm::qualification_record::TestRecipes,
    pub(super) firmware: [u8; 32],
    pub(super) guest_protocol: u32,
    pub(super) network_topology: [u8; 32],
    pub(super) run: [u8; 16],
    pub(super) scope: [u8; 32],
}

impl RecipeProjection {
    pub fn bind(&self, dependencies: &mut crate::vm::qualification_record::Dependencies) {
        use crate::vm::qualification_record::Measured;
        dependencies.install_media = Measured::Measured(self.install_media);
        dependencies.recipes = Measured::Measured(self.recipes.key());
        dependencies.firmware = Measured::Measured(self.firmware);
        dependencies.guest_protocol = Measured::Measured(self.guest_protocol);
        dependencies.network_topology = Measured::Measured(self.network_topology);
    }
}

pub(super) fn project_recipes(
    held: &Held,
    run: [u8; 16],
    scope: [u8; 32],
) -> Result<RecipeProjection, NativeRefusal> {
    Ok(measure_recipes(held, run, scope)?.projection)
}

pub(super) struct RecipeInputs {
    pub(super) projection: RecipeProjection,
    pub(super) code: PathPin,
    pub(super) vars: PathPin,
    pub(super) receipt: PathPin,
    pub(super) windows: crate::vm::template::windows::PreparedWindows,
    pub(super) answer: Vec<u8>,
}

pub(super) fn measure_recipes(
    held: &Held,
    run: [u8; 16],
    scope: [u8; 32],
) -> Result<RecipeInputs, NativeRefusal> {
    use crate::vm::qualification_record::{RecipeIdentity, TestRecipes, digest};
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let ubuntu_guest = held.ubuntu_guest.as_ref().map_err(|reason| *reason)?;
    let windows = held.windows_recipe.as_ref().map_err(|reason| *reason)?;
    let setup_vars = held.windows_setup_vars.as_ref().map_err(|reason| *reason)?;
    let network = held.network.as_ref().ok_or(reason)?;
    let [iso, kernel, initrd] = &network.media;
    let bundle = held.bundle.as_ref().ok_or(reason)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = stock_asset(bundle, "share/edk2-x86_64-code.fd", 16 << 20, deadline)?;
    let vars = stock_asset(bundle, "share/edk2-i386-vars.fd", 16 << 20, deadline)?;
    let receipt = stock_asset(bundle, "RECEIPT.txt", 16 << 10, deadline)?;
    let firmware = [content(&code)?, content(&vars)?, setup_vars.expected];
    let expected = |pin: ArtifactPin| (pin.size, pin.sha256);
    let (prepared, answer) = windows.prepare(&code, &vars, &receipt)?;
    let recipes = TestRecipes {
        ubuntu: ubuntu_identity(&[
            content(iso)?,
            content(kernel)?,
            content(initrd)?,
            ubuntu_guest.expected,
            firmware[0],
            firmware[1],
            content(&receipt)?,
        ])?,
        windows: RecipeIdentity {
            recipe_id: crate::vm::template::windows_recipe_id(),
            recipe_sha256: prepared.digest,
        },
    };
    let key = |bytes: Vec<u8>| digest(&bytes);
    let projection = RecipeProjection {
        run,
        scope,
        install_media: key(serde_json::to_vec(&(
            "arx-vm-install-media-v1",
            network.projection,
            expected(windows.iso.expected),
            expected(windows.driver_medium.expected),
            expected(windows.driver_receipt.expected),
        ))
        .map_err(|_| reason)?),
        recipes,
        firmware: key(
            serde_json::to_vec(&("arx-vm-firmware-v1", firmware.map(expected)))
                .map_err(|_| reason)?,
        ),
        guest_protocol: arx_guest::protocol::PROTOCOL_VERSION,
        network_topology: key(serde_json::to_vec(&(
            "arx-vm-test-witnesses-v3",
            crate::vm::qemu_args::NETWORK,
            network.projection,
        ))
        .map_err(|_| reason)?),
    };
    Ok(RecipeInputs {
        projection,
        code,
        vars,
        receipt,
        windows: prepared,
        answer,
    })
}

pub(super) fn revalidate_assets(held: &Held) -> Result<(), Invalidation> {
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let windows = held
        .windows_recipe
        .as_ref()
        .map_err(|r| Invalidation::Indeterminate(*r))?;
    let setup = held
        .windows_setup_vars
        .as_ref()
        .map_err(|r| Invalidation::Indeterminate(*r))?;
    let ubuntu = held
        .ubuntu_guest
        .as_ref()
        .map_err(|r| Invalidation::Indeterminate(*r))?;
    let network = held
        .network
        .as_ref()
        .ok_or(Invalidation::Indeterminate(reason))?;
    let assets = [
        &windows.iso,
        &windows.driver_medium,
        &windows.driver_receipt,
        &windows.guest,
        setup,
        ubuntu,
    ]
    .into_iter()
    .chain(windows.driver_files.iter().flatten());
    let release = held
        .release
        .as_ref()
        .ok_or(Invalidation::Indeterminate(reason))?;
    for (pin, expected) in assets.map(|asset| (&asset.pin, asset.expected)).chain(
        network
            .media
            .iter()
            .chain(release)
            .map(|pin| {
                content(pin)
                    .map(|expected| (pin, expected))
                    .map_err(Invalidation::Indeterminate)
            })
            .collect::<Result<Vec<_>, _>>()?,
    ) {
        revalidate_pinned_asset(pin, expected, reason)?;
    }
    revalidate_dns_witnesses(&network.witnesses, host_dns_servers)?;
    held.bundle
        .as_ref()
        .ok_or(Invalidation::Indeterminate(reason))?
        .check_typed(Instant::now() + Duration::from_secs(1))?;
    Ok(())
}

fn revalidate_pinned_asset(
    pin: &PathPin,
    expected: ArtifactPin,
    reason: NativeRefusal,
) -> Result<(), Invalidation> {
    revalidate_pinned_asset_with(pin, expected, reason, |file| Ok(file.metadata()?.len()))
}

fn revalidate_pinned_asset_with(
    pin: &PathPin,
    expected: ArtifactPin,
    reason: NativeRefusal,
    read_len: impl FnOnce(&File) -> io::Result<u64>,
) -> Result<(), Invalidation> {
    inventory::check_binding(pin)?;
    if pin.mutable {
        return Err(Invalidation::Confirmed(reason));
    }
    let actual_size = read_len(&pin.leaf).map_err(|_| Invalidation::Indeterminate(reason))?;
    if actual_size != expected.size {
        return Err(Invalidation::Confirmed(reason));
    }
    Ok(())
}

fn revalidate_dns_witnesses(
    witnesses: &super::network::Addresses,
    read_resolvers: impl FnOnce() -> io::Result<Vec<std::net::IpAddr>>,
) -> Result<(), Invalidation> {
    let reason = NativeRefusal::NetworkFenceUnverified;
    let resolvers = read_resolvers().map_err(|_| Invalidation::Indeterminate(reason))?;
    if !witnesses.valid(&resolvers) {
        return Err(Invalidation::Confirmed(reason));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
