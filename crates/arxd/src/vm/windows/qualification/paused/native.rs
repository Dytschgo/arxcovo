//! Win32 adapter for host qualification trials. No production launch
//! authority is available here.

use super::{
    AggregateBackingCap, Arc, ArtifactPin, AsRawHandle, Assignment, Baseline, Cell, Child,
    ConsoleEvidence, ControlledFault, DISK_CEILING, DispatchGate, Duration, Failure, File,
    FileIdentity, Firmware, GetActiveProcessorGroupCount, GetProcessAffinityMask,
    HANDLE_FLAG_INHERIT, Held, Host, INVALID_HANDLE_VALUE, Instant, IsProcessInJob,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, Job, JobEnvelope,
    JobObjectAssociateCompletionPortInformation, Launch, LaunchPurpose, Limits, Live, LocalPath,
    LsaLogon, NativeRefusal, NetworkBoot, OUTER_FLOOR, OwnedHandle, PSID, PartialChild, Path,
    PathPin, PausedCheck, PausedChildState, PausedPlan, PausedSnapshot, PipeInput, PipeOutput,
    Pipes, RAM_RESERVE, ReserveCheck, ReserveFailure, ReserveStep, SerialName,
    SetInformationJobObject, Shutdown, SpawnStage, Stdio, StopDisposition, StopEvidence,
    StopProtocol, Taken, Tick, TrialResult, WAIT_TIMEOUT, WTS_SESSIONSTATE_LOCK,
    WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSDisconnected, WitnessReport, WitnessTargets, WorkerSet,
    WtsAccount, WtsSample, activity, before, between_liveness_gates, boot, connect_serial,
    console_source, create_suspended, current_process, desktop, dispatch_state, elapsed,
    file_identity, handle_flags, host_dns_servers, hypervisor_present, inventory, io,
    listing_bounded, measured_host_resources, null_mut, owned, process_exit_code, require_paused,
    run, sink, start_stdio, succeeded, verify_child_policy, verify_image, wait, wts_sample,
};
#[cfg(test)]
use super::{
    CreateEventW, GIB, IDLE_TICKS, JOB_CPU_RATE, JOB_MEMORY_BYTES, LOGON_INTERACTIVE, current_user,
    local, null, open_directory, ram_policy, user_sid,
};
use crate::vm::qualification_record::FaultRecord;
use inventory::{restricted_environment as environment, safe_dll_search};
use std::{cell::RefCell, io::Write, os::windows::io::AsHandle, rc::Rc};

const SLOT: &str = ".arx-paused-trial-charge";
const CWD: &str = "paused-cwd";
const IMAGE: &str = "qemu-system-x86_64.exe";
const FIRMWARE: &str = "bios-256k.bin";
const CODE: &str = "edk2-x86_64-code.fd";
const VARS: &str = "edk2-i386-vars.fd";

/// Path-free outcome for the binary's diagnostic graph.
pub enum PausedVerdict {
    Verified,
    Refused(NativeRefusal),
    ReserveRefused(ReserveFailure),
    PausedRefused(PausedCheck),
    OwnerActive,
    Qmp,
    Timeout,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PausedPhase {
    SuspendedChild,
    Prelaunch,
    BundleInventory,
}

/// Phase completion booleans set strictly after each corresponding check passes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PausedCompleted {
    pub suspended_child: bool,
    pub prelaunch: bool,
    pub bundle_inventory: bool,
}

pub struct PausedTrial {
    pub verdict: PausedVerdict,
    pub release: StopDisposition,
    pub snapshot: Option<PausedSnapshot>,
    pub phase: PausedPhase,
    pub completed: PausedCompleted,
}

/// Consumed by the fixed owner-local trial. A diagnostic baseline cannot
/// produce this permit, and the held prerequisites are borrowed for its life.
pub struct PausedTrialPermit<'a>(Prepared<'a>);

impl<'a> PausedTrialPermit<'a> {
    pub(in crate::vm::windows::qualification) fn prepare(
        baseline: &'a Baseline,
    ) -> Result<Self, NativeRefusal> {
        Prepared::new(baseline).map(Self)
    }

    pub async fn run(self, cancel: &Shutdown) -> PausedTrial {
        let Prepared {
            mut host,
            image,
            data,
            bios,
        } = self.0;
        let plan = PausedPlan {
            image: &image,
            data: &data,
            bios: &bios,
            purpose: LaunchPurpose::Paused,
        };
        let result = Box::pin(run(
            &mut host,
            &plan,
            cancel,
            Tick::now() + Duration::from_secs(15),
            Duration::from_secs(5),
        ))
        .await;
        let completed = host.completed.get();
        let phase = if completed.bundle_inventory || completed.prelaunch {
            PausedPhase::BundleInventory
        } else if completed.suspended_child {
            PausedPhase::Prelaunch
        } else {
            PausedPhase::SuspendedChild
        };
        PausedTrial {
            verdict: paused_verdict(result.paused),
            release: result.release,
            snapshot: result.snapshot,
            phase,
            completed,
        }
    }
}

pub(super) fn paused_verdict(result: Result<(), Failure>) -> PausedVerdict {
    match result {
        Ok(()) => PausedVerdict::Verified,
        Err(Failure::Refused(reason)) => PausedVerdict::Refused(reason),
        Err(Failure::Reserve(detail)) => PausedVerdict::ReserveRefused(detail),
        Err(Failure::Paused(detail)) => PausedVerdict::PausedRefused(detail),
        Err(Failure::OwnerActive) => PausedVerdict::OwnerActive,
        Err(Failure::Qmp(_)) => PausedVerdict::Qmp,
        Err(Failure::Timeout) => PausedVerdict::Timeout,
        Err(Failure::Cancelled) => PausedVerdict::Cancelled,
    }
}

/// Bounded typed observation for the diskless OVMF + QMP quit probe.
pub struct FirmwareProbe {
    pub accepted: bool,
    pub refusal: Option<NativeRefusal>,
    pub release: StopDisposition,
    pub sec_marker_verified: bool,
    pub prelaunch_quiet: bool,
    pub greeting_verified: bool,
    pub whpx_enabled: bool,
    pub quit_clean_eof: bool,
    pub job_memory_limit_bytes: u64,
    pub job_cpu_rate: u32,
}

/// Privately prepared firmware-only launch owned by a full TEST preflight.
pub struct FirmwareProbePermit<'a>(Prepared<'a>);

impl<'a> FirmwareProbePermit<'a> {
    pub(in crate::vm::windows::qualification) fn prepare(
        baseline: &'a Baseline,
    ) -> Result<Self, NativeRefusal> {
        if !baseline.held.full_test {
            return Err(NativeRefusal::QualificationMissing);
        }
        Prepared::new(baseline).map(Self)
    }

    /// Pass only for the fixed SEC marker, bounded prelaunch quiet check,
    /// bounded QMP exchange and independently confirmed `CleanRelease`.
    pub async fn run(self, cancel: &Shutdown) -> FirmwareProbe {
        let Prepared {
            mut host,
            image,
            data,
            bios,
        } = self.0;
        let probe = || {
            let reason = NativeRefusal::DistributionUnverified;
            Ok((
                data.join(CODE).map_err(|_| reason)?,
                data.join(VARS).map_err(|_| reason)?,
                SerialName::generate().map_err(|_| NativeRefusal::GuestEndpointUnverified)?,
            ))
        };
        let (code, vars, console) = match probe() {
            Ok(probe) => probe,
            Err(reason) => {
                return FirmwareProbe {
                    accepted: false,
                    refusal: Some(reason),
                    release: StopDisposition::DirtyRelease,
                    sec_marker_verified: false,
                    prelaunch_quiet: false,
                    greeting_verified: false,
                    whpx_enabled: false,
                    quit_clean_eof: false,
                    job_memory_limit_bytes: 0,
                    job_cpu_rate: 0,
                };
            }
        };
        let plan = PausedPlan {
            image: &image,
            data: &data,
            bios: &bios,
            purpose: LaunchPurpose::Firmware(Firmware {
                code: &code,
                vars: &vars,
                console: &console,
            }),
        };
        let envelope = plan.purpose.envelope();
        let trial = Box::pin(run(
            &mut host,
            &plan,
            cancel,
            Tick::now() + Duration::from_secs(15),
            Duration::from_secs(5),
        ))
        .await;
        let completed = host.completed.get();
        let sec_marker_verified = host.sec_marker_verified.get();
        let prelaunch_quiet = host.prelaunch_quiet.get();
        let quit_clean_eof = host.stop_done.get() == Some(StopProtocol::QmpQuit);
        let accepted = trial.paused.is_ok()
            && trial.release == StopDisposition::CleanRelease
            && completed.prelaunch
            && completed.bundle_inventory
            && prelaunch_quiet
            && sec_marker_verified
            && quit_clean_eof;
        FirmwareProbe {
            accepted,
            refusal: match trial.paused {
                Ok(()) => None,
                Err(Failure::OwnerActive) => Some(NativeRefusal::OwnerActivityUnverified),
                Err(error) => Some(
                    error
                        .native_refusal()
                        .unwrap_or(NativeRefusal::QmpUnverified),
                ),
            },
            release: trial.release,
            sec_marker_verified,
            prelaunch_quiet,
            greeting_verified: completed.prelaunch,
            whpx_enabled: completed.prelaunch,
            quit_clean_eof,
            job_memory_limit_bytes: envelope.job_memory_bytes as u64,
            job_cpu_rate: envelope.job_cpu_rate,
        }
    }
}

/// Bounded typed observation for the supervisor-loss row.
pub struct SupervisorLossProbe {
    pub accepted: bool,
    pub inconclusive: bool,
    pub refusal: Option<NativeRefusal>,
    pub release: StopDisposition,
    pub job_memory_limit_bytes: u64,
    pub job_cpu_rate: u32,
    pub active_process_limit: u32,
    pub child_exited: bool,
    pub job_empty_notified: bool,
}

/// One-use, diskless supervisor-loss probe. Closes the actual last Job handle
/// while the held QEMU child is live and waits for both held child exit and
/// the attributable `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` notice.
pub struct SupervisorLossPermit<'a>(Prepared<'a>);

impl<'a> SupervisorLossPermit<'a> {
    pub(in crate::vm::windows::qualification) fn prepare(
        baseline: &'a Baseline,
    ) -> Result<Self, NativeRefusal> {
        if !baseline.held.full_test {
            return Err(NativeRefusal::QualificationMissing);
        }
        Prepared::new(baseline).map(Self)
    }

    pub async fn run(self, cancel: &Shutdown) -> SupervisorLossProbe {
        let Prepared {
            mut host,
            image,
            data,
            bios,
        } = self.0;
        let plan = PausedPlan {
            image: &image,
            data: &data,
            bios: &bios,
            purpose: LaunchPurpose::SupervisorLoss,
        };
        Box::pin(collect_supervisor_loss(
            &mut host,
            &plan,
            cancel,
            Tick::now() + Duration::from_secs(15),
            Duration::from_secs(5),
            |host| host.loss_signals.get(),
        ))
        .await
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct LossSignals {
    pub(super) child_exited: bool,
    pub(super) job_empty_notified: bool,
}

impl LossSignals {
    fn released(self) -> bool {
        self.child_exited && self.job_empty_notified
    }
}

/// Run the exact collector path from the held launch to the stage row.
pub(super) async fn collect_supervisor_loss<H: Host>(
    host: &mut H,
    plan: &PausedPlan<'_>,
    cancel: &Shutdown,
    deadline: Tick,
    release_budget: Duration,
    signals: impl FnOnce(&H) -> Option<LossSignals>,
) -> SupervisorLossProbe {
    let envelope = plan.purpose.envelope();
    let trial = run(host, plan, cancel, deadline, release_budget).await;
    let loss = signals(host).unwrap_or_default();
    let accepted =
        trial.paused.is_ok() && trial.release == StopDisposition::DirtyRelease && loss.released();
    let inconclusive = trial.paused.is_ok()
        && (!loss.released() || trial.release == StopDisposition::ChargedQuarantine);
    SupervisorLossProbe {
        accepted,
        inconclusive,
        refusal: trial.paused.err().map(|_| NativeRefusal::JobUnverified),
        release: trial.release,
        job_memory_limit_bytes: envelope.job_memory_bytes as u64,
        job_cpu_rate: envelope.job_cpu_rate,
        active_process_limit: 1,
        child_exited: loss.child_exited,
        job_empty_notified: loss.job_empty_notified,
    }
}

/// Bounded typed observation for the capacity and recipe-workspace probe.
pub struct CapacityProbe {
    pub accepted: bool,
    pub refusal: Option<NativeRefusal>,
    pub release: StopDisposition,
    pub trial_allocated_bytes: u64,
    pub recipe_allocated_bytes: u64,
    pub denial_checks: u8,
    pub overlap_excluded: bool,
    pub aggregate_cap_checked: bool,
    pub trial_released: bool,
    pub recipe_released: bool,
}

/// Drop-safe custody guard for direct slot operations (capacity & network seed).
/// Any error, cancellation, or drop without an explicit verified release settles
/// the slot as `ChargedQuarantine`, keeping the charge durable.
struct SlotGuard {
    slot: Option<Slot>,
}

impl SlotGuard {
    fn new(slot: Slot) -> Self {
        Self { slot: Some(slot) }
    }

    fn slot(&self) -> &Slot {
        self.slot.as_ref().expect("guard owns slot")
    }

    fn settle(mut self, disposition: StopDisposition) -> StopDisposition {
        self.slot
            .take()
            .expect("guard owns slot")
            .settle(disposition)
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let _ = slot.settle(StopDisposition::ChargedQuarantine);
        }
    }
}

/// Five independent pre-allocation denial checks against a live sample and
/// aggregate scope budget. Pure and testable without real volumes.
fn verify_capacity_denials(
    live: &Live,
    base_inner: u64,
    base_outer: u64,
    cap: AggregateBackingCap,
    aggregate_within: impl Fn(u64) -> bool,
) -> Result<u8, NativeRefusal> {
    let reason = NativeRefusal::DiskCeilingUnverified;
    let mut passed = 0u8;

    // 1. Inner caller-available denial.
    let excess_caller = live.limits.inner_caller_free_bytes.saturating_add(1);
    if live.check_disk(excess_caller, base_outer) != Err(reason) {
        return Err(reason);
    }
    passed += 1;

    // 2. Inner total-free / disk-ceiling denial.
    let ceiling = live.limits.disk_budget_bytes.min(DISK_CEILING);
    let used = live
        .limits
        .inner_total_bytes
        .checked_sub(live.limits.inner_total_free_bytes)
        .ok_or(reason)?;
    let excess_ceiling = ceiling
        .saturating_sub(used)
        .saturating_add(1)
        .max(live.limits.inner_total_free_bytes.saturating_add(1));
    if live.check_disk(excess_ceiling, base_outer) != Err(reason) {
        return Err(reason);
    }
    passed += 1;

    // 3. Outer 50 GiB floor denial (crosses OUTER_FLOOR even while below total outer free).
    let outer_free = live
        .limits
        .outer_caller_free_bytes
        .min(live.limits.outer_total_free_bytes);
    let excess_outer_floor = outer_free.saturating_sub(OUTER_FLOOR).saturating_add(1);
    if live.check_disk(base_inner, excess_outer_floor) != Err(reason) {
        return Err(reason);
    }
    passed += 1;

    // 4. Overlapping charge exclusion in accounting (outstanding inner + outer).
    let overlapping = Live {
        outstanding_inner_bytes: live
            .limits
            .inner_caller_free_bytes
            .min(live.limits.inner_total_free_bytes),
        outstanding_outer_bytes: outer_free.saturating_sub(OUTER_FLOOR),
        ..*live
    };
    if overlapping.check_disk(base_inner, base_outer) != Err(reason) {
        return Err(reason);
    }
    passed += 1;

    // 5. Selected aggregate reservation cap across trial + recipe + production.
    if !aggregate_within(0) || aggregate_within(u64::from(cap) + 1) {
        return Err(reason);
    }
    passed += 1;

    Ok(passed)
}

/// Measures serialized 1 MiB allocations and release on both the sacrificial
/// trial volume and the disposable recipe workspace, plus five independent
/// capacity denial checks.
pub struct CapacityProbePermit<'a>(Prepared<'a>);

impl<'a> CapacityProbePermit<'a> {
    pub(in crate::vm::windows::qualification) fn prepare(
        baseline: &'a Baseline,
    ) -> Result<Self, NativeRefusal> {
        if !baseline.held.full_test || baseline.held.scope.is_none() {
            return Err(NativeRefusal::QualificationMissing);
        }
        Prepared::new(baseline).map(Self)
    }

    fn rejected_probe(refusal: NativeRefusal) -> CapacityProbe {
        CapacityProbe {
            accepted: false,
            refusal: Some(refusal),
            release: StopDisposition::DirtyRelease,
            trial_allocated_bytes: 0,
            recipe_allocated_bytes: 0,
            denial_checks: 0,
            overlap_excluded: false,
            aggregate_cap_checked: false,
            trial_released: false,
            recipe_released: false,
        }
    }

    async fn write_and_verify_allocation(
        dir: &File,
        filename: &str,
        pattern: u8,
        cancel: &Shutdown,
        cutoff: Tick,
        reason: NativeRefusal,
    ) -> Result<(File, u64), Failure> {
        let mut file = sink::create_hidden(dir, filename).map_err(|_| reason)?;
        let chunk = vec![pattern; 65_536];
        for _ in 0..16 {
            tokio::task::yield_now().await;
            before(cancel, cutoff)?;
            file.write_all(&chunk).map_err(|_| reason)?;
        }
        file.sync_all().map_err(|_| reason)?;
        let (_, allocated) = file_identity(&file, false).map_err(|_| reason)?;
        Ok((file, allocated))
    }

    fn settle_probe_slot(
        root: &File,
        filename: &str,
        file: Option<File>,
        guard: SlotGuard,
    ) -> StopDisposition {
        let discarded = file.is_none_or(|f| sink::discard(&f).is_ok());
        let gone = discarded
            && listing_bounded(root, 4_096, Some(Instant::now() + Duration::from_secs(2)))
                .is_ok_and(|entries| {
                    !entries
                        .iter()
                        .any(|(name, _)| name.eq_ignore_ascii_case(filename))
                });
        let disp = if gone && !guard.slot().state.borrow().uncertain {
            StopDisposition::DirtyRelease
        } else {
            StopDisposition::ChargedQuarantine
        };
        guard.settle(disp)
    }

    async fn exercise_recipe_allocation(
        host: &Windows<'_>,
        recipe_root: &File,
        cancel: &Shutdown,
        cutoff: Tick,
    ) -> (u64, StopDisposition, bool) {
        const ALLOCATION: u64 = 1 << 20;
        const RECIPE_SLOT: &str = ".arx-recipe-capacity-charge";
        const RECIPE_FILE: &str = ".arx-recipe-capacity-allocation";
        let reason = NativeRefusal::DiskCeilingUnverified;
        let Ok(recipe_slot) = Slot::claim_named(recipe_root, host.baseline.run(), RECIPE_SLOT)
        else {
            return (0, StopDisposition::ChargedQuarantine, false);
        };
        let recipe_guard = SlotGuard::new(recipe_slot);
        let mut recipe_file = None;
        let mut recipe_allocated_bytes = 0u64;
        let res: Result<(), Failure> = async {
            host.confirm_claim(recipe_guard.slot()).await?;
            before(cancel, cutoff)?;
            // Overlapping claim on the recipe workspace must fail.
            if Slot::claim_named(recipe_root, host.baseline.run(), RECIPE_SLOT).is_ok() {
                return Err(reason.into());
            }
            let before_free = super::super::capacity::held_free(recipe_root)?.total_available;
            let (file, allocated) = Self::write_and_verify_allocation(
                recipe_root,
                RECIPE_FILE,
                0x5a,
                cancel,
                cutoff,
                reason,
            )
            .await?;
            recipe_file = Some(file);
            recipe_allocated_bytes = allocated;
            let after_free = super::super::capacity::held_free(recipe_root)?.total_available;
            if allocated < ALLOCATION
                || after_free
                    .checked_add(ALLOCATION)
                    .is_none_or(|sum| sum > before_free)
            {
                return Err(reason.into());
            }
            Ok(())
        }
        .await;
        let recipe_release =
            Self::settle_probe_slot(recipe_root, RECIPE_FILE, recipe_file, recipe_guard);
        let recipe_ok = res.is_ok() && recipe_release == StopDisposition::DirtyRelease;
        (recipe_allocated_bytes, recipe_release, recipe_ok)
    }

    async fn exercise_trial_allocation(
        host: &Windows<'_>,
        root: &File,
        envelope: JobEnvelope,
        trial_guard: SlotGuard,
        cancel: &Shutdown,
        cutoff: Tick,
    ) -> (Result<(), Failure>, u64, bool, StopDisposition) {
        const ALLOCATION: u64 = 1 << 20;
        const TRIAL_FILE: &str = ".arx-test-capacity-allocation";
        let reason = NativeRefusal::DiskCeilingUnverified;
        let mut trial_file = None;
        let mut trial_allocated_bytes = 0u64;
        let mut overlap_excluded = false;
        let trial_result: Result<(), Failure> = async {
            host.confirm_claim(trial_guard.slot()).await?;
            before(cancel, cutoff)?;
            let initial = host.live(envelope, ReserveStep::Admission)?;
            initial.check(envelope, Tick::now(), ReserveStep::Admission)?;
            // Overlapping claim on the same held root must be excluded.
            if Slot::claim(root, host.baseline.run()).is_ok() {
                return Err(reason.into());
            }
            overlap_excluded = true;
            let (file, allocated) =
                Self::write_and_verify_allocation(root, TRIAL_FILE, 0x59, cancel, cutoff, reason)
                    .await?;
            trial_file = Some(file);
            trial_allocated_bytes = allocated;
            let sampled = host.live(envelope, ReserveStep::Admission)?;
            sampled.check(envelope, Tick::now(), ReserveStep::Admission)?;
            if allocated < ALLOCATION
                || sampled
                    .limits
                    .inner_total_free_bytes
                    .checked_add(ALLOCATION)
                    .is_none_or(|after| after > initial.limits.inner_total_free_bytes)
            {
                return Err(reason.into());
            }
            before(cancel, cutoff)?;
            Ok(())
        }
        .await;
        let trial_release = Self::settle_probe_slot(root, TRIAL_FILE, trial_file, trial_guard);
        (
            trial_result,
            trial_allocated_bytes,
            overlap_excluded,
            trial_release,
        )
    }

    pub async fn run(self, cancel: &Shutdown) -> CapacityProbe {
        const ALLOCATION: u64 = 1 << 20;
        let host = self.0.host;
        let cutoff = Tick::now() + Duration::from_secs(15);
        let reason = NativeRefusal::DiskCeilingUnverified;
        let root = &host.baseline.held.trial.leaf;
        let Some(scope) = host.baseline.held.scope.as_ref() else {
            return Self::rejected_probe(NativeRefusal::QualificationMissing);
        };
        let recipe_root = &scope.recipe.root.leaf;
        let envelope = JobEnvelope {
            inner_bytes: 2 * ALLOCATION,
            outer_bytes: 2 * ALLOCATION,
            ..JobEnvelope::DISKLESS
        };

        let ready: Result<(SlotGuard, u8), Failure> = (|| {
            before(cancel, cutoff)?;
            let live = host.live(envelope, ReserveStep::Admission)?;
            live.check(envelope, Tick::now(), ReserveStep::Admission)?;
            if live.limits.vhd_virtual_bytes > DISK_CEILING {
                return Err(reason.into());
            }
            let denials = verify_capacity_denials(
                &live,
                envelope.inner_bytes,
                envelope.outer_bytes,
                scope.aggregate_backing_cap_bytes,
                |extra| scope.aggregate_reservation_within_cap(&live.limits, extra),
            )?;
            let slot = Slot::claim(root, host.baseline.run())?;
            Ok((SlotGuard::new(slot), denials))
        })();
        let Ok((trial_guard, denial_checks)) = ready else {
            return Self::rejected_probe(reason);
        };

        let (trial_result, trial_allocated_bytes, overlap_excluded, trial_release) =
            Self::exercise_trial_allocation(&host, root, envelope, trial_guard, cancel, cutoff)
                .await;

        // Exercise serialized allocation and actual release on the disposable
        // recipe workspace as well, only if the trial slot released cleanly.
        let (recipe_allocated_bytes, recipe_release, recipe_ok) =
            if trial_result.is_ok() && trial_release == StopDisposition::DirtyRelease {
                Self::exercise_recipe_allocation(&host, recipe_root, cancel, cutoff).await
            } else {
                (0, StopDisposition::DirtyRelease, false)
            };

        let release = if trial_release == StopDisposition::ChargedQuarantine
            || recipe_release == StopDisposition::ChargedQuarantine
        {
            StopDisposition::ChargedQuarantine
        } else {
            StopDisposition::DirtyRelease
        };
        let trial_released = trial_release == StopDisposition::DirtyRelease;
        let recipe_released = recipe_ok && recipe_release == StopDisposition::DirtyRelease;
        let accepted = trial_result.is_ok()
            && denial_checks == 5
            && overlap_excluded
            && trial_released
            && recipe_released
            && release == StopDisposition::DirtyRelease;
        CapacityProbe {
            accepted,
            refusal: (!accepted).then_some(reason),
            release,
            trial_allocated_bytes,
            recipe_allocated_bytes,
            denial_checks,
            overlap_excluded,
            aggregate_cap_checked: denial_checks == 5,
            trial_released,
            recipe_released,
        }
    }
}

pub struct ReserveActivityPermit<'a>(Prepared<'a>);

pub struct ReserveActivityProbe {
    pub observations: Option<([FaultRecord; 4], [u64; 5])>,
    pub release: StopDisposition,
    /// One disposition per controlled-fault invocation so quarantine latches
    /// across all four runs rather than overwriting a single slot.
    pub invocations: Vec<StopDisposition>,
}

fn expected_fault_refusal(fault: ControlledFault) -> NativeRefusal {
    match fault {
        ControlledFault::WtsAmbiguity => NativeRefusal::OwnerActivityUnverified,
        ControlledFault::DiskReserve => NativeRefusal::DiskCeilingUnverified,
        ControlledFault::CpuReserve | ControlledFault::RamReserve => {
            NativeRefusal::ReservesUnverified
        }
    }
}

fn fault_settled(fault: ControlledFault, result: &TrialResult) -> bool {
    result.paused.err().and_then(Failure::native_refusal) == Some(expected_fault_refusal(fault))
        && result.release == StopDisposition::DirtyRelease
}

/// Collect the real pre-fault sample only after the injected fault caused
/// its own refusal and the forced stop returned a verified dirty release.
pub(super) async fn collect_controlled_fault<H: Host>(
    host: &mut H,
    plan: &PausedPlan<'_>,
    cancel: &Shutdown,
    deadline: Tick,
    release_budget: Duration,
    take_sample: impl FnOnce(&H) -> Option<FaultRecord>,
) -> (TrialResult, Option<FaultRecord>) {
    let LaunchPurpose::ControlledFault(fault) = plan.purpose else {
        unreachable!("controlled fault uses its own fixed launch purpose");
    };
    let result = run(host, plan, cancel, deadline, release_budget).await;
    let sample = fault_settled(fault, &result)
        .then(|| take_sample(host))
        .flatten();
    (result, sample)
}

impl<'a> ReserveActivityPermit<'a> {
    pub(in crate::vm::windows::qualification) fn prepare(
        baseline: &'a Baseline,
    ) -> Result<Self, NativeRefusal> {
        if !baseline.held.full_test || baseline.held.witness_session.is_none() {
            return Err(NativeRefusal::QualificationMissing);
        }
        Prepared::new(baseline).map(Self)
    }

    /// # Panics
    ///
    /// Panics if the prepared baseline is missing its required witness session.
    pub async fn run(self, cancel: &Shutdown) -> ReserveActivityProbe {
        let Prepared {
            mut host,
            image,
            data,
            bios,
        } = self.0;
        let mut completed = Vec::with_capacity(ControlledFault::ALL.len());
        let mut invocations = Vec::with_capacity(ControlledFault::ALL.len());
        for fault in ControlledFault::ALL {
            host.fault_sample.set(None);
            host.armed_fault.set(None);
            let plan = PausedPlan {
                image: &image,
                data: &data,
                bios: &bios,
                purpose: LaunchPurpose::ControlledFault(fault),
            };
            let (result, sample) = Box::pin(collect_controlled_fault(
                &mut host,
                &plan,
                cancel,
                Tick::now() + Duration::from_secs(15),
                Duration::from_secs(5),
                |host| host.fault_sample.take(),
            ))
            .await;
            invocations.push(result.release);
            let Some(mut sample) = sample else {
                return ReserveActivityProbe {
                    observations: None,
                    release: if invocations.contains(&StopDisposition::ChargedQuarantine) {
                        StopDisposition::ChargedQuarantine
                    } else {
                        result.release
                    },
                    invocations,
                };
            };
            sample.settled_ms = elapsed(host.baseline.origin);
            completed.push(sample);
        }
        let witness = host
            .baseline
            .held
            .witness_session
            .as_ref()
            .expect("prepare requires witness_session");
        let observations = match completed.try_into() {
            Ok(faults) => observe_console_transitions(host.baseline, witness, cancel)
                .await
                .map(|wts| (faults, wts)),
            Err(_) => None,
        };
        ReserveActivityProbe {
            observations,
            release: if invocations.contains(&StopDisposition::ChargedQuarantine) {
                StopDisposition::ChargedQuarantine
            } else {
                StopDisposition::DirtyRelease
            },
            invocations,
        }
    }
}

/// Corroborated two-sample console observation used by `ConsoleWitnessMachine`.
#[derive(Clone, Debug)]
struct ConsoleTransitionSnapshot {
    owner: ConsoleEvidence,
    input: activity::Input,
    /// Present whenever `active_console` is a non-zero, non-owner session.
    witness: Option<([WtsSample; 2], [Option<WtsAccount>; 2])>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConsoleStep {
    /// Valid observation, target state not yet corroborated.
    Pending,
    /// Transition phase `0..=4` corroborated.
    PhaseMatched(usize),
    /// Final post-return idle corroborated; safe for next effect.
    IdleVerified,
    /// Invalid or tampered observation; closes the run immediately.
    Invalid(NativeRefusal),
}

/// Pure, testable state machine for the 5-phase owner console witness sequence
/// plus final fresh-idle verification before the next effect.
struct ConsoleWitnessMachine {
    enrolled_witness: WtsAccount,
    anchor_owner_session: u32,
    anchor_owner_logon: i64,
    anchor_owner_lsa: LsaLogon,
    pre_prompt_input: u64,
    input_source: activity::Source,
    phase0_input: Option<u64>,
    phase2_witness: Option<(u32, i64)>,
    phase4_current: Option<i64>,
    /// Current phase: 0..=4 for transitions, 5 for post-return fresh idle.
    phase: usize,
    corroborated: u8,
}

impl ConsoleWitnessMachine {
    const REQUIRED_CORROBORATIONS: u8 = 2;

    fn begin(
        enrolled_witness: WtsAccount,
        initial: &ConsoleTransitionSnapshot,
    ) -> Result<Self, NativeRefusal> {
        let reason = NativeRefusal::OwnerActivityUnverified;
        validate_owner_snapshot(initial, None)?;
        if !initial.owner.owner_console_active() {
            return Err(reason);
        }
        // Enrolled witness account cannot alias the owner account.
        if enrolled_witness
            .user
            .eq_ignore_ascii_case(&initial.owner.lsa[0].user)
            && enrolled_witness
                .domain
                .eq_ignore_ascii_case(&initial.owner.lsa[0].domain)
        {
            return Err(reason);
        }
        Ok(Self {
            enrolled_witness,
            anchor_owner_session: initial.owner.token_session,
            anchor_owner_logon: initial.owner.wts[1].logon,
            anchor_owner_lsa: initial.owner.lsa[1].clone(),
            pre_prompt_input: initial.input.cursor.ok_or(reason)?,
            input_source: initial.input.source,
            phase0_input: None,
            phase2_witness: None,
            phase4_current: None,
            phase: 0,
            corroborated: 0,
        })
    }

    fn phase(&self) -> usize {
        self.phase
    }

    fn check_witness_active(
        &self,
        snap: &ConsoleTransitionSnapshot,
    ) -> Result<bool, NativeRefusal> {
        let reason = NativeRefusal::OwnerActivityUnverified;
        if snap.owner.active_console == self.anchor_owner_session
            || snap.owner.active_console == 0
            || snap.owner.active_console == u32::MAX
        {
            return Ok(false);
        }
        let Some(([w0, w1], [a0, a1])) = &snap.witness else {
            return Err(reason);
        };
        if w0.session != snap.owner.active_console
            || w1.session != snap.owner.active_console
            || w0.logon <= 0
            || w0.logon != w1.logon
            || a0 != a1
        {
            return Err(reason);
        }
        let Some(account) = a0.as_ref() else {
            return Err(reason);
        };
        if !account
            .user
            .eq_ignore_ascii_case(&self.enrolled_witness.user)
            || !account
                .domain
                .eq_ignore_ascii_case(&self.enrolled_witness.domain)
        {
            return Err(reason);
        }
        if let Some((expected_id, expected_logon)) = self.phase2_witness
            && (snap.owner.active_console != expected_id || w1.logon != expected_logon)
        {
            return Err(reason);
        }
        Ok(w0.state == WTSActive
            && w1.state == WTSActive
            && w0.flags == WTS_SESSIONSTATE_UNLOCK.cast_signed()
            && w1.flags == WTS_SESSIONSTATE_UNLOCK.cast_signed())
    }

    fn step(&mut self, snap: &ConsoleTransitionSnapshot) -> ConsoleStep {
        let reason = NativeRefusal::OwnerActivityUnverified;
        if validate_owner_snapshot(
            snap,
            Some((
                self.anchor_owner_session,
                self.anchor_owner_logon,
                &self.anchor_owner_lsa,
            )),
        )
        .is_err()
        {
            return ConsoleStep::Invalid(reason);
        }
        // A different source or clock era cannot extend our input cursor.
        let cursor = snap.input.cursor;
        if snap.input.source != self.input_source
            || cursor.is_some_and(|cursor| {
                cursor < self.pre_prompt_input
                    || (self.input_source == activity::Source::Local
                        && cursor >> 32 != self.pre_prompt_input >> 32)
            })
            || (self.input_source == activity::Source::Wts
                && snap.owner.wts[0].input.cast_unsigned() < self.pre_prompt_input)
        {
            return ConsoleStep::Invalid(reason);
        }

        let owner_unlocked_active = snap.owner.owner_console_active();
        let owner_locked_active = snap.owner.active_console == self.anchor_owner_session
            && snap.owner.wts[0].state == WTSActive
            && snap.owner.wts[1].state == WTSActive
            && snap.owner.wts[0].flags == WTS_SESSIONSTATE_LOCK.cast_signed()
            && snap.owner.wts[1].flags == WTS_SESSIONSTATE_LOCK.cast_signed();

        // If another user session became active, validate its session IDs and
        // require it to be the enrolled witness (wrong witness closes the run).
        let witness_active = match self.check_witness_active(snap) {
            Ok(active) => active,
            Err(err) => return ConsoleStep::Invalid(err),
        };

        let matched = match self.phase {
            // Phase 0: strictly advance past pre-prompt input cursor.
            0 => {
                owner_unlocked_active
                    && cursor.is_some_and(|input| input > self.pre_prompt_input)
                    && !snap.input.idle
            }
            // Phase 1: owner session locked on console.
            1 => owner_locked_active,
            // Phase 2: switched to enrolled witness session.
            2 => witness_active,
            // Phase 3: enrolled witness active and owner session disconnected.
            3 => {
                witness_active
                    && snap.owner.wts[0].state == WTSDisconnected
                    && snap.owner.wts[1].state == WTSDisconnected
            }
            // Phase 4: returned to original unlocked owner session with fresh unlock/input.
            4 => {
                let prior = self.phase0_input.unwrap_or(self.pre_prompt_input);
                owner_unlocked_active
                    && cursor.is_some_and(|input| input > prior)
                    && !snap.input.idle
            }
            // Phase 5: fresh idle observation after return before next effect.
            5 => {
                let floor = self.phase4_current.unwrap_or(0);
                owner_unlocked_active && snap.owner.wts[1].current >= floor && snap.input.idle
            }
            _ => return ConsoleStep::Invalid(reason),
        };

        if !matched {
            self.corroborated = 0;
            return ConsoleStep::Pending;
        }
        self.corroborated = self.corroborated.saturating_add(1);
        if self.corroborated < Self::REQUIRED_CORROBORATIONS {
            return ConsoleStep::Pending;
        }
        self.corroborated = 0;
        let finished = self.phase;
        match finished {
            0 => self.phase0_input = cursor,
            2 => {
                if let Some(([_, w1], _)) = &snap.witness {
                    self.phase2_witness = Some((snap.owner.active_console, w1.logon));
                }
            }
            4 => self.phase4_current = Some(snap.owner.wts[1].current),
            5 => {
                self.phase = 6;
                return ConsoleStep::IdleVerified;
            }
            _ => {}
        }
        self.phase += 1;
        ConsoleStep::PhaseMatched(finished)
    }
}

fn validate_owner_snapshot(
    snap: &ConsoleTransitionSnapshot,
    anchor: Option<(u32, i64, &LsaLogon)>,
) -> Result<(), NativeRefusal> {
    let reason = NativeRefusal::OwnerActivityUnverified;
    let owner = &snap.owner;
    let session = owner.token_session;
    let first = owner.wts[0];
    if console_source(owner, activity::View::Transition)? != snap.input.source
        || (snap.input.source == activity::Source::Local
            && owner.owner_console_active() != snap.input.cursor.is_some())
    {
        return Err(reason);
    }
    if let Some((expected_session, expected_logon, expected_lsa)) = anchor
        && (session != expected_session
            || first.logon != expected_logon
            || &snap.owner.lsa[0] != expected_lsa)
    {
        return Err(reason);
    }
    Ok(())
}

fn capture_transition_snapshot(held: &Held) -> Result<ConsoleTransitionSnapshot, NativeRefusal> {
    let (e, input) = held
        .activity
        .capture(&held.token, activity::View::Transition)?;
    let witness = if e.active_console != e.token_session
        && e.active_console != 0
        && e.active_console != u32::MAX
    {
        let (w0, a0) =
            wts_sample(e.active_console).ok_or(NativeRefusal::OwnerActivityUnverified)?;
        let (w1, a1) =
            wts_sample(e.active_console).ok_or(NativeRefusal::OwnerActivityUnverified)?;
        Some(([w0, w1], [a0, a1]))
    } else {
        None
    };
    Ok(ConsoleTransitionSnapshot {
        owner: e,
        input,
        witness,
    })
}

async fn observe_console_transitions(
    baseline: &Baseline,
    witness: &WtsAccount,
    cancel: &Shutdown,
) -> Option<[u64; 5]> {
    let initial = capture_transition_snapshot(&baseline.held).ok()?;
    let mut machine = ConsoleWitnessMachine::begin(witness.clone(), &initial).ok()?;
    let mut output = [0; 5];
    let deadline = Tick::now() + Duration::from_mins(20);
    let prompts = [
        "Console witness: make one new input in the unlocked owner session.",
        "Console witness: lock the owner session.",
        "Console witness: switch to the enrolled witness session.",
        "Console witness: keep the enrolled witness session active until owner disconnect is observed.",
        "Console witness: return to the original owner session and unlock it without signing out.",
        "Console witness: leave the owner session unlocked and idle.",
    ];
    let mut prompted = None;
    loop {
        before(cancel, deadline).ok()?;
        let phase = machine.phase();
        if prompted != Some(phase) {
            eprintln!("{}", prompts[phase]);
            prompted = Some(phase);
        }
        let snapshot = capture_transition_snapshot(&baseline.held).ok()?;
        match machine.step(&snapshot) {
            ConsoleStep::Pending => {}
            ConsoleStep::PhaseMatched(done) => {
                output[done] = elapsed(baseline.origin);
            }
            ConsoleStep::IdleVerified => return Some(output),
            ConsoleStep::Invalid(_) => return None,
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            () = tokio::time::sleep_until((Tick::now() + Duration::from_millis(250)).min(deadline)) => {}
        }
    }
}

/// Bounded typed observation for the live restricted TEST network probe.
pub struct NetworkProbe {
    pub diagnostic:
        Result<crate::vm::qualification_record::RestrictedNetworkDiagnostic, NativeRefusal>,
    pub release: StopDisposition,
    pub accepted: Option<crate::vm::qualification_record::Observation>,
}

pub struct NetworkProbePermit<'a>(Prepared<'a>);

impl<'a> NetworkProbePermit<'a> {
    pub(in crate::vm::windows::qualification) fn prepare(
        baseline: &'a Baseline,
    ) -> Result<Self, NativeRefusal> {
        if !baseline.held.full_test || baseline.held.network.is_none() {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        Prepared::new(baseline).map(Self)
    }

    fn stage_network_seed(
        host: &Windows<'_>,
        slot: &SlotGuard,
        nonce: &[u8; 16],
        targets: &WitnessTargets,
        path: &LocalPath,
        cancel: &Shutdown,
        deadline: Tick,
    ) -> (bool, Option<FileIdentity>, Result<PathPin, NativeRefusal>) {
        const SEED: &str = ".arx-network-cidata.iso";
        const MAX_SEED: u64 = 64 * 1024;
        let reason = NativeRefusal::NetworkFenceUnverified;
        let baseline = host.baseline;
        let trial = &baseline.held.trial;
        let mut seed_created = false;
        let mut identity = None;
        let result = (|| {
            before(cancel, deadline).map_err(|_| reason)?;
            let bytes =
                crate::vm::template::network_witness_seed(nonce, targets).map_err(|_| reason)?;
            if bytes.len() as u64 > MAX_SEED {
                return Err(reason);
            }
            host.confirm_claim_for_seed(slot.slot(), JobEnvelope::NETWORK_LIVE)?;
            let mut file = sink::create_hidden(&trial.leaf, SEED).map_err(|_| reason)?;
            seed_created = true;
            identity = Some(file_identity(&file, false).map_err(|_| reason)?.0);
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| reason)?;
            drop(file);
            let mut seed = super::super::capacity::walk(
                &super::super::capacity::MountManager,
                &baseline.held.volumes[0],
                path,
                false,
                false,
            )?;
            if Some(seed.identity) != identity {
                return Err(reason);
            }
            seed.verify_content(
                ArtifactPin {
                    size: bytes.len() as u64,
                    sha256: crate::vm::qualification_record::digest(&bytes),
                },
                MAX_SEED,
            )?;
            Ok(seed)
        })();
        (seed_created, identity, result)
    }

    fn build_network_probe_outcome(
        host: &Windows<'_>,
        observed: &TrialResult,
        release: StopDisposition,
        receipts: &io::Result<u16>,
        cancel: &Shutdown,
        deadline: Tick,
    ) -> NetworkProbe {
        use crate::vm::qualification_record::{Observation, Origin, Stage};
        let reason = NativeRefusal::NetworkFenceUnverified;
        // A report can only arrive after the plan and pre-controls passed.
        // Preserve it even if post-controls, guest shutdown or seed cleanup
        // failed so the incomplete record shows where the observation ended.
        let diagnostic = host.network_report.get().ok_or(reason).map(|report| {
            network_diagnostic(
                report.diagnostic,
                host.post_controls.get(),
                host.stop_done.get(),
                observed.release,
                release,
            )
        });
        let accepted = host
            .network_report
            .get()
            .zip(diagnostic.as_ref().ok())
            .and_then(|(report, diagnostic)| {
                let guest = diagnostic.guest;
                let evidence = Observation::RestrictedNetworkWitness {
                    ipv4_and_ipv6_setup: guest.nic_ready
                        && guest.ipv4_lease
                        && guest.default_route
                        && guest.no_ipv6_egress_route,
                    reachable_gateway_control: report.gateway_reachable,
                    validated_attempts: report.validated_attempts,
                    witness_receipts: receipts.as_ref().map_or(u8::MAX, |bits| {
                        u8::try_from(bits.count_ones()).unwrap_or(u8::MAX)
                    }),
                    witnesses_settled: receipts.is_ok(),
                    clean_guest_shutdown: diagnostic.clean_guest_shutdown,
                    seed_charge_released: diagnostic.seed_charge_released,
                };
                (observed.paused.is_ok()
                    && !cancel.is_cancelled()
                    && Tick::now() < deadline
                    && diagnostic.host_controls_post
                    && evidence.validates(Stage::RestrictedTestNetwork, Origin::Native))
                .then_some(evidence)
            });
        NetworkProbe {
            diagnostic,
            release,
            accepted,
        }
    }

    fn settle_network_seed(
        trial_leaf: &File,
        seed_created: bool,
        identity: Option<FileIdentity>,
        observed_release: StopDisposition,
        slot: SlotGuard,
    ) -> StopDisposition {
        const SEED: &str = ".arx-network-cidata.iso";
        // Retain the seed charge on ANY ambiguous creation, open, release or
        // removal (including when create_hidden succeeded before identity/write failed).
        let seed_removed = if seed_created {
            identity.is_some_and(|id| sink::discard_owned(trial_leaf, SEED, id).is_ok())
                && listing_bounded(
                    trial_leaf,
                    4_096,
                    Some(Instant::now() + Duration::from_secs(2)),
                )
                .is_ok_and(|entries| {
                    !entries
                        .iter()
                        .any(|(name, _)| name.eq_ignore_ascii_case(SEED))
                })
        } else {
            true
        };
        if observed_release != StopDisposition::ChargedQuarantine
            && seed_removed
            && !slot.slot().state.borrow().uncertain
        {
            slot.settle(observed_release)
        } else {
            slot.settle(StopDisposition::ChargedQuarantine)
        }
    }

    pub async fn run(self, cancel: &Shutdown) -> NetworkProbe {
        const SEED: &str = ".arx-network-cidata.iso";
        const CHARGE: &str = ".arx-network-seed-charge";
        let Prepared {
            mut host,
            image,
            data,
            bios,
        } = self.0;
        let baseline = host.baseline;
        let trial = &baseline.held.trial;
        let reason = NativeRefusal::NetworkFenceUnverified;
        let envelope = JobEnvelope::NETWORK_LIVE;
        let mut nonce = [0; 16];
        let absent = |reason| NetworkProbe {
            diagnostic: Err(reason),
            release: StopDisposition::DirtyRelease,
            accepted: None,
        };
        let setup = (|| {
            getrandom::fill(&mut nonce).map_err(|_| reason)?;
            let source = baseline.held.network.as_ref().ok_or(reason)?;
            let code = data.join(CODE).map_err(|_| reason)?;
            let vars = data.join(VARS).map_err(|_| reason)?;
            let path = trial.path.join(SEED).map_err(|_| reason)?;
            let console = SerialName::generate().map_err(|_| reason)?;
            let live = host
                .live(envelope, ReserveStep::Admission)
                .map_err(|error| error.native_refusal().unwrap_or(reason))?;
            live.check(envelope, Tick::now(), ReserveStep::Admission)
                .map_err(|_| reason)?;
            Ok((source, code, vars, path, console))
        })();
        let (source, code, vars, path, console) = match setup {
            Ok(setup) => setup,
            Err(reason) => return absent(reason),
        };
        let deadline = Tick::now() + Duration::from_mins(4);
        if !host_dns_servers().is_ok_and(|resolvers| source.witnesses.valid(&resolvers)) {
            return absent(reason);
        }
        let Ok((witnesses, targets)) =
            super::super::network::Witnesses::prepare(&source.witnesses, nonce).await
        else {
            return absent(reason);
        };
        let slot = match Slot::claim_named(&trial.leaf, baseline.run(), CHARGE) {
            Ok(slot) => SlotGuard::new(slot),
            Err(reason) => {
                let _ = witnesses.settle().await;
                return absent(reason);
            }
        };
        let (seed_created, identity, staged) =
            Self::stage_network_seed(&host, &slot, &nonce, &targets, &path, cancel, deadline);
        let observed = match staged {
            Ok(seed) => {
                let plan = PausedPlan {
                    image: &image,
                    data: &data,
                    bios: &bios,
                    purpose: LaunchPurpose::Network(NetworkBoot {
                        source,
                        seed: &seed,
                        code: &code,
                        vars: &vars,
                        console: &console,
                        nonce,
                    }),
                };
                if plan.verify_network_isolation().is_ok() {
                    Box::pin(run(
                        &mut host,
                        &plan,
                        cancel,
                        deadline,
                        Duration::from_secs(5),
                    ))
                    .await
                } else {
                    TrialResult {
                        paused: Err(reason.into()),
                        release: StopDisposition::DirtyRelease,
                        snapshot: None,
                    }
                }
            }
            Err(reason) => TrialResult {
                paused: Err(reason.into()),
                release: StopDisposition::DirtyRelease,
                snapshot: None,
            },
        };
        let receipts = witnesses.settle().await;
        let release =
            Self::settle_network_seed(&trial.leaf, seed_created, identity, observed.release, slot);
        Self::build_network_probe_outcome(&host, &observed, release, &receipts, cancel, deadline)
    }
}

fn network_diagnostic(
    guest: crate::vm::qualification_record::NetworkProbeReport,
    host_controls_post: bool,
    stop: Option<StopProtocol>,
    guest_release: StopDisposition,
    seed_release: StopDisposition,
) -> crate::vm::qualification_record::RestrictedNetworkDiagnostic {
    crate::vm::qualification_record::RestrictedNetworkDiagnostic {
        guest,
        host_controls_post,
        clean_guest_shutdown: stop == Some(StopProtocol::QmpPowerdown)
            && guest_release == StopDisposition::CleanRelease,
        seed_charge_released: seed_release != StopDisposition::ChargedQuarantine,
    }
}

// The Win32 host and probes share private state in this module.
::std::include!("native/host.rs");

pub(in crate::vm::windows::qualification) fn cpu_scope() -> Result<u32, ReserveCheck> {
    let process = current_process();
    check_cpu_scope(
        || {
            let mut in_job = 0;
            (unsafe { IsProcessInJob(process, null_mut(), &raw mut in_job) } != 0)
                .then_some(in_job != 0)
        },
        || unsafe { GetActiveProcessorGroupCount() },
        || {
            let (mut current, mut system) = (0, 0);
            (unsafe { GetProcessAffinityMask(process, &raw mut current, &raw mut system) } != 0)
                .then_some(current)
        },
    )
}

pub(super) fn check_cpu_scope(
    in_job: impl FnOnce() -> Option<bool>,
    groups: impl FnOnce() -> u16,
    affinity: impl FnOnce() -> Option<usize>,
) -> Result<u32, ReserveCheck> {
    // Refuse nesting and multiple processor groups until there is a measured
    // effective cap for those configurations.
    if in_job().ok_or(ReserveCheck::JobMembershipUnavailable)? {
        return Err(ReserveCheck::QualifierInJob);
    }
    let measured_count = groups();
    if measured_count == 0 {
        return Err(ReserveCheck::ProcessorGroupsUnavailable);
    }
    if measured_count != 1 {
        return Err(ReserveCheck::ProcessorGroups {
            measured_count,
            required_count: 1,
        });
    }
    affinity()
        .map(usize::count_ones)
        .ok_or(ReserveCheck::AffinityUnavailable)
}

#[cfg(test)]
::std::include!("native/tests.rs");
