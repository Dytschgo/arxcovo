use super::reaper::CleanupWork;
use crate::config::VmRuntimeProfile;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeRefusal {
    Disabled,
    UnsupportedPlatform,
    QualificationMissing,
    IdentityUnverified,
    DistributionUnverified,
    PathCustodyUnverified,
    JobUnverified,
    WhpxUnverified,
    QmpUnverified,
    GuestEndpointUnverified,
    DiskCeilingUnverified,
    OwnerActivityUnverified,
    ReservesUnverified,
    NetworkFenceUnverified,
    /// Compatibility refusal for the unwired private template adapter.
    InstallerPhaseUnavailable,
    InstallerPhaseMismatch,
    InstallerDeadlineExpired,
}

/// Native host families, independent of enrollment and launch authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeHostBackend {
    WindowsWhpx,
    LinuxKvm,
    /// Reserved for a future QEMU/HVF or Virtualization.framework backend.
    MacOsPending,
    Unsupported,
}

impl NativeHostBackend {
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(all(windows, target_arch = "x86_64")) {
            Self::WindowsWhpx
        } else if cfg!(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        )) {
            Self::LinuxKvm
        } else if cfg!(target_os = "macos") {
            Self::MacOsPending
        } else {
            Self::Unsupported
        }
    }

    // VmRuntimeProfile carries Windows paths, an owner SID and a Windows
    // manifest. Linux TEST runs its own enrolled preflight.
    fn candidate_refusal(self, enabled: bool) -> NativeRefusal {
        if !enabled {
            return NativeRefusal::Disabled;
        }
        match self {
            Self::WindowsWhpx => NativeRefusal::QualificationMissing,
            Self::LinuxKvm | Self::MacOsPending | Self::Unsupported => {
                NativeRefusal::UnsupportedPlatform
            }
        }
    }
}

pub enum NativeCapability {
    Unavailable(NativeRefusal),
    Qualified(LaunchAuthority),
}

/// One checked process creation's authority, carrying the binding it was
/// issued for. Off Windows x64 it is uninhabited. On Windows x64 only a
/// consumed TEST launch permit mints it, and no production path installs
/// that issuer before 7c 16. Static and public-egress dispatch never
/// receive one. Staged writes and guest scripts have their own types.
pub struct LaunchAuthority {
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    _closed: std::convert::Infallible,
    #[cfg(all(windows, target_arch = "x86_64"))]
    _issued: super::test_issuer::Minted,
    #[cfg(all(windows, target_arch = "x86_64"))]
    binding: Box<super::qualification::LaunchPermitBinding>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl LaunchAuthority {
    pub(super) fn new(
        issued: super::test_issuer::Minted,
        binding: Box<super::qualification::LaunchPermitBinding>,
    ) -> Self {
        Self {
            _issued: issued,
            binding,
        }
    }

    pub(crate) fn binding(&self) -> super::qualification::LaunchPermitBinding {
        *self.binding
    }
}

/// One staged write's authority, for exactly the target it names.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) struct StageAuthority {
    _issued: super::test_issuer::Minted,
    target: Box<super::qualification::StageTarget>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl StageAuthority {
    pub(super) fn new(
        issued: super::test_issuer::Minted,
        target: &super::qualification::StageTarget,
    ) -> Self {
        Self {
            _issued: issued,
            target: Box::new(*target),
        }
    }

    pub(crate) fn target(&self) -> &super::qualification::StageTarget {
        &self.target
    }
}

/// One guest script's authority, for exactly the admitted bytes, timeout,
/// generation and writer epoch.
#[cfg(all(windows, target_arch = "x86_64"))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the script channel consumes it in 7c 14")
)]
pub(crate) struct ScriptAuthority {
    _issued: super::test_issuer::Minted,
    script: super::qualification_record::Hash,
    timeout_s: u32,
    generation: super::Id,
    writer_epoch: super::Id,
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the script channel consumes it in 7c 14")
)]
impl ScriptAuthority {
    pub(super) fn new(
        issued: super::test_issuer::Minted,
        script: super::qualification_record::Hash,
        timeout_s: u32,
        generation: super::Id,
        writer_epoch: super::Id,
    ) -> Self {
        Self {
            _issued: issued,
            script,
            timeout_s,
            generation,
            writer_epoch,
        }
    }

    /// True only for the exact script this authority was issued for.
    pub(crate) fn names(
        &self,
        generation: super::Id,
        writer_epoch: super::Id,
        script: &str,
        timeout_s: u32,
    ) -> bool {
        (self.generation, self.writer_epoch, self.timeout_s)
            == (generation, writer_epoch, timeout_s)
            && self.script == super::qualification_record::digest(script.as_bytes())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeMutation {
    CopyMedia,
    Boot,
    CreateImage,
}

pub struct CandidateRuntime<'a> {
    profile: Option<&'a VmRuntimeProfile>,
}

impl<'a> CandidateRuntime<'a> {
    #[must_use]
    pub fn new(profile: Option<&'a VmRuntimeProfile>) -> Self {
        Self { profile }
    }

    pub fn capability(&self) -> NativeCapability {
        let enabled = self.profile.is_some_and(VmRuntimeProfile::enabled);
        NativeCapability::Unavailable(NativeHostBackend::current().candidate_refusal(enabled))
    }

    /// A fixture copy receipt has no offline launch or native file authority.
    ///
    /// # Errors
    ///
    /// Always returns [`NativeRefusal::QualificationMissing`] until native custody is qualified.
    pub fn snapshot_lease(&self) -> Result<OfflineLease, NativeRefusal> {
        Err(NativeRefusal::QualificationMissing)
    }

    /// Refuse before the private lifecycle can stage anything. Native launch
    /// independently requires an operation-bound `LaunchAuthority`.
    #[allow(
        dead_code,
        reason = "The private lifecycle has no production entry point yet"
    )]
    pub(super) fn template_installer() -> Result<std::convert::Infallible, NativeRefusal> {
        Err(NativeRefusal::InstallerPhaseUnavailable)
    }

    /// The callback is the first boundary for external effects. Even a valid
    /// portable admission is insufficient to reach it.
    ///
    /// # Errors
    ///
    /// Returns a [`NativeRefusal`] when the runtime capability is not qualified.
    pub fn dispatch<T>(
        &self,
        _operation: NativeMutation,
        effect: impl FnOnce(LaunchAuthority) -> T,
    ) -> Result<T, NativeRefusal> {
        match self.capability() {
            NativeCapability::Unavailable(reason) => Err(reason),
            NativeCapability::Qualified(authority) => Ok(effect(authority)),
        }
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[allow(
    dead_code,
    reason = "the installed Linux TEST adapter is not wired yet"
)]
pub(super) mod linux_test;

#[allow(
    dead_code,
    reason = "native TEST lifecycle adapters are enrolled separately"
)]
pub(super) mod test_backend;

/// Diagnostic checks can describe absent evidence but cannot issue authority.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each qualification flag records an independent check with its own refusal reason"
)]
pub struct QualificationEvidence {
    pub identity: bool,
    pub distribution: bool,
    pub path_custody: bool,
    pub job: bool,
    pub whpx: bool,
    pub qmp: bool,
    pub guest_endpoint: bool,
    pub disk_ceiling: bool,
    pub owner_activity: bool,
    pub reserves: bool,
    pub network_fence: bool,
}

impl QualificationEvidence {
    /// Verify every required qualification evidence flag is present.
    ///
    /// # Errors
    ///
    /// Returns the first unverified [`NativeRefusal`] reason in fixed check order.
    pub fn check(&self) -> Result<(), NativeRefusal> {
        use NativeRefusal::{
            DiskCeilingUnverified, DistributionUnverified, GuestEndpointUnverified,
            IdentityUnverified, JobUnverified, NetworkFenceUnverified, OwnerActivityUnverified,
            PathCustodyUnverified, QmpUnverified, ReservesUnverified, WhpxUnverified,
        };
        [
            (self.identity, IdentityUnverified),
            (self.distribution, DistributionUnverified),
            (self.path_custody, PathCustodyUnverified),
            (self.job, JobUnverified),
            (self.whpx, WhpxUnverified),
            (self.qmp, QmpUnverified),
            (self.guest_endpoint, GuestEndpointUnverified),
            (self.disk_ceiling, DiskCeilingUnverified),
            (self.owner_activity, OwnerActivityUnverified),
            (self.reserves, ReservesUnverified),
            (self.network_fence, NetworkFenceUnverified),
        ]
        .into_iter()
        .find_map(|(proved, reason)| (!proved).then_some(reason))
        .map_or(Ok(()), Err)
    }
}

/// Maximum age of a host observation used to admit or start work.
pub const FRESHNESS: Duration = Duration::from_secs(5);

/// Verify that `captured` is not in the future and no older than [`FRESHNESS`] relative to `now`.
///
/// # Errors
///
/// Returns `missing` if `captured` is after `now` or older than [`FRESHNESS`].
pub fn fresh_observation(
    captured: Instant,
    now: Instant,
    missing: NativeRefusal,
) -> Result<(), NativeRefusal> {
    // On Windows, a small reversed duration can be reported as zero.
    if captured > now {
        return Err(missing);
    }
    now.checked_duration_since(captured)
        .filter(|age| *age <= FRESHNESS)
        .map(|_| ())
        .ok_or(missing)
}

/// Remaining headroom on the fixed volume and its host backing are independent.
///
/// # Errors
///
/// Returns [`NativeRefusal::DiskCeilingUnverified`] if disk bounds are invalid or overflow.
pub fn capacity(
    allocated: u64,
    inner_free: u64,
    outer_free: u64,
    total: u64,
    ceiling: u64,
    floor: u64,
) -> Result<super::Capacity, NativeRefusal> {
    if total == 0 || total > ceiling || allocated.checked_add(inner_free).is_none_or(|n| n > total)
    {
        return Err(NativeRefusal::DiskCeilingUnverified);
    }
    let free_bytes = outer_free.min(
        inner_free
            .checked_add(floor)
            .ok_or(NativeRefusal::DiskCeilingUnverified)?,
    );
    Ok(super::Capacity {
        free_bytes,
        managed_bytes: allocated,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopDisposition {
    CleanRelease,
    DirtyRelease,
    ChargedQuarantine,
}

/// Records a checked release when its owning worker leaves. Host custody
/// recovered later cannot erase a forced or unproven guest shutdown.
#[cfg(any(all(windows, target_arch = "x86_64"), test))]
pub(crate) struct DrainRelease<'a> {
    stop: &'a crate::service::Shutdown,
    forced: &'a std::sync::atomic::AtomicBool,
    pending: std::cell::Cell<bool>,
    dirty: std::cell::Cell<bool>,
}

#[cfg(any(all(windows, target_arch = "x86_64"), test))]
impl<'a> DrainRelease<'a> {
    pub(crate) fn new(
        stop: &'a crate::service::Shutdown,
        forced: &'a std::sync::atomic::AtomicBool,
    ) -> Self {
        Self {
            stop,
            forced,
            pending: std::cell::Cell::default(),
            dirty: std::cell::Cell::default(),
        }
    }

    /// Until the worker supplies a disposition, release is unproven.
    pub(crate) fn launched(&self) {
        self.pending.set(true);
    }

    pub(crate) fn checked(&self, disposition: StopDisposition) {
        self.pending.set(false);
        if disposition != StopDisposition::CleanRelease {
            self.dirty.set(true);
        }
    }
}

#[cfg(any(all(windows, target_arch = "x86_64"), test))]
impl Drop for DrainRelease<'_> {
    fn drop(&mut self) {
        if (self.pending.get() || self.dirty.get()) && self.stop.is_cancelled() {
            self.forced.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallerRecipe {
    Ubuntu,
    Windows,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallerPhase {
    UbuntuInstall,
    WindowsSetup,
    WindowsFinalize,
}

impl InstallerPhase {
    #[must_use]
    pub fn recipe(self) -> InstallerRecipe {
        match self {
            Self::UbuntuInstall => InstallerRecipe::Ubuntu,
            Self::WindowsSetup | Self::WindowsFinalize => InstallerRecipe::Windows,
        }
    }
}

/// Create once before the first launch and keep through detached verification.
/// Per-stage limits can shorten this budget only.
pub struct InstallerBudget {
    recipe: InstallerRecipe,
    deadline: tokio::time::Instant,
}

impl InstallerBudget {
    #[must_use]
    pub fn start(recipe: InstallerRecipe) -> Self {
        let maximum = match recipe {
            InstallerRecipe::Ubuntu => Duration::from_hours(1),
            InstallerRecipe::Windows => Duration::from_hours(3),
        };
        Self {
            recipe,
            deadline: tokio::time::Instant::now() + maximum,
        }
    }

    /// Also used to clip installed-mode health and verification operations.
    #[must_use]
    pub fn clip(&self, limit: Duration) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        if now >= self.deadline {
            self.deadline
        } else {
            now + limit.min(self.deadline - now)
        }
    }

    #[must_use]
    pub fn stage(&self, phase: InstallerPhase, limit: Duration) -> Option<InstallerStage> {
        (self.recipe == phase.recipe()).then(|| InstallerStage {
            phase,
            deadline: self.clip(limit),
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct InstallerStage {
    phase: InstallerPhase,
    deadline: tokio::time::Instant,
}

impl InstallerStage {
    #[must_use]
    pub fn phase(self) -> InstallerPhase {
        self.phase
    }

    #[must_use]
    pub fn deadline(self) -> tokio::time::Instant {
        self.deadline
    }

    /// Resolve a phase only after teardown has produced its release evidence.
    ///
    /// # Errors
    ///
    /// Returns an [`InstallerFailure`] if the phase failed, was cancelled, timed out, or lacked a clean release.
    pub fn complete(
        self,
        result: Result<(), InstallerFailureReason>,
        observed: StopDisposition,
        cancelled: bool,
    ) -> Result<(), InstallerFailure> {
        use InstallerFailureReason as Failure;
        let reason = match result {
            Err(reason) => reason,
            Ok(()) if cancelled => Failure::Cancelled,
            Ok(()) if tokio::time::Instant::now() >= self.deadline => Failure::Timeout,
            Ok(()) if observed == StopDisposition::CleanRelease => return Ok(()),
            Ok(()) => Failure::ReleaseUnverified,
        };
        let recovery = if observed == StopDisposition::ChargedQuarantine {
            StopDisposition::ChargedQuarantine
        } else {
            StopDisposition::DirtyRelease
        };
        Err(InstallerFailure {
            phase: self.phase,
            reason,
            recovery,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallerFailureReason {
    Timeout,
    Cancelled,
    Native(NativeRefusal),
    Protocol(super::qmp::ChannelError),
    ReleaseUnverified,
    ProcessFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstallerFailure {
    pub phase: InstallerPhase,
    pub reason: InstallerFailureReason,
    pub recovery: StopDisposition,
}

#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "shutdown, process exit, and resource release are independent observations used to verify cleanup"
)]
pub struct StopEvidence {
    pub guest_shutdown: bool,
    pub clean_process_exit: bool,
    pub process_exited: bool,
    pub job_empty: bool,
    pub workers_joined: bool,
    pub artifacts_reopened: bool,
}

impl StopEvidence {
    /// The release check may acquire exclusive writer custody. It may only
    /// run once the child, its whole Job and its workers have stopped.
    pub fn verify_release(&mut self, verify: impl FnOnce() -> bool) {
        self.artifacts_reopened = self.ready_to_verify_release() && verify();
    }

    pub(super) fn ready_to_verify_release(&self) -> bool {
        self.process_exited && self.job_empty && self.workers_joined
    }

    #[must_use]
    pub fn disposition(&self) -> StopDisposition {
        if !(self.process_exited
            && self.job_empty
            && self.workers_joined
            && self.artifacts_reopened)
        {
            return StopDisposition::ChargedQuarantine;
        }
        if self.guest_shutdown && self.clean_process_exit {
            StopDisposition::CleanRelease
        } else {
            StopDisposition::DirtyRelease
        }
    }
}

/// Release must be bound to the old generation and pin the slot against reuse.
/// An observed process exit or fixture receipt cannot produce this lease.
/// On Windows x64 it binds either a held mutable helper target or a
/// read-only snapshot inspection. Creation still needs a consumed permit.
pub struct OfflineLease {
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    _closed: std::convert::Infallible,
    #[cfg(all(windows, target_arch = "x86_64"))]
    target: OfflineTarget,
}

#[cfg(all(windows, target_arch = "x86_64"))]
enum OfflineTarget {
    Helper(
        super::qualification::WorkspaceBinding,
        super::paths::FileIdentity,
    ),
    Inspection(InspectionBinding),
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct InspectionBinding {
    pub workspace: super::qualification::WorkspaceBinding,
    pub slot: super::ArtifactSlot,
    pub identity: super::paths::FileIdentity,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl OfflineLease {
    /// A held, ledger-identified mutable helper target.
    pub(in crate::vm) fn for_helper(target: &super::qualification::HelperTarget<'_>) -> Self {
        Self {
            target: OfflineTarget::Helper(target.binding(), target.identity()),
        }
    }

    pub(in crate::vm) fn binds(&self, target: &super::qualification::HelperTarget<'_>) -> bool {
        matches!(self.target, OfflineTarget::Helper(binding, identity)
            if (binding, identity) == (target.binding(), target.identity()))
    }

    pub(in crate::vm) fn for_inspection(
        workspace: &super::qualification::ProductionWorkspace,
        slot: super::ArtifactSlot,
        identity: super::paths::FileIdentity,
    ) -> Self {
        Self {
            target: OfflineTarget::Inspection(InspectionBinding {
                workspace: workspace.binding(),
                slot,
                identity,
            }),
        }
    }

    pub(crate) fn inspection(&self) -> Option<InspectionBinding> {
        match self.target {
            OfflineTarget::Inspection(binding) => Some(binding),
            OfflineTarget::Helper(..) => None,
        }
    }
}

pub const SNAPSHOT_COPY_MAXIMUM: Duration = Duration::from_mins(15);

/// A copy may shorten the controller's admission deadline. Each blocking
/// custody call receives this same deadline, including during inspection.
pub(super) fn snapshot_deadline(worker: &super::PendingOperation, start: Instant) -> Instant {
    start
        .checked_add(SNAPSHOT_COPY_MAXIMUM)
        .unwrap_or(worker.deadline())
        .min(worker.deadline())
}

/// One teardown authority per work item. Implementations must bind it to the
/// recorded subject and generation and serialize it against boot and stop.
/// Every method must return by its monotonic deadline.
pub(crate) trait ReaperRuntime {
    /// Signal the outstanding worker and join it or return Unconfirmed.
    /// Offline requires independent process, worker and artifact release proof,
    /// including on restart. A missing PID is insufficient.
    fn quiesce(&self, work: &CleanupWork, deadline: Instant) -> Quiesced;

    /// Recheck absence and hold the subject's ownership fence across proof
    /// and commit. Implementations leave the foreground gate before calling
    /// the observer and keep the scoped reservation until it returns.
    fn with_orphan_fence(&self, _work: &CleanupWork, _recover: &mut dyn FnMut() -> bool) -> bool {
        false
    }

    fn graceful_stop(&self, work: &CleanupWork, deadline: Instant) -> StopDisposition;

    /// Invoked only after quiesce returned an owned TEST Job for a lease
    /// expiry. The adapter must revalidate the held Job before using it.
    fn force_reap(&self, work: &CleanupWork, deadline: Instant) -> StopDisposition;

    /// Non-deleting release proof for a committed static generation after an
    /// interrupted boot. True requires the same independent process, worker
    /// and Job release proof as [`ReaperRuntime::quiesce`] for this exact VM
    /// and generation. It grants no artifact authority. Closed by default.
    /// Settle while the native workspace lease and both writer exclusions
    /// are still held. Fixture runtimes can use their in-memory release proof.
    fn with_static_release(
        &self,
        claim: crate::store::vm::static_vm::StaticRecovery,
        deadline: Instant,
        settle: &mut dyn FnMut() -> bool,
    ) -> bool {
        self.static_released(claim.vm, claim.generation, deadline) && settle()
    }

    fn static_released(&self, vm: super::Id, generation: super::Id, deadline: Instant) -> bool {
        let _ = (vm, generation, deadline);
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "native release authority is an activation gate")]
pub(crate) enum Quiesced {
    Offline,
    /// No current owner and reacquisition is fenced for the exact claim.
    Orphaned,
    OwnedTestJob,
    Unconfirmed,
}

impl ReaperRuntime for CandidateRuntime<'_> {
    fn quiesce(&self, _: &CleanupWork, _: Instant) -> Quiesced {
        Quiesced::Unconfirmed
    }

    fn graceful_stop(&self, _: &CleanupWork, _: Instant) -> StopDisposition {
        StopDisposition::ChargedQuarantine
    }

    fn force_reap(&self, _: &CleanupWork, _: Instant) -> StopDisposition {
        StopDisposition::ChargedQuarantine
    }
}

impl CandidateRuntime<'_> {
    pub(crate) fn publication_origin(_vm: super::Id) -> Option<publication::Origin> {
        // Native static boot is still closed by A2. A provisional port on its
        // own never qualifies as a current-boot publication witness.
        None
    }
}

pub(crate) mod publication;

#[cfg(test)]
mod tests {
    use super::{NativeRefusal, fresh_observation};
    use std::time::{Duration, Instant};

    #[test]
    fn backend_detection_preserves_windows_admission_and_keeps_native_dispatch_closed() {
        use super::{CandidateRuntime, NativeCapability, NativeHostBackend, NativeMutation};

        for (backend, enabled_refusal) in [
            (
                NativeHostBackend::WindowsWhpx,
                NativeRefusal::QualificationMissing,
            ),
            (
                NativeHostBackend::LinuxKvm,
                NativeRefusal::UnsupportedPlatform,
            ),
            (
                NativeHostBackend::MacOsPending,
                NativeRefusal::UnsupportedPlatform,
            ),
            (
                NativeHostBackend::Unsupported,
                NativeRefusal::UnsupportedPlatform,
            ),
        ] {
            assert_eq!(backend.candidate_refusal(false), NativeRefusal::Disabled);
            assert_eq!(backend.candidate_refusal(true), enabled_refusal);
        }

        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_eq!(NativeHostBackend::current(), NativeHostBackend::WindowsWhpx);
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        ))]
        assert_eq!(NativeHostBackend::current(), NativeHostBackend::LinuxKvm);
        #[cfg(target_os = "macos")]
        assert_eq!(
            NativeHostBackend::current(),
            NativeHostBackend::MacOsPending
        );

        let candidate = CandidateRuntime::new(None);
        assert!(matches!(
            candidate.capability(),
            NativeCapability::Unavailable(NativeRefusal::Disabled)
        ));
        assert_eq!(
            candidate.dispatch::<()>(NativeMutation::Boot, |_| panic!(
                "native dispatch is closed"
            )),
            Err(NativeRefusal::Disabled)
        );
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn configured_windows_enrollment_still_needs_native_qualification() {
        crate::vm::test_issuer::tests::assert_admission_closed();
    }

    #[test]
    fn fresh_observation_accepts_only_the_inclusive_age_window() {
        let now = Instant::now() + Duration::from_secs(6);
        let limit = Duration::from_secs(5);
        let one_nanosecond = Duration::from_nanos(1);
        let oldest = now.checked_sub(limit).expect("five seconds before now");
        let stale = oldest
            .checked_sub(one_nanosecond)
            .expect("one nanosecond before the freshness window");
        let missing = NativeRefusal::DiskCeilingUnverified;

        for (case, captured, expected) in [
            ("exactly now", now, Ok(())),
            ("exactly five seconds old", oldest, Ok(())),
            ("one nanosecond too old", stale, Err(missing)),
            (
                "one nanosecond in the future",
                now + one_nanosecond,
                Err(missing),
            ),
        ] {
            assert_eq!(
                fresh_observation(captured, now, missing),
                expected,
                "{case}"
            );
        }
    }
}
