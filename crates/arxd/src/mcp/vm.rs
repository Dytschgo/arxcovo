//! Foreground-only VM tools. This module is selected after local authentication.
mod compose_tools;
mod delete_fence;
mod forwarded;
mod inventory_reads;
#[allow(dead_code, reason = "installed wiring is deferred to Slice F")]
pub(crate) mod linux_test_run;
mod mutation;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native_run;
mod owned_worker;
mod publishing;
mod selected_static;
#[cfg(all(windows, target_arch = "x86_64"))]
mod selected_test;
mod supervisor;
#[cfg(test)]
pub(crate) mod tests;
mod vault_test;
#[cfg(all(windows, target_arch = "x86_64"))]
use crate::config::TestVms;
#[cfg(all(test, windows, target_arch = "x86_64"))]
use crate::vm::static_web::StaticState;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use crate::vm::{
    Admission, BuildAdmission, BuildRequest, CloneAdmission, Completion, CopyFailure, DiskClaim,
    FailureReason, HostObservation, Operation, PendingOperation, Request, Resources, ScriptResult,
};
#[cfg(test)]
use crate::vm::{
    ArtifactEvidence, ArtifactSlot, BuildSlots, Capacity, OperationRef, PairSlots, ReaperTick,
    VmPolicy, snapshot,
};
#[cfg(all(windows, target_arch = "x86_64"))]
use crate::vm::{ClonePublication, SealedGolden, guest};
use crate::{
    config::VmRuntimeProfile,
    service::Shutdown,
    vm::{
        Action, BUILD_ACTION, COMPOSE_BACKUP_ACTION, Clock, ClockReading, DEFAULT_LEASE_SECONDS,
        Guest, HOST_REFUSAL_ACTION, Id, OperationStatus, PUBLISH_ACTION, READ_REFUSAL_ACTION,
        Refusal, RequestId, SNAPSHOT_DELETE_ACTION, STATIC_CREATE_ACTION, Status, Subject,
        UNPUBLISH_ACTION, VaultSweepPriority, VaultTestCleanup, VmController, compose,
        compose_backup,
        runtime::{
            self, NativeRefusal,
            publication::{Origin, Profile, Publication},
        },
        snapshot::{Request as SnapshotRequest, SnapshotName},
        static_web::StaticName,
    },
};
pub(crate) use forwarded::{call_forwarded, forwarded_tool, forwarded_tools, refusal_map};
use ring::hmac;
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::path::Path;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use std::time::Duration;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
struct ForegroundClock {
    #[cfg(test)]
    utc: Option<Arc<std::sync::atomic::AtomicI64>>,
}

impl Clock for ForegroundClock {
    fn now(&self) -> ClockReading {
        #[cfg(test)]
        if let Some(now) = &self.utc {
            return ClockReading {
                utc_ms: now.load(Ordering::Relaxed),
                monotonic: Instant::now(),
            };
        }
        ClockReading {
            utc_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
                .unwrap_or(-1),
            monotonic: Instant::now(),
        }
    }
}

type Controller = VmController<ForegroundClock>;
type Outcome<T> = std::result::Result<T, Fault>;

#[derive(Clone, Copy, Debug)]
struct Fault(&'static str, Retry);

/// Whether a refusal advertises a retry hint on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retry {
    Never,
    /// The next production reaper sweep is expected to clear the refusal.
    AfterReaperSweep,
}

impl Fault {
    const fn new(reason: &'static str) -> Self {
        Self(reason, Retry::Never)
    }
}

const INVALID: Fault = Fault::new("invalid");
const INVALID_CURSOR: Fault = Fault::new("invalid_cursor");
const SHUTDOWN: Fault = Fault::new("shutdown");
const NOT_FOUND: Fault = Fault::new("not_found");
const STATE_UNAVAILABLE: Fault = Fault::new("state_unavailable");
const NOT_READY: Fault = Fault::new("not_ready");
const HOST_EXECUTION_DISABLED: Fault = Fault::new("host_execution_disabled");

impl From<anyhow::Error> for Fault {
    fn from(_: anyhow::Error) -> Self {
        STATE_UNAVAILABLE
    }
}

/// The single checked controller-to-wire refusal projection.
fn refusal_wire(reason: Refusal) -> &'static str {
    match reason {
        Refusal::Invalid => "invalid",
        Refusal::StaleKey => "stale_key",
        Refusal::KeyCollision => "key_collision",
        Refusal::ReplayFull => "replay_full",
        Refusal::PendingFull => "pending_full",
        Refusal::NotFound => "not_found",
        Refusal::Busy => "busy",
        Refusal::Expired => "expired",
        Refusal::TemplateLimit => "template_limit",
        Refusal::InstanceLimit => "instance_limit",
        Refusal::SnapshotLimit => "snapshot_limit",
        Refusal::Disk => "disk",
        Refusal::StateHeadroom => "state_headroom",
        Refusal::UnknownHost => "unknown_host",
        Refusal::OwnerActive => "owner_active",
        Refusal::Cpu => "cpu",
        Refusal::Ram => "ram",
        Refusal::Shutdown => "shutdown",
        Refusal::CleanupUnconfirmed => "cleanup_unconfirmed",
        Refusal::Disabled => "disabled",
        Refusal::UnsupportedPlatform => "unsupported_platform",
        Refusal::QualificationMissing => "qualification_missing",
        Refusal::IdentityUnverified => "identity_unverified",
        Refusal::DistributionUnverified => "distribution_unverified",
        Refusal::PathCustodyUnverified => "path_custody_unverified",
        Refusal::JobUnverified => "job_unverified",
        Refusal::WhpxUnverified => "whpx_unverified",
        Refusal::QmpUnverified => "qmp_unverified",
        Refusal::GuestEndpointUnverified => "guest_endpoint_unverified",
        Refusal::DiskCeilingUnverified => "disk_ceiling_unverified",
        Refusal::OwnerActivityUnverified => "owner_activity_unverified",
        Refusal::ReservesUnverified => "reserves_unverified",
        Refusal::NetworkFenceUnverified => "network_fence_unverified",
        Refusal::InstallerPhaseUnavailable => "installer_phase_unavailable",
        Refusal::InstallerPhaseMismatch => "installer_phase_mismatch",
        Refusal::InstallerDeadlineExpired => "installer_deadline_expired",
        Refusal::NotReady => "not_ready",
        Refusal::RecipeUnqualified => "recipe_unqualified",
        Refusal::HostExecutionDisabled => "host_execution_disabled",
        Refusal::InvalidCursor => "invalid_cursor",
        Refusal::StateUnavailable => "state_unavailable",
        Refusal::NameUnavailable => "name_unavailable",
        Refusal::StaticDeleteForbidden => "static_delete_forbidden",
        Refusal::UnknownTool => "unknown_tool",
        Refusal::PublicSitesDisabled => "public_sites_disabled",
        Refusal::PublishCredentialMissing => "publish_credential_missing",
        Refusal::PublishTargetMismatch => "publish_target_mismatch",
        Refusal::PublishCleanupPending => "publish_cleanup_pending",
        Refusal::SnapshotPublishNotQuiesced => "snapshot_publish_not_quiesced",
        Refusal::StaticBackupDeleteForbidden => "static_backup_delete_forbidden",
        Refusal::SnapshotOfflineRequired => "snapshot_offline_required",
        Refusal::ComposeRecoveryRequired => "compose_recovery_required",
        Refusal::BackupLimit => "backup_limit",
    }
}

/// One production reaper period, checked at compile time so a future
/// cadence can never silently truncate.
const REAPER_RETRY_AFTER_MS: u64 = {
    let secs = crate::vm::reaper::PERIOD.as_secs();
    let [b0, b1, b2, b3] = crate::vm::reaper::PERIOD.subsec_millis().to_le_bytes();
    let subsec_millis = u64::from_le_bytes([b0, b1, b2, b3, 0, 0, 0, 0]);
    let Some(secs_ms) = secs.checked_mul(1_000) else {
        panic!("reaper period overflows retry_after_ms");
    };
    let Some(ms) = secs_ms.checked_add(subsec_millis) else {
        panic!("reaper period overflows retry_after_ms");
    };
    ms
};

/// `vm_snapshot_delete` refused only by accounted post-restore retire work
/// that the reaper is authorized to dispose (`Refused::Retiring`). Same wire
/// reason and audit code as every other `cleanup_unconfirmed`.
const SNAPSHOT_DELETE_RETIRING: Fault = Fault("cleanup_unconfirmed", Retry::AfterReaperSweep);

/// The wire refusal object. Only [`Retry::AfterReaperSweep`] adds a retry
/// hint; every other refusal keeps its exact two-key shape.
fn refusal_value(reason: Fault) -> Value {
    let mut value = json!({"ok":false,"reason":reason.0});
    if reason.1 == Retry::AfterReaperSweep {
        value["retryable"] = Value::Bool(true);
        value["retry_after_ms"] = REAPER_RETRY_AFTER_MS.into();
    }
    value
}

/// Stored audit reason codes; an unknown future code is never guessed.
fn refusal_code(code: i64) -> Option<Refusal> {
    REFUSAL_CODES
        .into_iter()
        .find(|reason| *reason as i64 == code)
}

/// The stored code for a wire reason, only where the codes match exactly.
fn refusal_from_wire(reason: &str) -> Option<Refusal> {
    REFUSAL_CODES
        .into_iter()
        .find(|code| refusal_wire(*code) == reason)
}

const REFUSAL_CODES: [Refusal; 53] = {
    use Refusal::{
        BackupLimit, Busy, CleanupUnconfirmed, ComposeRecoveryRequired, Cpu, Disabled, Disk,
        DiskCeilingUnverified, DistributionUnverified, Expired, GuestEndpointUnverified,
        HostExecutionDisabled, IdentityUnverified, InstallerDeadlineExpired,
        InstallerPhaseMismatch, InstallerPhaseUnavailable, InstanceLimit, Invalid, InvalidCursor,
        JobUnverified, KeyCollision, NameUnavailable, NetworkFenceUnverified, NotFound, NotReady,
        OwnerActive, OwnerActivityUnverified, PathCustodyUnverified, PendingFull,
        PublicSitesDisabled, PublishCleanupPending, PublishCredentialMissing,
        PublishTargetMismatch, QmpUnverified, QualificationMissing, Ram, RecipeUnqualified,
        ReplayFull, ReservesUnverified, Shutdown, SnapshotLimit, SnapshotOfflineRequired,
        SnapshotPublishNotQuiesced, StaleKey, StateHeadroom, StateUnavailable,
        StaticBackupDeleteForbidden, StaticDeleteForbidden, TemplateLimit, UnknownHost,
        UnknownTool, UnsupportedPlatform, WhpxUnverified,
    };
    [
        Invalid,
        StaleKey,
        KeyCollision,
        ReplayFull,
        PendingFull,
        NotFound,
        Busy,
        Expired,
        TemplateLimit,
        InstanceLimit,
        SnapshotLimit,
        Disk,
        StateHeadroom,
        UnknownHost,
        OwnerActive,
        Cpu,
        Ram,
        Shutdown,
        CleanupUnconfirmed,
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
        InstallerPhaseUnavailable,
        InstallerPhaseMismatch,
        InstallerDeadlineExpired,
        NotReady,
        RecipeUnqualified,
        HostExecutionDisabled,
        InvalidCursor,
        StateUnavailable,
        NameUnavailable,
        StaticDeleteForbidden,
        UnknownTool,
        PublicSitesDisabled,
        PublishCredentialMissing,
        PublishTargetMismatch,
        PublishCleanupPending,
        SnapshotPublishNotQuiesced,
        StaticBackupDeleteForbidden,
        SnapshotOfflineRequired,
        ComposeRecoveryRequired,
        BackupLimit,
    ]
};

impl From<Refusal> for Fault {
    fn from(reason: Refusal) -> Self {
        Self::new(refusal_wire(reason))
    }
}

fn native_reason(reason: NativeRefusal) -> &'static str {
    use NativeRefusal::{
        Disabled, DiskCeilingUnverified, DistributionUnverified, GuestEndpointUnverified,
        IdentityUnverified, InstallerDeadlineExpired, InstallerPhaseMismatch,
        InstallerPhaseUnavailable, JobUnverified, NetworkFenceUnverified, OwnerActivityUnverified,
        PathCustodyUnverified, QmpUnverified, QualificationMissing, ReservesUnverified,
        UnsupportedPlatform, WhpxUnverified,
    };
    match reason {
        Disabled => "disabled",
        UnsupportedPlatform => "unsupported_platform",
        QualificationMissing => "qualification_missing",
        IdentityUnverified => "identity_unverified",
        DistributionUnverified => "distribution_unverified",
        PathCustodyUnverified => "path_custody_unverified",
        JobUnverified => "job_unverified",
        WhpxUnverified => "whpx_unverified",
        QmpUnverified => "qmp_unverified",
        GuestEndpointUnverified => "guest_endpoint_unverified",
        DiskCeilingUnverified => "disk_ceiling_unverified",
        OwnerActivityUnverified => "owner_activity_unverified",
        ReservesUnverified => "reserves_unverified",
        NetworkFenceUnverified => "network_fence_unverified",
        InstallerPhaseUnavailable => "installer_phase_unavailable",
        InstallerPhaseMismatch => "installer_phase_mismatch",
        InstallerDeadlineExpired => "installer_deadline_expired",
    }
}

// Stable catalog identity while native qualification is unavailable.
const WEB_RECIPE_ID: Id = crate::vm::WEB_RECIPE_ID;
type Recipe = (Id, Option<[u8; 32]>);

struct Gate {
    closed: bool,
    allow_agent_public_sites: bool,
    publish_profile: Option<Arc<Profile>>,
    publish_jobs: tokio::task::JoinSet<anyhow::Result<()>>,
    compose_jobs: tokio::task::JoinSet<anyhow::Result<()>>,
    test_workers: owned_worker::TestWorkers,
    compose_active: Arc<Mutex<std::collections::HashSet<Id>>>,
    #[cfg(test)]
    fixture: Option<tests::Fixture>,
    #[cfg(test)]
    drained: Option<tests::FixtureDrain>,
    #[cfg(test)]
    installed: Option<tests::InstalledAdmission>,
}

pub(crate) struct Supervisor {
    controller: Arc<Controller>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    native_runs: owned_worker::Registry<Arc<native_run::Run>>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    selected_test: Option<Arc<selected_test::SelectedTest>>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    test_staging: owned_worker::Registry<()>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    test_generations: crate::vm::qualification::GenerationGuards,
    #[cfg(all(windows, target_arch = "x86_64"))]
    native_scripts: std::sync::OnceLock<native_run::NativeScripts>,
    gate: Mutex<Gate>,
    /// Lock-free foreground admission fence, sampled inside the gate.
    fenced: AtomicBool,
    /// ADR 0086 PR 5: set when a live static run's shutdown-time checked
    /// stop ended without a clean guest shutdown and release. A drain that
    /// saw one is a forced VM teardown, never a clean one.
    forced_release: AtomicBool,
    cancel: Shutdown,
    cursor_key: hmac::Key,
    host_id: Id,
    // TEST, A2 web and the separately selected Compose class share a page.
    recipes: [Option<Recipe>; 4],
    selected_static: Option<Result<selected_static::SelectedStatic, NativeRefusal>>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    static_runs: owned_worker::Registry<Arc<selected_static::Run>>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    static_private_routes: Option<compose::PrivateRoutes>,
    /// ADR 0087: each owner static VM's own egress selection.
    #[cfg(all(windows, target_arch = "x86_64"))]
    static_egress: crate::vm::public_egress::EgressSelection,
    native_refusal: NativeRefusal,
    /// The runtime profile also serves the independent legacy candidate.
    runtime: Option<VmRuntimeProfile>,
    publisher: Publication,
    compose: compose::Host,
    compose_backup: compose_backup::BackupHost,
    vault: std::sync::OnceLock<Arc<crate::vault::Vault>>,
    vault_jobs: Mutex<vault_test::Jobs>,
    #[cfg(test)]
    vault_cleanup_waiting: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    #[cfg(test)]
    stall_vault_teardown: Mutex<Option<tests::StallHook>>,
    #[cfg(test)]
    stall_vault_acquisition: Mutex<Option<tests::StallHook>>,
    #[cfg(test)]
    vault_drain_waiting: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// Deferred local stops queued by owner revocation, at most one in flight
    /// per activation generation. Kept outside the dispatch gate: revocation
    /// runs before the gate, the replay ledger and every store write.
    stops: Mutex<StopJobs>,
    /// Deferred stops ever spawned, for witnesses.
    #[cfg(test)]
    stops_spawned: std::sync::atomic::AtomicUsize,
    /// Signalled after the drain's first stop pass, before it joins workers.
    #[cfg(test)]
    drain_first_pass: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    #[cfg(test)]
    ticks: Mutex<Option<tests::TestTicks>>,
    /// Parks the next tool call before admission.
    #[cfg(test)]
    hold: Mutex<Option<tests::Hold>>,
    #[cfg(test)]
    closed_connections: std::sync::atomic::AtomicUsize,
    /// The validated state root, owned by every store user: dispatch, the
    /// reaper and any detached close or recovery hold this supervisor, so a
    /// late store write after an unconfirmed result still runs under the
    /// same namespace guarantee. `None` only for in-module fixtures.
    custody: Option<Arc<crate::config::VmCustody>>,
    /// Blocks final recovery until released; see [`tests::Stall`].
    #[cfg(test)]
    stall_recovery: Mutex<Option<tests::StallHook>>,
    /// Blocks the next dispatch while it holds the gate.
    #[cfg(test)]
    stall_dispatch: Mutex<Option<tests::StallHook>>,
    /// Blocks the next publish after its activation is registered and before
    /// its admission transaction.
    #[cfg(test)]
    stall_admission: Mutex<Option<tests::StallHook>>,
    /// Blocks the next sweep.
    #[cfg(test)]
    stall_sweep: Mutex<Option<tests::StallHook>>,
    /// Retires the fixture static network once, after the next Compose or
    /// backup dispatch looked up its session and before its transaction.
    #[cfg(test)]
    retire_static_after_lookup: AtomicBool,
    /// Retires the fixture static network once inside the next fresh Compose
    /// or backup admission, after its first in-transaction fence.
    #[cfg(test)]
    retire_static_in_admission: AtomicBool,
    /// Blocks the next early owner revocation after its transition recorded
    /// the stop obligations and before their runners are spawned.
    #[cfg(test)]
    stall_revoked: Mutex<Option<tests::StallHook>>,
    /// Acknowledges a fatal accept after the fence, then holds the listener
    /// until its stop is issued.
    #[cfg(test)]
    fatal_accept: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl Supervisor {
    fn install_static_selection(
        &mut self,
        selected: Result<selected_static::SelectedStatic, NativeRefusal>,
    ) -> anyhow::Result<()> {
        if let Ok(selection) = &selected {
            let recipe = selection.recipe();
            anyhow::ensure!(
                !self
                    .recipes
                    .iter()
                    .flatten()
                    .any(|(id, _)| *id == recipe.recipe_id),
                "static Compose recipe ID conflicts with an existing entry"
            );
            self.recipes[3] = Some((recipe.recipe_id, Some(recipe.recipe_sha256)));
            #[cfg(all(windows, target_arch = "x86_64"))]
            if let Some(web_digest) = selection.native_web_digest() {
                self.recipes[1] = Some((WEB_RECIPE_ID, Some(web_digest)));
            }
        }
        self.selected_static = Some(selected);
        Ok(())
    }

    fn publication_origin(&self, gate: &Gate, vm: Id) -> Outcome<Option<Origin>> {
        #[cfg(test)]
        if let Some(fixture) = &gate.fixture {
            return Ok(fixture.publish_origin(vm));
        }
        let _ = gate;
        #[cfg(all(windows, target_arch = "x86_64"))]
        if self.selected_static.is_some() {
            return self
                .static_runs
                .with_entry(vm, |run| run.and_then(|run| run.origin().cloned()));
        }
        Ok(crate::vm::runtime::CandidateRuntime::publication_origin(vm))
    }

    fn static_selection(&self) -> Option<&selected_static::SelectedStatic> {
        self.selected_static.as_ref()?.as_ref().ok()
    }

    fn static_refusal(&self) -> Option<NativeRefusal> {
        match self.selected_static.as_ref()? {
            Ok(selected) => selected.refusal(self),
            Err(reason) => Some(*reason),
        }
    }

    /// Re-samples the static selection at a fresh-intent boundary. A session
    /// looked up earlier may outlive a route watch that has since retired.
    fn fence_fresh_intent(&self, fenced: &std::cell::Cell<Option<NativeRefusal>>) -> bool {
        let refusal = self.static_refusal();
        fenced.set(refusal);
        refusal.is_some()
    }

    /// The rollback check of a fresh admission: an `Err` from the store
    /// closure rolls back any fresh rows and bookkeeping writes in the same
    /// transaction.
    fn commit_fresh_intent(
        &self,
        fenced: &std::cell::Cell<Option<NativeRefusal>>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.fence_fresh_intent(fenced),
            "static selection retired during admission"
        );
        Ok(())
    }

    #[cfg(test)]
    fn retire_static_if(&self, armed: &AtomicBool) {
        if armed.swap(false, Ordering::AcqRel) {
            self.static_selection()
                .expect("fixture static selection")
                .retire_fixture_network();
        }
    }

    #[cfg(test)]
    fn after_static_lookup(&self) {
        self.retire_static_if(&self.retire_static_after_lookup);
    }

    #[cfg(test)]
    fn during_static_admission(&self) {
        self.retire_static_if(&self.retire_static_in_admission);
    }

    fn capability(&self, gate: &Gate) -> Value {
        #[cfg(test)]
        if let Some(installed) = &gate.installed {
            return if installed.available(self, gate) {
                json!({"available":true})
            } else {
                json!({"available":false,"reason":"qualification_missing"})
            };
        }
        #[cfg(test)]
        if gate.fixture.is_some() {
            return json!({"available":true});
        }
        let _ = gate;
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(selected) = &self.selected_test {
            return selected.catalog().unwrap_or_else(
                |reason| json!({"available":false,"reason":native_reason(reason)}),
            );
        }
        json!({"available":false,"reason":native_reason(self.native_refusal)})
    }
}

pub(crate) struct Connection(VmInventory);

impl Connection {
    pub(crate) fn inventory(&self) -> VmInventory {
        self.0.clone()
    }
}

impl Drop for Connection {
    /// Lock-free, so an aborted connection task never waits on a stuck gate.
    /// Dispatch samples the flag inside the gate: a call that already passed
    /// the sample commits and registers its worker before the gate is
    /// released, and so is tracked like any admission before the close.
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::SeqCst);
        #[cfg(test)]
        self.0
            .supervisor
            .closed_connections
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Runners of recorded stop obligations. The obligations themselves live in
/// the publication's transition authority.
#[derive(Default)]
struct StopJobs {
    set: tokio::task::JoinSet<()>,
}

impl StopJobs {
    fn reap(&mut self, publisher: &Publication) {
        while let Some(done) = self.set.try_join_next() {
            publisher.record_join(&done);
        }
    }
}

#[derive(Clone)]
pub(crate) struct VmInventory {
    supervisor: Arc<Supervisor>,
    closed: Arc<AtomicBool>,
    principal: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ToolName {
    Hosts,
    Activity,
    Catalog,
    List,
    Build,
    Create,
    Get,
    Operation,
    Start,
    Stop,
    Script,
    Extend,
    StaticCreate,
    StaticGet,
    StaticList,
    Publish,
    Unpublish,
    PublishStatus,
    SnapshotCreate,
    SnapshotList,
    SnapshotRestore,
    SnapshotDelete,
    ComposeDeploy,
    ComposeStart,
    ComposeStop,
    ComposeDown,
    ComposeStatus,
    ComposeLogs,
    ComposeBackup,
}

impl ToolName {
    const ALL: [Self; 29] = [
        Self::Hosts,
        Self::Activity,
        Self::Catalog,
        Self::List,
        Self::Build,
        Self::Create,
        Self::Get,
        Self::Operation,
        Self::Start,
        Self::Stop,
        Self::Script,
        Self::Extend,
        Self::StaticCreate,
        Self::StaticGet,
        Self::StaticList,
        Self::Publish,
        Self::Unpublish,
        Self::PublishStatus,
        Self::SnapshotCreate,
        Self::SnapshotList,
        Self::SnapshotRestore,
        Self::SnapshotDelete,
        Self::ComposeDeploy,
        Self::ComposeStart,
        Self::ComposeStop,
        Self::ComposeDown,
        Self::ComposeStatus,
        Self::ComposeLogs,
        Self::ComposeBackup,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Hosts => "list_hosts",
            Self::Activity => "list_activity",
            Self::Catalog => "vm_catalog",
            Self::List => "vm_list",
            Self::Build => "vm_template_build",
            Self::Create => "vm_create",
            Self::Get => "vm_get",
            Self::Operation => "vm_operation",
            Self::Start => "vm_start",
            Self::Stop => "vm_stop",
            Self::Script => "vm_run_script",
            Self::Extend => "vm_extend",
            Self::StaticCreate => "static_vm_create",
            Self::StaticGet => "static_vm_get",
            Self::StaticList => "static_vm_list",
            Self::Publish => "publish_site",
            Self::Unpublish => "unpublish_site",
            Self::PublishStatus => "publish_status",
            Self::SnapshotCreate => "vm_snapshot_create",
            Self::SnapshotList => "vm_snapshot_list",
            Self::SnapshotRestore => "vm_snapshot_restore",
            Self::SnapshotDelete => "vm_snapshot_delete",
            Self::ComposeDeploy => "compose_deploy",
            Self::ComposeStart => "compose_start",
            Self::ComposeStop => "compose_stop",
            Self::ComposeDown => "compose_down",
            Self::ComposeStatus => "compose_status",
            Self::ComposeLogs => "compose_logs",
            Self::ComposeBackup => "compose_backup",
        }
    }

    fn action(self) -> Option<i64> {
        Some(match self {
            Self::Build => BUILD_ACTION,
            Self::StaticCreate => STATIC_CREATE_ACTION,
            Self::Create => Action::Clone as i64,
            Self::Start => Action::Start as i64,
            Self::Stop => Action::Stop as i64,
            Self::Script => Action::Script as i64,
            Self::Extend => Action::Extend as i64,
            Self::Publish => PUBLISH_ACTION,
            Self::Unpublish => UNPUBLISH_ACTION,
            Self::SnapshotCreate => Action::Snapshot as i64,
            Self::SnapshotRestore => Action::Restore as i64,
            Self::SnapshotDelete => SNAPSHOT_DELETE_ACTION,
            Self::ComposeDeploy => compose::Kind::Deploy.action(),
            Self::ComposeStart => compose::Kind::Start.action(),
            Self::ComposeStop => compose::Kind::Stop.action(),
            Self::ComposeDown => compose::Kind::Down.action(),
            Self::ComposeBackup => COMPOSE_BACKUP_ACTION,
            _ => return None,
        })
    }

    fn compose_schema(
        self,
        id: &Value,
        project: &Value,
    ) -> (&'static str, Value, &'static [&'static str]) {
        match self {
            Self::ComposeDeploy => (
                "Deploy an owner-enrolled Compose release",
                json!({"vm_id":id,"project_id":project,"release_id":id,"request_id":id}),
                &["vm_id", "project_id", "release_id", "request_id"],
            ),
            Self::ComposeStart | Self::ComposeStop | Self::ComposeDown => (
                match self {
                    Self::ComposeStart => "Start the committed Compose revision",
                    Self::ComposeStop => "Stop the committed Compose revision",
                    _ => "Remove the project's containers and network while retaining volumes",
                },
                json!({"vm_id":id,"project_id":project,"request_id":id}),
                &["vm_id", "project_id", "request_id"],
            ),
            Self::ComposeStatus => (
                "Read durable Compose project status",
                json!({"vm_id":id,"project_id":project}),
                &["vm_id", "project_id"],
            ),
            Self::ComposeLogs => (
                "Read typed Compose lifecycle diagnostics",
                json!({"vm_id":id,"project_id":project,
                    "limit":{"type":"integer","minimum":1,"maximum":arx_guest::compose::MAX_LOG_ENTRIES},
                    "cursor":{"type":"integer","minimum":0,"maximum":i64::MAX}}),
                &["vm_id", "project_id"],
            ),
            Self::ComposeBackup => (
                "Create a protected host SQLite backup for an enrolled Compose project",
                json!({"vm_id":id,"project_id":project,"request_id":id}),
                &["vm_id", "project_id", "request_id"],
            ),
            _ => unreachable!("non-compose tool passed to compose_schema"),
        }
    }

    fn snapshot_and_publish_schema(
        self,
        id: &Value,
    ) -> (&'static str, Value, &'static [&'static str]) {
        match self {
            Self::Publish | Self::Unpublish => (
                if self == Self::Publish {
                    "Publish an enrolled static site"
                } else {
                    "Unpublish a static site"
                },
                json!({"vm_id":id,"request_id":id}),
                &["vm_id", "request_id"],
            ),
            Self::SnapshotCreate => (
                "Capture a stopped VM disk and firmware pair",
                json!({"vm_id":id,"request_id":id,
                    "name":{"type":"string","minLength":1,"maxLength":48,
                    "pattern":"^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$"}}),
                &["vm_id", "request_id"],
            ),
            Self::SnapshotList => (
                "List caller-owned VM restore points",
                json!({"vm_id":id,"limit":{"type":"integer","minimum":1,"maximum":4,"default":4},
                    "cursor":{"type":"string","maxLength":96,"pattern":"^[A-Za-z0-9_-]+$"}}),
                &["vm_id"],
            ),
            Self::SnapshotRestore | Self::SnapshotDelete => (
                if self == Self::SnapshotRestore {
                    "Restore a stopped VM from a sealed pair"
                } else {
                    "Delete a stopped TEST VM restore point"
                },
                json!({"vm_id":id,"snapshot_id":id,"request_id":id}),
                &["vm_id", "snapshot_id", "request_id"],
            ),
            Self::PublishStatus => (
                "Read a caller-owned static site status",
                json!({"vm_id":id}),
                &["vm_id"],
            ),
            _ => unreachable!("unexpected tool passed to snapshot_and_publish_schema"),
        }
    }

    fn schema(self) -> Tool {
        let id = json!({"type":"string","pattern":"^[0-9a-f]{32}$"});
        let ttl = json!({"type":"integer","minimum":60,"maximum":2_592_000});
        let project = json!({"type":"string","pattern":"^[a-z](?:[a-z0-9-]{0,22}[a-z0-9])?$"});
        let (description, properties, required): (_, _, &[&str]) = match self {
            Self::ComposeDeploy
            | Self::ComposeStart
            | Self::ComposeStop
            | Self::ComposeDown
            | Self::ComposeStatus
            | Self::ComposeLogs
            | Self::ComposeBackup => self.compose_schema(&id, &project),
            Self::Publish
            | Self::Unpublish
            | Self::PublishStatus
            | Self::SnapshotCreate
            | Self::SnapshotList
            | Self::SnapshotRestore
            | Self::SnapshotDelete => self.snapshot_and_publish_schema(&id),
            Self::Hosts => ("List safe host facts", json!({}), &[]),
            Self::Activity => (
                "List caller-scoped VM receipts",
                json!({
                    "limit":{"type":"integer","minimum":1,"maximum":50,"default":20},
                    "before_id":{"type":"integer","minimum":1,"maximum":i64::MAX},
                    "activity_id":{"type":"integer","minimum":1,"maximum":i64::MAX},
                    "include_reads":{"type":"boolean","default":false}
                }),
                &[],
            ),
            Self::Catalog | Self::List | Self::StaticList => (
                if self == Self::Catalog {
                    "List VM recipes, templates and caller builds"
                } else if self == Self::StaticList {
                    "List caller-owned static web VMs"
                } else {
                    "List caller-owned VMs"
                },
                json!({"limit":{"type":"integer","minimum":1,"maximum":20,"default":20},
                    "cursor":{"type":"string","maxLength":96,"pattern":"^[A-Za-z0-9_-]+$"}}),
                &[],
            ),
            Self::Build => (
                "Build a pinned template",
                json!({"recipe_id":id,"request_id":id}),
                &["recipe_id", "request_id"],
            ),
            Self::Create => (
                "Create a stopped clone",
                json!({"template_id":id,"request_id":id,"ttl_s":ttl}),
                &["template_id", "request_id"],
            ),
            Self::StaticCreate => (
                "Create a stopped static Ubuntu web VM",
                json!({"template_id":id,"request_id":id,
                    "name":{"type":"string","minLength":1,"maxLength":63,
                    "pattern":"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$"}}),
                &["template_id", "request_id", "name"],
            ),
            Self::Get | Self::StaticGet => {
                ("Read a caller-owned VM", json!({"vm_id":id}), &["vm_id"])
            }
            Self::Operation => (
                "Read a caller-owned operation",
                json!({"operation_id":id}),
                &["operation_id"],
            ),
            Self::Start => (
                "Start a caller-owned VM",
                json!({"vm_id":id,"request_id":id}),
                &["vm_id", "request_id"],
            ),
            Self::Stop => (
                "Stop a caller-owned VM",
                json!({"vm_id":id,"request_id":id}),
                &["vm_id", "request_id"],
            ),
            Self::Script => (
                "Run a bounded guest script",
                json!({"vm_id":id,"request_id":id,
                "script":{"type":"string","minLength":1,"maxLength":4096},
                "timeout_s":{"type":"integer","minimum":1,"maximum":120,"default":30}}),
                &["vm_id", "request_id", "script"],
            ),
            Self::Extend => (
                "Extend a caller-owned VM lease",
                json!({"vm_id":id,"request_id":id,"ttl_s":ttl}),
                &["vm_id", "request_id", "ttl_s"],
            ),
        };
        let mut schema = json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
        if self == Self::Activity {
            schema["not"] = json!({"required":["activity_id","before_id"]});
        }
        Tool::new(
            self.name(),
            description,
            Arc::new(schema.as_object().expect("tool schema").clone()),
        )
    }
}

impl ServerHandler for VmInventory {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut tools: Vec<_> = ToolName::ALL.map(ToolName::schema).into();
        if self.supervisor.vault.get().is_some() {
            crate::vault::mcp::extend_activity_schema(&mut tools[1]);
            tools.extend(crate::vault::mcp::tools());
        }
        Ok(ListToolsResult {
            tools,
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        // Dropped after dispatch, or when the SDK drops this handler.
        #[cfg(test)]
        let hold = self
            .supervisor
            .hold
            .lock()
            .ok()
            .and_then(|mut hold| hold.take());
        #[cfg(test)]
        if let Some(hold) = &hold {
            hold.entered.notify_one();
            hold.release.notified().await;
        }
        // Dispatch takes the blocking supervisor gate and SQLite, so it runs
        // on the blocking pool: it can never occupy the scheduler that drives
        // the teardown deadlines. A dispatch the SDK stops awaiting still
        // finishes under the gate, which the close barrier waits for.
        let inventory = self.clone();
        let cancelled = context.ct.clone();
        let result = tokio::task::spawn_blocking(move || {
            inventory.dispatch(request, || cancelled.is_cancelled())
        })
        .await
        .unwrap_or(Err(STATE_UNAVAILABLE));
        let (value, error) = match result {
            Ok(mut object) => {
                object["ok"] = Value::Bool(true);
                (object, false)
            }
            Err(reason) => (refusal_value(reason), true),
        };
        let mut result = CallToolResult::structured(value);
        result.content.clear();
        result.is_error = Some(error);
        Ok(result.into())
    }
}

struct Args(Map<String, Value>);

impl Args {
    /// The authenticated frame pump replaces a present non-object argument
    /// value with this reserved key, so it fails as `invalid` here instead of
    /// the SDK erasing `null` into an empty object.
    fn new(arguments: Map<String, Value>) -> Self {
        Self(arguments)
    }

    fn malformed(&self) -> bool {
        self.0.contains_key(crate::local::INVALID_TOOL_ARGUMENTS)
    }

    fn optional<T: DeserializeOwned>(&mut self, name: &str) -> Outcome<Option<T>> {
        self.0
            .remove(name)
            .map(|value| {
                if value.is_null() {
                    return Err(INVALID);
                }
                serde_json::from_value(value).map_err(|_| INVALID)
            })
            .transpose()
    }

    fn get<T: DeserializeOwned>(&mut self, name: &str) -> Outcome<T> {
        self.optional(name)?.ok_or(INVALID)
    }

    fn id(&mut self, name: &str) -> Outcome<Id> {
        parse_id(&self.get::<String>(name)?)
    }

    fn end(&self) -> Outcome<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(INVALID)
        }
    }
}

fn parse_id(value: &str) -> Outcome<Id> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(INVALID);
    }
    let mut id = [0; 16];
    hex::decode_to_slice(value, &mut id).map_err(|_| INVALID)?;
    Ok(id)
}

enum Work {
    Build,
    Create(u64),
    StaticCreate(StaticName),
    Publish,
    Unpublish,
    Snapshot(SnapshotRequest),
    Start,
    Stop,
    Script(
        #[cfg_attr(
            not(test),
            allow(dead_code, reason = "native channel issuance remains closed")
        )]
        String,
        #[cfg_attr(
            not(test),
            allow(dead_code, reason = "native channel issuance remains closed")
        )]
        u32,
    ),
    Extend(
        #[cfg_attr(
            not(test),
            allow(dead_code, reason = "unqualified fresh extensions remain closed")
        )]
        u64,
    ),
}

struct Mutation {
    key: RequestId,
    id: Id,
    work: Work,
}

impl Mutation {
    fn parse(tool: ToolName, args: &mut Args) -> Outcome<Self> {
        let id = args.id(match tool {
            ToolName::Build => "recipe_id",
            ToolName::Create | ToolName::StaticCreate => "template_id",
            _ => "vm_id",
        })?;
        let key = RequestId::parse(&args.get::<String>("request_id")?)?;
        let work = match tool {
            ToolName::Build => Work::Build,
            ToolName::StaticCreate => Work::StaticCreate(
                StaticName::parse(&args.get::<String>("name")?).map_err(|_| INVALID)?,
            ),
            ToolName::Create | ToolName::Extend => {
                let ttl = args
                    .optional("ttl_s")?
                    .or((tool == ToolName::Create).then_some(DEFAULT_LEASE_SECONDS))
                    .filter(|ttl| (60..=2_592_000).contains(ttl))
                    .ok_or(INVALID)?;
                if tool == ToolName::Create {
                    Work::Create(ttl)
                } else {
                    Work::Extend(ttl)
                }
            }
            ToolName::Start => Work::Start,
            ToolName::Publish => Work::Publish,
            ToolName::Unpublish => Work::Unpublish,
            ToolName::Stop => Work::Stop,
            ToolName::SnapshotCreate => Work::Snapshot(SnapshotRequest::Create(
                args.optional::<String>("name")?
                    .map(|name| SnapshotName::parse(&name).map_err(|_| INVALID))
                    .transpose()?,
            )),
            ToolName::SnapshotRestore => {
                Work::Snapshot(SnapshotRequest::Restore(args.id("snapshot_id")?))
            }
            ToolName::SnapshotDelete => {
                Work::Snapshot(SnapshotRequest::Delete(args.id("snapshot_id")?))
            }
            ToolName::Script => {
                let script: String = args.get("script")?;
                let timeout = args.optional("timeout_s")?.unwrap_or(30);
                if script.is_empty()
                    || script.len() > 4096
                    || script.contains('\0')
                    || !(1..=120).contains(&timeout)
                {
                    return Err(INVALID);
                }
                Work::Script(script, timeout)
            }
            _ => return Err(INVALID),
        };
        args.end()?;
        Ok(Self { key, id, work })
    }

    fn vm(&self) -> Option<Id> {
        (!matches!(
            self.work,
            Work::Build | Work::Create(_) | Work::StaticCreate(_)
        ))
        .then_some(self.id)
    }
}

impl VmInventory {
    fn dispatch(
        &self,
        request: CallToolRequestParams,
        cancelled: impl FnOnce() -> bool,
    ) -> Outcome<Value> {
        // Before the dispatch gate, the replay ledger, headroom, the pending
        // limit, audit and the effects slot: another writer holding any of
        // them cannot delay local revocation.
        self.revoke_early(&request);
        let gate = self.supervisor.lock()?;
        #[cfg(test)]
        let _completed = self
            .supervisor
            .stall_dispatch
            .lock()
            .ok()
            .and_then(|mut stall| stall.take())
            .map(tests::StallHook::enter);
        // One session/cancellation sample at the dispatch linearization
        // point, before the exact stop route and the admission fences.
        if self.closed.load(Ordering::SeqCst) || cancelled() {
            return Err(SHUTDOWN);
        }
        // A current TEST run owner's stop is admitted ahead of the fresh
        // effect fences, so it still reaches a starting run after closure.
        #[cfg(all(windows, target_arch = "x86_64"))]
        if request.name == ToolName::Stop.name()
            && let Some(result) = self.stop_subject(request.arguments.as_ref())
        {
            let (reply, owner) = result?;
            drop(gate);
            owner.notify_retry();
            return Ok(reply);
        }
        if gate.closed || self.supervisor.fenced.load(Ordering::SeqCst) {
            return Err(SHUTDOWN);
        }
        let name = request.name.as_ref();
        if let Some(vault) = self.supervisor.vault.get()
            && crate::vault::mcp::handles(name, request.arguments.as_ref())
        {
            let refusal = (!self.supervisor.vault_test_available(&gate))
                .then_some(crate::vault::Refusal::VmAdmissionClosed);
            return crate::vault::mcp::invoke(
                vault,
                &self.principal,
                name,
                request.arguments.unwrap_or_default(),
                refusal,
            )
            .map_err(|reason| Fault::new(reason.as_str()));
        }
        if matches!(name, "run_command" | "discover_tools") {
            return self.refuse(HOST_REFUSAL_ACTION, None, HOST_EXECUTION_DISABLED);
        }
        if let Some(reason) = delete_fence::refusal(name) {
            return self.refuse(HOST_REFUSAL_ACTION, None, reason.into());
        }
        let Some(tool) = ToolName::ALL.into_iter().find(|tool| tool.name() == name) else {
            // One uncorrelated refusal under the fixed non-VM action. The
            // caller-supplied name is never stored.
            return self.refuse(HOST_REFUSAL_ACTION, None, Refusal::UnknownTool.into());
        };
        #[cfg(test)]
        if gate.installed.is_some() && !tests::INSTALLED_TOOLS.contains(&tool) {
            return self.refuse(HOST_REFUSAL_ACTION, None, Refusal::UnknownTool.into());
        }
        let args = Args::new(request.arguments.unwrap_or_default());
        if args.malformed() {
            return self.refuse(tool.action().unwrap_or(READ_REFUSAL_ACTION), None, INVALID);
        }
        self.dispatch_tool(gate, tool, args)
    }

    fn dispatch_tool(
        &self,
        mut gate: std::sync::MutexGuard<'_, Gate>,
        tool: ToolName,
        mut args: Args,
    ) -> Outcome<Value> {
        if matches!(
            tool,
            ToolName::ComposeDeploy
                | ToolName::ComposeStart
                | ToolName::ComposeStop
                | ToolName::ComposeDown
                | ToolName::ComposeStatus
                | ToolName::ComposeLogs
                | ToolName::ComposeBackup
        ) {
            let vm = args
                .0
                .get("vm_id")
                .and_then(Value::as_str)
                .and_then(|s| parse_id(s).ok());
            let result = if tool == ToolName::ComposeLogs {
                drop(gate);
                self.compose_logs(args)
            } else if tool == ToolName::ComposeBackup {
                self.compose_backup_dispatch(&mut gate, args)
            } else {
                self.compose_dispatch(&mut gate, tool, args)
            };
            return match result {
                Ok(value) => Ok(value),
                Err(reason) => {
                    self.refuse(tool.action().unwrap_or(READ_REFUSAL_ACTION), vm, reason)
                }
            };
        }
        if let Some(action) = tool.action() {
            // The attempted VM ID is only a candidate correlation. The audit
            // transaction keeps it only when it is owned by this caller.
            let vm = args
                .0
                .get("vm_id")
                .and_then(Value::as_str)
                .and_then(|id| parse_id(id).ok());
            let request = match Mutation::parse(tool, &mut args) {
                Ok(request) => request,
                Err(reason) => return self.refuse(action, vm, reason),
            };
            return self.mutate(&mut gate, action, request);
        }
        let vm = if matches!(
            tool,
            ToolName::Get | ToolName::StaticGet | ToolName::PublishStatus | ToolName::SnapshotList
        ) {
            args.0
                .get("vm_id")
                .and_then(Value::as_str)
                .and_then(|id| parse_id(id).ok())
        } else {
            None
        };
        match self.read(&gate, tool, args) {
            Ok(value) => Ok(value),
            Err(reason) => self.refuse(READ_REFUSAL_ACTION, vm, reason),
        }
    }

    /// File an exact, closed reason under the authenticated principal.
    fn refuse<T>(&self, action: i64, vm: Option<Id>, reason: Fault) -> Outcome<T> {
        if let Some(code) = refusal_from_wire(reason.0) {
            self.supervisor
                .controller
                .foreground_refusal(&self.principal, action, vm, code)??;
        }
        Err(reason)
    }
}

/// Catalog kinds are the keyset's first ordering column. Optional recipe
/// correlations are omitted; a sealed or building row always has one in v6,
/// so an absent value is a store invariant failure, not a wire `null`.
fn static_subject(template: Id, name: &StaticName) -> Subject<'static> {
    Subject::Template(
        template,
        Sha256::new()
            .chain_update(b"arxcovo.static.name.v1\0")
            .chain_update(name.as_str().as_bytes())
            .finalize()
            .into(),
    )
}

fn receipt(id: Id, expires: Option<i64>) -> Value {
    let mut value = json!({"operation_id":hex::encode(id)});
    if let Some(expires) = expires {
        value["expires_at_ms"] = json!(expires);
    }
    value
}
