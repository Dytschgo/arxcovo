//! Supervisor protocol for the diskless Linux KVM qualifier.
//! The installed adapter drives the actor even when observers go away.
//! Native clone3, cgroup and QEMU execution are unverified on real hardware.
#![cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#![allow(dead_code, reason = "Slice F-2b owns installed dispatch")]

use std::{collections::BTreeSet, path::Path, task::Poll, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, split},
    sync::oneshot,
    time::{Instant, timeout_at},
};

use super::{
    linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
    qemu_distribution::EnrolledLinuxDistribution,
    qmp::{ChannelError, Qmp},
};
use crate::service::Shutdown;

mod recovery;
#[cfg(test)]
mod tests;

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) use tests::observer_peer;

use recovery::{Gate, Phase, Proof, Record, Stop};

const SETUP: Duration = Duration::from_secs(10);
const CLEANUP: Duration = Duration::from_secs(2);
pub(super) type Token = [u8; 16];
pub(super) type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AttemptId(pub Token);

impl AttemptId {
    pub(super) fn leaf(self) -> String {
        format!("lh02-{}", hex::encode(self.0))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Owner {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct DirectoryKey {
    pub mount: u64,
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Scope {
    pub host: Token,
    pub boot: Token,
    pub policy_generation: u64,
    pub unit: String,
    pub invocation: Token,
    pub delegation: String,
    pub parent: DirectoryKey,
    pub cgroup_namespace: u64,
    pub pid_namespace: u64,
    pub owner: Owner,
    /// Older records decode without installing-owner provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_provenance: Option<Digest>,
}

impl Scope {
    pub(super) fn valid(&self) -> bool {
        self.host != [0; 16]
            && self.boot != [0; 16]
            && self.invocation != [0; 16]
            && self.policy_generation != 0
            && component(&self.unit)
            && self.delegation.len() <= 1024
            && self.delegation.split('/').all(component)
            && self.parent.mount != 0
            && self.parent.inode != 0
            && self.cgroup_namespace != 0
            && self.pid_namespace != 0
            && (1000..u32::MAX).contains(&self.owner.uid)
            && (1..u32::MAX).contains(&self.owner.gid)
            && self.owner_provenance.is_none_or(|digest| digest != [0; 32])
    }

    fn has_enrolled_unit(&self) -> bool {
        self.delegation.split('/').any(|name| name == self.unit)
    }

    fn valid_for_new_attempt(&self) -> bool {
        self.valid() && self.owner_provenance.is_some() && self.has_enrolled_unit()
    }

    pub(super) fn binds(&self, leaf: LeafKey, limits: Limits) -> bool {
        leaf.directory.mount == self.parent.mount
            && leaf.directory.device == self.parent.device
            && leaf.directory.inode != 0
            && leaf.directory.inode != self.parent.inode
            && leaf.limits == limits
            && leaf.ancestor_pids_reserve > 0
            && leaf.ancestor_memory_reserve > 0
            && leaf.cpu_policy.is_none_or(|digest| digest != [0; 32])
    }

    fn binds_new_leaf(&self, leaf: LeafKey, limits: Limits) -> bool {
        self.binds(leaf, limits) && leaf.cpu_policy.is_some()
    }
}

pub(super) fn component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@".contains(&byte))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Limits {
    pub pids: u64,
    pub memory: u64,
    pub swap: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum LeafKind {
    Cgroup2Domain,
}

/// Constructed by the port only after verifying a cgroup2 domain leaf with
/// fixed controls, finite limits read back, and exclusive directory writers.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct LeafKey {
    pub kind: LeafKind,
    pub directory: DirectoryKey,
    pub limits: Limits,
    pub ancestor_pids_reserve: u64,
    pub ancestor_memory_reserve: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_policy: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct FileKey {
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Asset {
    pub file: FileKey,
    pub size: u64,
    pub sha256: Digest,
    pub verity_sha256: Digest,
}

impl Asset {
    fn valid(self, max: u64) -> bool {
        (1..=max).contains(&self.size)
            && self.file.inode != 0
            && self.sha256 != [0; 32]
            && self.verity_sha256 != [0; 32]
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Plan {
    pub attempt: AttemptId,
    pub claim: Token,
    pub charge: u64,
    pub limits: Limits,
    pub qemu: Asset,
    pub bios: Asset,
    pub runtime_generation: u64,
    pub firmware_generation: u64,
    pub policy_sha256: Digest,
    pub worker_generation: u64,
    pub challenge: Token,
}

impl Plan {
    /// The supervisor's admission predicate for a plan. Storage custody's tests assert it
    /// directly on the plans that custody mints.
    pub(super) fn valid(&self) -> bool {
        self.attempt.0 != [0; 16]
            && self.claim != [0; 16]
            && self.limits.pids > 0
            && self.limits.memory > 0
            && self
                .limits
                .memory
                .checked_add(self.limits.swap)
                .is_some_and(|cost| cost <= self.charge)
            && i64::try_from(self.charge).is_ok()
            && self.qemu.valid(512 * 1024 * 1024)
            && self.bios.valid(16 * 1024 * 1024)
            && self.qemu.file != self.bios.file
            && self.runtime_generation != 0
            && self.firmware_generation != 0
            && self.policy_sha256 == QUALIFIER_POLICY_SHA256
            && self.worker_generation != 0
            && self.challenge != [0; 16]
    }

    pub(super) fn binding(&self) -> WorkerBinding {
        WorkerBinding {
            attempt: self.attempt,
            generation: self.worker_generation,
            challenge: self.challenge,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct WorkerBinding {
    pub attempt: AttemptId,
    pub generation: u64,
    pub challenge: Token,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ProcessKey {
    pub attempt: AttemptId,
    pub boot: Token,
    pub pid_namespace: u64,
    pub pid: u32,
    pub start_ticks: u64,
    pub leaf: DirectoryKey,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Ready {
    pub binding: WorkerBinding,
    pub process: ProcessKey,
    pub owner: Owner,
    pub api_version: u8,
    pub policy_sha256: Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ExecIdentity {
    pub process: ProcessKey,
    pub uids: [u32; 3],
    pub gids: [u32; 3],
    pub image: Asset,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum WaitCode {
    Exited,
    Killed,
    Dumped,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Reap {
    pub process: ProcessKey,
    pub code: WaitCode,
    pub status: u8,
}

impl Reap {
    fn valid(self) -> bool {
        match self.code {
            WaitCode::Exited => true,
            WaitCode::Killed | WaitCode::Dumped => (1..=64).contains(&self.status),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Disposition {
    Qualified,
    Failed,
    Undispatched,
    RecoveredRelease,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Cause {
    Witness,
    Cancelled,
    Deadline,
    WorkerLost,
    Peer(ChannelError),
    Assets,
    LeafCreation,
    LeafCollision,
    Spawn,
    SpawnUnknown,
    ProcessIdentity,
    Bootstrap,
    GoRejected,
    GoUnknown,
    WaitLost,
    UnexpectedTermination,
    Recovered,
    RecoveryIdentity,
    RecoveryCustody,
}

/// Constructible only from an acknowledged terminal write or a durable read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Receipt {
    attempt: AttemptId,
    revision: i64,
    disposition: Disposition,
    cause: Cause,
}

impl Receipt {
    pub(super) fn attempt(self) -> AttemptId {
        self.attempt
    }

    pub(super) fn disposition(self) -> Disposition {
        self.disposition
    }

    pub(super) fn cause(self) -> Cause {
        self.cause
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Error {
    Invalid,
    Storage,
    Busy,
    Capacity,
    Conflict,
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    GateClosed,
    Stale,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

pub(super) enum LeafCreation<L> {
    Bound(L, LeafKey),
    NeverCreated,
    Collision,
    Unknown,
}

pub(super) enum LeafBinding<L> {
    Exact(L),
    Missing,
    Collision,
    Unknown,
}

pub(super) enum Spawn<C> {
    Child(C),
    NeverCreated,
    Unknown,
}

pub(super) enum GoDelivery {
    Sent,
    NeverSent,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LeafOccupancy {
    /// No authorized child could exist in the leaf; any positive population
    /// counter proves an unattributable live member in the subtree.
    NoAuthorizedMember,
    /// A sole authorized child existed and has already been reaped or observed
    /// absent; wait for subtree emptiness while latching foreign PIDs.
    ReapedChild,
}

pub(super) enum Wait {
    Pending,
    Consumed(Reap),
    /// The original child's terminal status was consumed without a publishable
    /// `Reap` identity or status byte.
    ConsumedUnidentifiable,
    /// A retryable error prevented waiting; original custody stays intact and
    /// polling must continue.
    Error,
    /// Definitive loss of wait custody (e.g. `ECHILD` or no held child).
    LostCustody,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ProcessState {
    Live,
    Zombie,
    Absent,
    Collision,
    Unknown,
}

/// Evidence returned with a successful kill write. A positive witness requires
/// live exact-child identity, continuous installed fence, and exclusive signal
/// authority without an OOM or other competing termination cause.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Kill {
    Expected,
    UncertainCause,
    ForeignMembership,
}

/// The port accepts this only on the authenticated attempt-bound channel.
/// A separate process can use receipt time as a conservative completion time.
pub(super) struct WorkerReport {
    pub binding: WorkerBinding,
    pub completed: Instant,
    pub result: Result<(), ChannelError>,
}

pub(super) enum WorkerPoll {
    Pending,
    Report(WorkerReport),
    Lost,
}

/// Run on the short-lived worker with the attempt's sole private QMP peer.
/// The report carries only a bounded verdict. The supervisor independently
/// attests the process before handoff and upon receiving a positive report.
pub(super) async fn observe_prelaunch(
    binding: WorkerBinding,
    peer: impl AsyncRead + AsyncWrite + Unpin,
    distribution: EnrolledLinuxDistribution,
    cancel: &Shutdown,
    deadline: Instant,
) -> WorkerReport {
    let (reader, writer) = split(peer);
    let result = async {
        let mut qmp = Qmp::handshake_prelaunch_with_distribution(
            reader,
            writer,
            cancel,
            deadline,
            distribution,
        )
        .await?;
        qmp.observe_kvm_prelaunch(cancel, deadline).await
    }
    .await;
    WorkerReport {
        binding,
        completed: Instant::now(),
        result,
    }
}

/// The trusted installed port verifies all kernel and enrollment evidence.
/// Methods perform bounded, nonblocking effects or return pending. The port
/// must restrict writes to the exact held leaf and never migrate a process.
/// Only the original parent-owned child handle can consume a wait receipt.
/// Dropping a leaf or child handle must never signal, reap or remove it.
pub(super) trait SupervisorQualifierHost {
    type Assets;
    type Leaf;
    type Child;

    /// Return identities from the trusted enrolled host and its current boot.
    fn attest_scope(&mut self) -> Result<Scope, Error>;
    /// Install the observer cancellation token before any effect can occur.
    fn bind_cancel(&mut self, _cancel: Shutdown) {}
    fn pin_assets(&mut self, plan: &Plan) -> Result<Self::Assets, Error>;
    fn create_leaf(
        &mut self,
        scope: &Scope,
        name: &str,
        limits: Limits,
    ) -> LeafCreation<Self::Leaf>;
    /// With no key, never adopt a present directory. Exact requires exclusive
    /// attribution of the held directory and exclusion of alien members.
    fn bind_leaf(
        &mut self,
        scope: &Scope,
        name: &str,
        key: Option<LeafKey>,
    ) -> LeafBinding<Self::Leaf>;
    /// Atomically place a direct, waitable child in the held leaf with a
    /// pidfd. It defaults to abort on gate EOF, invalid input or deadline.
    fn clone_gated(
        &mut self,
        leaf: &Self::Leaf,
        assets: &Self::Assets,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Spawn<Self::Child>;
    fn identify(&mut self, child: &Self::Child) -> Option<ProcessKey>;
    /// Authenticate a fresh one-shot ready message from the trusted bootstrap
    /// after owner confinement, asset checks, KVM API probe and filter install.
    fn read_ready(&mut self, child: &Self::Child) -> Poll<Option<Ready>>;
    fn worker_alive(&mut self, binding: WorkerBinding) -> bool;
    /// Consume the sole writer, including on uncertain delivery.
    fn issue_go(
        &mut self,
        child: &Self::Child,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> GoDelivery;
    fn observe_exec(&mut self, child: &Self::Child) -> Poll<Option<ExecIdentity>>;
    fn handoff_qmp(
        &mut self,
        child: &Self::Child,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Result<(), Error>;
    /// Reports arrive on the attempt's exclusive authenticated worker channel.
    fn worker_report(&mut self, binding: WorkerBinding) -> WorkerPoll;
    /// Close channels and revoke any unsent go, retaining custody until receipt.
    fn close_channels(&mut self, binding: WorkerBinding, child: Option<&Self::Child>);
    fn kill_leaf(&mut self, leaf: &Self::Leaf, exact_child: ProcessKey) -> Result<Kill, Error>;
    /// Positive alien membership is sticky for the life of the held leaf.
    fn foreign_membership(&self, leaf: &Self::Leaf) -> bool;
    /// Return whether the host can safely accept a fresh reservation.
    /// Returns false while ambiguous spawn custody or an unretired child
    /// prevents processing new attempts.
    fn ready_for_start(&self) -> bool {
        true
    }
    /// Release an already-reaped child handle after a quarantined attempt is
    /// terminal, without releasing anchors, removing the leaf, or dropping an
    /// ambiguous spawn pidfd.
    fn retire_quarantined(&mut self, _attempt: AttemptId) {}
    fn try_reap(&mut self, child: &Self::Child) -> Wait;
    /// Read the exact leaf's bounded cgroup.events. None is unknown.
    /// Under `LeafOccupancy::NoAuthorizedMember`, positive occupancy is latched
    /// as foreign before returning.
    fn populated(&mut self, leaf: &Self::Leaf, occupancy: LeafOccupancy) -> Option<bool>;
    fn classify_process(&mut self, scope: &Scope, child: ProcessKey) -> ProcessState;
    /// Positive evidence independent of leaf emptiness for a clone intent
    /// whose child identity never made it into the journal.
    fn prove_no_spawn(&mut self, attempt: AttemptId) -> bool;
    /// Verify persistent enrollment of both exact assets and runtime and
    /// firmware generations, including custody continuity across restart.
    fn reconcile_holds(&mut self, original: &Scope, current: &Scope, plan: &Plan) -> bool;
    /// Confirm durable absence of the original attempt's exact anchors. Use
    /// separately authenticated current custody. On the original boot this
    /// follows a terminal commit, and across a reboot it follows a durable
    /// recovery release intent while the attempt stays charged. Repeat safely.
    /// False leaves release unconfirmed and any remaining handles in custody.
    fn release_holds(
        &mut self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        assets: &mut Option<Self::Assets>,
    ) -> bool;
    /// Recheck identity and empty containment under the directory writer fence.
    /// True also permits an already absent leaf, without touching another one.
    fn remove_if_same_empty(&mut self, scope: &Scope, name: &str, key: LeafKey) -> bool;
}

pub(super) struct Observer {
    cancel: Shutdown,
    result: oneshot::Receiver<Receipt>,
    cutoff: Instant,
}

impl Observer {
    /// Delivery is independently bounded, including a late durable success.
    pub(super) async fn wait(mut self) -> Option<Receipt> {
        let receipt = timeout_at(self.cutoff, &mut self.result).await.ok()?.ok()?;
        (Instant::now() < self.cutoff).then_some(receipt)
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Live<H: SupervisorQualifierHost> {
    record: Record,
    pending: Option<Record>,
    assets: Option<H::Assets>,
    leaf: Option<H::Leaf>,
    child: Option<H::Child>,
    result: Option<oneshot::Sender<Receipt>>,
    cancel: Shutdown,
    deadline: Instant,
    cleanup_deadline: Option<Instant>,
    handed_off: bool,
    kill: Option<Kill>,
    kill_uncertain: bool,
    ambiguous_spawn: bool,
    quarantine_wait: QuarantineWait,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum QuarantineWait {
    Pending,
    Reaped(Reap),
    Done,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ScopeState {
    SameScope,
    Retired,
    Unknown,
}

/// Service-side access to the protected journal directory. The permit
/// pins the directory and excludes ancestry, writer and sidecar changes for
/// the operation. The owner custody actor does not implement this interface.
pub(super) trait JournalAuthority {
    type Permit<'a>
    where
        Self: 'a;

    fn journal_permit(&self, directory: &Path) -> Result<Self::Permit<'_>, Error>;
}

pub(super) struct Supervisor<H: SupervisorQualifierHost, J: JournalAuthority> {
    host: H,
    journal: recovery::JournalStore<J>,
    capacity: i64,
    live: Option<Live<H>>,
    recovery_killed: Option<AttemptId>,
    recovery_foreign: BTreeSet<Token>,
}

impl<H: SupervisorQualifierHost, J: JournalAuthority> Supervisor<H, J> {
    pub(super) fn open(
        host: H,
        journal_authority: J,
        directory: &Path,
        capacity: u64,
    ) -> Result<Self, Error> {
        let capacity = i64::try_from(capacity).map_err(|_| Error::Invalid)?;
        if capacity == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            host,
            journal: recovery::JournalStore::open(journal_authority, directory)?,
            capacity,
            live: None,
            recovery_killed: None,
            recovery_foreign: BTreeSet::new(),
        })
    }

    pub(super) fn start(&mut self, plan: Plan, cutoff: Instant) -> Result<Observer, Error> {
        if self.live.is_some() || !self.host.ready_for_start() {
            return Err(Error::Busy);
        }
        if self
            .journal
            .write_access(|journal| {
                journal.ensure_durable()?;
                journal.open_attempt()
            })?
            .is_some()
        {
            return Err(Error::Busy);
        }
        let deadline = cutoff.min(Instant::now() + SETUP);
        if cutoff <= Instant::now() || !plan.valid() {
            return Err(Error::Invalid);
        }
        let scope = self.host.attest_scope()?;
        if !scope.valid_for_new_attempt() || deadline <= Instant::now() {
            return Err(Error::Invalid);
        }
        let record = self
            .journal
            .write_access(|journal| journal.reserve(plan, scope, self.capacity))?;
        let (sender, result) = oneshot::channel();
        let cancel = Shutdown::default();
        self.host.bind_cancel(cancel.clone());
        self.live = Some(Live {
            record,
            pending: None,
            assets: None,
            leaf: None,
            child: None,
            result: Some(sender),
            cancel: cancel.clone(),
            deadline,
            cleanup_deadline: None,
            handed_off: false,
            kill: None,
            kill_uncertain: false,
            ambiguous_spawn: false,
            quarantine_wait: QuarantineWait::Pending,
        });
        Ok(Observer {
            cancel,
            result,
            cutoff,
        })
    }

    /// Drive one service-owned step. Expiring the observer's cleanup budget
    /// leaves the original custody with the service for later ticks.
    /// Storage errors leave both the consumed effects and their pending write
    /// in this actor. Dropping an Observer cannot drop supervisor custody.
    pub(super) fn step(&mut self) -> Result<Option<Receipt>, Error> {
        let Some(mut live) = self.live.take() else {
            return Ok(None);
        };
        let result = self.drive(&mut live);
        let mut keep_live = match &result {
            Ok(Some(receipt)) if receipt.disposition != Disposition::Quarantined => false,
            Ok(Some(_)) => {
                live.pending.is_some()
                    || matches!(live.quarantine_wait, QuarantineWait::Reaped(_))
                    || live.ambiguous_spawn
                    || (live.child.is_some()
                        && live.record.reap.is_none()
                        && live.quarantine_wait == QuarantineWait::Pending)
            }
            _ => true,
        };
        if !keep_live
            && matches!(
                &result,
                Ok(Some(receipt)) if receipt.disposition == Disposition::Quarantined
            )
        {
            self.host.retire_quarantined(live.record.plan.attempt);
            if !self.host.ready_for_start() {
                keep_live = true;
            }
        }
        if keep_live {
            self.live = Some(live);
        }
        result
    }

    fn drive(&mut self, live: &mut Live<H>) -> Result<Option<Receipt>, Error> {
        if live
            .cleanup_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            drop(live.result.take());
            live.cleanup_deadline = None;
        }
        // Keep waiting even when the journal is unavailable. Hold the
        // receipt separately from any possibly committed pending write.
        live.reap_quarantined(&mut self.host);
        self.journal
            .write_access(recovery::Journal::ensure_durable)?;
        let cutoff = live.cutoff();
        if self.flush_pending(live, cutoff)? {
            return Ok(None);
        }
        if let Some(receipt) = live.record.receipt() {
            if receipt.disposition == Disposition::Quarantined {
                if let QuarantineWait::Reaped(reap) = live.quarantine_wait {
                    let mut next = live.record.clone();
                    next.reap = Some(reap);
                    next.bump()?;
                    live.pending = Some(next);
                    live.quarantine_wait = QuarantineWait::Done;
                }
            } else if !self.housekeep(&live.record, &mut live.assets) {
                return Ok(None);
            }
            if let Some(sender) = live.result.take() {
                let _ = sender.send(receipt);
            }
            return Ok(Some(receipt));
        }

        live.record.require_next_revision()?;
        let mut next = live.record.clone();
        let interruption = live.interruption().or_else(|| {
            if !next.phase.cleaning()
                && next.phase != Phase::Observing
                && !self.host.worker_alive(next.plan.binding())
            {
                Some(Cause::WorkerLost)
            } else {
                None
            }
        });
        if live
            .leaf
            .as_ref()
            .is_some_and(|leaf| self.host.foreign_membership(leaf))
        {
            live.quarantine(&mut self.host, &mut next, Cause::RecoveryIdentity);
        } else if let Some(cause) = interruption {
            live.stop(&mut self.host, &mut next, cause);
        } else {
            self.apply_phase(live, &mut next)?;
        }
        if next.phase != Phase::Terminal
            && live
                .leaf
                .as_ref()
                .is_some_and(|leaf| self.host.foreign_membership(leaf))
        {
            live.quarantine(&mut self.host, &mut next, Cause::RecoveryIdentity);
        }
        if next != live.record {
            if next.phase == Phase::Stopping && !live.record.phase.cleaning() {
                live.cleanup_deadline = Some(Instant::now() + CLEANUP);
            }
            next.bump()?;
            live.pending = Some(next);
        }
        Ok(None)
    }

    /// Commit or confirm any staged transition. Returns `Ok(true)` when this
    /// tick should stop before advancing phases (non-terminal commit or a
    /// known-uncommitted charge-clearing write held on unknown attestation or
    /// leaf state).
    fn flush_pending(&mut self, live: &mut Live<H>, cutoff: Option<Cause>) -> Result<bool, Error> {
        let Some(pending) = live.pending.as_ref() else {
            return Ok(false);
        };
        let uncommitted_release = pending
            .receipt()
            .is_some_and(|receipt| receipt.disposition != Disposition::Quarantined)
            && self
                .journal
                .read_access(|journal| journal.get(pending.plan.attempt))?
                .as_ref()
                == Some(&live.record);
        if uncommitted_release {
            match self.settlement_state(live, &live.record.scope)? {
                ScopeState::SameScope => {
                    if let Some(cause) = cutoff
                        && let Some(next) = &mut live.pending
                    {
                        next.refuse_late_success(cause);
                    }
                }
                ScopeState::Retired => {
                    let mut quarantined = live.record.clone();
                    live.quarantine(&mut self.host, &mut quarantined, Cause::RecoveryIdentity);
                    quarantined.bump()?;
                    live.pending = Some(quarantined);
                }
                ScopeState::Unknown => return Ok(true),
            }
        }
        let next = live.pending.as_ref().ok_or(Error::Stale)?;
        self.journal
            .write_access(|journal| journal.write(&live.record, next))?;
        live.record = live.pending.take().ok_or(Error::Stale)?;
        Ok(live.record.phase != Phase::Terminal)
    }

    fn apply_phase(&mut self, live: &mut Live<H>, next: &mut Record) -> Result<(), Error> {
        match next.phase {
            Phase::Reserved => {
                if live.assets.is_none() {
                    live.assets = self.host.pin_assets(&next.plan).ok();
                }
                if live.assets.is_none() {
                    live.stop(&mut self.host, next, Cause::Assets);
                    return Ok(());
                }
                match self.host.create_leaf(
                    &next.scope,
                    &next.plan.attempt.leaf(),
                    next.plan.limits,
                ) {
                    LeafCreation::Bound(leaf, key)
                        if next.scope.binds_new_leaf(key, next.plan.limits) =>
                    {
                        live.leaf = Some(leaf);
                        next.leaf = Some(key);
                        next.phase = Phase::LeafBound;
                    }
                    LeafCreation::NeverCreated => {
                        live.stop(&mut self.host, next, Cause::LeafCreation);
                    }
                    LeafCreation::Collision => {
                        live.quarantine(&mut self.host, next, Cause::LeafCollision);
                    }
                    LeafCreation::Bound(..) | LeafCreation::Unknown => {
                        live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                    }
                }
            }
            Phase::LeafBound => {
                next.no_child = false;
                next.phase = Phase::SpawnIntent;
            }
            Phase::SpawnIntent => self.spawn(live, next)?,
            Phase::ChildBound => self.ready(live, next)?,
            Phase::Ready => {
                next.gate = Gate::Intent;
                next.phase = Phase::GoIntent;
            }
            Phase::GoIntent => self.dispatch(live, next)?,
            Phase::Observing => self.observe(live, next)?,
            Phase::Stopping | Phase::Reaped | Phase::Empty => self.cleanup(live, next)?,
            Phase::Terminal => return Err(Error::Stale),
        }
        Ok(())
    }

    fn spawn(&mut self, live: &mut Live<H>, next: &mut Record) -> Result<(), Error> {
        let binding = next.plan.binding();
        if !self.host.worker_alive(binding) {
            live.stop(&mut self.host, next, Cause::WorkerLost);
            return Ok(());
        }
        let leaf = live.leaf.as_ref().ok_or(Error::Stale)?;
        let assets = live.assets.as_ref().ok_or(Error::Stale)?;
        match self.host.clone_gated(leaf, assets, binding, live.deadline) {
            Spawn::Child(child) => {
                let identity = self.host.identify(&child);
                live.child = Some(child);
                if let Some(child) = identity.filter(|&child| next.binds_child(child)) {
                    next.child = Some(child);
                    next.phase = Phase::ChildBound;
                } else {
                    live.quarantine(&mut self.host, next, Cause::ProcessIdentity);
                }
            }
            Spawn::NeverCreated => {
                if self.host.foreign_membership(leaf) {
                    live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                } else {
                    next.no_child = true;
                    live.stop(&mut self.host, next, Cause::Spawn);
                }
            }
            Spawn::Unknown => {
                live.ambiguous_spawn = true;
                live.quarantine(&mut self.host, next, Cause::SpawnUnknown);
            }
        }
        Ok(())
    }

    fn ready(&mut self, live: &mut Live<H>, next: &mut Record) -> Result<(), Error> {
        let child = live.child.as_ref().ok_or(Error::Stale)?;
        match self.host.read_ready(child) {
            Poll::Ready(Some(ready)) if next.binds_ready(ready) => {
                next.ready = Some(ready);
                next.phase = Phase::Ready;
            }
            Poll::Ready(_) => live.stop(&mut self.host, next, Cause::Bootstrap),
            Poll::Pending => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, live: &mut Live<H>, next: &mut Record) -> Result<(), Error> {
        let binding = next.plan.binding();
        if !self.host.worker_alive(binding) {
            live.stop(&mut self.host, next, Cause::WorkerLost);
            return Ok(());
        }
        let child = live.child.as_ref().ok_or(Error::Stale)?;
        match next.gate {
            Gate::Intent => {
                let delivery = {
                    let cancelled = live.cancel.cancel_state();
                    if *cancelled || Instant::now() >= live.deadline {
                        None
                    } else {
                        Some(self.host.issue_go(child, binding, live.deadline))
                    }
                };
                let Some(delivery) = delivery else {
                    live.stop(
                        &mut self.host,
                        next,
                        live.cutoff().unwrap_or(Cause::Deadline),
                    );
                    return Ok(());
                };
                match delivery {
                    GoDelivery::Sent => next.gate = Gate::Sent,
                    GoDelivery::NeverSent => {
                        next.gate = Gate::NeverIssued;
                        live.stop(&mut self.host, next, Cause::GoRejected);
                    }
                    GoDelivery::Unknown => {
                        next.gate = Gate::Uncertain;
                        live.stop(&mut self.host, next, Cause::GoUnknown);
                    }
                }
            }
            Gate::Sent => match self.host.observe_exec(child) {
                Poll::Ready(Some(exec)) if next.binds_exec(exec) => {
                    next.exec_before = Some(exec);
                    next.phase = Phase::Observing;
                }
                Poll::Ready(_) => live.stop(&mut self.host, next, Cause::ProcessIdentity),
                Poll::Pending => {}
            },
            _ => return Err(Error::Stale),
        }
        Ok(())
    }

    fn observe(&mut self, live: &mut Live<H>, next: &mut Record) -> Result<(), Error> {
        let binding = next.plan.binding();
        let child = live.child.as_ref().ok_or(Error::Stale)?;
        if !live.handed_off {
            if !self.host.worker_alive(binding)
                || self
                    .host
                    .handoff_qmp(child, binding, live.deadline)
                    .is_err()
            {
                live.stop(&mut self.host, next, Cause::WorkerLost);
                return Ok(());
            }
            live.handed_off = true;
        }
        let cause = match self.host.worker_report(binding) {
            WorkerPoll::Pending if self.host.worker_alive(binding) => return Ok(()),
            WorkerPoll::Pending | WorkerPoll::Lost => Cause::WorkerLost,
            WorkerPoll::Report(report) if report.binding != binding => Cause::WorkerLost,
            WorkerPoll::Report(report) if report.completed >= live.deadline => Cause::Deadline,
            WorkerPoll::Report(report) => {
                next.qmp = Some(report.result);
                match report.result {
                    Err(reason) => Cause::Peer(reason),
                    Ok(()) => match self.host.observe_exec(child) {
                        Poll::Ready(Some(exec)) if next.binds_exec(exec) => {
                            next.exec_after = Some(exec);
                            Cause::Witness
                        }
                        _ => Cause::ProcessIdentity,
                    },
                }
            }
        };
        live.stop(&mut self.host, next, cause);
        Ok(())
    }

    fn check_scope(&mut self, original: &Scope) -> ScopeState {
        match self.host.attest_scope() {
            Ok(current)
                if !current.valid()
                    || !current.has_enrolled_unit()
                    || (original.owner_provenance.is_some()
                        && current.owner_provenance.is_none()) =>
            {
                ScopeState::Unknown
            }
            Ok(current) if current == *original => ScopeState::SameScope,
            Ok(_) => ScopeState::Retired,
            Err(_) => ScopeState::Unknown,
        }
    }

    /// Re-attest the active scope and sample exact held-leaf occupancy before
    /// staging or committing a charge-clearing live terminal transition.
    fn settlement_state(&mut self, live: &Live<H>, scope: &Scope) -> Result<ScopeState, Error> {
        if live
            .leaf
            .as_ref()
            .is_some_and(|leaf| self.host.foreign_membership(leaf))
        {
            return Ok(ScopeState::Retired);
        }
        match self.check_scope(scope) {
            ScopeState::SameScope => {
                if let Some(leaf) = live.leaf.as_ref() {
                    let populated = self.host.populated(leaf, LeafOccupancy::NoAuthorizedMember);
                    if self.host.foreign_membership(leaf) || populated == Some(true) {
                        Ok(ScopeState::Retired)
                    } else if populated == Some(false) {
                        Ok(ScopeState::SameScope)
                    } else {
                        Ok(ScopeState::Unknown)
                    }
                } else if live.record.leaf.is_some() {
                    Err(Error::Stale)
                } else {
                    Ok(ScopeState::SameScope)
                }
            }
            other => Ok(other),
        }
    }

    fn cleanup(&mut self, live: &mut Live<H>, next: &mut Record) -> Result<(), Error> {
        match next.phase {
            Phase::Stopping => self.reap(live, next)?,
            Phase::Reaped => {
                match self.check_scope(&next.scope) {
                    ScopeState::SameScope => {}
                    ScopeState::Retired => {
                        live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                        return Ok(());
                    }
                    ScopeState::Unknown => return Ok(()),
                }
                if let Some(leaf) = live.leaf.as_ref() {
                    let occupancy = if next.no_child {
                        LeafOccupancy::NoAuthorizedMember
                    } else {
                        LeafOccupancy::ReapedChild
                    };
                    let populated = self.host.populated(leaf, occupancy);
                    if self.host.foreign_membership(leaf)
                        || (next.no_child && populated == Some(true))
                    {
                        live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                        return Ok(());
                    }
                    if populated == Some(false) {
                        next.empty = true;
                        next.phase = Phase::Empty;
                    }
                } else if next.leaf.is_none() {
                    next.empty = true;
                    next.phase = Phase::Empty;
                }
            }
            Phase::Empty => {
                match self.settlement_state(live, &next.scope)? {
                    ScopeState::SameScope => {}
                    ScopeState::Retired => {
                        live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                        return Ok(());
                    }
                    ScopeState::Unknown => return Ok(()),
                }
                let stop = next.stop.ok_or(Error::Stale)?;
                let (disposition, cause) = if next.gate.closed() {
                    (Disposition::Undispatched, stop.cause)
                } else if stop.cause != Cause::Witness {
                    (Disposition::Failed, stop.cause)
                } else if let Some(cause) = live.cutoff() {
                    (Disposition::Failed, cause)
                } else if next.proves_qualification() {
                    (Disposition::Qualified, Cause::Witness)
                } else {
                    (Disposition::Failed, Cause::UnexpectedTermination)
                };
                next.finish(disposition, cause, Proof::Live);
            }
            _ => return Err(Error::Stale),
        }
        Ok(())
    }

    fn reap(&mut self, live: &mut Live<H>, next: &mut Record) -> Result<(), Error> {
        if next.no_child {
            if next.leaf.is_some() {
                next.mark_same_boot_recovery();
            }
            next.phase = Phase::Reaped;
            return Ok(());
        }
        let leaf = live.leaf.as_ref().ok_or(Error::Stale)?;
        let child = live.child.as_ref().ok_or(Error::Stale)?;
        let exact = next.child.ok_or(Error::Stale)?;
        let scope_state = self.check_scope(&next.scope);
        if live.kill.is_none() {
            match scope_state {
                ScopeState::SameScope => match self.host.kill_leaf(leaf, exact) {
                    Ok(Kill::ForeignMembership) => {
                        live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                        return Ok(());
                    }
                    Ok(kill) => live.kill = Some(kill),
                    Err(_) => live.kill_uncertain = true,
                },
                ScopeState::Retired | ScopeState::Unknown => {
                    live.kill_uncertain = true;
                }
            }
        }
        // Poll the direct parent's original pidfd independently of permission
        // to signal the cgroup leaf so an exited child never leaks as a zombie.
        match self.host.try_reap(child) {
            Wait::Pending | Wait::Error => {
                if scope_state == ScopeState::Retired {
                    live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                }
            }
            Wait::Consumed(reap) if reap.valid() && Some(reap.process) == next.child => {
                next.reap = Some(reap);
                next.stop.as_mut().ok_or(Error::Stale)?.expected_kill =
                    !live.kill_uncertain && live.kill == Some(Kill::Expected);
                if scope_state == ScopeState::Retired {
                    live.quarantine(&mut self.host, next, Cause::RecoveryIdentity);
                } else {
                    if next.leaf.is_some() {
                        next.mark_same_boot_recovery();
                    }
                    next.phase = Phase::Reaped;
                }
            }
            Wait::Consumed(_) | Wait::ConsumedUnidentifiable | Wait::LostCustody => {
                live.quarantine_wait = QuarantineWait::Done;
                live.quarantine(&mut self.host, next, Cause::WaitLost);
            }
        }
        Ok(())
    }
}

impl<H: SupervisorQualifierHost> Live<H> {
    fn reap_quarantined(&mut self, host: &mut H) {
        let record = self.pending.as_ref().unwrap_or(&self.record);
        if !record
            .receipt()
            .is_some_and(|r| r.disposition == Disposition::Quarantined)
            || record.reap.is_some()
            || self.quarantine_wait != QuarantineWait::Pending
        {
            return;
        }
        let Some(child) = &self.child else {
            return;
        };
        match host.try_reap(child) {
            Wait::Pending | Wait::Error => {}
            Wait::Consumed(reap) => {
                self.quarantine_wait = if reap.valid() && Some(reap.process) == record.child {
                    QuarantineWait::Reaped(reap)
                } else {
                    QuarantineWait::Done
                };
            }
            Wait::ConsumedUnidentifiable | Wait::LostCustody => {
                self.quarantine_wait = QuarantineWait::Done;
            }
        }
    }
    fn cutoff(&self) -> Option<Cause> {
        if self.cancel.is_cancelled() {
            Some(Cause::Cancelled)
        } else if Instant::now() >= self.deadline {
            Some(Cause::Deadline)
        } else {
            None
        }
    }

    fn interruption(&self) -> Option<Cause> {
        if self.record.phase.cleaning() {
            None
        } else {
            self.cutoff()
        }
    }

    fn stop(&self, host: &mut H, next: &mut Record, cause: Cause) {
        host.close_channels(next.plan.binding(), self.child.as_ref());
        if next.phase == Phase::SpawnIntent && self.child.is_none() {
            next.no_child = true;
        }
        if next.gate == Gate::Intent {
            next.gate = Gate::NeverIssued;
        }
        next.stop = Some(Stop {
            cause,
            expected_kill: false,
        });
        next.phase = Phase::Stopping;
    }

    fn quarantine(&self, host: &mut H, next: &mut Record, cause: Cause) {
        if !next.phase.cleaning() {
            host.close_channels(next.plan.binding(), self.child.as_ref());
        }
        next.finish(Disposition::Quarantined, cause, Proof::Unresolved);
    }
}
