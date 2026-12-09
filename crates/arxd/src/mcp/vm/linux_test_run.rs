//! Owned disposable TEST sessions. Admission supplies a held clone and storage
//! claim. The backend owns native containment and transport, including recovery
//! after this service loses its worker.
use crate::store::vm::new_id;
use crate::vm::{Id, MAX_UTC_MS, RequestId, guest::GUEST_READY_BUDGET};
use anyhow::{Result, ensure};
use arx_guest::protocol::{
    MAX_FRAME, PROTOCOL_VERSION, Request, Response, ScriptExecution, read_frame,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io::Cursor,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::{Notify, watch},
    task::JoinHandle,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

mod drain;

const LAUNCH_BUDGET: Duration = Duration::from_secs(30);
const GRACEFUL_BUDGET: Duration = Duration::from_secs(2);
const REAP_BUDGET: Duration = Duration::from_secs(2);
const CLEANUP_BUDGET: Duration = Duration::from_secs(4);

/// Issued by installed admission for a committed, disposable TEST clone only.
/// The owner is its enrolled identity, and the claim refers to LH-03 custody.
/// None of these identities can be taken from an unverified client argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct OwnedTestVm {
    pub owner: Id,
    pub vm_id: Id,
    pub generation: Id,
    pub claim: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct BootIdentity {
    pub vm: OwnedTestVm,
    pub boot_id: Id,
}

pub(crate) struct ReadinessChallenge {
    boot: BootIdentity,
    token: Id,
}

impl ReadinessChallenge {
    #[cfg(test)]
    pub(crate) fn fixture(boot: BootIdentity, token: Id) -> Self {
        Self { boot, token }
    }

    /// The installed service sends the issued token to its actor, which reads the boot's
    /// frame; the service still checks the returned witness against this challenge.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(crate) fn token(&self) -> Id {
        self.token
    }

    /// The actor's copy of a service-issued challenge; it never mints a witness by itself.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(crate) fn remote(boot: BootIdentity, token: Id) -> Self {
        Self { boot, token }
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn request(&self) -> Request {
        Request::Hello {
            version: PROTOCOL_VERSION,
            challenge: hex::encode(self.token),
        }
    }

    /// The adapter reads exactly one bounded frame from this boot's private
    /// channel. The controller checks the resulting witness against the
    /// challenge it issued, even if the adapter supplied an older witness.
    pub(crate) fn verify(&self, frame: &[u8]) -> Option<ReadinessWitness> {
        if frame.len() > MAX_FRAME + size_of::<u32>() {
            return None;
        }
        let mut input = Cursor::new(frame);
        let Response::HelloAck {
            challenge,
            script_execution: ScriptExecution::Available,
            ..
        } = read_frame(&mut input).ok()??
        else {
            return None;
        };
        (input.position() == u64::try_from(frame.len()).ok()?
            && challenge == hex::encode(self.token))
        .then(|| self.witness())
    }

    fn witness(&self) -> ReadinessWitness {
        ReadinessWitness {
            boot: self.boot,
            challenge_digest: Sha256::digest(self.token).into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReadinessWitness {
    boot: BootIdentity,
    challenge_digest: [u8; 32],
}

impl ReadinessWitness {
    pub(crate) fn boot(self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn challenge_digest(self) -> [u8; 32] {
        self.challenge_digest
    }
}

/// The backend keeps the sole sender with the monitored guest connection and
/// drops it on disconnect, loss of monitoring, or release. Each boot gets a new
/// channel. A disconnected channel cannot become ready again.
pub(crate) struct LiveBoot {
    pub identity: BootIdentity,
    pub guest_connected: watch::Receiver<()>,
}

/// An exact boot's containment is empty and all of its transports are closed.
/// A backend may also prove that a committed intent never acquired either.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReleaseEvidence {
    boot: BootIdentity,
}

impl ReleaseEvidence {
    pub(crate) fn boot(self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn verified(
        boot: BootIdentity,
        tree_empty: bool,
        transports_closed: bool,
    ) -> Option<Self> {
        (tree_empty && transports_closed).then_some(Self { boot })
    }
}

pub(crate) enum GracefulStop {
    Released(ReleaseEvidence),
    NeedsReap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ReleaseDisposition {
    Graceful,
    Forced,
    Recovered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReleaseReceipt {
    pub evidence: ReleaseEvidence,
    pub disposition: ReleaseDisposition,
}

impl ReleaseReceipt {
    pub(crate) fn boot(self) -> BootIdentity {
        self.evidence.boot()
    }
}

/// A stopped, expired TEST generation selected for final artifact disposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OfflineTestVm {
    vm: OwnedTestVm,
    release: Option<ReleaseReceipt>,
}

impl OfflineTestVm {
    #[cfg(test)]
    pub(crate) fn fixture(vm: OwnedTestVm, release: ReleaseReceipt) -> Self {
        Self {
            vm,
            release: Some(release),
        }
    }

    pub(crate) fn unstarted(vm: OwnedTestVm) -> Self {
        Self { vm, release: None }
    }

    pub(crate) fn vm(self) -> OwnedTestVm {
        self.vm
    }

    pub(crate) fn release(self) -> Option<ReleaseReceipt> {
        self.release
    }
}

/// The claim's attributable artifacts are gone and its charge is durably
/// settled. An unconfirmed result leaves the claim charged for reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StorageRelease {
    vm: OwnedTestVm,
}

impl StorageRelease {
    pub(crate) fn vm(self) -> OwnedTestVm {
        self.vm
    }

    pub(crate) fn verified(
        vm: OwnedTestVm,
        artifacts_gone: bool,
        claim_settled: bool,
    ) -> Option<Self> {
        (artifacts_gone && claim_settled).then_some(Self { vm })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CleanupReceipt {
    pub released: OfflineTestVm,
    pub storage: StorageRelease,
}

/// Native effects must stay scoped to the supplied TEST identities. The
/// adapter establishes independently recoverable custody before spawn. It
/// honors absolute deadlines and may not initiate effects after its future is
/// dropped. Already-issued effects must remain discoverable by exact identity.
/// Force, recovery, and storage settlement are idempotent across interruption.
pub(crate) trait TestVmLiveBackend: Send + Sync + 'static {
    fn start(
        &self,
        boot: BootIdentity,
        by: Instant,
    ) -> impl Future<Output = Option<LiveBoot>> + Send;

    /// Public Start spends `fence` at the final launch transfer on every attempt. A backend
    /// that cannot spend proof at delivery refuses before any side effect.
    fn start_guarded(
        &self,
        boot: BootIdentity,
        by: Instant,
        fence: DeliveryGuard,
    ) -> impl Future<Output = Guarded<Option<LiveBoot>>> + Send {
        drop((boot, by, fence));
        std::future::ready(Guarded::Refused)
    }

    fn readiness(
        &self,
        challenge: &ReadinessChallenge,
        by: Instant,
    ) -> impl Future<Output = Option<ReadinessWitness>> + Send;

    fn graceful_stop(
        &self,
        boot: BootIdentity,
        by: Instant,
    ) -> impl Future<Output = GracefulStop> + Send;

    /// Public graceful Stop spends `fence` at the final stop send; refuses by default.
    fn graceful_stop_guarded(
        &self,
        boot: BootIdentity,
        by: Instant,
        fence: DeliveryGuard,
    ) -> impl Future<Output = Guarded<GracefulStop>> + Send {
        drop((boot, by, fence));
        std::future::ready(Guarded::Refused)
    }

    fn force_reap(
        &self,
        boot: BootIdentity,
        by: Instant,
    ) -> impl Future<Output = Option<ReleaseEvidence>> + Send;

    /// Observe or reclaim only this boot's held containment and transport.
    /// In-memory absence and a reused process identifier cannot prove release.
    fn recover(
        &self,
        boot: BootIdentity,
        by: Instant,
    ) -> impl Future<Output = Option<ReleaseEvidence>> + Send;

    /// Settle the exact held clone claim, including durable artifact accounting.
    /// A retry must return the same proof if settlement already committed.
    fn dispose(
        &self,
        offline: OfflineTestVm,
        by: Instant,
    ) -> impl Future<Output = Option<StorageRelease>> + Send;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Action {
    Start,
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Receipt {
    pub operation: Id,
    pub action: Action,
    pub boot: BootIdentity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Completion {
    /// Historical ACK witness. Only the live observation can report readiness.
    GuestReady(ReadinessWitness),
    Stopped(ReleaseReceipt),
    StartFailed(Option<ReleaseReceipt>),
    Interrupted(Option<ReleaseReceipt>),
    UncertainCustody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Observation {
    Stopped(Option<ReleaseReceipt>),
    Starting(BootIdentity),
    Running(BootIdentity, Option<ReadinessWitness>),
    Stopping(BootIdentity),
    Quarantined(Option<BootIdentity>),
    Cleaning,
    Cleaned(CleanupReceipt),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionRefusal {
    NotFound,
    Collision,
    Busy,
    Closed,
    Expired,
    UncertainCustody,
}

impl fmt::Display for SessionRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "owned TEST session refused: {self:?}")
    }
}

impl std::error::Error for SessionRefusal {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum Phase {
    Stopped(Option<ReleaseReceipt>),
    Starting(Receipt),
    Running(BootIdentity),
    Stopping(Receipt),
    Expiring(BootIdentity),
    Quarantined(BootIdentity),
    Cleaning(OfflineTestVm),
    Cleaned(CleanupReceipt),
}

impl Phase {
    fn belongs_to(self, vm: OwnedTestVm) -> bool {
        let offline_matches = |offline: OfflineTestVm| {
            offline.vm == vm
                && offline
                    .release
                    .is_none_or(|release| release.evidence.boot.vm == vm)
        };
        match self {
            Self::Stopped(release) => offline_matches(OfflineTestVm { vm, release }),
            Self::Cleaning(offline) => offline_matches(offline),
            Self::Cleaned(receipt) => offline_matches(receipt.released) && receipt.storage.vm == vm,
            phase => phase.unreleased().is_some_and(|(boot, _)| boot.vm == vm),
        }
    }

    fn unreleased(self) -> Option<(BootIdentity, Option<Id>)> {
        match self {
            Self::Starting(receipt) | Self::Stopping(receipt) => {
                Some((receipt.boot, Some(receipt.operation)))
            }
            Self::Running(boot) | Self::Expiring(boot) | Self::Quarantined(boot) => {
                Some((boot, None))
            }
            Self::Stopped(_) | Self::Cleaning(_) | Self::Cleaned(_) => None,
        }
    }
}

struct Live {
    link: LiveBoot,
    witness: ReadinessWitness,
}

struct State {
    db: Connection,
    jobs: HashMap<Id, JobKind>,
    live: HashMap<Id, Live>,
}

enum JobKind {
    Starting(CancellationToken),
    Recovering,
    Teardown,
    Draining,
}

/// Installed public release proof spent at the backend's final nonblocking transfer and
/// held through the durable `GuestReady` commit. Each call reacquires the exact release,
/// selection, custody, clocks, deadline, caller state and boot; refusal invokes nothing.
pub(crate) trait DeliveryFence: Send + Sync {
    /// Activation this fence was admitted under; tags the public session gate.
    fn activation(&self) -> [u8; 32];
    fn deliver(
        &self,
        boot: BootIdentity,
        by: Instant,
        transfer: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()>;
    fn commit(&self, boot: BootIdentity, commit: &mut dyn FnMut() -> Result<()>) -> Result<()>;
}

pub(crate) type DeliveryGuard = Arc<dyn DeliveryFence>;

/// Outcome of a guarded public transfer: refused before any effect, or delivered.
pub(crate) enum Guarded<T> {
    Refused,
    Delivered(T),
}

/// Public Start/Stop admission, tagged by the activation that opened it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PublicGate {
    Unused,
    Open([u8; 32]),
    Fenced,
}

/// One controller under the installed supervisor's exclusive service custody.
/// Its connection must be dedicated to this journal and held under protected
/// state custody. This journal owns live intents only.
/// The backend remains the authority for physical custody
/// and for the LH-03 charge. The supervisor must route disposal of these
/// enrolled claims through this release gate.
pub(crate) struct SessionController<B> {
    backend: B,
    runtime: Handle,
    state: Mutex<State>,
    admission_closed: CancellationToken,
    public_gate: Mutex<PublicGate>,
    shutdown_deadline: watch::Sender<Option<Instant>>,
    job_settled: Notify,
}

impl<B: TestVmLiveBackend> SessionController<B> {
    pub(crate) fn open(backend: B, runtime: Handle, mut db: Connection) -> Result<Arc<Self>> {
        db.busy_timeout(Duration::from_millis(250))?;
        configure_journal(&db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS test_live_vms (
                vm BLOB PRIMARY KEY NOT NULL, owner BLOB NOT NULL, generation BLOB NOT NULL,
                claim BLOB UNIQUE NOT NULL, expires_ms INTEGER NOT NULL,
                expiry_committed INTEGER NOT NULL DEFAULT 0 CHECK(expiry_committed IN (0, 1)),
                phase TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS test_live_operations (
                owner BLOB NOT NULL, operation BLOB NOT NULL, receipt TEXT NOT NULL,
                completion TEXT, boot_id BLOB UNIQUE, challenge_digest BLOB UNIQUE,
                PRIMARY KEY(owner, operation)
            ) STRICT;",
        )?;
        tx.commit()?;
        Ok(Arc::new(Self {
            backend,
            runtime,
            state: Mutex::new(State {
                db,
                jobs: HashMap::new(),
                live: HashMap::new(),
            }),
            admission_closed: CancellationToken::new(),
            public_gate: Mutex::new(PublicGate::Unused),
            shutdown_deadline: watch::Sender::new(None),
            job_settled: Notify::new(),
        }))
    }

    /// Record an already-accounted clone. Exact replay preserves the original
    /// state, expiry, and cleanup tombstone.
    pub(crate) fn enroll(&self, vm: OwnedTestVm, expires_ms: i64) -> Result<()> {
        self.ensure_admission_open()?;
        check_time(expires_ms)?;
        ensure!(
            [vm.owner, vm.vm_id, vm.generation, vm.claim]
                .into_iter()
                .all(|id| id != [0; 16]),
            SessionRefusal::NotFound
        );
        let state = self.lock()?;
        self.ensure_admission_open()?;
        state.db.execute(
            "INSERT INTO test_live_vms(vm, owner, generation, claim, expires_ms, phase)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(vm) DO NOTHING",
            params![
                vm.vm_id,
                vm.owner,
                vm.generation,
                vm.claim,
                expires_ms,
                serde_json::to_string(&Phase::Stopped(None))?
            ],
        )?;
        let stored = load_record(&state.db, vm)?;
        ensure!(expires_ms == stored.expires_ms, SessionRefusal::Collision);
        Ok(())
    }

    /// Commit and register owned work before returning. A disconnected caller
    /// can look up the immutable receipt, but cannot cancel the controller job.
    pub(crate) fn submit(
        self: &Arc<Self>,
        vm: OwnedTestVm,
        request: RequestId,
        action: Action,
        now_ms: i64,
    ) -> Result<Receipt> {
        self.submit_inner(vm, request, action, now_ms, |_, _| Ok(()), None)
    }

    /// Public submission under the installed fence: `before_commit(receipt, fresh)` runs inside
    /// the controller lock and IMMEDIATE transaction, and its guard is held across `tx.commit()`
    /// and worker registration. Replay passes `fresh == false`. The worker spends `fence` at
    /// backend transfer and through `GuestReady` commit.
    pub(crate) fn submit_guarded<G>(
        self: &Arc<Self>,
        vm: OwnedTestVm,
        request: RequestId,
        action: Action,
        now_ms: i64,
        before_commit: impl FnOnce(Receipt, bool) -> Result<G>,
        fence: &DeliveryGuard,
    ) -> Result<Receipt> {
        self.submit_inner(vm, request, action, now_ms, before_commit, Some(fence))
    }

    fn submit_inner<G>(
        self: &Arc<Self>,
        vm: OwnedTestVm,
        request: RequestId,
        action: Action,
        now_ms: i64,
        before_commit: impl FnOnce(Receipt, bool) -> Result<G>,
        fence: Option<&DeliveryGuard>,
    ) -> Result<Receipt> {
        let tag = fence.map(|f| f.activation());
        self.ensure_public_open(tag)?;
        check_time(now_ms)?;
        let (receipt, work, job) = {
            let mut state = self.lock()?;
            self.ensure_public_open(tag)?;
            let owned_boot = state.live.get(&vm.vm_id).map(|live| live.link.identity);
            let busy = state.jobs.contains_key(&vm.vm_id);
            let tx = state
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let record = load_record(&tx, vm)?;
            if let Some((receipt, _)) = lookup(&tx, vm, request.key)? {
                ensure!(receipt.action == action, SessionRefusal::Collision);
                let _guard = before_commit(receipt, false)?;
                return Ok(receipt);
            }
            ensure!(!busy, SessionRefusal::Busy);
            let mut prepared = prepare(
                vm,
                request.key,
                action,
                record.phase,
                owned_boot,
                record.expired(now_ms),
            )?;
            match &mut prepared.work {
                Work::Start { delivery_guard, .. } => *delivery_guard = fence.cloned(),
                Work::Release(release) => release.delivery_guard = fence.cloned(),
                _ => {}
            }
            prepared.record(&tx)?;
            self.ensure_public_open(tag)?;
            let commit_guard = before_commit(prepared.receipt, true)?;
            self.ensure_public_open(tag)?;
            tx.commit()?;
            if action == Action::Stop {
                state.live.remove(&vm.vm_id);
            }
            let job = self.register(&mut state, vm, &prepared.work);
            drop(commit_guard);
            (prepared.receipt, prepared.work, job)
        };
        self.spawn(job, work);
        Ok(receipt)
    }

    pub(crate) fn operation(
        &self,
        vm: OwnedTestVm,
        operation: Id,
    ) -> Result<Option<(Receipt, Option<Completion>)>> {
        let state = self.lock()?;
        load_record(&state.db, vm)?;
        lookup(&state.db, vm, operation)
    }

    /// Query an operation in `live.sqlite3`, distinguishing confirmed absence (`Ok(None)`)
    /// from foreign-owner/generation/claim mismatch or DB read errors (`Err(_)`).
    pub(crate) fn operation_optional(
        &self,
        vm: OwnedTestVm,
        operation: Id,
    ) -> Result<Option<(Receipt, Option<Completion>)>> {
        let state = self.lock()?;
        let present: bool = state.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM test_live_vms WHERE vm=?1)",
            [vm.vm_id],
            |row| row.get(0),
        )?;
        if !present {
            return Ok(None);
        }
        load_record(&state.db, vm)?;
        lookup(&state.db, vm, operation)
    }

    /// Observe an enrolled VM, distinguishing confirmed absence (`Ok(None)`) from
    /// foreign-owner/generation/claim mismatches or database read errors (`Err(_)`).
    pub(crate) fn observe_optional(&self, vm: OwnedTestVm) -> Result<Option<Observation>> {
        let state = self.lock()?;
        let present: bool = state.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM test_live_vms WHERE vm=?1)",
            [vm.vm_id],
            |row| row.get(0),
        )?;
        if !present {
            return Ok(None);
        }
        let record = load_record(&state.db, vm)?;
        Ok(Some(self.classify_observation(&state, vm, &record)))
    }

    pub(crate) fn observe(&self, vm: OwnedTestVm) -> Result<Observation> {
        let state = self.lock()?;
        let record = load_record(&state.db, vm)?;
        Ok(self.classify_observation(&state, vm, &record))
    }

    fn classify_observation(&self, state: &State, vm: OwnedTestVm, record: &Record) -> Observation {
        let phase = record.phase;
        let job = state.jobs.get(&vm.vm_id);
        if matches!(job, Some(JobKind::Recovering))
            && let Some((boot, _)) = phase.unreleased()
        {
            return Observation::Quarantined(Some(boot));
        }
        let busy = job.is_some();
        match phase {
            Phase::Stopped(Some(release)) if busy => Observation::Stopping(release.evidence.boot),
            Phase::Stopped(release) => Observation::Stopped(release),
            Phase::Starting(receipt) if busy && record.expiry_committed => {
                Observation::Stopping(receipt.boot)
            }
            Phase::Starting(receipt) if busy => Observation::Starting(receipt.boot),
            Phase::Stopping(receipt) if busy => Observation::Stopping(receipt.boot),
            Phase::Expiring(boot) if busy => Observation::Stopping(boot),
            Phase::Running(boot) if matches!(job, Some(JobKind::Draining)) => {
                Observation::Stopping(boot)
            }
            Phase::Running(boot) if busy => Observation::Starting(boot),
            Phase::Running(boot) => match state.live.get(&vm.vm_id) {
                Some(live) if live.link.identity == boot => {
                    let connected = live
                        .link
                        .guest_connected
                        .has_changed()
                        .is_ok_and(|changed| !changed);
                    let witness = (connected
                        && !record.expiry_committed
                        && !self.admission_closed.is_cancelled()
                        && !self.public_fenced())
                    .then_some(live.witness);
                    Observation::Running(boot, witness)
                }
                _ => Observation::Quarantined(Some(boot)),
            },
            Phase::Cleaning(_) if busy => Observation::Cleaning,
            Phase::Cleaning(_) => Observation::Quarantined(None),
            Phase::Cleaned(receipt) => Observation::Cleaned(receipt),
            _ => Observation::Quarantined(phase.unreleased().map(|(boot, _)| boot)),
        }
    }

    /// Reconcile a stranded intent, or run one TTL teardown turn. The caller
    /// selects exact enrolled TEST scopes under its normal reaper cadence.
    /// Returns whether this turn scheduled a new job. An existing start
    /// receives a cancellation signal only after the expiry latch commits.
    pub(crate) fn reap(self: &Arc<Self>, vm: OwnedTestVm, now_ms: i64) -> Result<bool> {
        if self.admission_closed.is_cancelled() {
            return Ok(false);
        }
        check_time(now_ms)?;
        let (work, job) = {
            let mut state = self.lock()?;
            if self.admission_closed.is_cancelled() {
                return Ok(false);
            }
            let busy = state.jobs.contains_key(&vm.vm_id);
            let live = state.live.get(&vm.vm_id).map(|live| live.link.identity);
            let tx = state
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let record = load_record(&tx, vm)?;
            let expired = record.expired(now_ms);
            if expired && !record.expiry_committed {
                tx.execute(
                    "UPDATE test_live_vms SET expiry_committed=1 WHERE vm=?1",
                    [vm.vm_id],
                )?;
            }
            if busy {
                tx.commit()?;
                if expired && let Some(JobKind::Starting(cancel)) = state.jobs.get(&vm.vm_id) {
                    cancel.cancel();
                }
                return Ok(false);
            }
            let Some(work) = reap_work(&tx, vm, record.phase, live, expired)? else {
                return Ok(false);
            };
            tx.commit()?;
            state.live.remove(&vm.vm_id);
            let job = self.register(&mut state, vm, &work);
            (work, job)
        };
        self.spawn(job, work);
        Ok(true)
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("TEST session state unavailable"))
    }

    fn ensure_admission_open(&self) -> Result<()> {
        ensure!(
            !self.admission_closed.is_cancelled(),
            SessionRefusal::Closed
        );
        Ok(())
    }

    /// Legacy/private submissions (`None`) need only open admission; a public submission
    /// needs the session gate open for its exact activation.
    fn ensure_public_open(&self, tag: Option<[u8; 32]>) -> Result<()> {
        self.ensure_admission_open()?;
        let gate = *self
            .public_gate
            .lock()
            .map_err(|_| SessionRefusal::Closed)?;
        ensure!(
            tag.is_none_or(|t| gate == PublicGate::Open(t)),
            SessionRefusal::Closed
        );
        Ok(())
    }

    fn public_fenced(&self) -> bool {
        self.public_gate
            .lock()
            .map_or(true, |gate| *gate == PublicGate::Fenced)
    }

    /// Journal calls may wait for another holder or block in `SQLite`. Keep
    /// both waits off the runtime that enforces the shutdown deadline.
    fn journal_job<T: Send + 'static>(
        self: &Arc<Self>,
        run: impl FnOnce(&Arc<Self>) -> Result<T> + Send + 'static,
    ) -> JoinHandle<Result<T>> {
        let controller = Arc::clone(self);
        self.runtime.spawn_blocking(move || run(&controller))
    }

    fn register(self: &Arc<Self>, state: &mut State, vm: OwnedTestVm, work: &Work) -> Job<B> {
        let kind = match work {
            Work::Start { expiry, .. } => JobKind::Starting(expiry.clone()),
            Work::Release(ReleaseWork {
                route: ReleaseRoute::Orphan,
                ..
            }) => JobKind::Recovering,
            Work::Release(_) | Work::Dispose(_) => JobKind::Teardown,
            Work::Drain(_) => JobKind::Draining,
        };
        state.jobs.insert(vm.vm_id, kind);
        Job {
            controller: Arc::clone(self),
            vm,
        }
    }

    fn spawn(&self, job: Job<B>, work: Work) {
        self.runtime.spawn(async move {
            let result = job.controller.run(work).await;
            drop(job);
            if result.is_err() {
                tracing::warn!("owned TEST session settlement unavailable");
            }
        });
    }

    async fn run(self: &Arc<Self>, work: Work) -> Result<()> {
        match work {
            Work::Start {
                receipt,
                challenge,
                expiry,
                delivery_guard,
            } => {
                self.start(receipt, &challenge, &expiry, delivery_guard.as_ref())
                    .await
            }
            Work::Release(release) => self.release(release).await,
            Work::Dispose(offline) => self.dispose(offline).await,
            Work::Drain(boot) => {
                let released = self.stop_boot(boot).await;
                self.settle_release(boot, None, Completion::UncertainCustody, released)
                    .await
            }
        }
    }

    async fn start(
        self: &Arc<Self>,
        receipt: Receipt,
        challenge: &ReadinessChallenge,
        expiry: &CancellationToken,
        delivery_guard: Option<&DeliveryGuard>,
    ) -> Result<()> {
        let boot = receipt.boot;
        let by = Instant::now() + LAUNCH_BUDGET;
        let launch = async {
            match delivery_guard {
                Some(fence) => match self.backend.start_guarded(boot, by, fence.clone()).await {
                    Guarded::Delivered(link) => link,
                    Guarded::Refused => None,
                },
                None => self.backend.start(boot, by).await,
            }
        };
        let launched = tokio::select! {
            biased;
            () = self.admission_closed.cancelled() => None,
            () = expiry.cancelled() => None,
            result = bounded(by, || launch) => result.flatten(),
        };
        let mut operation = Some(receipt.operation);
        let ready_guard = delivery_guard.cloned();
        let release = match launched {
            Some(mut link) if link.identity == boot => {
                let mut pending = self.ack(challenge, &mut link, expiry).await.map(|witness| {
                    self.journal_job(move |controller| {
                        controller.commit_ready(
                            receipt,
                            Live { link, witness },
                            ready_guard.as_ref(),
                        )
                    })
                });
                if let Some(write) = pending.as_mut() {
                    tokio::select! {
                        biased;
                        result = &mut *write => {
                            if matches!(result, Ok(Ok(()))) {
                                return Ok(());
                            }
                            pending = None;
                        }
                        () = self.admission_closed.cancelled() => write.abort(),
                    }
                }

                // This Start owns the boot independently of the journal.
                // Stop it before joining a writer that may still be blocked.
                let release = self.stop_boot(boot).await;
                if let Some(write) = pending
                    && matches!(write.await, Ok(Ok(())))
                {
                    // Readiness was authorized before the fence. Preserve
                    // its historical receipt and settle only the boot's release.
                    operation = None;
                }
                release
            }
            Some(_) => None,
            None => self.recover_boot(boot).await,
        };
        self.settle_release(boot, operation, Completion::StartFailed(release), release)
            .await
    }

    async fn ack(
        &self,
        challenge: &ReadinessChallenge,
        link: &mut LiveBoot,
        expiry: &CancellationToken,
    ) -> Option<ReadinessWitness> {
        let by = Instant::now() + GUEST_READY_BUDGET;
        tokio::select! {
            biased;
            () = self.admission_closed.cancelled() => None,
            () = expiry.cancelled() => None,
            _ = link.guest_connected.changed() => None,
            result = bounded(by, || self.backend.readiness(challenge, by)) => {
                result.flatten().filter(|witness| *witness == challenge.witness())
            }
        }
    }

    fn commit_ready(
        &self,
        receipt: Receipt,
        live: Live,
        delivery_guard: Option<&DeliveryGuard>,
    ) -> Result<()> {
        let mut state = self.lock()?;
        self.ensure_admission_open()?;
        ensure!(
            !live.link.guest_connected.has_changed()?,
            "guest connection changed"
        );
        // Take the exclusive journal lock before checking the fence so an
        // existing reader cannot defer the readiness commit past that check.
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        self.ensure_admission_open()?;
        let record = load_record(&tx, receipt.boot.vm)?;
        ensure!(!record.expiry_committed, SessionRefusal::Expired);
        ensure!(
            matches!(record.phase, Phase::Starting(pending) if pending == receipt),
            "TEST start intent no longer current"
        );
        set_phase(&tx, receipt.boot.vm, Phase::Running(receipt.boot))?;
        finish(
            &tx,
            receipt.boot.vm,
            receipt.operation,
            Completion::GuestReady(live.witness),
        )?;
        self.ensure_admission_open()?;
        if let Some(fence) = delivery_guard {
            let mut tx = Some(tx);
            fence.commit(receipt.boot, &mut || {
                self.ensure_admission_open()?;
                let tx = tx
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("GuestReady committed"))?;
                tx.commit()?;
                Ok(())
            })?;
        } else {
            tx.commit()?;
        }
        state.live.insert(receipt.boot.vm.vm_id, live);
        Ok(())
    }

    async fn release(self: &Arc<Self>, work: ReleaseWork) -> Result<()> {
        let (released, completion) = match (work.route, &work.delivery_guard) {
            (ReleaseRoute::Owned, Some(fence)) => {
                // A refused public transfer still releases the boot, privately, and never
                // reports `Stopped`; the public stop and the private reap have separate evidence.
                let (released, delivered) = self.stop_boot_guarded(work.boot, fence).await;
                let completion = match (delivered, released) {
                    (true, Some(receipt)) => Completion::Stopped(receipt),
                    (true, None) => Completion::UncertainCustody,
                    (false, released) => Completion::Interrupted(released),
                };
                (released, completion)
            }
            (ReleaseRoute::Owned, None) => {
                let released = self.stop_boot(work.boot).await;
                let completion = released.map_or(Completion::UncertainCustody, Completion::Stopped);
                (released, completion)
            }
            (ReleaseRoute::Orphan, _) => {
                let released = self.recover_boot(work.boot).await;
                (released, Completion::Interrupted(released))
            }
        };
        self.settle_release(work.boot, work.operation, completion, released)
            .await
    }

    async fn stop_boot(&self, boot: BootIdentity) -> Option<ReleaseReceipt> {
        let graceful_by = Instant::now() + GRACEFUL_BUDGET;
        let stop = self
            .teardown_before(graceful_by, true, |by| self.backend.graceful_stop(boot, by))
            .await;
        if let Some(GracefulStop::Released(evidence)) = stop
            && let Some(receipt) = verified(boot, evidence, ReleaseDisposition::Graceful)
        {
            return Some(receipt);
        }
        let evidence = self
            .teardown_before(graceful_by + REAP_BUDGET, false, |by| {
                self.backend.force_reap(boot, by)
            })
            .await
            .flatten()?;
        verified(boot, evidence, ReleaseDisposition::Forced)
    }

    async fn stop_boot_guarded(
        &self,
        boot: BootIdentity,
        fence: &DeliveryGuard,
    ) -> (Option<ReleaseReceipt>, bool) {
        let graceful_by = Instant::now() + GRACEFUL_BUDGET;
        let stop = self
            .teardown_before(graceful_by, true, |by| {
                self.backend.graceful_stop_guarded(boot, by, fence.clone())
            })
            .await;
        let delivered = matches!(stop, Some(Guarded::Delivered(_)));
        if let Some(Guarded::Delivered(GracefulStop::Released(evidence))) = stop
            && let Some(receipt) = verified(boot, evidence, ReleaseDisposition::Graceful)
        {
            return (Some(receipt), true);
        }
        let reaped = self
            .teardown_before(graceful_by + REAP_BUDGET, false, |by| {
                self.backend.force_reap(boot, by)
            })
            .await
            .flatten();
        let receipt = reaped.and_then(|e| verified(boot, e, ReleaseDisposition::Forced));
        (receipt, delivered)
    }

    async fn recover_boot(&self, boot: BootIdentity) -> Option<ReleaseReceipt> {
        let evidence = self
            .teardown_before(Instant::now() + REAP_BUDGET, false, |by| {
                self.backend.recover(boot, by)
            })
            .await
            .flatten()?;
        verified(boot, evidence, ReleaseDisposition::Recovered)
    }

    async fn settle_release(
        self: &Arc<Self>,
        boot: BootIdentity,
        operation: Option<Id>,
        completion: Completion,
        released: Option<ReleaseReceipt>,
    ) -> Result<()> {
        if let Some(offline) = self
            .journal_job(move |controller| {
                controller.finish_release(boot, operation, completion, released)
            })
            .await??
        {
            self.dispose(offline).await?;
        }
        Ok(())
    }

    fn finish_release(
        &self,
        boot: BootIdentity,
        operation: Option<Id>,
        completion: Completion,
        released: Option<ReleaseReceipt>,
    ) -> Result<Option<OfflineTestVm>> {
        let mut state = self.lock()?;
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = load_record(&tx, boot.vm)?.expiry_committed;
        let offline = (expired && !self.admission_closed.is_cancelled() && released.is_some())
            .then_some(OfflineTestVm {
                vm: boot.vm,
                release: released,
            });
        let phase = match released {
            Some(_) => offline.map_or(Phase::Stopped(released), Phase::Cleaning),
            None => Phase::Quarantined(boot),
        };
        set_phase(&tx, boot.vm, phase)?;
        if let Some(operation) = operation {
            finish(&tx, boot.vm, operation, completion)?;
        }
        tx.commit()?;
        if state
            .live
            .get(&boot.vm.vm_id)
            .is_some_and(|live| live.link.identity == boot)
        {
            state.live.remove(&boot.vm.vm_id);
        }
        Ok(offline)
    }

    async fn dispose(self: &Arc<Self>, offline: OfflineTestVm) -> Result<()> {
        if let Some(storage) = self
            .teardown_before(Instant::now() + CLEANUP_BUDGET, false, |by| {
                self.backend.dispose(offline, by)
            })
            .await
            .flatten()
            && storage.vm == offline.vm
        {
            self.journal_job(move |controller| {
                set_phase(
                    &controller.lock()?.db,
                    offline.vm,
                    Phase::Cleaned(CleanupReceipt {
                        released: offline,
                        storage,
                    }),
                )
            })
            .await??;
        }
        Ok(())
    }
}

struct Job<B: TestVmLiveBackend> {
    controller: Arc<SessionController<B>>,
    vm: OwnedTestVm,
}

impl<B: TestVmLiveBackend> Drop for Job<B> {
    fn drop(&mut self) {
        let vm = self.vm.vm_id;
        drop(self.controller.journal_job(move |controller| {
            let result = controller.lock().map(|mut state| state.jobs.remove(&vm));
            controller.job_settled.notify_waiters();
            result.map(drop)
        }));
    }
}

enum Work {
    Start {
        receipt: Receipt,
        challenge: ReadinessChallenge,
        expiry: CancellationToken,
        delivery_guard: Option<DeliveryGuard>,
    },
    Release(ReleaseWork),
    Dispose(OfflineTestVm),
    Drain(BootIdentity),
}

enum ReleaseRoute {
    Owned,
    Orphan,
}

struct ReleaseWork {
    boot: BootIdentity,
    operation: Option<Id>,
    route: ReleaseRoute,
    delivery_guard: Option<DeliveryGuard>,
}

struct Prepared {
    receipt: Receipt,
    phase: Phase,
    work: Work,
}

impl Prepared {
    fn record(&self, db: &Connection) -> Result<()> {
        let (boot_id, digest) = if let Work::Start { challenge, .. } = &self.work {
            (
                Some(self.receipt.boot.boot_id),
                Some(challenge.witness().challenge_digest),
            )
        } else {
            (None, None)
        };
        db.execute(
            "INSERT INTO test_live_operations(owner, operation, receipt, boot_id, challenge_digest)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                self.receipt.boot.vm.owner,
                self.receipt.operation,
                serde_json::to_string(&self.receipt)?,
                boot_id,
                digest,
            ],
        )?;
        set_phase(db, self.receipt.boot.vm, self.phase)
    }
}

fn prepare(
    vm: OwnedTestVm,
    operation: Id,
    action: Action,
    phase: Phase,
    owned_boot: Option<BootIdentity>,
    expired: bool,
) -> Result<Prepared> {
    match (action, phase) {
        (Action::Start, Phase::Stopped(_)) => {
            ensure!(!expired, SessionRefusal::Expired);
            let boot = BootIdentity {
                vm,
                boot_id: new_id()?,
            };
            let token = new_id()?;
            ensure!(
                boot.boot_id != [0; 16] && token != [0; 16],
                "TEST boot identity unavailable"
            );
            let receipt = Receipt {
                operation,
                action,
                boot,
            };
            let work = Work::Start {
                receipt,
                challenge: ReadinessChallenge { boot, token },
                expiry: CancellationToken::new(),
                delivery_guard: None,
            };
            Ok(Prepared {
                receipt,
                phase: Phase::Starting(receipt),
                work,
            })
        }
        (Action::Stop, Phase::Running(boot)) if owned_boot == Some(boot) => {
            let receipt = Receipt {
                operation,
                action,
                boot,
            };
            let work = Work::Release(ReleaseWork {
                boot,
                operation: Some(operation),
                route: ReleaseRoute::Owned,
                delivery_guard: None,
            });
            Ok(Prepared {
                receipt,
                phase: Phase::Stopping(receipt),
                work,
            })
        }
        (_, Phase::Cleaned(_)) => Err(SessionRefusal::Expired.into()),
        (_, Phase::Running(_)) if owned_boot.is_some() => Err(SessionRefusal::Busy.into()),
        (_, Phase::Stopped(_)) => Err(SessionRefusal::Busy.into()),
        _ => Err(SessionRefusal::UncertainCustody.into()),
    }
}

fn reap_work(
    db: &Connection,
    vm: OwnedTestVm,
    phase: Phase,
    live: Option<BootIdentity>,
    expired: bool,
) -> Result<Option<Work>> {
    if let Phase::Running(boot) = phase
        && live == Some(boot)
    {
        if !expired {
            return Ok(None);
        }
        set_phase(db, vm, Phase::Expiring(boot))?;
        return Ok(Some(Work::Release(ReleaseWork {
            boot,
            operation: None,
            route: ReleaseRoute::Owned,
            delivery_guard: None,
        })));
    }
    if let Some((boot, operation)) = phase.unreleased() {
        return Ok(Some(Work::Release(ReleaseWork {
            boot,
            operation,
            route: ReleaseRoute::Orphan,
            delivery_guard: None,
        })));
    }
    match phase {
        Phase::Stopped(release) if expired => {
            let offline = OfflineTestVm { vm, release };
            set_phase(db, vm, Phase::Cleaning(offline))?;
            Ok(Some(Work::Dispose(offline)))
        }
        Phase::Cleaning(offline) => Ok(Some(Work::Dispose(offline))),
        _ => Ok(None),
    }
}

fn configure_journal(db: &Connection) -> Result<()> {
    // EXTRA syncs the containing directory after unlinking the rollback journal.
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA;")?;
    let mode: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    let synchronous: u32 = db.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    let in_memory_fixture = cfg!(test) && mode == "memory" && db.path() == Some("");
    ensure!(
        (mode == "delete" || in_memory_fixture) && synchronous == 3,
        "durable TEST session journal unavailable"
    );
    Ok(())
}

fn check_time(utc_ms: i64) -> Result<()> {
    ensure!(
        (0..=MAX_UTC_MS).contains(&utc_ms),
        "invalid TEST session clock"
    );
    Ok(())
}

async fn bounded<T, F: Future<Output = T>>(by: Instant, work: impl FnOnce() -> F) -> Option<T> {
    if Instant::now() >= by {
        return None;
    }
    timeout_at(by, work())
        .await
        .ok()
        .filter(|_| Instant::now() < by)
}

fn verified(
    boot: BootIdentity,
    evidence: ReleaseEvidence,
    disposition: ReleaseDisposition,
) -> Option<ReleaseReceipt> {
    (boot == evidence.boot).then_some(ReleaseReceipt {
        evidence,
        disposition,
    })
}

struct Record {
    phase: Phase,
    expires_ms: i64,
    expiry_committed: bool,
}

impl Record {
    fn expired(&self, now_ms: i64) -> bool {
        self.expiry_committed || now_ms >= self.expires_ms
    }
}

fn load_record(db: &Connection, vm: OwnedTestVm) -> Result<Record> {
    let (phase, expires_ms, expiry_committed) = db
        .query_row(
            "SELECT phase, expires_ms, expiry_committed FROM test_live_vms
         WHERE vm=?1 AND owner=?2 AND generation=?3 AND claim=?4",
            params![vm.vm_id, vm.owner, vm.generation, vm.claim],
            |row| Ok((row.get::<_, String>(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or(SessionRefusal::NotFound)?;
    let phase: Phase = serde_json::from_str(&phase)?;
    ensure!(phase.belongs_to(vm), "TEST session identity mismatch");
    Ok(Record {
        phase,
        expires_ms,
        expiry_committed,
    })
}

fn set_phase(db: &Connection, vm: OwnedTestVm, phase: Phase) -> Result<()> {
    ensure!(db.execute(
        "UPDATE test_live_vms SET phase=?5 WHERE vm=?1 AND owner=?2 AND generation=?3 AND claim=?4",
        params![vm.vm_id, vm.owner, vm.generation, vm.claim, serde_json::to_string(&phase)?],
    )? == 1, SessionRefusal::NotFound);
    Ok(())
}

fn lookup(
    db: &Connection,
    vm: OwnedTestVm,
    operation: Id,
) -> Result<Option<(Receipt, Option<Completion>)>> {
    db.query_row(
        "SELECT receipt, completion FROM test_live_operations WHERE owner=?1 AND operation=?2",
        params![vm.owner, operation],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
    )
    .optional()?
    .map(|(receipt, completion)| {
        let receipt: Receipt = serde_json::from_str(&receipt)?;
        ensure!(receipt.boot.vm == vm, SessionRefusal::Collision);
        let completion = completion
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        Ok((receipt, completion))
    })
    .transpose()
}

fn finish(db: &Connection, vm: OwnedTestVm, operation: Id, completion: Completion) -> Result<()> {
    ensure!(
        db.execute(
            "UPDATE test_live_operations SET completion=?3
         WHERE owner=?1 AND operation=?2 AND completion IS NULL",
            params![vm.owner, operation, serde_json::to_string(&completion)?],
        )? == 1,
        "TEST session intent already settled or missing"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
