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
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    io::Cursor,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::watch,
    time::{Instant, timeout_at},
};

const LAUNCH_BUDGET: Duration = Duration::from_secs(30);
const GRACEFUL_BUDGET: Duration = Duration::from_secs(2);
const REAP_BUDGET: Duration = Duration::from_secs(2);
const CLEANUP_BUDGET: Duration = Duration::from_secs(4);

/// Issued by installed admission for a committed, disposable TEST clone only.
/// The owner is its enrolled identity, and the claim refers to LH-03 custody.
/// None of these identities can be taken from an unverified client argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OwnedTestVm {
    pub owner: Id,
    pub vm_id: Id,
    pub generation: Id,
    pub claim: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BootIdentity {
    pub vm: OwnedTestVm,
    pub boot_id: Id,
}

pub(crate) struct ReadinessChallenge {
    boot: BootIdentity,
    token: Id,
}

impl ReadinessChallenge {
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

/// A stopped, expired TEST generation selected for final artifact disposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OfflineTestVm {
    vm: OwnedTestVm,
    release: Option<ReleaseReceipt>,
}

impl OfflineTestVm {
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
    jobs: HashSet<Id>,
    live: HashMap<Id, Live>,
}

/// One controller under the installed supervisor's exclusive service custody.
/// Its connection must be dedicated to this journal and held under protected
/// state custody. This journal owns
/// live intents only. The backend remains the authority for physical custody
/// and for the LH-03 charge. The supervisor must route disposal of these
/// enrolled claims through this release gate.
pub(crate) struct SessionController<B> {
    backend: B,
    runtime: Handle,
    state: Mutex<State>,
}

impl<B: TestVmLiveBackend> SessionController<B> {
    pub(crate) fn open(backend: B, runtime: Handle, mut db: Connection) -> Result<Arc<Self>> {
        db.busy_timeout(Duration::from_millis(250))?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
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
                jobs: HashSet::new(),
                live: HashMap::new(),
            }),
        }))
    }

    /// Record an already-accounted clone. Exact replay preserves the original
    /// state, expiry, and cleanup tombstone.
    pub(crate) fn enroll(&self, vm: OwnedTestVm, expires_ms: i64) -> Result<()> {
        check_time(expires_ms)?;
        ensure!(
            [vm.owner, vm.vm_id, vm.generation, vm.claim]
                .into_iter()
                .all(|id| id != [0; 16]),
            SessionRefusal::NotFound
        );
        let state = self.lock()?;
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
        check_time(now_ms)?;
        let (receipt, work, job) = {
            let mut state = self.lock()?;
            let owned_boot = state.live.get(&vm.vm_id).map(|live| live.link.identity);
            let busy = state.jobs.contains(&vm.vm_id);
            let tx = state
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let record = load_record(&tx, vm)?;
            if let Some((receipt, _)) = lookup(&tx, vm, request.key)? {
                ensure!(receipt.action == action, SessionRefusal::Collision);
                return Ok(receipt);
            }
            ensure!(!busy, SessionRefusal::Busy);
            let prepared = prepare(
                vm,
                request.key,
                action,
                record.phase,
                owned_boot,
                record.expired(now_ms),
            )?;
            prepared.record(&tx)?;
            tx.commit()?;
            if action == Action::Stop {
                state.live.remove(&vm.vm_id);
            }
            (
                prepared.receipt,
                prepared.work,
                self.register(&mut state, vm),
            )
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

    pub(crate) fn observe(&self, vm: OwnedTestVm) -> Result<Observation> {
        let state = self.lock()?;
        let phase = load_record(&state.db, vm)?.phase;
        let busy = state.jobs.contains(&vm.vm_id);
        Ok(match phase {
            Phase::Stopped(Some(release)) if busy => Observation::Stopping(release.evidence.boot),
            Phase::Stopped(release) => Observation::Stopped(release),
            Phase::Starting(receipt) if busy => Observation::Starting(receipt.boot),
            Phase::Stopping(receipt) if busy => Observation::Stopping(receipt.boot),
            Phase::Expiring(boot) if busy => Observation::Stopping(boot),
            Phase::Running(boot) if busy => Observation::Starting(boot),
            Phase::Running(boot) => match state.live.get(&vm.vm_id) {
                Some(live) if live.link.identity == boot => {
                    let witness = live
                        .link
                        .guest_connected
                        .has_changed()
                        .is_ok_and(|changed| !changed)
                        .then_some(live.witness);
                    Observation::Running(boot, witness)
                }
                _ => Observation::Quarantined(Some(boot)),
            },
            Phase::Cleaning(_) if busy => Observation::Cleaning,
            Phase::Cleaning(_) => Observation::Quarantined(None),
            Phase::Cleaned(receipt) => Observation::Cleaned(receipt),
            _ => Observation::Quarantined(phase.unreleased().map(|(boot, _)| boot)),
        })
    }

    /// Reconcile a stranded intent, or run one TTL teardown turn. The caller
    /// selects exact enrolled TEST scopes under its normal reaper cadence.
    /// Returns whether this turn took work, independently of eventual success.
    pub(crate) fn reap(self: &Arc<Self>, vm: OwnedTestVm, now_ms: i64) -> Result<bool> {
        check_time(now_ms)?;
        let (work, job) = {
            let mut state = self.lock()?;
            if state.jobs.contains(&vm.vm_id) {
                load_record(&state.db, vm)?;
                return Ok(false);
            }
            let live = state.live.get(&vm.vm_id).map(|live| live.link.identity);
            let tx = state
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let record = load_record(&tx, vm)?;
            let expired = record.expired(now_ms);
            let Some(work) = reap_work(&tx, vm, record.phase, live, expired)? else {
                return Ok(false);
            };
            if expired && !record.expiry_committed {
                tx.execute(
                    "UPDATE test_live_vms SET expiry_committed=1 WHERE vm=?1",
                    [vm.vm_id],
                )?;
            }
            tx.commit()?;
            state.live.remove(&vm.vm_id);
            (work, self.register(&mut state, vm))
        };
        self.spawn(job, work);
        Ok(true)
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("TEST session state unavailable"))
    }

    fn register(self: &Arc<Self>, state: &mut State, vm: OwnedTestVm) -> Job<B> {
        state.jobs.insert(vm.vm_id);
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

    async fn run(&self, work: Work) -> Result<()> {
        match work {
            Work::Start { receipt, challenge } => self.start(receipt, &challenge).await,
            Work::Release(release) => self.release(release).await,
            Work::Dispose(offline) => self.dispose(offline).await,
        }
    }

    async fn start(&self, receipt: Receipt, challenge: &ReadinessChallenge) -> Result<()> {
        let boot = receipt.boot;
        let by = Instant::now() + LAUNCH_BUDGET;
        let launched = bounded(by, || self.backend.start(boot, by)).await.flatten();
        let release = match launched {
            Some(mut link) if link.identity == boot => {
                if let Some(witness) = self.ack(challenge, &mut link).await
                    && self.commit_ready(receipt, Live { link, witness }).is_ok()
                {
                    return Ok(());
                }
                self.stop_boot(boot).await
            }
            Some(_) => None,
            None => self.recover_boot(boot).await,
        };
        self.finish_release(
            boot,
            Some(receipt.operation),
            Completion::StartFailed(release),
            release,
            false,
        )?;
        Ok(())
    }

    async fn ack(
        &self,
        challenge: &ReadinessChallenge,
        link: &mut LiveBoot,
    ) -> Option<ReadinessWitness> {
        let by = Instant::now() + GUEST_READY_BUDGET;
        tokio::select! {
            biased;
            _ = link.guest_connected.changed() => None,
            result = bounded(by, || self.backend.readiness(challenge, by)) => {
                result.flatten().filter(|witness| *witness == challenge.witness())
            }
        }
    }

    fn commit_ready(&self, receipt: Receipt, live: Live) -> Result<()> {
        let mut state = self.lock()?;
        ensure!(
            !live.link.guest_connected.has_changed()?,
            "guest connection changed"
        );
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_phase(&tx, receipt.boot.vm, Phase::Running(receipt.boot))?;
        finish(
            &tx,
            receipt.boot.vm,
            receipt.operation,
            Completion::GuestReady(live.witness),
        )?;
        tx.commit()?;
        state.live.insert(receipt.boot.vm.vm_id, live);
        Ok(())
    }

    async fn release(&self, work: ReleaseWork) -> Result<()> {
        let released = match work.route {
            ReleaseRoute::Owned => self.stop_boot(work.boot).await,
            ReleaseRoute::Orphan => self.recover_boot(work.boot).await,
        };
        let completion = match work.route {
            ReleaseRoute::Owned => {
                released.map_or(Completion::UncertainCustody, Completion::Stopped)
            }
            ReleaseRoute::Orphan => Completion::Interrupted(released),
        };
        if let Some(offline) = self.finish_release(
            work.boot,
            work.operation,
            completion,
            released,
            work.expired,
        )? {
            self.dispose(offline).await?;
        }
        Ok(())
    }

    async fn stop_boot(&self, boot: BootIdentity) -> Option<ReleaseReceipt> {
        let by = Instant::now() + GRACEFUL_BUDGET;
        let stop = bounded(by, || self.backend.graceful_stop(boot, by)).await;
        if let Some(GracefulStop::Released(evidence)) = stop
            && let Some(receipt) = verified(boot, evidence, ReleaseDisposition::Graceful)
        {
            return Some(receipt);
        }
        let by = by + REAP_BUDGET;
        let evidence = bounded(by, || self.backend.force_reap(boot, by))
            .await
            .flatten()?;
        verified(boot, evidence, ReleaseDisposition::Forced)
    }

    async fn recover_boot(&self, boot: BootIdentity) -> Option<ReleaseReceipt> {
        let by = Instant::now() + REAP_BUDGET;
        let evidence = bounded(by, || self.backend.recover(boot, by))
            .await
            .flatten()?;
        verified(boot, evidence, ReleaseDisposition::Recovered)
    }

    fn finish_release(
        &self,
        boot: BootIdentity,
        operation: Option<Id>,
        completion: Completion,
        released: Option<ReleaseReceipt>,
        expired: bool,
    ) -> Result<Option<OfflineTestVm>> {
        let offline = (expired && released.is_some()).then_some(OfflineTestVm {
            vm: boot.vm,
            release: released,
        });
        let phase = match released {
            Some(_) => offline.map_or(Phase::Stopped(released), Phase::Cleaning),
            None => Phase::Quarantined(boot),
        };
        let mut state = self.lock()?;
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_phase(&tx, boot.vm, phase)?;
        if let Some(operation) = operation {
            finish(&tx, boot.vm, operation, completion)?;
        }
        tx.commit()?;
        Ok(offline)
    }

    async fn dispose(&self, offline: OfflineTestVm) -> Result<()> {
        let by = Instant::now() + CLEANUP_BUDGET;
        if let Some(storage) = bounded(by, || self.backend.dispose(offline, by))
            .await
            .flatten()
            && storage.vm == offline.vm
        {
            set_phase(
                &self.lock()?.db,
                offline.vm,
                Phase::Cleaned(CleanupReceipt {
                    released: offline,
                    storage,
                }),
            )?;
        }
        Ok(())
    }
}

struct Job<B> {
    controller: Arc<SessionController<B>>,
    vm: OwnedTestVm,
}

impl<B> Drop for Job<B> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.controller.state.lock() {
            state.jobs.remove(&self.vm.vm_id);
        }
    }
}

enum Work {
    Start {
        receipt: Receipt,
        challenge: ReadinessChallenge,
    },
    Release(ReleaseWork),
    Dispose(OfflineTestVm),
}

enum ReleaseRoute {
    Owned,
    Orphan,
}

struct ReleaseWork {
    boot: BootIdentity,
    operation: Option<Id>,
    route: ReleaseRoute,
    expired: bool,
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
                expired: false,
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
            expired,
        })));
    }
    if let Some((boot, operation)) = phase.unreleased() {
        return Ok(Some(Work::Release(ReleaseWork {
            boot,
            operation,
            route: ReleaseRoute::Orphan,
            expired,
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
