//! The guest Compose broker. Requests arrive serially from one session; long
//! physical operations run on one worker thread so the session can answer the
//! bounded status action meanwhile. At most one operation runs per VM.
//!
//! Unified durable transition path: every mutating request (lifecycle and
//! secret delivery) uses one bounded operation journal (`state.operations`)
//! and one spent-ID tombstone set (`state.tombstones`). Operations advance
//! through durable checkpoints (`Intent` -> `EffectStarted` -> `Settled`) and
//! commit terminal receipts together with affected project/budget state before
//! exposing either. Reconcile is strictly read-only and shares the same
//! observation predicates as normal execution.

mod backup;
mod secrets;
mod worker;

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use self::{secrets::SecretPublication, worker::run_worker};
use super::codec::{sha256_hex, wipe};
use super::engine::{Clock, CommandRunner, ObservedContainer, to_service_views};
use super::layout::volume_name;
use super::manifest::{MAX_PROJECTS, MAX_VOLUMES, Project, ProjectManifest};
use super::wire::{
    COMPOSE_CAPABILITIES, ComposeRequest, ComposeResponse, Desired, FailureCode, LogEntry,
    LogEvent, MAX_LOG_PAGE, OperationKind, OperationStage, OperationState, OperationView,
    RejectCode, STAGE_CHUNK, STAGE_TOTAL, ServiceView,
};
use crate::compose_backup::{BackupHelperError, StagedBackupMeta};

/// State schema version. Bumped to v2 for unified operation phases, pinned
/// immutable secret bindings, and removal of plaintext-derived secret hashes.
const STATE_VERSION: u32 = 2;
/// Committed staged releases held for deploy. Older ones are dropped first.
pub const MAX_STAGED: usize = 8;
pub const MAX_JOURNAL: usize = 64;
/// Evicted settled operation IDs retained so trimmed IDs never re-execute.
pub const MAX_TOMBSTONES: usize = 4096;
/// Bound over retained secret bindings across staged, pending, active and prior releases.
pub const MAX_SECRET_BINDINGS: usize = 128;
pub const MAX_LOG: usize = 128;
pub const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreError;

/// Non-secret OS identity witness for an immutable secret file on tmpfs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretFileWitness {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
}

/// Result of a private, bounded byte comparison against an immutable tmpfs
/// secret file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMatch {
    /// Regular file (0400, exact owner, nlink == 1) with matching bytes.
    Match(SecretFileWitness),
    /// File exists at the bound path with different bytes, owner, mode or type.
    Mismatch,
    /// No file exists at the bound path.
    Missing,
    /// Storage error while reading or verifying the path.
    Error,
}

/// Root-owned guest storage. The Linux store is fd-relative and no-follow and
/// is **unverified on real hardware**; tests use an in-memory fake.
pub trait ComposeStore: Send {
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot install the routing table.
    fn install_routes(&mut self, _table: &super::routing::RoutingTable) -> Result<(), StoreError> {
        Err(StoreError)
    }
    /// # Errors
    ///
    /// Returns [`StoreError`] if the persisted state cannot be read or exceeds its size limit.
    fn load_state(&mut self) -> Result<Option<Vec<u8>>, StoreError>;
    /// # Errors
    ///
    /// Returns [`StoreError`] if the state cannot be written and committed durably.
    fn save_state(&mut self, bytes: &[u8]) -> Result<(), StoreError>;
    /// # Errors
    ///
    /// Returns [`StoreError`] if the revision directory or Compose file cannot be written.
    fn write_revision(
        &mut self,
        project: &str,
        revision: u64,
        yaml: &str,
    ) -> Result<(), StoreError>;
    /// Writes a rotation-scoped compose file inside the revision directory so
    /// the prior committed `compose.yaml` remains intact until settlement.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the rotation file cannot be written in the revision directory.
    fn write_rotation(
        &mut self,
        project: &str,
        revision: u64,
        operation_id: &str,
        yaml: &str,
    ) -> Result<(), StoreError>;
    /// Atomically publishes an immutable secret file on tmpfs owned by `owner`,
    /// mode 0400, returning its non-secret inode witness.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the immutable file cannot be published with the
    /// required metadata or its identity cannot be verified.
    fn write_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
        bytes: &[u8],
    ) -> Result<SecretFileWitness, StoreError>;
    /// Verifies an immutable secret file exists with exact owner, mode 0400
    /// and nlink == 1, returning its non-secret inode witness.
    fn stat_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
    ) -> Option<SecretFileWitness>;
    /// Private bounded comparison of `bytes` against an immutable tmpfs secret
    /// file using wiping buffers. Never logs or returns secret bytes.
    fn compare_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
        bytes: &[u8],
    ) -> SecretMatch;
    /// Sets the owner of a broker-created volume's empty data root.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the volume root cannot be verified or assigned to `owner`.
    fn prepare_volume(&mut self, name: &str, owner: (u32, u32)) -> Result<(), StoreError>;
    /// Runs the fixed `SQLite` Online Backup helper against the held broker-owned
    /// volume and stages a verified, `quick_check`-passing portable copy under
    /// root-owned staging. Default returns `Unavailable` for non-backup fakes.
    ///
    /// # Errors
    ///
    /// Returns a [`BackupHelperError`] if the helper is unavailable or cannot
    /// produce and verify a staged copy within the supplied bounds.
    fn run_sqlite_backup(
        &mut self,
        _operation_id: &str,
        _volume_name: &str,
        _owner: (u32, u32),
        _database: &str,
        _max_bytes: u64,
        _deadline: Duration,
    ) -> Result<StagedBackupMeta, BackupHelperError> {
        Err(BackupHelperError::Unavailable)
    }
    /// Reads an exact byte slice from a root-owned staged backup file.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the staging file cannot be verified or the
    /// exact requested range cannot be read.
    fn read_backup_chunk(
        &mut self,
        _operation_id: &str,
        _offset: u64,
        _len: usize,
    ) -> Result<Vec<u8>, StoreError> {
        Err(StoreError)
    }
    /// Re-verifies that a staged backup file exists with exact size and digest.
    fn verify_backup_staging(
        &mut self,
        _operation_id: &str,
        _expected_bytes: u64,
        _expected_digest: &str,
    ) -> bool {
        false
    }
    /// Removes only the broker-owned staged backup file for `operation_id`.
    /// Never touches project volumes or host backups.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the staging file or its directory cannot be
    /// verified or removal cannot be completed.
    fn remove_backup_staging(&mut self, _operation_id: &str) -> Result<bool, StoreError> {
        Ok(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretBinding {
    project_id: String,
    release_digest: String,
    slot: String,
    epoch: u64,
    generation: u64,
    uid: u32,
    gid: u32,
    instance: String,
    witness: SecretFileWitness,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    #[serde(rename = "revision")]
    number: u64,
    digest: String,
    manifest: ProjectManifest,
    #[serde(default)]
    secret_bindings: BTreeMap<String, SecretBinding>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectRecord {
    slot: u8,
    desired: Desired,
    committed: Option<Revision>,
    previous: Option<Revision>,
    pending: Option<Revision>,
    last_rendered: Option<u64>,
    recovery_required: bool,
    observed: Vec<ServiceView>,
    #[serde(default)]
    observed_ids: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumeRecord {
    project: String,
    volume: String,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OperationPhase {
    /// Intent and pinned target durably recorded; no physical effect started.
    Intent,
    /// Prerequisites durably recorded; physical effect may have started.
    EffectStarted,
    /// Post-effect observation recorded; ready for terminal settlement.
    Observed,
    /// Terminal receipt and affected project/budget state committed together.
    Settled,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationRecord {
    operation_id: String,
    kind: OperationKind,
    project_id: String,
    revision: u64,
    generation: u64,
    phase: OperationPhase,
    state: OperationState,
    stage: OperationStage,
    failure: Option<FailureCode>,
    restored_previous: bool,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    slot: Option<String>,
    #[serde(default)]
    epoch: Option<u64>,
    #[serde(default)]
    owner: Option<(u32, u32)>,
    #[serde(default)]
    secret_instance: Option<String>,
    #[serde(default)]
    file_witness: Option<SecretFileWitness>,
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    baseline_complete: bool,
    #[serde(default)]
    prior_container_ids: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    backup_volume: Option<String>,
    #[serde(default)]
    backup_database: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupStagingRecord {
    operation_id: String,
    project_id: String,
    revision: u64,
    generation: u64,
    total_bytes: u64,
    chunks: u32,
    digest: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    projects: BTreeMap<String, ProjectRecord>,
    volumes: BTreeMap<String, VolumeRecord>,
    operations: Vec<OperationRecord>,
    #[serde(default)]
    tombstones: VecDeque<String>,
    #[serde(default)]
    secret_bindings: BTreeMap<String, SecretBinding>,
    // Highest epoch reserved before a possible tmpfs publication, independent
    // of receipt retention. A later successful delivery supersedes it.
    #[serde(default)]
    pending_epochs: BTreeMap<String, (u64, u64)>,
    #[serde(default)]
    staged_backup: Option<BackupStagingRecord>,
    log: VecDeque<LogEntry>,
    next_log_seq: u64,
}

impl State {
    fn new() -> Self {
        Self {
            version: STATE_VERSION,
            projects: BTreeMap::new(),
            volumes: BTreeMap::new(),
            operations: Vec::new(),
            tombstones: VecDeque::new(),
            secret_bindings: BTreeMap::new(),
            pending_epochs: BTreeMap::new(),
            staged_backup: None,
            log: VecDeque::new(),
            next_log_seq: 1,
        }
    }

    /// A successful save includes the directory sync. Verify the complete
    /// checkpoint, including tombstones, before making recovered state visible.
    fn confirm_checkpoint(&self, store: &mut dyn ComposeStore) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(self).map_err(|_| StoreError)?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(StoreError);
        }
        store.save_state(&bytes)?;
        if store.load_state()?.as_deref() != Some(bytes.as_slice()) {
            return Err(StoreError);
        }
        Ok(())
    }

    fn load(bytes: &[u8]) -> Result<Self, StoreError> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(StoreError);
        }
        let mut state: Self = serde_json::from_slice(bytes).map_err(|_| StoreError)?;
        if state.version != STATE_VERSION
            || state.projects.len() > MAX_PROJECTS
            || state.volumes.len() > MAX_VOLUMES
            || state.operations.len() > MAX_JOURNAL
            || state.tombstones.len() > MAX_TOMBSTONES
            || state.secret_bindings.len() > MAX_SECRET_BINDINGS
            || state.pending_epochs.len() > MAX_SECRET_BINDINGS
            || state.log.len() > MAX_LOG
        {
            return Err(StoreError);
        }
        for record in state.projects.values() {
            for revision in [&record.committed, &record.previous, &record.pending]
                .into_iter()
                .flatten()
            {
                Project::validate(revision.manifest.clone()).map_err(|_| StoreError)?;
            }
        }
        // Any non-settled or Running operation outlived its worker/request:
        // mark Ambiguous so it resolves strictly from observed evidence.
        for operation in &mut state.operations {
            if operation.phase != OperationPhase::Settled
                || operation.state == OperationState::Running
            {
                operation.state = OperationState::Ambiguous;
            }
        }
        Ok(state)
    }
}

struct Staging {
    digest: String,
    total: usize,
    chunks: u32,
    next: u32,
    bytes: Vec<u8>,
}

impl Drop for Staging {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

struct Staged {
    digest: String,
    total_bytes: usize,
    project: Project,
}

struct Inner {
    state: State,
    staging: Option<Staging>,
    staged: VecDeque<Staged>,
    running: Option<String>,
    generation: Option<u64>,
    private_routes: Vec<super::routing::RouteTarget>,
    /// Set when a terminal or budget persistence call fails with an uncertain
    /// on-disk outcome; freezes dependent mutations until a durable checkpoint
    /// succeeds.
    store_uncertain: bool,
}

struct Shared {
    inner: Mutex<Inner>,
    idle: Condvar,
    store: Mutex<Box<dyn ComposeStore>>,
    runner: Mutex<Box<dyn CommandRunner>>,
    clock: Box<dyn Clock>,
}

fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn route_service_matches(route: &super::routing::RouteTarget, manifest: &ProjectManifest) -> bool {
    manifest
        .services
        .get(usize::from(route.service_index))
        .is_some_and(|service| service.name == route.service && service.http_port.is_some())
}

fn reject(id: u32, code: RejectCode) -> ComposeResponse {
    ComposeResponse::ComposeRejected {
        id,
        code,
        rule: None,
    }
}

fn view(operation: &OperationRecord) -> OperationView {
    OperationView {
        operation_id: operation.operation_id.clone(),
        kind: operation.kind,
        project_id: operation.project_id.clone(),
        revision: operation.revision,
        state: operation.state,
        stage: operation.stage,
        failure: operation.failure,
        restored_previous: operation.restored_previous,
    }
}

fn operation_state(id: u32, operation: &OperationRecord) -> ComposeResponse {
    ComposeResponse::ComposeOperationState {
        id,
        operation: view(operation),
    }
}

fn binding_key(project: &str, digest: &str, slot: &str) -> String {
    format!("{project}/{digest}/{slot}")
}

fn collect_container_ids(containers: &[ObservedContainer]) -> BTreeMap<String, Vec<String>> {
    let mut ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for container in containers {
        if let Some(id) = &container.id {
            let entry = ids.entry(container.view.name.clone()).or_default();
            if !entry.contains(id) {
                entry.push(id.clone());
            }
        }
    }
    ids
}

/// The physical work of one worker operation, fixed at admission.
enum Plan {
    Deploy {
        project: Project,
        slot: u8,
        revision: u64,
        bindings: BTreeMap<String, SecretBinding>,
        prior: Option<(Project, u64, Desired, BTreeMap<String, SecretBinding>)>,
    },
    Start {
        project: Project,
        slot: u8,
        revision: u64,
        bindings: BTreeMap<String, SecretBinding>,
    },
    Stop {
        project: String,
        revision: u64,
    },
    Down {
        project: String,
        revision: u64,
    },
    Recreate {
        project: Project,
        slot: u8,
        revision: u64,
        secret_slot: String,
        digest: String,
        epoch: u64,
        generation: u64,
        owner: (u32, u32),
        instance: String,
        bytes: SecretPublication,
        base_bindings: BTreeMap<String, SecretBinding>,
        services: Vec<String>,
    },
    Backup {
        project_id: String,
        revision: u64,
        generation: u64,
        volume_name: String,
        owner: (u32, u32),
        database: String,
        max_bytes: u64,
        deadline: Duration,
    },
}

/// How a finished operation changes the journal, secret bindings, and project
/// atomically in one durable commit.
struct Settlement {
    state: OperationState,
    failure: Option<FailureCode>,
    restored: bool,
    desired: Option<Desired>,
    promote: bool,
    clear_pending: bool,
    recovery_required: Option<bool>,
    observed: Option<Vec<ServiceView>>,
    observed_ids: Option<BTreeMap<String, Vec<String>>>,
    file_witness: Option<SecretFileWitness>,
    upsert_secret: Option<SecretBinding>,
    committed_bindings: Option<BTreeMap<String, SecretBinding>>,
    staged_backup: Option<BackupStagingRecord>,
    event: LogEvent,
}

impl Settlement {
    fn succeeded(event: LogEvent, desired: Option<Desired>) -> Self {
        Self {
            state: OperationState::Succeeded,
            failure: None,
            restored: false,
            desired,
            promote: false,
            clear_pending: false,
            recovery_required: Some(false),
            observed: None,
            observed_ids: None,
            file_witness: None,
            upsert_secret: None,
            committed_bindings: None,
            staged_backup: None,
            event,
        }
    }

    fn failed(code: FailureCode) -> Self {
        Self {
            state: OperationState::Failed,
            failure: Some(code),
            restored: false,
            desired: None,
            promote: false,
            clear_pending: false,
            recovery_required: None,
            observed: None,
            observed_ids: None,
            file_witness: None,
            upsert_secret: None,
            committed_bindings: None,
            staged_backup: None,
            event: LogEvent::OperationFailed,
        }
    }

    fn ambiguous() -> Self {
        Self {
            state: OperationState::Ambiguous,
            failure: None,
            restored: false,
            desired: None,
            promote: false,
            clear_pending: false,
            recovery_required: None,
            observed: None,
            observed_ids: None,
            file_witness: None,
            upsert_secret: None,
            committed_bindings: None,
            staged_backup: None,
            event: LogEvent::OperationAmbiguous,
        }
    }

    fn observed_containers(mut self, containers: &[ObservedContainer]) -> Self {
        self.observed = Some(to_service_views(containers));
        self.observed_ids = Some(collect_container_ids(containers));
        self
    }
}

/// The guest Compose broker. Cloning is not offered; one service serves the
/// guest process across sessions.
pub struct ComposeService {
    shared: Arc<Shared>,
}

impl ComposeService {
    /// # Errors
    ///
    /// Returns [`StoreError`] if the stored state cannot be read or decoded.
    pub fn new(
        runner: Box<dyn CommandRunner>,
        mut store: Box<dyn ComposeStore>,
        clock: Box<dyn Clock>,
    ) -> Result<Self, StoreError> {
        // A process restart can still see a rename whose directory sync failed.
        // Keep Compose available for recovery, but expose no receipts from that
        // snapshot until its checkpoint has been confirmed.
        let (state, store_uncertain) = match store.load_state()? {
            Some(bytes) => {
                let candidate = State::load(&bytes)?;
                match candidate.confirm_checkpoint(store.as_mut()) {
                    Ok(()) => (candidate, false),
                    Err(StoreError) => (State::new(), true),
                }
            }
            None => (State::new(), false),
        };
        Ok(Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(Inner {
                    state,
                    staging: None,
                    staged: VecDeque::new(),
                    running: None,
                    generation: None,
                    private_routes: Vec::new(),
                    store_uncertain,
                }),
                idle: Condvar::new(),
                store: Mutex::new(store),
                runner: Mutex::new(runner),
                clock,
            }),
        })
    }

    /// Waits until no operation is running. Returns false at the timeout.
    #[must_use]
    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut inner = lock(&self.shared.inner);
        while inner.running.is_some() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            inner = self
                .shared
                .idle
                .wait_timeout(inner, left)
                .map_or_else(|poisoned| poisoned.into_inner().0, |(guard, _)| guard);
        }
        true
    }

    #[must_use]
    pub fn handle(&self, request: ComposeRequest) -> ComposeResponse {
        match request {
            ComposeRequest::ComposeHello {
                version,
                challenge,
                generation,
                ..
            } => self.hello(version, challenge, generation),
            ComposeRequest::ComposeStageBegin {
                id,
                digest,
                total_bytes,
                chunks,
            } => self.stage_begin(id, digest, total_bytes, chunks),
            ComposeRequest::ComposeStageChunk {
                id,
                digest,
                index,
                data,
            } => self.stage_chunk(id, &digest, index, &data),
            ComposeRequest::ComposeStageCommit { id, digest } => self.stage_commit(id, &digest),
            ComposeRequest::ComposeDeploy {
                id,
                operation_id,
                project_id,
                revision,
                digest,
            } => self.deploy(id, &operation_id, &project_id, revision, &digest),
            ComposeRequest::ComposeStart {
                id,
                operation_id,
                project_id,
            } => self.start(id, &operation_id, &project_id),
            ComposeRequest::ComposeStop {
                id,
                operation_id,
                project_id,
            } => self.stop_or_down(id, &operation_id, &project_id, OperationKind::Stop),
            ComposeRequest::ComposeDown {
                id,
                operation_id,
                project_id,
            } => self.stop_or_down(id, &operation_id, &project_id, OperationKind::Down),
            ComposeRequest::ComposeOperation { id, operation_id } => {
                let inner = lock(&self.shared.inner);
                match find(&inner, &operation_id) {
                    Some(operation) => operation_state(id, operation),
                    None => reject(id, RejectCode::UnknownOperation),
                }
            }
            ComposeRequest::ComposeReconcile { id, operation_id } => {
                self.reconcile(id, &operation_id)
            }
            ComposeRequest::ComposeInstallRoutes {
                id,
                generation,
                readiness_host,
                zone,
                routes,
                private,
            } => self.install_routes(id, generation, readiness_host, zone, routes, private),
            ComposeRequest::ComposeStatus { id, project_id } => self.status(id, &project_id),
            ComposeRequest::ComposeLogs {
                id,
                project_id,
                cursor,
                limit,
            } => self.logs(id, &project_id, cursor, limit as usize),
            request @ (ComposeRequest::ComposeSecretPut { .. }
            | ComposeRequest::ComposeBackupBegin { .. }
            | ComposeRequest::ComposeBackupMeta { .. }
            | ComposeRequest::ComposeBackupChunk { .. }
            | ComposeRequest::ComposeBackupRelease { .. }) => self.handle_secret_or_backup(request),
        }
    }

    fn handle_secret_or_backup(&self, request: ComposeRequest) -> ComposeResponse {
        match request {
            ComposeRequest::ComposeSecretPut {
                id,
                operation_id,
                generation,
                project_id,
                digest,
                slot,
                epoch,
                data,
            } => self.secret_put(
                id,
                &operation_id,
                generation,
                project_id,
                digest,
                slot,
                epoch,
                data,
            ),
            ComposeRequest::ComposeBackupBegin {
                id,
                operation_id,
                generation,
                project_id,
                volume,
                database,
                max_bytes,
                deadline_s,
            } => self.backup_begin(
                id,
                &operation_id,
                generation,
                project_id,
                volume,
                database,
                max_bytes,
                deadline_s,
            ),
            ComposeRequest::ComposeBackupMeta { id, operation_id } => {
                self.backup_meta(id, &operation_id)
            }
            ComposeRequest::ComposeBackupChunk {
                id,
                operation_id,
                index,
            } => self.backup_chunk(id, &operation_id, index),
            ComposeRequest::ComposeBackupRelease { id, operation_id } => {
                self.backup_release(id, &operation_id)
            }
            _ => unreachable!("only secret and backup requests reach handle_secret_or_backup"),
        }
    }

    fn install_routes(
        &self,
        id: u32,
        generation: u64,
        readiness_host: String,
        zone: String,
        routes: Vec<super::routing::RouteTarget>,
        private: bool,
    ) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        if inner.generation != Some(generation) {
            return reject(id, RejectCode::GenerationMismatch);
        }
        if inner.running.is_some() || inner.store_uncertain {
            return reject(id, RejectCode::Busy);
        }
        let Ok(table) = super::routing::RoutingTable::new(
            &readiness_host,
            Some(zone.clone()),
            super::routing::SLIRP_FORWARD_PEER,
            routes,
        ) else {
            return reject(id, RejectCode::ProjectMismatch);
        };
        for route in table.routes() {
            let Some(project) = inner.state.projects.get(&route.project_id) else {
                if private
                    && inner
                        .state
                        .projects
                        .values()
                        .all(|p| p.slot != route.project_slot)
                {
                    continue;
                }
                return reject(id, RejectCode::UnknownProject);
            };
            // Private routing is installed before the session can
            // recover persisted operations. Public ingress requires a
            // settled, started project.
            let public_unready = !private
                && (project.recovery_required
                    || project.pending.is_some()
                    || project.desired != Desired::Started);
            if project.slot != route.project_slot
                || public_unready
                || !project.committed.as_ref().map_or(private, |revision| {
                    route_service_matches(route, &revision.manifest)
                })
            {
                return reject(id, RejectCode::ProjectMismatch);
            }
        }
        let mut bindings = table.routes().to_vec();
        if !private {
            bindings.extend(inner.private_routes.iter().cloned());
            bindings.sort_by(|a, b| a.hostname.cmp(&b.hostname));
            bindings.dedup();
        }
        let Ok(active) = super::routing::RoutingTable::new(
            readiness_host,
            Some(zone),
            super::routing::SLIRP_FORWARD_PEER,
            bindings.clone(),
        ) else {
            return reject(id, RejectCode::ProjectMismatch);
        };
        if lock(&self.shared.store).install_routes(&active).is_err() {
            return reject(id, RejectCode::StoreFailure);
        }
        if private {
            inner.private_routes = bindings;
        }
        ComposeResponse::ComposeRoutesInstalled { id, generation }
    }

    fn hello(&self, version: u32, challenge: String, generation: u64) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        // New-session reconciliation: incomplete staging never spans sessions.
        let cleared = u32::from(inner.staging.take().is_some());
        inner.generation = Some(generation);
        let ambiguous = u32::try_from(
            inner
                .state
                .operations
                .iter()
                .filter(|operation| operation.state == OperationState::Ambiguous)
                .count(),
        )
        .unwrap_or(u32::MAX);
        ComposeResponse::ComposeHelloAck {
            version,
            challenge,
            generation,
            capabilities: COMPOSE_CAPABILITIES.map(str::to_owned).to_vec(),
            cleared_staging: cleared,
            ambiguous_operations: ambiguous,
        }
    }

    fn stage_begin(&self, id: u32, digest: String, total: u32, chunks: u32) -> ComposeResponse {
        let total = total as usize;
        if !(1..=STAGE_TOTAL).contains(&total) || chunks as usize != total.div_ceil(STAGE_CHUNK) {
            return reject(id, RejectCode::StageSize);
        }
        let mut inner = lock(&self.shared.inner);
        // The quota holds one incomplete staging; a new one replaces it.
        inner.staging = None;
        if let Some(pos) = inner
            .staged
            .iter()
            .position(|staged| staged.digest == digest)
        {
            if inner.staged[pos].total_bytes != total {
                return reject(id, RejectCode::StageSize);
            }
            if let Some(entry) = inner.staged.remove(pos) {
                inner.staged.push_back(entry);
            }
            return ComposeResponse::ComposeStageProgress {
                id,
                digest,
                received_bytes: u32::try_from(total).unwrap_or(u32::MAX),
                next_index: chunks,
            };
        }
        inner.staging = Some(Staging {
            digest: digest.clone(),
            total,
            chunks,
            next: 0,
            bytes: Vec::with_capacity(total),
        });
        ComposeResponse::ComposeStageProgress {
            id,
            digest,
            received_bytes: 0,
            next_index: 0,
        }
    }

    fn stage_chunk(&self, id: u32, digest: &str, index: u32, data: &str) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        let Some(staging) = inner.staging.as_mut().filter(|s| s.digest == digest) else {
            return reject(id, RejectCode::NoStaging);
        };
        if index != staging.next || index >= staging.chunks {
            inner.staging = None;
            return reject(id, RejectCode::StageOrder);
        }
        let offset = index as usize * STAGE_CHUNK;
        let expected = (staging.total - offset).min(STAGE_CHUNK);
        let Some(mut decoded) = super::codec::decode_base64(data, STAGE_CHUNK) else {
            inner.staging = None;
            return reject(id, RejectCode::StageSize);
        };
        if decoded.len() != expected {
            wipe(&mut decoded);
            inner.staging = None;
            return reject(id, RejectCode::StageSize);
        }
        staging.bytes.extend_from_slice(&decoded);
        wipe(&mut decoded);
        staging.next += 1;
        ComposeResponse::ComposeStageProgress {
            id,
            digest: digest.to_owned(),
            received_bytes: u32::try_from(staging.bytes.len()).unwrap_or(u32::MAX),
            next_index: staging.next,
        }
    }

    fn stage_commit(&self, id: u32, digest: &str) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        if let Some(pos) = inner
            .staged
            .iter()
            .position(|staged| staged.digest == digest)
        {
            let project_id = inner.staged[pos].project.id().to_owned();
            if let Some(entry) = inner.staged.remove(pos) {
                inner.staged.push_back(entry);
            }
            return ComposeResponse::ComposeReleaseStaged {
                id,
                digest: digest.to_owned(),
                project_id,
            };
        }
        let Some(staging) = inner.staging.take_if(|s| s.digest == digest) else {
            return reject(id, RejectCode::NoStaging);
        };
        if staging.next != staging.chunks || staging.bytes.len() != staging.total {
            inner.staging = Some(staging);
            return reject(id, RejectCode::StageIncomplete);
        }
        if sha256_hex(&staging.bytes) != digest {
            return reject(id, RejectCode::StageDigest);
        }
        let total_bytes = staging.total;
        let project = match Project::parse(&staging.bytes) {
            Ok(project) => project,
            Err(rule) => {
                return ComposeResponse::ComposeRejected {
                    id,
                    code: RejectCode::ManifestRejected,
                    rule: Some(rule),
                };
            }
        };
        drop(staging);
        let project_id = project.id().to_owned();
        if inner.staged.len() >= MAX_STAGED {
            inner.staged.pop_front();
        }
        inner.staged.push_back(Staged {
            digest: digest.to_owned(),
            total_bytes,
            project,
        });
        ComposeResponse::ComposeReleaseStaged {
            id,
            digest: digest.to_owned(),
            project_id,
        }
    }

    fn persist_deploy_intent(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        project_id: &str,
        slot: u8,
        target: Revision,
        op_record: OperationRecord,
    ) -> Result<(), RejectCode> {
        commit_state(&self.shared, inner, |state| {
            trim_journal(state)?;
            if state.operations.len() >= MAX_JOURNAL {
                return Err(RejectCode::JournalFull);
            }
            let record = state
                .projects
                .entry(project_id.to_owned())
                .or_insert_with(|| ProjectRecord {
                    slot,
                    desired: Desired::None,
                    committed: None,
                    previous: None,
                    pending: None,
                    last_rendered: None,
                    recovery_required: false,
                    observed: Vec::new(),
                    observed_ids: BTreeMap::new(),
                });
            record.pending = Some(target);
            state.operations.push(op_record);
            push_log(
                &self.shared,
                state,
                project_id,
                LogEvent::OperationStarted,
                None,
                None,
            );
            Ok(())
        })
    }

    fn deploy(
        &self,
        id: u32,
        operation_id: &str,
        project_id: &str,
        revision: u64,
        digest: &str,
    ) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        if let Some(response) = existing(
            &inner,
            id,
            operation_id,
            OperationKind::Deploy,
            project_id,
            Some(revision),
            Some(digest),
        ) {
            return response;
        }
        if let Some(code) = gate(&inner, project_id) {
            return reject(id, code);
        }
        let Some(staged) = inner.staged.iter().find(|staged| staged.digest == digest) else {
            return reject(id, RejectCode::UnknownRelease);
        };
        let project = staged.project.clone();
        if project.id() != project_id {
            return reject(id, RejectCode::ProjectMismatch);
        }
        let (slot, prior) = match resolve_deploy_slot(&inner, project_id, revision) {
            Ok(resolved) => resolved,
            Err(code) => return reject(id, code),
        };
        if inner.private_routes.iter().any(|route| {
            route.project_id == project_id
                && (route.project_slot != slot || !route_service_matches(route, project.manifest()))
        }) {
            return reject(id, RejectCode::ProjectMismatch);
        }
        if let Some(code) = check_volumes(&inner.state, &project) {
            return reject(id, code);
        }
        let bindings = match self.collect_ready_secrets(&inner.state, &project, digest) {
            Ok(bindings) => bindings,
            Err(code) => return reject(id, code),
        };
        let target = Revision {
            number: revision,
            digest: digest.to_owned(),
            manifest: project.manifest().clone(),
            secret_bindings: bindings.clone(),
        };
        let plan = Plan::Deploy {
            project,
            slot,
            revision,
            bindings,
            prior,
        };
        let op_record = OperationRecord {
            operation_id: operation_id.to_owned(),
            kind: OperationKind::Deploy,
            project_id: project_id.to_owned(),
            revision,
            generation: inner.generation.unwrap_or(0),
            phase: OperationPhase::Intent,
            state: OperationState::Running,
            stage: OperationStage::Queued,
            failure: None,
            restored_previous: false,
            digest: Some(digest.to_owned()),
            slot: None,
            epoch: None,
            owner: None,
            secret_instance: None,
            file_witness: None,
            services: Vec::new(),
            baseline_complete: false,
            prior_container_ids: BTreeMap::new(),
            backup_volume: None,
            backup_database: None,
        };
        let queued = operation_state(id, &op_record);
        match self.persist_deploy_intent(&mut inner, project_id, slot, target, op_record) {
            Ok(()) => self.spawn_worker(&mut inner, id, operation_id, plan, queued),
            Err(code) => reject(id, code),
        }
    }

    fn start(&self, id: u32, operation_id: &str, project_id: &str) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        if let Some(response) = existing(
            &inner,
            id,
            operation_id,
            OperationKind::Start,
            project_id,
            None,
            None,
        ) {
            return response;
        }
        if let Some(code) = gate(&inner, project_id) {
            return reject(id, code);
        }
        let Some(record) = inner.state.projects.get(project_id) else {
            return reject(id, RejectCode::UnknownProject);
        };
        let Some(committed) = &record.committed else {
            return reject(id, RejectCode::NotCommitted);
        };
        let project =
            Project::validate(committed.manifest.clone()).expect("state manifests are validated");
        let (slot, revision, digest) = (record.slot, committed.number, committed.digest.clone());
        let bindings = match self.collect_ready_secrets(&inner.state, &project, &digest) {
            Ok(bindings) => bindings,
            Err(code) => return reject(id, code),
        };
        let plan = Plan::Start {
            project,
            slot,
            revision,
            bindings,
        };
        self.launch_lifecycle(
            &mut inner,
            id,
            operation_id,
            OperationKind::Start,
            project_id,
            revision,
            Some(digest),
            plan,
        )
    }

    fn stop_or_down(
        &self,
        id: u32,
        operation_id: &str,
        project_id: &str,
        kind: OperationKind,
    ) -> ComposeResponse {
        let mut inner = lock(&self.shared.inner);
        if let Some(response) = existing(&inner, id, operation_id, kind, project_id, None, None) {
            return response;
        }
        if let Some(code) = gate(&inner, project_id) {
            return reject(id, code);
        }
        let Some(record) = inner.state.projects.get(project_id) else {
            return reject(id, RejectCode::UnknownProject);
        };
        let (revision, digest) = match &record.committed {
            Some(committed) => (committed.number, Some(committed.digest.clone())),
            None => match record.last_rendered {
                Some(rev) => (
                    rev,
                    record
                        .pending
                        .as_ref()
                        .filter(|p| p.number == rev)
                        .map(|p| p.digest.clone()),
                ),
                None => return reject(id, RejectCode::NotCommitted),
            },
        };
        let plan = if kind == OperationKind::Stop {
            Plan::Stop {
                project: project_id.to_owned(),
                revision,
            }
        } else {
            Plan::Down {
                project: project_id.to_owned(),
                revision,
            }
        };
        self.launch_lifecycle(
            &mut inner,
            id,
            operation_id,
            kind,
            project_id,
            revision,
            digest,
            plan,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_lifecycle(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        id: u32,
        operation_id: &str,
        kind: OperationKind,
        project_id: &str,
        revision: u64,
        digest: Option<String>,
        plan: Plan,
    ) -> ComposeResponse {
        let op_record = OperationRecord {
            operation_id: operation_id.to_owned(),
            kind,
            project_id: project_id.to_owned(),
            revision,
            generation: inner.generation.unwrap_or(0),
            phase: OperationPhase::Intent,
            state: OperationState::Running,
            stage: OperationStage::Queued,
            failure: None,
            restored_previous: false,
            digest,
            slot: None,
            epoch: None,
            owner: None,
            secret_instance: None,
            file_witness: None,
            services: Vec::new(),
            baseline_complete: false,
            prior_container_ids: BTreeMap::new(),
            backup_volume: None,
            backup_database: None,
        };
        let queued = operation_state(id, &op_record);
        let persisted = commit_state(&self.shared, inner, |state| {
            trim_journal(state)?;
            if state.operations.len() >= MAX_JOURNAL {
                return Err(RejectCode::JournalFull);
            }
            state.operations.push(op_record);
            push_log(
                &self.shared,
                state,
                project_id,
                LogEvent::OperationStarted,
                None,
                None,
            );
            Ok(())
        });
        match persisted {
            Ok(()) => self.spawn_worker(inner, id, operation_id, plan, queued),
            Err(code) => reject(id, code),
        }
    }

    fn spawn_worker(
        &self,
        inner: &mut MutexGuard<'_, Inner>,
        id: u32,
        operation_id: &str,
        plan: Plan,
        queued: ComposeResponse,
    ) -> ComposeResponse {
        inner.running = Some(operation_id.to_owned());
        let shared = Arc::clone(&self.shared);
        let worker_id = operation_id.to_owned();
        let spawned = thread::Builder::new()
            .name("arx-compose-op".to_owned())
            .spawn(move || run_worker(&shared, &worker_id, plan));
        if spawned.is_err() {
            inner.running = None;
            let _ = commit_settlement(
                &self.shared,
                inner,
                operation_id,
                Settlement::failed(FailureCode::WorkerUnavailable),
            );
            let operation = find(inner, operation_id).expect("journaled above");
            return operation_state(id, operation);
        }
        queued
    }

    fn logs(&self, id: u32, project_id: &str, cursor: u64, limit: usize) -> ComposeResponse {
        let inner = lock(&self.shared.inner);
        let mut entries = Vec::new();
        let mut next_cursor = cursor;
        for entry in inner
            .state
            .log
            .iter()
            .filter(|entry| entry.project_id == project_id && entry.seq >= cursor)
        {
            if entries.len() >= limit {
                break;
            }
            entries.push(entry.clone());
            let page = ComposeResponse::ComposeLogPage {
                id,
                entries: entries.clone(),
                next_cursor: entry.seq + 1,
            };
            if serde_json::to_vec(&page).map_or(usize::MAX, |bytes| bytes.len()) > MAX_LOG_PAGE {
                entries.pop();
                break;
            }
            next_cursor = entry.seq + 1;
        }
        ComposeResponse::ComposeLogPage {
            id,
            entries,
            next_cursor,
        }
    }
}

fn find<'a>(inner: &'a Inner, operation_id: &str) -> Option<&'a OperationRecord> {
    inner
        .state
        .operations
        .iter()
        .find(|operation| operation.operation_id == operation_id)
}

fn is_tombstoned(inner: &Inner, operation_id: &str) -> bool {
    inner.state.tombstones.iter().any(|id| id == operation_id)
}

fn existing(
    inner: &Inner,
    id: u32,
    operation_id: &str,
    kind: OperationKind,
    project_id: &str,
    revision: Option<u64>,
    digest: Option<&str>,
) -> Option<ComposeResponse> {
    if let Some(operation) = find(inner, operation_id) {
        if operation.kind == kind
            && operation.project_id == project_id
            && revision.is_none_or(|revision| revision == operation.revision)
            && digest.is_none_or(|digest| operation.digest.as_deref() == Some(digest))
        {
            return Some(operation_state(id, operation));
        }
        return Some(reject(id, RejectCode::OperationConflict));
    }
    if is_tombstoned(inner, operation_id) {
        return Some(reject(id, RejectCode::OperationConflict));
    }
    None
}

fn gate(inner: &Inner, project_id: &str) -> Option<RejectCode> {
    if inner.running.is_some() {
        return Some(RejectCode::Busy);
    }
    if inner.state.operations.iter().any(|operation| {
        operation.project_id == project_id && operation.state == OperationState::Ambiguous
    }) {
        return Some(RejectCode::ReconcileRequired);
    }
    if inner.store_uncertain {
        if inner
            .state
            .operations
            .iter()
            .any(|operation| operation.state == OperationState::Ambiguous)
        {
            return Some(RejectCode::ReconcileRequired);
        }
        return Some(RejectCode::StoreFailure);
    }
    None
}

fn trim_journal(state: &mut State) -> Result<(), RejectCode> {
    if state.operations.len() < MAX_JOURNAL {
        return Ok(());
    }
    let Some(oldest) = state.operations.iter().position(|operation| {
        operation.phase == OperationPhase::Settled
            && matches!(
                operation.state,
                OperationState::Succeeded | OperationState::Failed
            )
    }) else {
        return Err(RejectCode::JournalFull);
    };
    if state.tombstones.len() >= MAX_TOMBSTONES {
        return Err(RejectCode::JournalFull);
    }
    let removed = state.operations.remove(oldest);
    state.tombstones.push_back(removed.operation_id);
    Ok(())
}

fn check_volumes(state: &State, project: &Project) -> Option<RejectCode> {
    let mut total = state.volumes.len();
    for volume in &project.manifest().volumes {
        let name = volume_name(project.id(), &volume.name);
        match state.volumes.get(&name) {
            Some(record)
                if record.project != project.id()
                    || (record.uid, record.gid) != (volume.uid, volume.gid) =>
            {
                return Some(RejectCode::VolumeCollision);
            }
            Some(_) => {}
            None => total += 1,
        }
    }
    (total > MAX_VOLUMES).then_some(RejectCode::VolumeLimit)
}

fn push_log(
    shared: &Shared,
    state: &mut State,
    project: &str,
    event: LogEvent,
    service: Option<&str>,
    failure: Option<FailureCode>,
) {
    let seq = state.next_log_seq;
    state.next_log_seq += 1;
    state.log.push_back(LogEntry {
        seq,
        unix_s: shared.clock.now_unix(),
        project_id: project.to_owned(),
        event,
        service: service.map(str::to_owned),
        failure,
    });
    while state.log.len() > MAX_LOG {
        state.log.pop_front();
    }
}

/// Transactional state transition: applies `mutate` to a candidate clone,
/// persists the serialized bytes to `store.save_state`, and swaps into memory
/// ONLY after persistence succeeds.
fn commit_state(
    shared: &Shared,
    inner: &mut Inner,
    mutate: impl FnOnce(&mut State) -> Result<(), RejectCode>,
) -> Result<(), RejectCode> {
    if inner.store_uncertain {
        return Err(RejectCode::StoreFailure);
    }
    let mut candidate = inner.state.clone();
    mutate(&mut candidate)?;
    let bytes = serde_json::to_vec(&candidate).map_err(|_| RejectCode::StoreFailure)?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(RejectCode::StoreFailure);
    }
    if lock(&shared.store).save_state(&bytes).is_err() {
        inner.store_uncertain = true;
        return Err(RejectCode::StoreFailure);
    }
    inner.state = candidate;
    Ok(())
}

fn apply_settlement_to_state(
    shared: &Shared,
    state: &mut State,
    operation_id: &str,
    settlement: Settlement,
) {
    let Some(operation) = state
        .operations
        .iter_mut()
        .find(|operation| operation.operation_id == operation_id)
    else {
        return;
    };
    operation.state = settlement.state;
    operation.failure = settlement.failure;
    operation.restored_previous = settlement.restored;
    if let Some(witness) = settlement.file_witness {
        operation.file_witness = Some(witness);
    }
    if settlement.state == OperationState::Ambiguous {
        if operation.phase == OperationPhase::Intent {
            // Preserve Intent when no live effect started.
        }
    } else {
        operation.phase = OperationPhase::Settled;
        operation.stage = OperationStage::Settled;
    }
    let project_id = operation.project_id.clone();
    if let Some(binding) = settlement.upsert_secret {
        let key = binding_key(&binding.project_id, &binding.release_digest, &binding.slot);
        state.pending_epochs.remove(&key);
        state.secret_bindings.insert(key, binding);
    }
    if let Some(staged_backup) = settlement.staged_backup {
        state.staged_backup = Some(staged_backup);
    }
    if let Some(record) = state.projects.get_mut(&project_id) {
        if settlement.promote
            && let Some(pending) = record.pending.take()
        {
            record.previous = record.committed.replace(pending);
        }
        if settlement.clear_pending || settlement.state == OperationState::Failed {
            record.pending = None;
        }
        if let Some(bindings) = settlement.committed_bindings
            && let Some(committed) = record.committed.as_mut()
        {
            committed.secret_bindings = bindings;
        }
        if let Some(desired) = settlement.desired {
            record.desired = desired;
        }
        if let Some(required) = settlement.recovery_required {
            record.recovery_required = required;
        }
        if let Some(observed) = settlement.observed {
            record.observed = observed;
        }
        if let Some(observed_ids) = settlement.observed_ids {
            record.observed_ids = observed_ids;
        }
    }
    push_log(
        shared,
        state,
        &project_id,
        settlement.event,
        None,
        settlement.failure,
    );
}

enum SettlementCommit {
    Existing(Settlement),
    Receipt(OperationRecord),
}

impl From<Settlement> for SettlementCommit {
    fn from(settlement: Settlement) -> Self {
        Self::Existing(settlement)
    }
}

/// Recover the actual side of a failed rename before computing another transition.
fn reload_uncertain(shared: &Shared, inner: &mut Inner) -> Result<(), RejectCode> {
    if inner.store_uncertain {
        let mut store = lock(&shared.store);
        let candidate = match store.load_state().map_err(|_| RejectCode::StoreFailure)? {
            Some(bytes) => State::load(&bytes).map_err(|_| RejectCode::StoreFailure)?,
            // A first admission can fail before creating state.json. Preserve
            // any known receipts and tombstones if the file is missing.
            None => inner.state.clone(),
        };
        candidate
            .confirm_checkpoint(store.as_mut())
            .map_err(|_| RejectCode::StoreFailure)?;
        inner.state = candidate;
        inner.store_uncertain = false;
    }
    Ok(())
}

/// THE single durable settlement path shared by workers, synchronous intake,
/// and read-only reconciliation. Commits the terminal receipt and all affected
/// project/binding state together before exposing either. If persistence fails,
/// memory is NOT advanced to the terminal receipt; the operation becomes
/// Ambiguous and dependent effects freeze until a durable checkpoint succeeds.
fn commit_settlement(
    shared: &Shared,
    inner: &mut Inner,
    operation_id: &str,
    settlement: impl Into<SettlementCommit>,
) -> Result<(), RejectCode> {
    if inner.store_uncertain {
        return Err(RejectCode::StoreFailure);
    }
    let mut candidate = inner.state.clone();
    match settlement.into() {
        SettlementCommit::Existing(s) => {
            apply_settlement_to_state(shared, &mut candidate, operation_id, s);
        }
        SettlementCommit::Receipt(receipt) => {
            trim_journal(&mut candidate)?;
            candidate.operations.push(receipt);
        }
    }
    let bytes = serde_json::to_vec(&candidate).map_err(|_| RejectCode::StoreFailure)?;
    if bytes.len() > MAX_STATE_BYTES || lock(&shared.store).save_state(&bytes).is_err() {
        mark_uncertain(inner, operation_id);
        return Err(RejectCode::StoreFailure);
    }
    inner.state = candidate;
    Ok(())
}

type DeployPrior = (Project, u64, Desired, BTreeMap<String, SecretBinding>);

fn resolve_deploy_slot(
    inner: &Inner,
    project_id: &str,
    revision: u64,
) -> Result<(u8, Option<DeployPrior>), RejectCode> {
    if let Some(record) = inner.state.projects.get(project_id) {
        let newest = [&record.committed, &record.pending]
            .into_iter()
            .flatten()
            .map(|rev| rev.number)
            .chain(record.last_rendered)
            .max();
        if newest.is_some_and(|newest| revision <= newest) {
            return Err(RejectCode::RevisionNotNewer);
        }
        let prior = record.committed.as_ref().map(|committed| {
            (
                Project::validate(committed.manifest.clone())
                    .expect("state manifests are validated at load"),
                committed.number,
                record.desired,
                committed.secret_bindings.clone(),
            )
        });
        return Ok((record.slot, prior));
    }
    if inner.state.projects.len() >= MAX_PROJECTS {
        return Err(RejectCode::ProjectLimit);
    }
    let used: Vec<u8> = inner.state.projects.values().map(|r| r.slot).collect();
    let slot = inner
        .private_routes
        .iter()
        .find(|route| route.project_id == project_id)
        .map(|route| route.project_slot)
        .or_else(|| {
            (0..u8::try_from(MAX_PROJECTS).expect("project count fits in u8")).find(|slot| {
                !used.contains(slot)
                    && inner
                        .private_routes
                        .iter()
                        .all(|route| route.project_slot != *slot)
            })
        });
    let Some(slot) = slot.filter(|slot| !used.contains(slot)) else {
        return Err(RejectCode::ProjectLimit);
    };
    Ok((slot, None))
}

fn mark_uncertain(inner: &mut Inner, operation_id: &str) {
    inner.store_uncertain = true;
    if let Some(operation) = inner
        .state
        .operations
        .iter_mut()
        .find(|operation| operation.operation_id == operation_id)
    {
        operation.state = OperationState::Ambiguous;
    }
}
