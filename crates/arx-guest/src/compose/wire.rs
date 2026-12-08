//! Compose session frames. They share the v1 framing and 32 KiB ceiling with
//! the legacy messages but are decoded only after a pinned `ComposeHello` on a
//! guest that serves Compose. Every tag starts with `Compose`.
//!
//! No reply carries a path, URL or host instruction. Replies hold opaque IDs
//! the host already sent, digests, counts and closed enums only, so nothing a
//! guest says can authorize a host read, write or fetch.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};

use super::codec::{SecretText, is_base64_text, is_lower_hex};
use super::manifest::{ManifestRule, is_project_id, is_slot_name};
use crate::compose_backup::{
    BACKUP_CHUNK_BYTES, MAX_BACKUP_BYTES, MAX_BACKUP_CHUNKS, MAX_BACKUP_DEADLINE_S, is_db_basename,
    is_volume_slot,
};
use crate::protocol::{Message, ProtocolError, private};

/// Version of the Compose session. Pinned separately from the legacy frame
/// version (which stays at 1) and bumped to v3 for protected `SQLite` backups
/// (leg E4).
pub const COMPOSE_PROTOCOL_VERSION: u32 = 3;
/// The closed, sorted capability set. A `ComposeHello` must name exactly this
/// list; anything else closes the connection.
pub const COMPOSE_CAPABILITIES: [&str; 6] = [
    "backup",
    "lifecycle",
    "logs",
    "manifest",
    "secrets",
    "status",
];
/// Decoded bytes per staged manifest chunk. Only the last chunk is shorter.
pub const STAGE_CHUNK: usize = 16 * 1024;
/// Decoded bytes per staged manifest.
pub const STAGE_TOTAL: usize = 128 * 1024;
/// Decoded bytes per secret value.
pub const MAX_SECRET: usize = 4096;
pub const MAX_LOG_ENTRIES: u32 = 32;
/// Serialized bytes of one log page reply.
pub const MAX_LOG_PAGE: usize = 8 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type")]
pub enum ComposeRequest {
    ComposeHello {
        version: u32,
        challenge: String,
        generation: u64,
        capabilities: Vec<String>,
    },
    ComposeStageBegin {
        id: u32,
        digest: String,
        total_bytes: u32,
        chunks: u32,
    },
    ComposeStageChunk {
        id: u32,
        digest: String,
        index: u32,
        data: String,
    },
    ComposeStageCommit {
        id: u32,
        digest: String,
    },
    ComposeDeploy {
        id: u32,
        operation_id: String,
        project_id: String,
        revision: u64,
        digest: String,
    },
    ComposeStart {
        id: u32,
        operation_id: String,
        project_id: String,
    },
    ComposeStop {
        id: u32,
        operation_id: String,
        project_id: String,
    },
    ComposeDown {
        id: u32,
        operation_id: String,
        project_id: String,
    },
    ComposeOperation {
        id: u32,
        operation_id: String,
    },
    ComposeReconcile {
        id: u32,
        operation_id: String,
    },
    ComposeStatus {
        id: u32,
        project_id: String,
    },
    ComposeLogs {
        id: u32,
        project_id: String,
        cursor: u64,
        limit: u32,
    },
    ComposeInstallRoutes {
        id: u32,
        generation: u64,
        readiness_host: String,
        zone: String,
        routes: Vec<super::routing::RouteTarget>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        private: bool,
    },
    /// Private, non-logging secret delivery bound to an exact release digest.
    /// `data` is Base64 and is wiped when the request is dropped.
    ComposeSecretPut {
        id: u32,
        operation_id: String,
        generation: u64,
        project_id: String,
        digest: String,
        slot: String,
        epoch: u64,
        data: SecretText,
    },
    /// Begins a consistent `SQLite` online backup of an enrolled project volume
    /// into root-owned guest staging under the project's maintenance lease.
    ComposeBackupBegin {
        id: u32,
        operation_id: String,
        generation: u64,
        project_id: String,
        volume: String,
        database: String,
        max_bytes: u64,
        deadline_s: u32,
    },
    /// Queries verified metadata (size, chunk count, SHA-256 digest) of a
    /// succeeded staged backup. Never carries any filesystem path.
    ComposeBackupMeta {
        id: u32,
        operation_id: String,
    },
    /// Reads one exact 16 KiB decoded chunk of a staged backup by index.
    ComposeBackupChunk {
        id: u32,
        operation_id: String,
        index: u32,
    },
    /// Releases guest staging for a backup operation after host settlement or
    /// host-side cancellation. Never touches project volumes or host backups.
    ComposeBackupRelease {
        id: u32,
        operation_id: String,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum RequestField {
    Type,
    Version,
    Challenge,
    Generation,
    Capabilities,
    Id,
    Digest,
    TotalBytes,
    Chunks,
    Index,
    Data,
    OperationId,
    ProjectId,
    Revision,
    Cursor,
    Limit,
    Slot,
    Epoch,
    ReadinessHost,
    Zone,
    Routes,
    Private,
    Volume,
    Database,
    MaxBytes,
    DeadlineS,
}

#[derive(Default)]
struct RequestFields {
    tag: Option<String>,
    version: Option<u32>,
    challenge: Option<String>,
    generation: Option<u64>,
    capabilities: Option<Vec<String>>,
    id: Option<u32>,
    digest: Option<String>,
    total_bytes: Option<u32>,
    chunks: Option<u32>,
    index: Option<u32>,
    data: Option<SecretText>,
    operation_id: Option<String>,
    project_id: Option<String>,
    revision: Option<u64>,
    cursor: Option<u64>,
    limit: Option<u32>,
    slot: Option<String>,
    readiness_host: Option<String>,
    zone: Option<String>,
    routes: Option<Vec<super::routing::RouteTarget>>,
    private: Option<bool>,
    epoch: Option<u64>,
    volume: Option<String>,
    database: Option<String>,
    max_bytes: Option<u64>,
    deadline_s: Option<u32>,
}

fn set_once<'de, T: Deserialize<'de>, A: de::MapAccess<'de>>(
    slot: &mut Option<T>,
    name: &'static str,
    map: &mut A,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(de::Error::duplicate_field(name));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

fn take_field<T, E: de::Error>(slot: &mut Option<T>, name: &'static str) -> Result<T, E> {
    slot.take().ok_or_else(|| E::missing_field(name))
}

impl RequestFields {
    fn read_field<'de, A: de::MapAccess<'de>>(
        &mut self,
        field: RequestField,
        map: &mut A,
    ) -> Result<(), A::Error> {
        match field {
            RequestField::Type => set_once(&mut self.tag, "type", map),
            RequestField::Version => set_once(&mut self.version, "version", map),
            RequestField::Challenge => set_once(&mut self.challenge, "challenge", map),
            RequestField::Generation => set_once(&mut self.generation, "generation", map),
            RequestField::Capabilities => set_once(&mut self.capabilities, "capabilities", map),
            RequestField::Id => set_once(&mut self.id, "id", map),
            RequestField::Digest => set_once(&mut self.digest, "digest", map),
            RequestField::TotalBytes => set_once(&mut self.total_bytes, "total_bytes", map),
            RequestField::Chunks => set_once(&mut self.chunks, "chunks", map),
            RequestField::Index => set_once(&mut self.index, "index", map),
            RequestField::Data => set_once(&mut self.data, "data", map),
            RequestField::OperationId => set_once(&mut self.operation_id, "operation_id", map),
            RequestField::ProjectId => set_once(&mut self.project_id, "project_id", map),
            RequestField::Revision => set_once(&mut self.revision, "revision", map),
            RequestField::Cursor => set_once(&mut self.cursor, "cursor", map),
            RequestField::Limit => set_once(&mut self.limit, "limit", map),
            RequestField::Slot => set_once(&mut self.slot, "slot", map),
            RequestField::ReadinessHost => {
                set_once(&mut self.readiness_host, "readiness_host", map)
            }
            RequestField::Zone => set_once(&mut self.zone, "zone", map),
            RequestField::Routes => set_once(&mut self.routes, "routes", map),
            RequestField::Private => set_once(&mut self.private, "private", map),
            RequestField::Epoch => set_once(&mut self.epoch, "epoch", map),
            RequestField::Volume => set_once(&mut self.volume, "volume", map),
            RequestField::Database => set_once(&mut self.database, "database", map),
            RequestField::MaxBytes => set_once(&mut self.max_bytes, "max_bytes", map),
            RequestField::DeadlineS => set_once(&mut self.deadline_s, "deadline_s", map),
        }
    }

    fn build_core_request<E: de::Error>(&mut self, tag: &str) -> Result<Option<ComposeRequest>, E> {
        let req = match tag {
            "ComposeInstallRoutes" => ComposeRequest::ComposeInstallRoutes {
                id: take_field(&mut self.id, "id")?,
                generation: take_field(&mut self.generation, "generation")?,
                readiness_host: take_field(&mut self.readiness_host, "readiness_host")?,
                zone: take_field(&mut self.zone, "zone")?,
                routes: take_field(&mut self.routes, "routes")?,
                private: self.private.take().unwrap_or(false),
            },
            "ComposeHello" => ComposeRequest::ComposeHello {
                version: take_field(&mut self.version, "version")?,
                challenge: take_field(&mut self.challenge, "challenge")?,
                generation: take_field(&mut self.generation, "generation")?,
                capabilities: take_field(&mut self.capabilities, "capabilities")?,
            },
            "ComposeStageBegin" => ComposeRequest::ComposeStageBegin {
                id: take_field(&mut self.id, "id")?,
                digest: take_field(&mut self.digest, "digest")?,
                total_bytes: take_field(&mut self.total_bytes, "total_bytes")?,
                chunks: take_field(&mut self.chunks, "chunks")?,
            },
            "ComposeStageChunk" => ComposeRequest::ComposeStageChunk {
                id: take_field(&mut self.id, "id")?,
                digest: take_field(&mut self.digest, "digest")?,
                index: take_field(&mut self.index, "index")?,
                data: take_field(&mut self.data, "data")?.into_non_secret_string(),
            },
            "ComposeStageCommit" => ComposeRequest::ComposeStageCommit {
                id: take_field(&mut self.id, "id")?,
                digest: take_field(&mut self.digest, "digest")?,
            },
            "ComposeDeploy" => ComposeRequest::ComposeDeploy {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
                revision: take_field(&mut self.revision, "revision")?,
                digest: take_field(&mut self.digest, "digest")?,
            },
            "ComposeStart" => ComposeRequest::ComposeStart {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
            },
            "ComposeStop" => ComposeRequest::ComposeStop {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
            },
            "ComposeDown" => ComposeRequest::ComposeDown {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
            },
            _ => return Ok(None),
        };
        Ok(Some(req))
    }

    fn build_ops_request<E: de::Error>(&mut self, tag: &str) -> Result<ComposeRequest, E> {
        let req = match tag {
            "ComposeOperation" => ComposeRequest::ComposeOperation {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
            },
            "ComposeReconcile" => ComposeRequest::ComposeReconcile {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
            },
            "ComposeStatus" => ComposeRequest::ComposeStatus {
                id: take_field(&mut self.id, "id")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
            },
            "ComposeLogs" => ComposeRequest::ComposeLogs {
                id: take_field(&mut self.id, "id")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
                cursor: take_field(&mut self.cursor, "cursor")?,
                limit: take_field(&mut self.limit, "limit")?,
            },
            "ComposeSecretPut" => ComposeRequest::ComposeSecretPut {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
                generation: take_field(&mut self.generation, "generation")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
                digest: take_field(&mut self.digest, "digest")?,
                slot: take_field(&mut self.slot, "slot")?,
                epoch: take_field(&mut self.epoch, "epoch")?,
                data: take_field(&mut self.data, "data")?,
            },
            "ComposeBackupBegin" => ComposeRequest::ComposeBackupBegin {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
                generation: take_field(&mut self.generation, "generation")?,
                project_id: take_field(&mut self.project_id, "project_id")?,
                volume: take_field(&mut self.volume, "volume")?,
                database: take_field(&mut self.database, "database")?,
                max_bytes: take_field(&mut self.max_bytes, "max_bytes")?,
                deadline_s: take_field(&mut self.deadline_s, "deadline_s")?,
            },
            "ComposeBackupMeta" => ComposeRequest::ComposeBackupMeta {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
            },
            "ComposeBackupChunk" => ComposeRequest::ComposeBackupChunk {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
                index: take_field(&mut self.index, "index")?,
            },
            "ComposeBackupRelease" => ComposeRequest::ComposeBackupRelease {
                id: take_field(&mut self.id, "id")?,
                operation_id: take_field(&mut self.operation_id, "operation_id")?,
            },
            _ => return Err(E::custom("unknown ComposeRequest type")),
        };
        Ok(req)
    }

    fn has_remaining(&self) -> bool {
        self.version.is_some()
            || self.challenge.is_some()
            || self.generation.is_some()
            || self.capabilities.is_some()
            || self.id.is_some()
            || self.digest.is_some()
            || self.total_bytes.is_some()
            || self.chunks.is_some()
            || self.index.is_some()
            || self.data.is_some()
            || self.operation_id.is_some()
            || self.project_id.is_some()
            || self.revision.is_some()
            || self.cursor.is_some()
            || self.limit.is_some()
            || self.slot.is_some()
            || self.readiness_host.is_some()
            || self.zone.is_some()
            || self.routes.is_some()
            || self.private.is_some()
            || self.epoch.is_some()
            || self.volume.is_some()
            || self.database.is_some()
            || self.max_bytes.is_some()
            || self.deadline_s.is_some()
    }
}

struct RequestVisitor;

impl<'de> de::Visitor<'de> for RequestVisitor {
    type Value = ComposeRequest;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a ComposeRequest object")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = RequestFields::default();
        while let Some(field) = map.next_key::<RequestField>()? {
            fields.read_field(field, &mut map)?;
        }
        let tag = take_field(&mut fields.tag, "type")?;
        let request = match fields.build_core_request(&tag)? {
            Some(request) => request,
            None => fields.build_ops_request(&tag)?,
        };
        if fields.has_remaining() {
            return Err(de::Error::custom("unexpected field for ComposeRequest"));
        }
        Ok(request)
    }
}

// Hand-written Deserialize avoids serde's internally-tagged `Content` buffer so
// secret fields decode directly from a borrowed slice into the wiping
// `SecretText` type and are wiped even on early rejection.
impl<'de> Deserialize<'de> for ComposeRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(RequestVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ComposeResponse {
    ComposeRoutesInstalled {
        id: u32,
        generation: u64,
    },
    ComposeHelloAck {
        version: u32,
        challenge: String,
        generation: u64,
        capabilities: Vec<String>,
        cleared_staging: u32,
        ambiguous_operations: u32,
    },
    ComposeStageProgress {
        id: u32,
        digest: String,
        received_bytes: u32,
        next_index: u32,
    },
    ComposeReleaseStaged {
        id: u32,
        digest: String,
        project_id: String,
    },
    ComposeOperationState {
        id: u32,
        operation: OperationView,
    },
    ComposeProjectStatus {
        id: u32,
        project: ProjectView,
    },
    ComposeLogPage {
        id: u32,
        entries: Vec<LogEntry>,
        next_cursor: u64,
    },
    ComposeSecretAccepted {
        id: u32,
        project_id: String,
        digest: String,
        slot: String,
        epoch: u64,
        recreate: Option<OperationView>,
    },
    ComposeBackupReady {
        id: u32,
        operation_id: String,
        project_id: String,
        revision: u64,
        total_bytes: u64,
        chunks: u32,
        digest: String,
    },
    ComposeBackupData {
        id: u32,
        operation_id: String,
        index: u32,
        data: String,
    },
    ComposeBackupOccupied {
        id: u32,
        operation_id: String,
    },
    ComposeBackupReleased {
        id: u32,
        operation_id: String,
        removed: bool,
    },
    ComposeRejected {
        id: u32,
        code: RejectCode,
        rule: Option<ManifestRule>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectCode {
    Busy,
    ReconcileRequired,
    UnknownOperation,
    OperationConflict,
    NotAmbiguous,
    UnknownProject,
    ProjectLimit,
    VolumeLimit,
    VolumeCollision,
    NoStaging,
    StageOrder,
    StageSize,
    StageIncomplete,
    StageDigest,
    ManifestRejected,
    UnknownRelease,
    ProjectMismatch,
    RevisionNotNewer,
    NotCommitted,
    GenerationMismatch,
    UnknownSlot,
    StaleEpoch,
    SecretConflict,
    SecretSize,
    SecretMissing,
    SecretOwnerMismatch,
    SecretWrite,
    StoreFailure,
    EngineUnavailable,
    JournalFull,
    UnknownVolume,
    InvalidDatabase,
    BackupNotReady,
    BackupChunkOutOfRange,
    BackupStagingOccupied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Deploy,
    Start,
    Stop,
    Down,
    SecretPut,
    Recreate,
    Backup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Running,
    Succeeded,
    Failed,
    /// A physical effect may or may not have happened. Only reconcile
    /// settles it; the effect is never re-run blindly.
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStage {
    Queued,
    Rendering,
    Pulling,
    Volumes,
    Applying,
    HealthCheck,
    Restoring,
    Stopping,
    Removing,
    Recreating,
    BackingUp,
    Settled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    PullFailed,
    PullTimedOut,
    ImageIdentity,
    VolumeCollision,
    VolumeFailed,
    UpFailed,
    HealthFailed,
    StopFailed,
    DownFailed,
    StoreFailed,
    EngineLaunchFailed,
    EngineTimedOut,
    NotApplied,
    WorkerUnavailable,
    BackupNotFound,
    BackupFailed,
    BackupTimedOut,
    BackupTooLarge,
    BackupCorrupt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationView {
    pub operation_id: String,
    pub kind: OperationKind,
    pub project_id: String,
    pub revision: u64,
    pub state: OperationState,
    pub stage: OperationStage,
    pub failure: Option<FailureCode>,
    pub restored_previous: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Desired {
    None,
    Started,
    Stopped,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Created,
    Running,
    Restarting,
    Paused,
    Exited,
    Dead,
    Removing,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    None,
    Starting,
    Healthy,
    Unhealthy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Live,
    Recorded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceView {
    pub name: String,
    pub state: ServiceState,
    pub health: HealthState,
    pub revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectView {
    pub project_id: String,
    pub desired: Desired,
    pub committed_revision: Option<u64>,
    pub previous_revision: Option<u64>,
    pub recovery_required: bool,
    pub running_operation: Option<String>,
    pub observation: Observation,
    pub services: Vec<ServiceView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogEvent {
    OperationStarted,
    ImageReady,
    ImagePulled,
    VolumeReady,
    Applied,
    HealthPassed,
    HealthFailed,
    Promoted,
    Restored,
    Stopped,
    Removed,
    Recreated,
    OperationFailed,
    OperationAmbiguous,
    Reconciled,
    SecretDelivered,
    StagingCleared,
    BackupStarted,
    BackupStaged,
    BackupReleased,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub seq: u64,
    pub unix_s: u64,
    pub project_id: String,
    pub event: LogEvent,
    pub service: Option<String>,
    pub failure: Option<FailureCode>,
}

impl private::Sealed for ComposeRequest {}

impl ComposeRequest {
    fn validate_hello(
        version: u32,
        challenge: &str,
        generation: u64,
        capabilities: &[String],
    ) -> Result<(), ProtocolError> {
        validate_hello(version, challenge, generation)?;
        if capabilities.len() != COMPOSE_CAPABILITIES.len()
            || capabilities
                .iter()
                .zip(COMPOSE_CAPABILITIES)
                .any(|(offered, pinned)| offered != pinned)
        {
            return Err(ProtocolError::UnsupportedCapability);
        }
        Ok(())
    }

    fn validate_routes(
        id: u32,
        generation: u64,
        readiness_host: &str,
        zone: &str,
        routes: &[super::routing::RouteTarget],
    ) -> Result<(), ProtocolError> {
        validate_id(id)?;
        field(
            generation != 0
                && super::routing::RoutingTable::new(
                    readiness_host,
                    Some(zone.to_owned()),
                    super::routing::SLIRP_FORWARD_PEER,
                    routes.to_vec(),
                )
                .is_ok(),
        )
    }

    fn validate_secret_or_backup(&self) -> Result<(), ProtocolError> {
        match self {
            Self::ComposeSecretPut {
                id,
                operation_id,
                generation,
                project_id,
                digest,
                slot,
                epoch,
                data,
            } => {
                validate_id(*id)?;
                field(
                    is_lower_hex(operation_id, 32)
                        && *generation != 0
                        && is_project_id(project_id)
                        && is_lower_hex(digest, 64)
                        && is_slot_name(slot)
                        && *epoch != 0
                        && is_base64_text(data.as_str(), MAX_SECRET),
                )
            }
            Self::ComposeBackupBegin {
                id,
                operation_id,
                generation,
                project_id,
                volume,
                database,
                max_bytes,
                deadline_s,
            } => {
                validate_id(*id)?;
                field(
                    is_lower_hex(operation_id, 32)
                        && *generation != 0
                        && is_project_id(project_id)
                        && is_volume_slot(volume)
                        && is_db_basename(database)
                        && (1..=MAX_BACKUP_BYTES).contains(max_bytes)
                        && (1..=MAX_BACKUP_DEADLINE_S).contains(deadline_s),
                )
            }
            Self::ComposeBackupChunk {
                id,
                operation_id,
                index,
            } => {
                validate_id(*id)?;
                field(is_lower_hex(operation_id, 32) && *index < MAX_BACKUP_CHUNKS)
            }
            _ => unreachable!("only secret and backup variants reach validate_secret_or_backup"),
        }
    }
}

impl Message for ComposeRequest {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::ComposeHello {
                version,
                challenge,
                generation,
                capabilities,
            } => Self::validate_hello(*version, challenge, *generation, capabilities),
            Self::ComposeStageBegin { id, digest, .. }
            | Self::ComposeStageCommit { id, digest } => {
                validate_id(*id)?;
                field(is_lower_hex(digest, 64))
            }
            Self::ComposeStageChunk {
                id, digest, data, ..
            } => {
                validate_id(*id)?;
                field(is_lower_hex(digest, 64) && is_base64_text(data, STAGE_CHUNK))
            }
            Self::ComposeDeploy {
                id,
                operation_id,
                project_id,
                revision,
                digest,
            } => {
                validate_id(*id)?;
                field(
                    is_lower_hex(operation_id, 32)
                        && is_project_id(project_id)
                        && *revision != 0
                        && is_lower_hex(digest, 64),
                )
            }
            Self::ComposeStart {
                id,
                operation_id,
                project_id,
            }
            | Self::ComposeStop {
                id,
                operation_id,
                project_id,
            }
            | Self::ComposeDown {
                id,
                operation_id,
                project_id,
            } => {
                validate_id(*id)?;
                field(is_lower_hex(operation_id, 32) && is_project_id(project_id))
            }
            Self::ComposeOperation { id, operation_id }
            | Self::ComposeReconcile { id, operation_id }
            | Self::ComposeBackupMeta { id, operation_id }
            | Self::ComposeBackupRelease { id, operation_id } => {
                validate_id(*id)?;
                field(is_lower_hex(operation_id, 32))
            }
            Self::ComposeInstallRoutes {
                id,
                generation,
                readiness_host,
                zone,
                routes,
                ..
            } => Self::validate_routes(*id, *generation, readiness_host, zone, routes),
            Self::ComposeStatus { id, project_id } => {
                validate_id(*id)?;
                field(is_project_id(project_id))
            }
            Self::ComposeLogs {
                id,
                project_id,
                limit,
                ..
            } => {
                validate_id(*id)?;
                field(is_project_id(project_id) && (1..=MAX_LOG_ENTRIES).contains(limit))
            }
            Self::ComposeSecretPut { .. }
            | Self::ComposeBackupBegin { .. }
            | Self::ComposeBackupChunk { .. } => self.validate_secret_or_backup(),
        }
    }
}

impl private::Sealed for ComposeResponse {}

impl Message for ComposeResponse {
    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::ComposeHelloAck {
                version,
                challenge,
                generation,
                ..
            } => validate_hello(*version, challenge, *generation),
            Self::ComposeRoutesInstalled { id, generation } => {
                validate_id(*id)?;
                field(*generation != 0)
            }
            Self::ComposeBackupReady {
                id,
                operation_id,
                project_id,
                revision,
                total_bytes,
                chunks,
                digest,
            } => {
                validate_id(*id)?;
                field(
                    is_lower_hex(operation_id, 32)
                        && is_project_id(project_id)
                        && *revision != 0
                        && (1..=MAX_BACKUP_BYTES).contains(total_bytes)
                        && crate::compose_backup::chunk_count(*total_bytes) == Some(*chunks)
                        && is_lower_hex(digest, 64),
                )
            }
            Self::ComposeBackupData {
                id,
                operation_id,
                index,
                data,
            } => {
                validate_id(*id)?;
                field(
                    is_lower_hex(operation_id, 32)
                        && *index < MAX_BACKUP_CHUNKS
                        && is_base64_text(data, BACKUP_CHUNK_BYTES),
                )
            }
            Self::ComposeBackupOccupied { id, operation_id }
            | Self::ComposeBackupReleased {
                id, operation_id, ..
            } => {
                validate_id(*id)?;
                field(is_lower_hex(operation_id, 32))
            }
            Self::ComposeStageProgress { id, .. }
            | Self::ComposeReleaseStaged { id, .. }
            | Self::ComposeOperationState { id, .. }
            | Self::ComposeProjectStatus { id, .. }
            | Self::ComposeLogPage { id, .. }
            | Self::ComposeSecretAccepted { id, .. }
            | Self::ComposeRejected { id, .. } => validate_id(*id),
        }
    }
}

fn validate_hello(version: u32, challenge: &str, generation: u64) -> Result<(), ProtocolError> {
    if version != COMPOSE_PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion);
    }
    if !is_lower_hex(challenge, 32) {
        return Err(ProtocolError::InvalidChallenge);
    }
    field(generation != 0)
}

fn validate_id(id: u32) -> Result<(), ProtocolError> {
    if id == 0 {
        Err(ProtocolError::InvalidId)
    } else {
        Ok(())
    }
}

fn field(valid: bool) -> Result<(), ProtocolError> {
    if valid {
        Ok(())
    } else {
        Err(ProtocolError::InvalidComposeField)
    }
}

/// True when a frame's `type` tag belongs to the Compose session.
pub(crate) fn is_compose_tag(tag: &str) -> bool {
    tag.starts_with("Compose")
}

#[cfg(test)]
mod decode_tests;
#[cfg(test)]
mod tests;
