//! Host Compose lifecycle. A session is installed only by the verified runtime.
use super::compose_secrets::SecretSource;
use super::{Id, guest::ComposeChannel, model::Clock};
use crate::service::Shutdown;
use crate::store::vm::compose as store;
use anyhow::{Result, ensure};
use arx_guest::compose::{
    ComposeRequest as Req, ComposeResponse as Resp, Desired, Observation, OperationKind,
    OperationStage, OperationState, OperationView, Project, ProjectManifest, ProjectView,
    RejectCode, STAGE_CHUNK, STAGE_TOTAL, encode_base64, is_project_id, sha256_hex,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::Mutex as AsyncMutex,
    time::{Instant, sleep},
};

#[cfg(test)]
mod static_tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub vm: Id,
    pub project: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Deploy,
    Start,
    Stop,
    Down,
}

impl Kind {
    pub const fn action(self) -> i64 {
        match self {
            Self::Deploy => 20,
            Self::Start => 21,
            Self::Stop => 22,
            Self::Down => 23,
        }
    }

    pub fn wire(self) -> &'static str {
        match self {
            Self::Deploy => "deploy",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Down => "down",
        }
    }

    pub fn parse(raw: &str) -> rusqlite::Result<Self> {
        match raw {
            "deploy" => Ok(Self::Deploy),
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "down" => Ok(Self::Down),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }

    fn guest(self) -> OperationKind {
        match self {
            Self::Deploy => OperationKind::Deploy,
            Self::Start => OperationKind::Start,
            Self::Stop => OperationKind::Stop,
            Self::Down => OperationKind::Down,
        }
    }

    fn desired(self) -> Desired {
        match self {
            Self::Deploy | Self::Start => Desired::Started,
            Self::Stop => Desired::Stopped,
            Self::Down => Desired::Down,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    NotFound,
    NotReady,
    Busy,
    ReplayFull,
    RecoveryRequired(Id),
    StaleKey,
    KeyCollision,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleaseInput {
    vm_id: String,
    release_id: String,
    manifest: ProjectManifest,
    #[serde(default)]
    secrets: Vec<SecretInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretInput {
    slot: String,
    epoch: u64,
    reference: String,
}

#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRef {
    pub slot: String,
    pub epoch: u64,
    pub reference: Id,
}

pub(crate) struct Enrollment {
    pub target: Target,
    pub id: Id,
    pub bytes: Vec<u8>,
    pub digest: String,
    pub project: Project,
    pub secrets: Vec<SecretRef>,
}

impl ReleaseInput {
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) fn vm_id(&self) -> Result<Id> {
        opaque_id(&self.vm_id)
    }

    /// Enroll a release for a VM whose policy enrolls no host port, so a
    /// `10.0.2.2` image reference is refused.
    pub(crate) fn enroll(self) -> Result<Enrollment> {
        self.enroll_for(None)
    }

    /// Enroll a release for a VM whose held egress policy enrolls
    /// `host_port` (ADR 0087). Each image must pass the registry check.
    pub(crate) fn enroll_for(self, host_port: Option<u16>) -> Result<Enrollment> {
        let project = Project::validate(self.manifest)
            .map_err(|_| anyhow::anyhow!("invalid Compose manifest"))?;
        for image in project.images() {
            super::compose_registry::admit(image, host_port).map_err(|refusal| {
                anyhow::anyhow!("Compose image registry refused: {refusal:?}")
            })?;
        }
        let vm = opaque_id(&self.vm_id)?;
        let id = opaque_id(&self.release_id)?;
        let bytes = serde_json::to_vec(project.manifest())?;
        ensure!(
            bytes.len() <= STAGE_TOTAL,
            "Compose manifest exceeds staging limit"
        );
        let mut secrets = Vec::new();
        for secret in self.secrets {
            ensure!(
                project.slot_owner(&secret.slot).is_some()
                    && (1..=i64::MAX as u64).contains(&secret.epoch)
                    && !secrets.iter().any(|s: &SecretRef| s.slot == secret.slot),
                "invalid Compose secret reference"
            );
            secrets.push(SecretRef {
                slot: secret.slot,
                epoch: secret.epoch,
                reference: opaque_id(&secret.reference)?,
            });
        }
        Ok(Enrollment {
            target: Target {
                vm,
                project: project.id().into(),
            },
            id,
            digest: sha256_hex(&bytes),
            bytes,
            project,
            secrets,
        })
    }
}

fn opaque_id(raw: &str) -> Result<Id> {
    ensure!(
        raw.len() == 32 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid Compose ID"
    );
    let mut id = [0; 16];
    hex::decode_to_slice(raw, &mut id)?;
    Ok(id)
}

pub(super) fn enrolled_vm_id<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Id, D::Error> {
    let raw = String::deserialize(value)?;
    let vm = opaque_id(&raw).map_err(serde::de::Error::custom)?;
    if vm == [0; 16] {
        return Err(serde::de::Error::custom("invalid Compose VM binding"));
    }
    Ok(vm)
}

pub(crate) fn nonce() -> Result<Id> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| anyhow::anyhow!("Compose entropy unavailable"))?;
    Ok(id)
}

pub(crate) struct Mutation {
    pub target: Target,
    pub kind: Kind,
    pub key: super::RequestId,
    pub release: Option<Id>,
}

pub(crate) struct Intent {
    pub id: Id,
    pub target: Target,
    pub generation: Id,
    pub boot: u64,
    pub kind: Kind,
    pub release: Id,
    pub revision: u64,
    pub sent: bool,
    pub closed: Option<String>,
    pub receipt: Option<OperationView>,
    pub secrets: Vec<SecretRef>,
    pub secret_sent: u8,
    pub digest: String,
    pub bytes: Vec<u8>,
}

impl Intent {
    pub(crate) fn replay_matches(&self, request: &Mutation) -> bool {
        self.target == request.target
            && self.kind == request.kind
            && request
                .release
                .is_none_or(|release| release == self.release)
    }

    pub(crate) fn pending_state(&self) -> &str {
        self.closed
            .as_deref()
            .unwrap_or(if self.sent || self.secret_sent != 0 {
                "unresolved"
            } else {
                "pending"
            })
    }

    fn accepts(&self, view: &OperationView) -> bool {
        view.operation_id == hex::encode(self.id)
            && view.project_id == self.target.project
            && view.kind == self.kind.guest()
            && view.revision == self.revision
    }

    fn request(&self, id: u32) -> Req {
        let operation_id = hex::encode(self.id);
        let project_id = self.target.project.clone();
        match self.kind {
            Kind::Deploy => Req::ComposeDeploy {
                id,
                operation_id,
                project_id,
                revision: self.revision,
                digest: self.digest.clone(),
            },
            Kind::Start => Req::ComposeStart {
                id,
                operation_id,
                project_id,
            },
            Kind::Stop => Req::ComposeStop {
                id,
                operation_id,
                project_id,
            },
            Kind::Down => Req::ComposeDown {
                id,
                operation_id,
                project_id,
            },
        }
    }
}

pub(crate) struct ProjectStatus {
    pub desired: Desired,
    pub revision: Option<u64>,
    pub observation: Option<ProjectView>,
    pub generation: Option<Id>,
    pub boot: Option<u64>,
    pub pending: Option<Id>,
    pub recovery_id: Option<Id>,
    pub last_receipt: Option<OperationView>,
}

pub(crate) struct LogRead {
    pub cursor: u64,
    pub limit: u32,
    pub services: Vec<String>,
}

pub(crate) struct Session {
    pub generation: Id,
    pub wire_boot: u64,
    origin_boot: Option<Id>,
    channel: AsyncMutex<ComposeChannel>,
}

#[allow(dead_code, reason = "consumed by the Part B static boot transaction")]
pub(crate) struct PreparedStaticSessions {
    origin: super::runtime::publication::Origin,
    pub lifecycle: Session,
    pub backup: super::compose_backup::BackupSession,
    pub channel: ComposeChannel,
}

impl PreparedStaticSessions {
    /// Called with the single attributed pipe after checked boot and TLS
    /// readiness. Nothing here publishes a session or mutates the ledger.
    #[allow(dead_code, reason = "consumed by the Part B checked boot")]
    pub(crate) async fn negotiate(
        transport: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        origin: &super::runtime::publication::Origin,
        wire_boot: u64,
    ) -> Result<Self> {
        let retired = origin.retired.token();
        let channel =
            ComposeChannel::negotiate_bound(transport, wire_boot, retired, origin.retired.clone())
                .await
                .map_err(|_| anyhow::anyhow!("static Compose negotiation refused"))?;
        ensure!(!retired.is_cancelled(), "static Compose boot retired");
        Ok(Self {
            origin: origin.clone(),
            lifecycle: Session::for_origin(origin, channel.shared()),
            backup: super::compose_backup::BackupSession::new(origin.generation, channel.shared()),
            channel,
        })
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) async fn install_private_routes(
        &self,
        vm: Id,
        routes: &PrivateRoutes,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        let origin = &self.origin;
        let identity =
            super::static_web::StaticOriginIdentity::for_generation(origin.source_generation);
        ensure!(
            routes.applies_to(vm) && self.lifecycle.matches_origin(origin),
            "route session boot mismatch"
        );
        let provisioning = identity.provisioning();
        tokio::select! {
            biased;
            () = origin.retired.cancelled() => anyhow::bail!("static route retired"),
            result = self.lifecycle.apply_routes(
                provisioning.server_name(),
                routes,
                true,
                origin.retired.token(),
                || Ok(current() && !origin.retired.is_retired()),
            ) => result,
        }
    }

    /// Publish both views of the same pipe after the ledger settles. Registry
    /// readers cannot observe either session before its boot is committed.
    #[allow(dead_code, reason = "native static boot owner is pending")]
    pub(crate) fn activate<C: Clock>(
        self,
        controller: &super::VmController<C>,
        worker: &super::PendingOperation,
        host: &Host,
        backup_host: &super::compose_backup::BackupHost,
        vm: Id,
        current: impl Fn() -> bool,
    ) -> Result<ComposeChannel> {
        let mut lifecycle = host
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("Compose sessions unavailable"))?;
        let mut backups = backup_host
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("Compose backup sessions unavailable"))?;
        controller.finish_compose_start(
            worker,
            vm,
            &self.origin,
            self.channel.generation(),
            || current() && self.channel.is_open(),
        )?;
        lifecycle.insert(vm, Arc::new(self.lifecycle));
        backups.insert(vm, Arc::new(self.backup));
        Ok(self.channel)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrivateRoutes {
    #[serde(rename = "vm_id", deserialize_with = "enrolled_vm_id")]
    vm: Id,
    zone: String,
    routes: Vec<arx_guest::compose::routing::RouteTarget>,
}

impl PrivateRoutes {
    pub(crate) fn targets(&self) -> &[arx_guest::compose::routing::RouteTarget] {
        &self.routes
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) fn applies_to(&self, vm: Id) -> bool {
        self.vm == vm
    }

    pub(crate) fn validate(&self) -> Result<()> {
        arx_guest::compose::routing::validate_routes(Some(&self.zone), &self.routes)
            .map_err(|_| anyhow::anyhow!("invalid private Compose route bindings"))
    }
}

#[allow(
    dead_code,
    reason = "reserved for qualified activation and fake peer fixtures"
)]
impl Session {
    /// The boot supervisor binds both witnesses while it holds the verified guest pipe
    /// and the static VM's current origin lease.
    pub(crate) fn for_origin(
        origin: &super::runtime::publication::Origin,
        channel: ComposeChannel,
    ) -> Self {
        Self {
            origin_boot: Some(origin.boot),
            ..Self::new(origin.generation, channel)
        }
    }

    pub(crate) fn matches_origin(&self, origin: &super::runtime::publication::Origin) -> bool {
        self.generation == origin.generation && self.origin_boot == Some(origin.boot)
    }

    pub(crate) async fn install_routes(
        &self,
        db: &crate::store::vm::VmStore,
        intent: &crate::store::vm::publish::Intent,
        readiness: super::publish::Hostname,
        zone: super::publish::Hostname,
        cancel: &Shutdown,
    ) -> Result<()> {
        ensure!(
            self.generation == intent.generation && self.origin_boot == Some(intent.boot),
            "route session boot mismatch"
        );
        let routes = intent
            .hosts
            .iter()
            .map(|host| {
                let slot = host
                    .route
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("route slot missing"))?;
                Ok(slot.target(&host.hostname))
            })
            .collect::<Result<Vec<_>>>()?;
        let bindings = PrivateRoutes {
            vm: intent.vm,
            zone: zone.as_str().into(),
            routes,
        };
        self.apply_routes(readiness.as_str(), &bindings, false, cancel, || {
            db.transact(|tx| store::live_boot(tx, bindings.vm, self.generation, self.wire_boot))
        })
        .await
    }

    async fn apply_routes(
        &self,
        readiness: &str,
        routes: &PrivateRoutes,
        private: bool,
        cancel: &Shutdown,
        live: impl Fn() -> Result<bool>,
    ) -> Result<()> {
        arx_guest::compose::routing::RoutingTable::new(
            readiness,
            Some(routes.zone.clone()),
            arx_guest::compose::routing::SLIRP_FORWARD_PEER,
            routes.routes.clone(),
        )
        .map_err(|_| anyhow::anyhow!("invalid Compose route table"))?;
        let mut channel = self
            .channel
            .try_lock()
            .map_err(|_| anyhow::anyhow!("guest channel busy"))?;
        ensure!(live()? && !cancel.is_cancelled(), "route session retired");
        let ack = channel
            .exchange(cancel, |id| Req::ComposeInstallRoutes {
                id,
                generation: self.wire_boot,
                readiness_host: readiness.into(),
                zone: routes.zone.clone(),
                routes: routes.routes.clone(),
                private,
            })
            .await?;
        ensure!(
            matches!(ack, Resp::ComposeRoutesInstalled{generation,..} if generation==self.wire_boot),
            "guest route installation unconfirmed"
        );
        ensure!(live()? && !cancel.is_cancelled(), "route session retired");
        Ok(())
    }

    pub(crate) fn is_open(&self) -> bool {
        self.channel
            .try_lock()
            .is_ok_and(|channel| channel.is_open())
    }

    pub(crate) fn new(generation: Id, channel: ComposeChannel) -> Self {
        Self {
            generation,
            wire_boot: channel.generation(),
            origin_boot: None,
            channel: AsyncMutex::new(channel),
        }
    }
}

#[derive(Default)]
pub(crate) struct Host {
    pub secrets: Mutex<Option<Arc<dyn SecretSource>>>,
    sessions: Mutex<HashMap<Id, Arc<Session>>>,
}

impl Host {
    // The production activation adapter must supply a verified pipe and an
    // attributed boot. Native admission is closed in this slice.
    #[allow(
        dead_code,
        reason = "reserved for qualified activation and fake peer fixtures"
    )]
    pub(crate) fn attach(
        &self,
        store: &crate::store::vm::VmStore,
        vm: Id,
        session: Session,
    ) -> Result<()> {
        use std::collections::hash_map::Entry;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("Compose sessions unavailable"))?;
        store.transact(|db| store::register_boot(db, vm, session.generation, session.wire_boot))?;
        match sessions.entry(vm) {
            Entry::Vacant(slot) => {
                slot.insert(Arc::new(session));
            }
            Entry::Occupied(mut slot)
                if slot.get().generation != session.generation
                    || slot.get().wire_boot != session.wire_boot =>
            {
                slot.insert(Arc::new(session));
            }
            Entry::Occupied(slot) => {
                let current = slot.get();
                ensure!(
                    current.origin_boot == session.origin_boot,
                    "Compose reconnect origin changed"
                );
                let mut channel = current
                    .channel
                    .try_lock()
                    .map_err(|_| anyhow::anyhow!("Compose guest exchange in progress"))?;
                ensure!(!channel.is_open(), "Compose session already attached");
                *channel = session.channel.into_inner();
            }
        }
        Ok(())
    }

    pub(crate) fn session(&self, vm: Id) -> Option<Arc<Session>> {
        self.sessions.lock().ok()?.get(&vm).cloned()
    }

    pub(crate) async fn logs(
        &self,
        session: Arc<Session>,
        target: Target,
        page: LogRead,
        cancel: &Shutdown,
    ) -> Option<(Vec<arx_guest::compose::LogEntry>, u64)> {
        let LogRead {
            cursor,
            limit,
            services,
        } = page;
        let mut channel = session.channel.try_lock().ok()?;
        let Resp::ComposeLogPage {
            entries,
            next_cursor,
            ..
        } = channel
            .exchange(cancel, |id| Req::ComposeLogs {
                id,
                project_id: target.project.clone(),
                cursor,
                limit,
            })
            .await
            .ok()?
        else {
            return None;
        };
        let mut next = cursor;
        for entry in &entries {
            if entry.project_id != target.project
                || entry.seq < next
                || !entry
                    .service
                    .as_ref()
                    .is_none_or(|service| services.contains(service))
            {
                return None;
            }
            next = entry.seq.checked_add(1)?;
        }
        (next == next_cursor
            && i64::try_from(next_cursor).is_ok()
            && entries.len() <= limit as usize
            && serde_json::to_vec(&entries).ok()?.len() <= arx_guest::compose::MAX_LOG_PAGE)
            .then_some((entries, next_cursor))
    }

    async fn rebind_unsent_cleanup<C: Clock>(
        controller: &super::VmController<C>,
        request: (&str, Id, &Target),
        session: &Session,
        channel: &mut ComposeChannel,
        intent: Intent,
        cancel: &Shutdown,
    ) -> Result<Option<Intent>> {
        let (principal, key, target) = request;
        let db = controller.compose_store();
        let prior = db.transact(|tx| {
            let row: Option<Id> = tx.query_row(
                "SELECT o.request FROM vm_compose_projects p LEFT JOIN vm_compose_operations o ON o.id=p.recovery_id
                 WHERE p.vm=?1 AND p.project=?2",
                rusqlite::params![target.vm, target.project],
                |r| r.get(0),
            )?;
            row.map(|key| store::replay(tx, principal, key)).transpose().map(Option::flatten)
        })?;
        if let Some(prior) = prior
            && prior.generation == session.generation
            && prior.boot != session.wire_boot
        {
            recover_deploy(db, principal, &prior, session, channel, cancel).await?;
        }
        db.transact(|tx| {
            ensure!(
                store::live_boot(tx, target.vm, intent.generation, intent.boot)?,
                "Compose cleanup boot changed"
            );
            let Some((release, revision)) = store::cleanup_binding(tx, target, intent.generation)?
            else {
                store::close(
                    tx,
                    &intent,
                    "compose_recovery_required",
                    controller.compose_now()?,
                )?;
                return Ok(None);
            };
            if (release, revision) != (intent.release, intent.revision) {
                ensure!(
                    tx.execute(
                        "UPDATE vm_compose_operations SET release=?1,revision=?2
                         WHERE id=?3 AND sent=0 AND closed IS NULL",
                        rusqlite::params![release, revision, intent.id]
                    )? == 1,
                    "Compose cleanup changed"
                );
            }
            store::replay(tx, principal, key)
        })
    }

    async fn deliver_compose_secrets<C: Clock>(
        &self,
        controller: &super::VmController<C>,
        principal: &str,
        target: &Target,
        intent: &Intent,
        expected_revision: Option<u64>,
        channel_and_cancel: (&mut ComposeChannel, &Shutdown),
    ) -> Result<bool> {
        let (channel, cancel) = channel_and_cancel;
        if intent.secrets.is_empty() {
            return Ok(true);
        }
        let db = controller.compose_store();
        let source = self
            .secrets
            .lock()
            .ok()
            .and_then(|source| source.clone())
            .ok_or_else(|| anyhow::anyhow!("Compose secret custody unavailable"))?;
        for (index, slot) in intent.secrets.iter().enumerate() {
            let bit = 1_u8 << index;
            let delivery = super::compose_secrets::Delivery::new(intent, slot, expected_revision);
            let result = delivery
                .deliver(
                    source.as_ref(),
                    channel,
                    cancel,
                    intent.secret_sent & bit != 0,
                    || {
                        db.transact(|db| {
                            ensure!(
                                store::boot(db, principal, target)? == Some(intent.generation),
                                "Compose boot changed"
                            );
                            store::mark_secret_sent(db, intent, bit)
                        })
                    },
                )
                .await;
            if result
                .as_ref()
                .err()
                .is_some_and(anyhow::Error::is::<super::compose_secrets::FailedDelivery>)
            {
                db.transact(|db| {
                    store::close(db, intent, "secret_failed", controller.compose_now()?)
                })?;
                return Ok(false);
            }
            result?;
        }
        Ok(true)
    }

    fn settle_compose_reject<C: Clock>(
        controller: &super::VmController<C>,
        target: &Target,
        intent: &Intent,
        expected: &ProjectStatus,
        current: Option<&ProjectView>,
        code: RejectCode,
    ) -> Result<()> {
        let db = controller.compose_store();
        match code {
            RejectCode::UnknownProject | RejectCode::NotCommitted
                if matches!(intent.kind, Kind::Stop | Kind::Down)
                    && expected.revision.is_none()
                    && current
                        .is_none_or(|p| !p.recovery_required && p.services.is_empty()) =>
            {
                db.transact(|tx| {
                    ensure!(
                        store::live_boot(tx, target.vm, intent.generation, intent.boot)?,
                        "Compose cleanup boot changed"
                    );
                    tx.execute(
                        "UPDATE vm_compose_projects SET recovery_id=NULL,rendered_revision=NULL,rendered_release=NULL
                         WHERE vm=?1 AND project=?2 AND committed IS NULL AND recovery_id IS ?3",
                        rusqlite::params![target.vm, target.project, expected.recovery_id],
                    )?;
                    store::close(tx, intent, "refused", controller.compose_now()?)
                })
            }
            RejectCode::ReconcileRequired if expected.recovery_id.is_some() => db.transact(|db| {
                store::close(
                    db,
                    intent,
                    "compose_recovery_required",
                    controller.compose_now()?,
                )
            }),
            RejectCode::JournalFull
            | RejectCode::Busy
            | RejectCode::UnknownRelease
            | RejectCode::UnknownProject
            | RejectCode::RevisionNotNewer
            | RejectCode::NotCommitted
            | RejectCode::ProjectMismatch
            | RejectCode::ReconcileRequired
            | RejectCode::ProjectLimit
            | RejectCode::VolumeLimit
            | RejectCode::VolumeCollision
            | RejectCode::SecretMissing => {
                db.transact(|db| store::close(db, intent, "refused", controller.compose_now()?))
            }
            _ => Ok(()),
        }
    }

    async fn submit_unsent_compose<C: Clock>(
        &self,
        controller: &super::VmController<C>,
        principal: &str,
        target: &Target,
        intent: &Intent,
        channel: &mut ComposeChannel,
        cancel: &Shutdown,
    ) -> Result<Option<OperationView>> {
        let db = controller.compose_store();
        let current = observe(channel, target, cancel).await?;
        let expected = db
            .transact(|db| store::status(db, principal, target))?
            .ok_or_else(|| anyhow::anyhow!("Compose project unavailable"))?;
        let refusal = if expected.recovery_id.is_some() {
            "compose_recovery_required"
        } else {
            "refused"
        };
        if intent.secret_sent == 0
            && current.as_ref().is_some_and(|v| {
                v.running_operation.is_some()
                    || (v.recovery_required && matches!(intent.kind, Kind::Deploy | Kind::Start))
            })
        {
            db.transact(|db| store::close(db, intent, refusal, controller.compose_now()?))?;
            return Ok(None);
        }
        let guest_revision = current.as_ref().and_then(|view| view.committed_revision);
        if guest_revision != expected.revision
            || (intent.kind != Kind::Deploy
                && expected.revision.is_some()
                && expected.revision != Some(intent.revision))
        {
            ensure!(
                intent.secret_sent == 0,
                "Compose revision changed during secret recovery"
            );
            db.transact(|db| store::close(db, intent, refusal, controller.compose_now()?))?;
            return Ok(None);
        }
        if intent.kind == Kind::Deploy {
            stage(channel, intent, cancel).await?;
        }
        if !self
            .deliver_compose_secrets(
                controller,
                principal,
                target,
                intent,
                expected.revision,
                (channel, cancel),
            )
            .await?
        {
            return Ok(None);
        }
        db.transact(|db| {
            ensure!(
                store::boot(db, principal, target)? == Some(intent.generation),
                "Compose boot changed"
            );
            store::mark_sent(db, intent)
        })?;
        match channel.exchange(cancel, |id| intent.request(id)).await? {
            Resp::ComposeOperationState { operation, .. } => Ok(Some(operation)),
            Resp::ComposeRejected { code, .. } => {
                Self::settle_compose_reject(
                    controller,
                    target,
                    intent,
                    &expected,
                    current.as_ref(),
                    code,
                )?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    async fn await_settled_compose(
        intent: &Intent,
        op: &str,
        mut view: OperationView,
        channel: &mut ComposeChannel,
        cancel: &Shutdown,
    ) -> Result<Option<OperationView>> {
        let until = Instant::now() + Duration::from_mins(2);
        let mut reconciled = false;
        loop {
            ensure!(
                intent.accepts(&view),
                "Compose operation attribution mismatch"
            );
            match view.state {
                OperationState::Succeeded | OperationState::Failed => break,
                OperationState::Ambiguous if !reconciled => {
                    reconciled = true;
                    match channel
                        .exchange(cancel, |id| Req::ComposeReconcile {
                            id,
                            operation_id: op.to_owned(),
                        })
                        .await?
                    {
                        Resp::ComposeOperationState { operation, .. } => view = operation,
                        _ => return Ok(None),
                    }
                }
                OperationState::Running if Instant::now() < until => {
                    sleep(Duration::from_millis(250)).await;
                    match channel
                        .exchange(cancel, |id| Req::ComposeOperation {
                            id,
                            operation_id: op.to_owned(),
                        })
                        .await?
                    {
                        Resp::ComposeOperationState { operation, .. } => view = operation,
                        _ => return Ok(None),
                    }
                }
                _ => return Ok(None),
            }
        }
        ensure!(
            view.stage == OperationStage::Settled,
            "Compose receipt is not settled"
        );
        Ok(Some(view))
    }

    async fn observe_settled_compose(
        intent: &Intent,
        manifest: &Project,
        view: &OperationView,
        target: &Target,
        channel: &mut ComposeChannel,
        cancel: &Shutdown,
    ) -> Result<Option<Option<arx_guest::compose::ProjectView>>> {
        if view.state == OperationState::Succeeded {
            let Some(mut result) = observe(channel, target, cancel).await? else {
                return Ok(None);
            };
            ensure!(
                view.failure.is_none()
                    && !view.restored_previous
                    && success_witness(intent, manifest, &result),
                "Compose project attribution mismatch"
            );
            result.services.retain(|observed| {
                manifest
                    .manifest()
                    .services
                    .iter()
                    .any(|s| s.name == observed.name)
            });
            Ok(Some(Some(result)))
        } else {
            ensure!(
                view.failure.is_some(),
                "Compose terminal failure missing evidence"
            );
            Ok(Some(None))
        }
    }

    fn parse_bound_manifest(intent: &Intent, target: &Target, label: &str) -> Result<Project> {
        let manifest = Project::parse(&intent.bytes)
            .map_err(|_| anyhow::anyhow!("invalid {label} manifest"))?;
        ensure!(
            manifest.id() == target.project && sha256_hex(&intent.bytes) == intent.digest,
            "Compose {label} binding changed"
        );
        Ok(manifest)
    }

    fn needs_deploy_recovery(intent: &Intent, target: &Target, session: &Session) -> bool {
        ((intent.closed.as_deref() == Some("retired_boot") && intent.boot != session.wire_boot)
            || intent
                .receipt
                .as_ref()
                .is_some_and(|r| r.state == OperationState::Failed))
            && intent.target == *target
            && intent.generation == session.generation
            && intent.kind == Kind::Deploy
            && intent.sent
    }

    fn intent_active_for_session(
        db: &crate::store::vm::VmStore,
        principal: &str,
        target: &Target,
        intent: &Intent,
        session: &Session,
    ) -> Result<bool> {
        Ok(intent.receipt.is_none()
            && intent.closed.is_none()
            && intent.target == *target
            && intent.generation == session.generation
            && intent.boot == session.wire_boot
            && db.transact(|db| store::live_boot(db, target.vm, intent.generation, intent.boot))?
            && db.transact(|db| store::boot(db, principal, target))? == Some(intent.generation))
    }

    pub(crate) async fn drive<C: Clock>(
        &self,
        controller: &super::VmController<C>,
        principal: &str,
        key: Id,
        target: &Target,
        session: Arc<Session>,
        cancel: &Shutdown,
    ) -> Result<()> {
        let mut channel = session.channel.lock().await;
        let db = controller.compose_store();
        let Some(mut intent) = db.transact(|db| store::replay(db, principal, key))? else {
            return Ok(());
        };
        if Self::needs_deploy_recovery(&intent, target, &session) {
            return recover_deploy(db, principal, &intent, &session, &mut channel, cancel).await;
        }
        if !Self::intent_active_for_session(db, principal, target, &intent, &session)? {
            return Ok(());
        }
        if !intent.sent && matches!(intent.kind, Kind::Stop | Kind::Down) {
            let Some(current) = Self::rebind_unsent_cleanup(
                controller,
                (principal, key, target),
                &session,
                &mut channel,
                intent,
                cancel,
            )
            .await?
            else {
                return Ok(());
            };
            intent = current;
        }
        let mut manifest = Self::parse_bound_manifest(&intent, target, "enrolled Compose")?;
        let op = hex::encode(intent.id);
        let query = channel
            .exchange(cancel, |id| Req::ComposeOperation {
                id,
                operation_id: op.clone(),
            })
            .await?;
        let view = match query {
            Resp::ComposeOperationState { operation, .. } if intent.sent => operation,
            Resp::ComposeRejected {
                code: RejectCode::UnknownOperation,
                ..
            } if !intent.sent => {
                let Some(operation) = self
                    .submit_unsent_compose(
                        controller,
                        principal,
                        target,
                        &intent,
                        &mut channel,
                        cancel,
                    )
                    .await?
                else {
                    return Ok(());
                };
                operation
            }
            _ => return Ok(()),
        };
        if matches!(intent.kind, Kind::Stop | Kind::Down) && view.revision != intent.revision {
            intent = db.transact(|tx| {
                store::bind_previous_render(tx, &intent, view.revision)?;
                let rebound = store::replay(tx, principal, key)?
                    .ok_or_else(|| anyhow::anyhow!("Compose cleanup missing"))?;
                ensure!(rebound.accepts(&view), "Compose cleanup receipt mismatch");
                Ok(rebound)
            })?;
            manifest = Self::parse_bound_manifest(&intent, target, "rendered")?;
        }
        let Some(view) =
            Self::await_settled_compose(&intent, &op, view, &mut channel, cancel).await?
        else {
            return Ok(());
        };
        let Some(observed) =
            Self::observe_settled_compose(&intent, &manifest, &view, target, &mut channel, cancel)
                .await?
        else {
            return Ok(());
        };
        db.transact(|db| {
            ensure!(
                store::boot(db, principal, target)? == Some(intent.generation),
                "Compose boot changed"
            );
            store::settle(
                db,
                &intent,
                &view,
                observed.as_ref(),
                controller.compose_now()?,
            )
        })
    }
}

fn apply_recovered_deploy(
    tx: &rusqlite::Connection,
    state: &ProjectStatus,
    intent: &Intent,
    observed: Option<&arx_guest::compose::ProjectView>,
    operation: Option<&arx_guest::compose::OperationView>,
) -> Result<()> {
    let revision = observed.and_then(|p| p.committed_revision);
    // A terminal failure (or trimmed journal) says nothing about first-Deploy
    // residue. Keep its candidate binding until the guest proves cleanup.
    if revision != Some(intent.revision)
        && observed.is_some_and(|view| {
            view.recovery_required
                || view
                    .services
                    .iter()
                    .any(|service| service.revision == Some(intent.revision))
                || (revision.is_none()
                    && (!view.services.is_empty() || view.observation != Observation::Live))
        })
    {
        return Ok(());
    }
    let Some(operation) = operation else {
        // Unknown can mean never journaled or trimmed after promotion. Verify
        // the committed revision on the same disk before classifying it.
        if revision == state.revision {
            if intent.receipt.is_some() {
                store::clear_recovery(tx, intent)?;
            } else {
                store::retire_unapplied(tx, intent)?;
            }
        } else if let Some(observed) = observed.filter(|_| revision == Some(intent.revision)) {
            store::recover_committed(tx, intent, observed, None)?;
        }
        return Ok(());
    };
    match operation.state {
        OperationState::Succeeded
            if operation.failure.is_none()
                && !operation.restored_previous
                && revision == Some(intent.revision) =>
        {
            store::recover_committed(
                tx,
                intent,
                observed.expect("committed revision observed"),
                Some(operation),
            )?;
        }
        OperationState::Failed if operation.failure.is_some() && revision == state.revision => {
            store::clear_recovery(tx, intent)?;
        }
        _ => {}
    }
    Ok(())
}

// Recover only the committed release pointer; the retired request remains historical.
async fn recover_deploy(
    db: &crate::store::vm::VmStore,
    principal: &str,
    intent: &Intent,
    session: &Session,
    channel: &mut ComposeChannel,
    cancel: &Shutdown,
) -> Result<()> {
    let current = |tx: &rusqlite::Connection| -> Result<ProjectStatus> {
        let state = store::status(tx, principal, &intent.target)?
            .ok_or_else(|| anyhow::anyhow!("Compose project unavailable"))?;
        ensure!(
            state.recovery_id == Some(intent.id)
                && store::boot(tx, principal, &intent.target)? == Some(intent.generation)
                && store::live_boot(tx, intent.target.vm, intent.generation, session.wire_boot)?,
            "Compose recovery boot changed"
        );
        Ok(state)
    };
    db.transact(|tx| current(tx))?;
    let mut reply = channel
        .exchange(cancel, |id| Req::ComposeOperation {
            id,
            operation_id: hex::encode(intent.id),
        })
        .await?;
    if let Resp::ComposeOperationState { operation, .. } = &reply
        && intent.accepts(operation)
        && operation.state == OperationState::Ambiguous
    {
        reply = channel
            .exchange(cancel, |id| Req::ComposeReconcile {
                id,
                operation_id: hex::encode(intent.id),
            })
            .await?;
    }
    let operation = match reply {
        Resp::ComposeOperationState { operation, .. }
            if intent.accepts(&operation) && operation.stage == OperationStage::Settled =>
        {
            Some(operation)
        }
        Resp::ComposeRejected {
            code: RejectCode::UnknownOperation,
            ..
        } => None,
        Resp::ComposeOperationState { operation, .. }
            if intent.accepts(&operation) && operation.state == OperationState::Ambiguous =>
        {
            observe(channel, &intent.target, cancel).await?;
            return Ok(());
        }
        _ => return Ok(()),
    };
    let observed = observe(channel, &intent.target, cancel).await?;
    if observed
        .as_ref()
        .is_some_and(|p| p.running_operation.is_some())
    {
        return Ok(());
    }
    db.transact(|tx| {
        let state = current(tx)?;
        apply_recovered_deploy(tx, &state, intent, observed.as_ref(), operation.as_ref())
    })
}

fn success_witness(intent: &Intent, manifest: &Project, result: &ProjectView) -> bool {
    use arx_guest::compose::{HealthState, ServiceState};
    (result.committed_revision == Some(intent.revision)
        || (matches!(intent.kind, Kind::Stop | Kind::Down) && result.committed_revision.is_none()))
        && result.desired == intent.kind.desired()
        && result.observation == Observation::Live
        && !result.recovery_required
        && result.running_operation.is_none()
        && match result.desired {
            Desired::Started => {
                let specs = &manifest.manifest().services;
                result.services.len() == specs.len()
                    && specs.iter().all(|spec| {
                        result.services.iter().any(|service| {
                            service.name == spec.name
                                && service.revision == Some(intent.revision)
                                && service.state == ServiceState::Running
                                && matches!(
                                    service.health,
                                    HealthState::Healthy | HealthState::None
                                )
                        })
                    })
            }
            Desired::Stopped => result.services.iter().all(|s| {
                matches!(
                    s.state,
                    ServiceState::Exited
                        | ServiceState::Created
                        | ServiceState::Dead
                        | ServiceState::Removing
                )
            }),
            Desired::Down => result.services.is_empty(),
            Desired::None => false,
        }
}

fn service_name(name: &str) -> bool {
    name.len() <= 16 && is_project_id(name)
}

/// While an ingress is active or its cleanup is uncertain, a new revision
/// may reuse each published port only for the same enrolled service.
pub(crate) fn deployment_preserves_routes(
    db: &rusqlite::Connection,
    request: &Mutation,
) -> Result<bool> {
    let Some(release) = request.release.filter(|_| request.kind == Kind::Deploy) else {
        return Ok(true);
    };
    let conflicts: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM vm_publication p JOIN vm_publication_hosts h ON h.publication=p.singleton
         JOIN vm_compose_releases r ON r.vm=p.vm AND r.project=h.project_id AND r.id=?3
         WHERE p.vm=?1 AND h.project_id=?2 AND NOT EXISTS (
             SELECT 1 FROM json_each(CAST(r.manifest AS TEXT),'$.services') s WHERE s.key=h.service_index
             AND json_extract(s.value,'$.name')=h.service AND json_type(s.value,'$.http_port')='integer'))",
        rusqlite::params![request.target.vm,request.target.project,release], |r| r.get(0))?;
    Ok(!conflicts)
}

async fn observe(
    channel: &mut ComposeChannel,
    target: &Target,
    cancel: &Shutdown,
) -> Result<Option<ProjectView>> {
    match channel
        .exchange(cancel, |id| Req::ComposeStatus {
            id,
            project_id: target.project.clone(),
        })
        .await?
    {
        Resp::ComposeRejected {
            code: RejectCode::UnknownProject,
            ..
        } => Ok(None),
        Resp::ComposeProjectStatus { project, .. }
            if project.project_id == target.project && project.services.len() <= 128 && {
                let mut names = std::collections::BTreeSet::new();
                project
                    .services
                    .iter()
                    .all(|s| service_name(&s.name) && names.insert(&s.name))
            } =>
        {
            Ok(Some(project))
        }
        _ => anyhow::bail!("invalid Compose status observation"),
    }
}

async fn stage(channel: &mut ComposeChannel, intent: &Intent, cancel: &Shutdown) -> Result<()> {
    let total = u32::try_from(intent.bytes.len())?;
    let chunks = u32::try_from(intent.bytes.len().div_ceil(STAGE_CHUNK))?;
    let digest = &intent.digest;
    let Resp::ComposeStageProgress {
        digest: echo,
        received_bytes,
        next_index,
        ..
    } = channel
        .exchange(cancel, |id| Req::ComposeStageBegin {
            id,
            digest: digest.clone(),
            total_bytes: total,
            chunks,
        })
        .await?
    else {
        anyhow::bail!("Compose staging refused")
    };
    ensure!(echo == *digest, "Compose staging digest mismatch");
    if (received_bytes, next_index) != (total, chunks) {
        ensure!(
            (received_bytes, next_index) == (0, 0),
            "Compose staging boundary mismatch"
        );
        let mut received = 0;
        for (index, bytes) in intent.bytes.chunks(STAGE_CHUNK).enumerate() {
            let index = u32::try_from(index)?;
            received += u32::try_from(bytes.len())?;
            ensure!(
                matches!(channel.exchange(cancel, |id| Req::ComposeStageChunk {
                id, digest:digest.clone(), index, data:encode_base64(bytes),
            }).await?, Resp::ComposeStageProgress { digest:echo, received_bytes, next_index, .. }
                if echo == *digest && received_bytes == received && next_index == index + 1),
                "Compose staging progress mismatch"
            );
        }
    }
    ensure!(
        matches!(channel.exchange(cancel, |id| Req::ComposeStageCommit { id, digest:digest.clone() }).await?,
        Resp::ComposeReleaseStaged { digest:echo, project_id, .. } if echo == *digest && project_id == intent.target.project),
        "Compose staged release mismatch"
    );
    Ok(())
}
