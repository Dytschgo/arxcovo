//! Service facade for installed storage. Writer sessions stay on one custody thread.
#![forbid(unsafe_code)]

mod anchor;
mod descriptors;
pub(in crate::vm::linux_storage) mod helper;
mod journal;
mod pins;
mod qualifier;
pub(in crate::vm::linux_storage) mod recovery;
mod session;
pub(in crate::vm) use session::GateClosed;
mod settlement;
mod store_recovery;
#[cfg(test)]
mod tests;
mod turnover;
pub(in crate::vm::linux_storage) use session::no_open_attempt;
#[cfg(test)]
pub(in crate::vm::linux_storage) use session::run_interrupted_recovery;
#[cfg(test)]
pub(crate) use tests::test_custody_pins;

pub(crate) use pins::{
    BackingPins, DirectoryPins, OuterPins, ProbePins, StageCustodyPins, TrimPins,
};
pub(crate) use qualifier::{QualifierBudget, QualifierPins, derived_budget};

use self::{
    descriptors::{Held, ObservedRoles},
    session::{Call, CloneGrantSource, PublishedWriter, Request, WriterGrantCell, serve},
};
use super::{
    AllocatorIssuer, Closed, ProfilePins, StorageFactory, TrimPolicy, UNCONFIRMED, require_view,
};
use crate::{
    mcp::vm::linux_test_run::OfflineTestVm,
    service::linux_test_installed::{clock::PairedClock, release::QualificationRun},
    store::vm::{
        VmStore,
        installed_linux::{InstalledScope, PreparedCloneCustody},
        linux_committed::proof::CommittedClone,
    },
    vm::{
        HostObservation, Id, InstalledCreatePlan, Resources,
        linux_installed::{CatalogBinding, QualifierHandle, StorageSettlement},
        linux_storage::clone::enrollment::LiveProvisioning,
    },
};
use anyhow::{Result, ensure};
use rusqlite::Connection;
use std::{
    fs::File,
    os::fd::{AsFd, OwnedFd},
    path::Path,
    sync::{Arc, Mutex, OnceLock, Weak, mpsc},
    time::{Duration, Instant},
};

/// One custody step: a single observation, manager call or writer frame.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Bootstrap or create admission: launch, prepare, one independent volume
/// observation and bind. Each wire call inside keeps its own 5 s lease.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
/// Probe qualification: two writer launches and every flat probe effect.
const QUALIFY_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

struct QualificationRequest {
    run: QualificationRun,
    host: HostObservation,
    resources: Resources,
    golden: CatalogBinding,
    recipe: [u8; 32],
}

/// Host observations only. Store, writer and scope authority stay in custody.
pub(crate) struct HostStorageProducers {
    allocator: Box<dyn AllocatorIssuer + Send>,
    trim: Box<dyn TrimPolicy + Send>,
}

/// Owned roles delivered by protected manager activation. The caller cannot
/// substitute a path for any of these descriptors.
pub(crate) struct ManagerStorageRoles {
    pub(crate) descriptors: Vec<OwnedFd>,
    pub(crate) writer_manager: OwnedFd,
    /// Census and hard bound attested by the protected volume provisioner.
    pub(in crate::vm::linux_storage) provisioning: LiveProvisioning,
}

pub(crate) use helper::{manager_entry, observer_entry, p0_entry, writer_entry};

pub(crate) struct InstalledStorageCustody {
    #[cfg(test)]
    pub(in crate::vm) grant_requests: std::sync::atomic::AtomicUsize,
    pending: Mutex<Option<(Held, OwnedFd)>>,
    bound: OnceLock<Bound>,
    descriptors: Weak<ObservedRoles>,
    endpoint: [u8; 32],
}

struct Bound {
    writer: PublishedWriter,
    store: Arc<VmStore>,
    requests: mpsc::SyncSender<Call>,
}

impl InstalledStorageCustody {
    /// P0: qualify the allocator and read-only quota view without a store or route.
    pub(crate) fn qualify(
        profile: &ProfilePins,
        names: (&str, Option<&str>),
        pins: StageCustodyPins,
        activation: Option<(ManagerStorageRoles, HostStorageProducers)>,
    ) -> Result<Self, Closed> {
        let (roles, producers) = activation.ok_or(Closed::AllocatorUnavailable)?;
        rustix::io::fcntl_setfd(&roles.writer_manager, rustix::io::FdFlags::CLOEXEC)
            .map_err(|_| Closed::Roles)?;
        let held = Held::open(profile, names, roles.descriptors, pins, producers)?;
        held.qualify_volume(&roles.provisioning)?;
        let factory = StorageFactory::open(
            held.descriptors.roles.profile(),
            held.descriptors
                .roles
                .pinned(held.descriptors.workspace.as_fd()),
            &session::UnboundIssuer,
            Some(&*held.producers.allocator),
        )?;
        factory.qualify_allocator()?;
        require_view(
            held.descriptors.view.as_fd(),
            &held.descriptors.roles.profile().enrollment,
        )
        .map_err(|_| Closed::Roles)?;
        let endpoint = held
            .descriptors
            .observe()
            .map_err(|_| Closed::Roles)?
            .endpoint;
        Ok(Self {
            #[cfg(test)]
            grant_requests: std::sync::atomic::AtomicUsize::default(),
            descriptors: Arc::downgrade(&held.descriptors),
            pending: Mutex::new(Some((held, roles.writer_manager))),
            bound: OnceLock::new(),
            endpoint,
        })
    }

    /// P1: use the shared store. A failed bind consumes this custody incarnation.
    pub(crate) fn bind_store(
        &self,
        store: Arc<VmStore>,
        scope: InstalledScope,
        clock: Arc<PairedClock>,
    ) -> Result<()> {
        let (held, manager) = self
            .pending
            .lock()
            .map_err(|_| UNCONFIRMED)?
            .take()
            .ok_or(UNCONFIRMED)?;
        let (ready, startup) = mpsc::sync_channel(1);
        let (requests, queue) = mpsc::sync_channel(1);
        let writer = PublishedWriter::default();
        let worker_writer = writer.clone();
        let by = Instant::now() + STARTUP_TIMEOUT;
        let worker_store = Arc::clone(&store);
        std::thread::Builder::new()
            .name("arx-storage-custody".into())
            .spawn(move || {
                serve(
                    &held,
                    manager,
                    &worker_store,
                    (&scope, &clock),
                    (&ready, &queue, &worker_writer),
                    by,
                );
            })?;
        startup
            .recv_timeout(by.saturating_duration_since(Instant::now()))
            .map_err(|_| UNCONFIRMED)??;
        self.bound
            .set(Bound {
                writer,
                store,
                requests,
            })
            .map_err(|_| UNCONFIRMED)?;
        Ok(())
    }

    pub(crate) fn writer_identity(&self) -> Option<[u8; 32]> {
        self.bound.get()?.writer.bootstrap_identity()
    }

    pub(crate) fn writer_epoch_id(&self) -> Option<Id> {
        self.writer_identity().map(|digest| {
            let mut id = [0; 16];
            id.copy_from_slice(&digest[..16]);
            id
        })
    }

    /// Read one descriptor sample and verify the writer using the caller's snapshot.
    /// Descriptors live with the worker, but this read never queues behind a writer request.
    pub(crate) fn observation(
        &self,
        db: Option<&Connection>,
    ) -> Result<([u8; 32], [u8; 32], Option<crate::vm::Capacity>)> {
        let by = Instant::now() + TIMEOUT;
        if let Some(bound) = self.bound.get() {
            let binding = bound.writer.observed()?;
            if let Some(db) = db {
                binding.check(db)?;
            } else {
                bound.store.read_only(|db| binding.check(db))?;
            }
        } else if self.pending.lock().map_err(|_| UNCONFIRMED)?.is_none() {
            return Err(UNCONFIRMED.into());
        }
        let sample = self.descriptors.upgrade().ok_or(UNCONFIRMED)?.observe()?;
        if sample.endpoint != self.endpoint || Instant::now() >= by {
            return Err(UNCONFIRMED.into());
        }
        Ok((sample.mount, sample.endpoint, sample.capacity))
    }

    /// P3 only (ADR 0100 Step 3c-2): the cell that always holds the current writer
    /// session's grant. Refuses before P1.
    pub(in crate::vm) fn writer_grants(&self) -> Result<Arc<WriterGrantCell>> {
        #[cfg(test)]
        self.grant_requests
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        ensure!(bound.writer.bootstrap_identity().is_some(), UNCONFIRMED);
        Ok(Arc::new(WriterGrantCell::new(bound.writer.clone())))
    }

    /// P3 only (ADR 0100 Step 3c-2 and its X05 and X06 addenda): the production qualifier
    /// custody. It covers the service's held `directory`, this incarnation's P1 writer and the
    /// staged QEMU, SeaBIOS and bootstrap assets that `pins` names beneath a duplicate of P0's
    /// held guest asset anchor. Refuses before P0 and P1, on any unverified asset, on a staged
    /// budget that differs from the derived one and on a QEMU closure that differs from the
    /// QEMU pin.
    pub(crate) fn qualifier(
        self: &Arc<Self>,
        directory: &Path,
        pins: QualifierPins,
    ) -> Result<QualifierHandle> {
        let [_, _, anchor] = self.guest_directories()?;
        self.qualifier_with_anchor(directory, anchor, pins)
    }

    /// [`Self::qualifier`] over the held asset `anchor`.
    fn qualifier_with_anchor(
        self: &Arc<Self>,
        directory: &Path,
        anchor: OwnedFd,
        pins: QualifierPins,
    ) -> Result<QualifierHandle> {
        let writer = self.writer_identity().ok_or(UNCONFIRMED)?;
        self.current_writer(writer)?;
        Ok(QualifierHandle(Arc::new(
            qualifier::CustodyQualifier::hold(
                Arc::downgrade(self),
                directory,
                writer,
                anchor,
                pins,
            )?,
        )))
    }

    /// The attempt of the one `issued` qualifier anchor row, if any (ADR 0100 X06 contract 4,
    /// P3 readiness). Refuses before P1.
    pub(crate) fn qualifier_anchor_outstanding(&self) -> Result<Option<[u8; 16]>> {
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        bound
            .store
            .read_only(|db| crate::store::vm::linux_test::qualifier_anchor::outstanding(db))
    }

    /// The current writer session still passes its store check, under this incarnation's P1
    /// writer identity `expected`.
    fn current_writer(&self, expected: [u8; 32]) -> Result<()> {
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        ensure!(
            bound.writer.bootstrap_identity() == Some(expected),
            UNCONFIRMED
        );
        let binding = bound.writer.get()?;
        bound.store.read_only(|db| binding.check(db))
    }

    pub(crate) fn settlement(self: &Arc<Self>) -> Arc<dyn StorageSettlement> {
        Arc::new(Settlement(Arc::downgrade(self)))
    }

    pub(crate) fn qualify_probe(
        &self,
        run: QualificationRun,
        host: HostObservation,
        resources: Resources,
        golden: CatalogBinding,
        recipe: [u8; 32],
    ) -> Result<()> {
        self.request_within(QUALIFY_PROBE_TIMEOUT, |done| {
            Request::Qualify(
                Box::new(QualificationRequest {
                    run,
                    host,
                    resources,
                    golden,
                    recipe,
                }),
                done,
            )
        })
    }

    pub(crate) fn create_session(
        &self,
        request: &crate::vm::InstalledCreateRequest,
        authority: crate::service::linux_test_installed::runtime::CreateAuthority,
    ) -> Result<Arc<dyn crate::store::vm::installed_linux::CreateSession>> {
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        let input = session::create::Input {
            store: bound.store.clone(),
            disk: request.disk,
            golden: request.golden,
        };
        let session = self.request_within(STARTUP_TIMEOUT, |done| {
            Request::Admit(Box::new(input), authority, done)
        })?;
        Ok(session)
    }

    pub(crate) async fn prepare_clone(
        &self,
        plan: InstalledCreatePlan,
        grants: CloneGrantSource,
    ) -> Result<PreparedCloneCustody> {
        let (done, reply) = tokio::sync::oneshot::channel();
        let by = self.submit(Request::Prepare(Box::new(plan), grants, done))?;
        tokio::time::timeout_at(by.into(), reply)
            .await
            .map_err(|_| UNCONFIRMED)?
            .map_err(|_| UNCONFIRMED)?
    }

    /// The controller holds storage admission across this call and the epoch commit.
    pub(crate) fn open_restart_media(&self, committed: &CommittedClone) -> Result<(File, File)> {
        let writer = &self.bound.get().ok_or(UNCONFIRMED)?.writer;
        ensure!(writer.bootstrap_identity().is_some(), UNCONFIRMED);
        let binding = writer.get()?;
        let files = self
            .request(|done| Request::Restart(Box::new(committed.clone()), binding, done))
            .map_err(|_| UNCONFIRMED)?;
        ensure!(writer.get()? == binding, UNCONFIRMED);
        Ok(files)
    }

    pub(in crate::vm) fn guest_files(
        &self,
        committed: CommittedClone,
        boot: crate::store::vm::linux_test::BootEpoch,
        by: Instant,
    ) -> Result<[File; 3]> {
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        let binding = bound.writer.get()?;
        let files = self.guest_request(by, |begin, done| {
            Request::Birth(Box::new(committed), binding, boot, begin, done)
        })?;
        ensure!(
            bound.writer.get()? == binding && Instant::now() < by,
            UNCONFIRMED
        );
        Ok(files)
    }

    /// ADR 0101 B08-B: the fs-verity measurement of the recorded seed, measured by
    /// the authenticated writer. The supervisor passes identifiers only, never a
    /// path, and receives 32 bytes, never a descriptor. No row is written.
    pub(in crate::vm) fn measure_seed(
        &self,
        committed: CommittedClone,
        boot: crate::store::vm::linux_test::BootEpoch,
        generation: Id,
        seed: crate::vm::paths::FileIdentity,
        size: u64,
        by: Instant,
    ) -> Result<[u8; 32]> {
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        let binding = bound.writer.get()?;
        let effect = helper::effect_wire::Effect::MeasureSeed {
            generation,
            volume: seed.volume,
            file: seed.file,
            size,
        };
        // Malformed identifiers refuse here, before the queue and the writer link.
        ensure!(effect.seed_identifiers_valid(), UNCONFIRMED);
        let verity = self.guest_request(by, |begin, done| {
            Request::MeasureSeed(Box::new(committed), binding, boot, effect, begin, done)
        })?;
        ensure!(
            verity != [0; 32] && bound.writer.get()? == binding && Instant::now() < by,
            UNCONFIRMED
        );
        Ok(verity)
    }

    pub(in crate::vm) fn owns_store(&self, store: &Arc<VmStore>) -> bool {
        self.bound
            .get()
            .is_some_and(|bound| Arc::ptr_eq(&bound.store, store))
    }

    /// Keep the caller's generation and release guards until the worker has
    /// finished, even if the request deadline expires during the sweep.
    pub(in crate::vm) fn dispose_guest(
        &self,
        offline: OfflineTestVm,
        cutoff: Instant,
    ) -> Result<bool> {
        let binding = self.bound.get().ok_or(UNCONFIRMED)?.writer.get()?;
        let (gone, settled) = self.guest_request(cutoff, |begin, done| {
            Request::Dispose(offline, binding, begin, done)
        })?;
        Ok(gone && settled)
    }

    // A queued request cannot execute unless the receiver rendezvous succeeds.
    // Once accepted the worker owns the deadline. Drain it before releasing
    // either authorization, including on a missed reply deadline.
    fn guest_request<T>(
        &self,
        cutoff: Instant,
        make: impl FnOnce(mpsc::SyncSender<()>, mpsc::SyncSender<Result<T>>) -> Request,
    ) -> Result<T> {
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        let by = cutoff.min(Instant::now() + TIMEOUT);
        ensure!(Instant::now() < by, UNCONFIRMED);
        let (begin, accepted) = mpsc::sync_channel(0);
        let (done, reply) = mpsc::sync_channel(1);
        let request = make(begin, done);
        bound
            .requests
            .try_send(Call { by, request })
            .map_err(|_| UNCONFIRMED)?;
        accepted
            .recv_timeout(by.saturating_duration_since(Instant::now()))
            .map_err(|_| UNCONFIRMED)?;
        let result = reply.recv().map_err(|_| UNCONFIRMED)??;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok(result)
    }

    fn request<T>(
        &self,
        request: impl FnOnce(mpsc::SyncSender<Result<T>>) -> Request,
    ) -> Result<T> {
        self.request_within(TIMEOUT, request)
    }

    /// The worker checks every step of the workflow against this same deadline.
    fn request_within<T>(
        &self,
        timeout: Duration,
        request: impl FnOnce(mpsc::SyncSender<Result<T>>) -> Request,
    ) -> Result<T> {
        let (done, reply) = mpsc::sync_channel(1);
        let by = self.submit_within(timeout, request(done))?;
        reply
            .recv_timeout(by.saturating_duration_since(Instant::now()))
            .map_err(|_| UNCONFIRMED)?
    }

    fn submit(&self, request: Request) -> Result<Instant> {
        self.submit_within(TIMEOUT, request)
    }

    fn submit_within(&self, timeout: Duration, request: Request) -> Result<Instant> {
        let bound = self.bound.get().ok_or(UNCONFIRMED)?;
        let by = Instant::now() + timeout;
        bound
            .requests
            .try_send(Call { by, request })
            .map_err(|_| UNCONFIRMED)?;
        Ok(by)
    }
}

struct Settlement(Weak<InstalledStorageCustody>);

impl StorageSettlement for Settlement {
    fn settled(&self, offline: &OfflineTestVm) -> (bool, bool) {
        self.0
            .upgrade()
            .and_then(|custody| {
                custody
                    .request(|done| Request::Receipt(*offline, done))
                    .ok()
                    .map(|yes| (yes, yes))
            })
            .unwrap_or((false, false))
    }
}
