//! Service facade for installed storage. Writer sessions stay on one custody thread.
#![forbid(unsafe_code)]

mod anchor;
mod descriptors;
pub(in crate::vm::linux_storage) mod helper;
mod pins;
pub(in crate::vm::linux_storage) mod recovery;
mod session;
#[cfg(test)]
mod tests;
mod turnover;
pub(in crate::vm::linux_storage) use session::no_open_attempt;
#[cfg(test)]
pub(crate) use tests::test_custody_pins;

pub(crate) use pins::{
    BackingPins, DirectoryPins, OuterPins, ProbePins, StageCustodyPins, TrimPins,
};

use self::{
    descriptors::{Held, ObservedRoles},
    session::{WriterBinding, serve},
};
use super::{
    AllocatorIssuer, Closed, EnforcedGroupQuota, ProfilePins, StorageFactory, TrimPolicy,
    UNCONFIRMED, require_view,
};
use crate::{store::vm::VmStore, vm::Id};
use anyhow::{Result, anyhow};
use rusqlite::Connection;
use std::{
    os::fd::{AsFd, OwnedFd},
    sync::{Arc, Mutex, OnceLock, Weak, mpsc},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Host observations only. Store, writer and scope authority stay in custody.
pub(crate) struct HostStorageProducers {
    allocator: Box<dyn AllocatorIssuer + Send>,
    // Held for the confined quota transport in Step 3e.
    _group_quota: Box<dyn EnforcedGroupQuota + Send>,
    trim: Box<dyn TrimPolicy + Send>,
}

/// Owned roles delivered by protected manager activation. The caller cannot
/// substitute a path for any of these descriptors.
pub(crate) struct ManagerStorageRoles {
    pub(crate) descriptors: Vec<OwnedFd>,
    pub(crate) writer_manager: OwnedFd,
}

pub(crate) use helper::writer_entry;
pub(in crate::vm::linux_storage) use recovery::RecoveryJournal;

impl HostStorageProducers {
    pub(crate) const fn stock() -> Option<(ManagerStorageRoles, Self)> {
        None
    }
}

pub(crate) struct InstalledStorageCustody {
    pending: Mutex<Option<Held>>,
    bound: OnceLock<Bound>,
    descriptors: Weak<ObservedRoles>,
    endpoint: [u8; 32],
}

struct Bound {
    writer: WriterBinding,
    store: Arc<VmStore>,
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
        let held = Held::open(profile, names, roles, pins, producers)?;
        held.qualify_volume()?;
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
            descriptors: Arc::downgrade(&held.descriptors),
            pending: Mutex::new(Some(held)),
            bound: OnceLock::new(),
            endpoint,
        })
    }

    /// P1: use the shared store. A failed bind consumes this custody incarnation.
    pub(crate) fn bind_store(&self, store: Arc<VmStore>) -> Result<()> {
        self.bind_store_with_recovery(store, None)
    }

    pub(in crate::vm::linux_storage) fn bind_store_with_recovery(
        &self,
        store: Arc<VmStore>,
        journal: Option<Box<dyn RecoveryJournal>>,
    ) -> Result<()> {
        let held = self
            .pending
            .lock()
            .map_err(|_| UNCONFIRMED)?
            .take()
            .ok_or(UNCONFIRMED)?;
        let (ready, startup) = mpsc::sync_channel(1);
        let by = Instant::now() + TIMEOUT;
        let worker_store = Arc::clone(&store);
        std::thread::Builder::new()
            .name("arx-storage-custody".into())
            .spawn(move || {
                serve(&held, &worker_store, journal.as_deref(), &ready, by);
            })?;
        let binding = startup
            .recv_timeout(by.saturating_duration_since(Instant::now()))
            .map_err(|_| UNCONFIRMED)??;
        self.bound
            .set(Bound {
                writer: binding,
                store,
            })
            .map_err(|_| UNCONFIRMED)?;
        Ok(())
    }

    pub(crate) fn writer_identity(&self) -> Option<[u8; 32]> {
        self.bound.get().map(|bound| bound.writer.identity)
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
    ) -> Result<([u8; 32], [u8; 32], Option<u64>)> {
        let by = Instant::now() + TIMEOUT;
        if let Some(bound) = self.bound.get() {
            if let Some(db) = db {
                bound.writer.check(db)?;
            } else {
                bound.store.read_only(|db| bound.writer.check(db))?;
            }
        } else if self.pending.lock().map_err(|_| UNCONFIRMED)?.is_none() {
            return Err(UNCONFIRMED.into());
        }
        let sample = self.descriptors.upgrade().ok_or(UNCONFIRMED)?.observe()?;
        if sample.endpoint != self.endpoint || Instant::now() >= by {
            return Err(UNCONFIRMED.into());
        }
        Ok((sample.mount, sample.endpoint, sample.free))
    }

    pub(crate) fn probe(&self, _bytes: u64, _objects: u64) -> Result<()> {
        self.bound.get().ok_or(UNCONFIRMED)?;
        Err(anyhow!("storage probe custody unavailable"))
    }
}
