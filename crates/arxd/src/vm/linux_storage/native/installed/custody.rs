//! Service facade for installed storage. Writer sessions stay on one custody thread.
#![forbid(unsafe_code)]

mod descriptors;
mod pins;
mod session;
#[cfg(test)]
mod tests;
pub(in crate::vm::linux_storage) use session::no_open_attempt;
#[cfg(test)]
pub(crate) use tests::test_custody_pins;

pub(crate) use pins::{
    BackingPins, DirectoryPins, OuterPins, ProbePins, StageCustodyPins, TrimPins,
};

use self::{
    descriptors::Held,
    session::{Observation, Request, WriterBinding, serve},
};
use super::{
    AllocatorIssuer, Closed, EnforcedGroupQuota, HeldRoles, StorageFactory, TrimPolicy,
    UNCONFIRMED, require_view,
};
use crate::{store::vm::VmStore, vm::Id};
use anyhow::Result;
use std::{
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc, Mutex, OnceLock,
        mpsc::{self, Receiver, SyncSender},
    },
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

impl HostStorageProducers {
    pub(crate) const fn stock() -> Option<Self> {
        None
    }
}

pub(crate) struct InstalledStorageCustody {
    pending: Mutex<Option<Held>>,
    bound: OnceLock<(WriterBinding, SyncSender<Request>)>,
    endpoint: [u8; 32],
}

impl InstalledStorageCustody {
    /// P0: qualify the allocator and read-only quota view without a store or route.
    pub(crate) fn qualify(
        workspace: OwnedFd,
        roles: HeldRoles,
        pins: StageCustodyPins,
        producers: Option<HostStorageProducers>,
    ) -> Result<Self, Closed> {
        let producers = producers.ok_or(Closed::AllocatorUnavailable)?;
        let held = Held::open(workspace, roles, pins, producers)?;
        let factory = StorageFactory::open(
            held.roles.profile(),
            held.roles.pinned(held.workspace.as_fd()),
            &session::UnboundIssuer,
            Some(&*held.producers.allocator),
        )?;
        factory.qualify_allocator()?;
        require_view(held.view.as_fd(), &held.roles.profile().enrollment)
            .map_err(|_| Closed::Roles)?;
        let endpoint = held.observe().map_err(|_| Closed::Roles)?.endpoint;
        Ok(Self {
            pending: Mutex::new(Some(held)),
            bound: OnceLock::new(),
            endpoint,
        })
    }

    /// P1: use the shared store. A failed bind consumes this custody incarnation.
    pub(crate) fn bind_store(&self, store: Arc<VmStore>) -> Result<()> {
        let held = self
            .pending
            .lock()
            .map_err(|_| UNCONFIRMED)?
            .take()
            .ok_or(UNCONFIRMED)?;
        let (send, requests) = mpsc::sync_channel(1);
        let (ready, startup) = mpsc::sync_channel(1);
        let by = Instant::now() + TIMEOUT;
        std::thread::Builder::new()
            .name("arx-storage-custody".into())
            .spawn(move || {
                serve(&held, &store, requests, ready, by);
            })?;
        let binding = receive(&startup, by)?;
        self.bound.set((binding, send)).map_err(|_| UNCONFIRMED)?;
        Ok(())
    }

    pub(crate) fn writer_identity(&self) -> Option<[u8; 32]> {
        self.bound.get().map(|(binding, _)| binding.identity)
    }

    pub(crate) fn writer_epoch_id(&self) -> Option<Id> {
        self.writer_identity().map(|digest| {
            let mut id = [0; 16];
            id.copy_from_slice(&digest[..16]);
            id
        })
    }

    pub(crate) fn endpoint_identity(&self) -> Result<[u8; 32]> {
        let endpoint = self.observe()?.endpoint;
        if endpoint != self.endpoint {
            return Err(UNCONFIRMED.into());
        }
        Ok(endpoint)
    }

    pub(crate) fn workspace_observation(&self) -> Result<([u8; 32], Option<u64>)> {
        let observed = self.observe()?;
        Ok((observed.mount, observed.free))
    }

    fn observe(&self) -> Result<Observation> {
        if let Some((_, thread)) = self.bound.get() {
            return request(thread, |by, reply| Request::Observe { by, reply });
        }
        self.pending
            .lock()
            .map_err(|_| UNCONFIRMED)?
            .as_ref()
            .ok_or(UNCONFIRMED)?
            .observe()
    }

    pub(crate) fn probe(&self, bytes: u64, objects: u64) -> Result<()> {
        let (_, thread) = self.bound.get().ok_or(UNCONFIRMED)?;
        request(thread, |by, reply| Request::Probe {
            by,
            reply,
            bytes,
            objects,
        })
    }
}

fn request<T>(
    thread: &SyncSender<Request>,
    make: impl FnOnce(Instant, SyncSender<Result<T>>) -> Request,
) -> Result<T> {
    let by = Instant::now() + TIMEOUT;
    let (reply, result) = mpsc::sync_channel(1);
    thread.try_send(make(by, reply)).map_err(|_| UNCONFIRMED)?;
    receive(&result, by)
}

fn receive<T>(result: &Receiver<Result<T>>, by: Instant) -> Result<T> {
    result
        .recv_timeout(by.saturating_duration_since(Instant::now()))
        .map_err(|_| UNCONFIRMED)?
}
