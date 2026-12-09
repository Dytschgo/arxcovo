#![cfg_attr(not(test), allow(dead_code))]

mod guest;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) mod native;
#[cfg(test)]
mod tests;
mod worker;

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf},
    sync::{Mutex as AsyncMutex, MutexGuard, watch},
    time::{Instant, timeout_at},
};

use super::qmp::Qmp;
use crate::mcp::vm::linux_test_run::{
    BootIdentity, GracefulStop, LiveBoot, OfflineTestVm, ReadinessChallenge, ReadinessWitness,
    ReleaseEvidence, StorageRelease, TestVmLiveBackend,
};
use guest::Guest;
use worker::{Request, Worker};

pub(super) trait PrivateStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> PrivateStream for T {}

type Stream = Box<dyn PrivateStream>;
type RunningQmp = Qmp<ReadHalf<Stream>, WriteHalf<Stream>>;

pub(super) struct Started {
    pub(super) qmp: RunningQmp,
    pub(super) guest: Stream,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Release {
    Graceful,
    Force,
    Recover,
}

/// Runs on the bounded custody worker. Durable attempt ownership outlives any
/// dropped reply. Start registers intent before reserving and returns only
/// after guarded resume. Every effect rechecks the request at dispatch.
pub(super) trait Custody: Send + 'static {
    fn start(&mut self, boot: BootIdentity, request: &Request) -> Option<Started>;
    fn ready(&mut self, ack: ReadinessWitness, observed: Instant, request: &Request) -> bool;

    /// True only after durable settlement of the exact boot, including
    /// attributable reap (or non-acquisition), empty containment and all
    /// native transports closed and workers joined. Graceful cannot force.
    fn release(&mut self, boot: BootIdentity, how: Release, request: &Request) -> bool;

    /// Require exact offline TEST provenance, the cleanup fence, durable
    /// unlink intents, synced absence, and settlement of the original claim.
    fn dispose(&mut self, offline: OfflineTestVm, request: &Request) -> bool;
}

#[derive(Default)]
struct Entry {
    start_attempted: bool,
    guest: Option<Guest>,
    qmp: Option<RunningQmp>,
    shutdown_seen: bool,
    closed: Option<Release>,
}

pub(in crate::vm) struct LiveBackend<C> {
    custody: Worker<C>,
    entries: Mutex<HashMap<BootIdentity, Arc<AsyncMutex<Entry>>>>,
}

impl<C: Custody> LiveBackend<C> {
    pub(in crate::vm) fn new(custody: C) -> io::Result<Self> {
        Ok(Self {
            custody: Worker::new(custody)?,
            entries: Mutex::default(),
        })
    }

    fn entry(&self, boot: BootIdentity, create: bool) -> Option<Arc<AsyncMutex<Entry>>> {
        let mut entries = self.entries.lock().ok()?;
        if create {
            Some(Arc::clone(entries.entry(boot).or_default()))
        } else {
            entries.get(&boot).cloned()
        }
    }

    /// Readiness with the exact verified `HelloAck` frame, so a remote verifier re-checks the
    /// frame against the challenge it issued instead of trusting a witness.
    pub(in crate::vm) async fn readiness_frame(
        &self,
        challenge: &ReadinessChallenge,
        by: Instant,
    ) -> Option<(ReadinessWitness, Vec<u8>)> {
        let owner = self.entry(challenge.boot(), false)?;
        let mut entry = lock_before(&owner, by).await?;
        let guest = entry.guest.as_mut()?;
        let (frame, observed) = guest.exchange(challenge.request(), by).await?;
        if let Some(witness) = challenge.verify(&frame)
            && self
                .custody
                .call(by, move |custody, request| {
                    custody.ready(witness, observed, request)
                })
                .await
                == Some(true)
            && guest.connected()
            && Instant::now() < by
        {
            return Some((witness, frame));
        }
        guest.revoke();
        None
    }

    async fn release(
        &self,
        boot: BootIdentity,
        by: Instant,
        how: Release,
    ) -> Option<ReleaseEvidence> {
        let owner = self.entry(boot, true)?;
        let mut entry = lock_before(&owner, by).await?;
        if let Some(closed) = entry.closed {
            if how == Release::Graceful && closed != Release::Graceful {
                return None;
            }
            return ReleaseEvidence::verified(boot, true, true);
        }

        if let Some(guest) = entry.guest.as_mut() {
            guest.close(by).await?;
            entry.guest = None;
        }
        if how == Release::Graceful && !entry.shutdown_seen {
            if Instant::now() >= by {
                return None;
            }
            let qmp = entry.qmp.take()?;
            let (request, _cancel_on_drop) = Request::new(by);
            timeout_at(by, qmp.powerdown(request.cancel()))
                .await
                .ok()?
                .ok()?;
            entry.shutdown_seen = true;
        }
        // A consuming powerdown may be canceled with no result. Direct
        // child and leaf ownership stays with the worker in every case.
        entry.qmp = None;

        if !self
            .custody
            .call(by, move |custody, request| {
                custody.release(boot, how, request)
            })
            .await?
        {
            return None;
        }
        entry.closed = Some(how);
        // Keep the terminal entry after dropping its transports. The same boot
        // identity must never reach start again, including after recovery.
        ReleaseEvidence::verified(boot, true, true)
    }
}

async fn lock_before(entry: &AsyncMutex<Entry>, by: Instant) -> Option<MutexGuard<'_, Entry>> {
    if Instant::now() >= by {
        return None;
    }
    let guard = timeout_at(by, entry.lock()).await.ok()?;
    (Instant::now() < by).then_some(guard)
}

impl<C: Custody> TestVmLiveBackend for LiveBackend<C> {
    async fn start(&self, boot: BootIdentity, by: Instant) -> Option<LiveBoot> {
        if Instant::now() >= by {
            return None;
        }
        let owner = self.entry(boot, true)?;
        let mut entry = lock_before(&owner, by).await?;
        if entry.start_attempted || entry.closed.is_some() {
            return None;
        }
        entry.start_attempted = true;
        let started = self
            .custody
            .call(by, move |custody, request| custody.start(boot, request))
            .await??;
        let (live, connected) = watch::channel(());
        entry.guest = Some(Guest::monitor(started.guest, live));
        entry.qmp = Some(started.qmp);
        Some(LiveBoot {
            identity: boot,
            guest_connected: connected,
        })
    }

    async fn readiness(
        &self,
        challenge: &ReadinessChallenge,
        by: Instant,
    ) -> Option<ReadinessWitness> {
        self.readiness_frame(challenge, by).await.map(|(w, _)| w)
    }

    async fn graceful_stop(&self, boot: BootIdentity, by: Instant) -> GracefulStop {
        self.release(boot, by, Release::Graceful)
            .await
            .map_or(GracefulStop::NeedsReap, GracefulStop::Released)
    }

    async fn force_reap(&self, boot: BootIdentity, by: Instant) -> Option<ReleaseEvidence> {
        self.release(boot, by, Release::Force).await
    }

    async fn recover(&self, boot: BootIdentity, by: Instant) -> Option<ReleaseEvidence> {
        self.release(boot, by, Release::Recover).await
    }

    async fn dispose(&self, offline: OfflineTestVm, by: Instant) -> Option<StorageRelease> {
        let settled = self
            .custody
            .call(by, move |custody, request| {
                custody.dispose(offline, request)
            })
            .await?;
        StorageRelease::verified(offline.vm(), settled, settled)
    }
}
