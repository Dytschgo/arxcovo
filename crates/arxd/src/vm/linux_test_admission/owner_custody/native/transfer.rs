//! One-shot endpoint I/O leases and pidfd-only containment from the issuer.
//!
//! A lease is a `try_clone` duplicate that becomes the sole I/O owner of its
//! connected stream. The originals stay in the issuer's `Connected` slot as
//! metadata-only descriptors for the peer proof and close at reap. Dropping a
//! lease closes its descriptor first and only then marks retirement.
#![forbid(unsafe_code)]

use std::{
    io,
    os::unix::net::UnixStream,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll},
};

use rustix::{
    io::Errno,
    process::{Signal, pidfd_send_signal},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    super::super::{Binding, Id, Refusal, Result},
    AttemptKey, EndpointSlot, InstalledIssuer,
    endpoints::PinnedStream,
};

#[cfg(test)]
pub(in crate::vm) mod tests;

const LOST: Refusal = Refusal::CleanupUnconfirmed;
const NET: Refusal = Refusal::Network;
const MONITOR: u8 = 1;
const GUEST: u8 = 2;

struct RetireState(AtomicU8);

/// Marks one role retired; always the last field of its lease.
struct RetireOnDrop {
    state: Arc<RetireState>,
    role: u8,
}

impl Drop for RetireOnDrop {
    fn drop(&mut self) {
        self.state.0.fetch_or(self.role, Ordering::Release);
    }
}

/// Synchronous sole I/O owner of one connected endpoint.
pub(in crate::vm) struct LeasedStream {
    stream: UnixStream,
    retire: RetireOnDrop,
}

/// Tokio form of a lease. Field order is drop order: the fd closes first.
pub(in crate::vm) struct AsyncLease {
    inner: tokio::net::UnixStream,
    retire: RetireOnDrop,
}

pub(in crate::vm) struct EndpointLeases {
    pub(in crate::vm) monitor: LeasedStream,
    pub(in crate::vm) guest: LeasedStream,
}

/// Issuer-minted view of whether both I/O leases for one attempt are gone.
pub(in crate::vm) struct EndpointRetirement {
    key: AttemptKey,
    endpoints: (Id, Id),
    state: Arc<RetireState>,
}

impl EndpointRetirement {
    fn new(key: AttemptKey, endpoints: (Id, Id), state: Arc<RetireState>) -> Self {
        Self {
            key,
            endpoints,
            state,
        }
    }
    /// Both I/O leases dropped (each descriptor closed before its mark).
    pub(in crate::vm) fn retired(&self) -> bool {
        self.state.0.load(Ordering::Acquire) == MONITOR | GUEST
    }
    pub(in crate::vm) fn key(&self) -> AttemptKey {
        self.key
    }
    pub(in crate::vm) fn endpoints(&self) -> (Id, Id) {
        self.endpoints
    }
}

impl LeasedStream {
    /// Needs a Tokio runtime context with I/O enabled. A failure still
    /// retires the role after the descriptor is closed.
    pub(in crate::vm) fn into_async(self) -> io::Result<AsyncLease> {
        fn adopt(stream: UnixStream) -> io::Result<tokio::net::UnixStream> {
            tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
            stream.set_nonblocking(true)?;
            tokio::net::UnixStream::from_std(stream)
        }
        let Self { stream, retire } = self;
        match adopt(stream) {
            Ok(inner) => Ok(AsyncLease { inner, retire }),
            Err(error) => {
                drop(retire);
                Err(error)
            }
        }
    }
}

impl AsyncRead for AsyncLease {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AsyncLease {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl InstalledIssuer {
    /// One-shot per key: needs this exact attempt's `Connected` slot, the
    /// current scope and a live original child. Each pinned stream is
    /// duplicated (CLOEXEC) as the sole I/O owner; the originals stay
    /// metadata-only in the slot until `wait_and_retire` closes them.
    pub(in crate::vm) fn lease_endpoints(
        &self,
        binding: &Binding,
        key: AttemptKey,
    ) -> Result<(EndpointLeases, EndpointRetirement)> {
        if !key.valid() || AttemptKey::from_subject(binding.subject) != key {
            return Err(NET);
        }
        let derived = self.derive_endpoints(binding)?;
        let mut guard = self.registry.lock().map_err(|_| NET)?;
        let child = guard.children.get(&key).ok_or(NET)?;
        if guard.leases.contains(&key) || !self.child_source.is_live(child).map_err(|_| NET)? {
            return Err(NET);
        }
        let Some(EndpointSlot::Connected(conn)) = guard.endpoints.get(&key) else {
            return Err(NET);
        };
        let dup = |s: Option<&PinnedStream>| s.ok_or(NET)?.stream.try_clone().map_err(|_| NET);
        if conn.key != key {
            return Err(NET);
        }
        let (monitor, guest) = (dup(conn.monitor.as_ref())?, dup(conn.guest.as_ref())?);
        guard.leases.insert(key);
        let state = Arc::new(RetireState(AtomicU8::new(0)));
        let lease = |stream, role| LeasedStream {
            stream,
            retire: RetireOnDrop {
                state: Arc::clone(&state),
                role,
            },
        };
        let leases = EndpointLeases {
            monitor: lease(monitor, MONITOR),
            guest: lease(guest, GUEST),
        };
        let retirement = EndpointRetirement::new(key, (derived.monitor, derived.guest), state);
        Ok((leases, retirement))
    }

    /// True once the issuer holds no endpoint slot for `key`: the metadata
    /// descriptors were closed by the reap, or never existed.
    pub(in crate::vm) fn endpoint_slot_closed(&self, key: AttemptKey) -> Result<bool> {
        let guard = self.registry.lock().map_err(|_| LOST)?;
        Ok(!guard.endpoints.contains_key(&key))
    }

    /// Force/Recover containment through the registered original pidfd only.
    /// A child that already exited (but is unreaped) needs no signal.
    pub(in crate::vm) fn signal_registered(&self, key: AttemptKey) -> Result<()> {
        let guard = self.registry.lock().map_err(|_| LOST)?;
        let entry = guard.children.get(&key).ok_or(LOST)?;
        let handle = entry.handle.as_ref().ok_or(LOST)?;
        match pidfd_send_signal(handle.pidfd(), Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => Ok(()),
            Err(_) => Err(LOST),
        }
    }

    /// Drop the one-shot lease marker after durable settlement.
    pub(in crate::vm) fn forget_lease(&self, key: AttemptKey) {
        if let Ok(mut guard) = self.registry.lock() {
            guard.leases.remove(&key);
        }
    }
}

#[cfg(test)]
impl tests::Fx {
    pub(in crate::vm) fn reboot(&self, boot: Id) {
        self.state.lock().unwrap().enrolled.scope.boot = boot;
    }
}
