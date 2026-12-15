//! `NativeGuestCustody`: the dormant native guest backend for `LiveBackend`.
//! The fence's shared registry is the per-boot lifecycle registry: it keeps
//! the original child, leaf, lease retirement, drains and cached receipts
//! when a reply, caller or `LiveBackend` entry disappears. Nothing outside
//! tests constructs it until F-3 composes real producers.
#![forbid(unsafe_code)]

// Actor-side revocable public grants for the start/stop fences; the F-3d actor composes them.
mod public_effect;
#[cfg(test)]
mod tests;
pub(in crate::vm) mod transports;

use std::{collections::HashMap, sync::Arc, time::Duration};

use tokio::{runtime::Handle, time::Instant};

use super::{Custody, Release, Started, worker::Request};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OfflineTestVm, ReadinessWitness},
    vm::linux_test_admission::{
        ContainmentBackend, GuestAck, LinuxSession, LinuxTest, Refusal, Result, Stamp,
        native::{
            FenceParts, GuestMediaSource, MonitorSlot, NativeLinuxFence, RequestScope, Shared,
            ledger::ReleaseRouteKind,
        },
        owner_custody::{AsyncLease, AttemptKey, LeasedStream},
    },
};
pub(in crate::vm) use public_effect::{EffectKind, EffectReport, PublicEffects};
use transports::FencedStream;
pub(in crate::vm) use transports::{StopFenceRegistry, WriteFence};

const READY_CUTOFF: Duration = Duration::from_secs(5);

/// The producers' `(owner, subject, policy)` for one boot.
type SubjectOf = (
    crate::vm::linux_test_admission::Owner,
    crate::vm::linux_test_admission::BootSubject,
    crate::vm::VmPolicy,
);

struct Boot {
    session: LinuxSession<NativeLinuxFence>,
    key: AttemptKey,
}

pub(in crate::vm) struct NativeGuestCustody {
    parts: FenceParts,
    shared: Arc<Shared>,
    media: Arc<dyn GuestMediaSource>,
    handle: Handle,
    fences: StopFenceRegistry,
    boots: HashMap<BootIdentity, Boot>,
}

impl NativeGuestCustody {
    /// Must run inside the Tokio runtime whose handle drives QMP from the
    /// custody thread.
    pub(in crate::vm) fn open(
        parts: FenceParts,
        media: Arc<dyn GuestMediaSource>,
    ) -> Result<(Self, StopFenceRegistry)> {
        let handle = Handle::try_current().map_err(|_| Refusal::GateClosed)?;
        NativeLinuxFence::open(parts.clone())?;
        let fences = StopFenceRegistry::default();
        let custody = Self {
            parts,
            shared: Arc::default(),
            media,
            handle,
            fences: fences.clone(),
            boots: HashMap::new(),
        };
        Ok((custody, fences))
    }

    fn fence(&self) -> Result<NativeLinuxFence> {
        NativeLinuxFence::attach(self.parts.clone(), Arc::clone(&self.shared))
    }

    /// Installs a fresh request context for one operation: with a registered
    /// link, one non-renewable operation context bound to the boot as the
    /// request and the attempt's spawn ID, cut off at the request deadline.
    fn scope(
        request: &Request,
        route: ReleaseRouteKind,
        start: Option<Arc<dyn WriteFence>>,
        (boot, key): (BootIdentity, AttemptKey),
    ) -> RequestScope {
        let deadline = request.deadline().into_std();
        RequestScope {
            cancel: request.cancel().clone(),
            deadline,
            route,
            start,
            context: crate::service::linux_test_installed::peer::use_time::operation(
                boot.boot_id,
                key.spawn_attempt_id(),
                deadline,
            ),
        }
    }

    fn begin(
        &self,
        boot: BootIdentity,
        (owner, subject, policy): SubjectOf,
        request: &Request,
    ) -> Result<(Boot, Started)> {
        let fence = self.fence()?;
        let authority =
            LinuxTest::reserve(fence, owner, &subject, policy, NativeLinuxFence::prepare)
                .map_err(|_| Refusal::GateClosed)?;
        let key = AttemptKey::from_subject(subject);
        let mut backend = LinuxTest::<NativeLinuxFence>::new();
        let mut session = backend.start(authority)?;
        let started = self.transfer(boot, key, &mut session);
        match started {
            Ok(started) if request.open() => Ok((Boot { session, key }, started)),
            outcome => {
                // An undelivered `Started` drops both leases; contain the attempt.
                drop(outcome);
                let _ = LinuxTest::<NativeLinuxFence>::stop(&mut session);
                let _ = LinuxTest::<NativeLinuxFence>::release(&mut session);
                Err(Refusal::Cancelled)
            }
        }
    }

    /// Leases both endpoints, fences the monitor, resumes once, and hands the
    /// negotiated QMP and guest stream over exactly once.
    fn transfer(
        &self,
        boot: BootIdentity,
        key: AttemptKey,
        session: &mut LinuxSession<NativeLinuxFence>,
    ) -> Result<Started> {
        let mut side = self.fence()?;
        side.select(key);
        let leases = side.lease()?;
        let monitor = adopt(&self.handle, leases.monitor)?;
        let guest = adopt(&self.handle, leases.guest)?;
        // Every pre-`cont` monitor write/flush poll takes this operation's shared section.
        self.fences.open(boot, side.operation())?;
        let fenced = Box::new(FencedStream::new(monitor, boot, self.fences.clone()));
        let distribution = {
            let _entered = side.entered()?;
            self.parts.producers.distribution(&side.binding()?)?
        };
        side.attach_monitor(MonitorSlot::new(self.handle.clone(), distribution, fenced))?;
        LinuxTest::<NativeLinuxFence>::resume(session)?;
        let qmp = side.take_running().ok_or(Refusal::Paused)?;
        self.fences.refuse_writes(boot);
        Ok(Started {
            qmp,
            guest: Box::new(guest),
        })
    }
}

/// Registers one leased endpoint with the custody runtime's reactor.
fn adopt(handle: &Handle, lease: LeasedStream) -> Result<AsyncLease> {
    let _runtime = handle.enter();
    lease.into_async().map_err(|_| Refusal::Network)
}

impl Custody for NativeGuestCustody {
    fn start(&mut self, boot: BootIdentity, request: &Request) -> Option<Started> {
        // A1: the start fence is consumed whether start succeeds or fails.
        let start = self.fences.take_start(boot);
        if !request.open() || self.boots.contains_key(&boot) {
            return None;
        }
        let subject = self.parts.producers.subject(&boot).ok()?;
        let key = AttemptKey::from_subject(subject.1);
        let scope = Self::scope(request, ReleaseRouteKind::Force, start, (boot, key));
        let fence = self.fence().ok()?;
        fence.scope_request(Some(scope));
        let result = self.begin(boot, subject, request);
        fence.scope_request(None);
        let (entry, started) = result.ok()?;
        self.boots.insert(boot, entry);
        Some(started)
    }

    fn ready(&mut self, ack: ReadinessWitness, observed: Instant, request: &Request) -> bool {
        let boot = ack.boot();
        let Some(entry) = self.boots.get_mut(&boot) else {
            return false;
        };
        let scope = Self::scope(request, ReleaseRouteKind::Graceful, None, (boot, entry.key));
        let Ok(mut side) = NativeLinuxFence::attach(self.parts.clone(), Arc::clone(&self.shared))
        else {
            return false;
        };
        side.select(entry.key);
        side.scope_request(Some(scope));
        let staged = side.binding().and_then(|binding| {
            side.stage_ack(GuestAck {
                subject: binding.subject,
                endpoint: side.endpoints()?.guest,
                captured: Stamp {
                    monotonic: observed.into_std(),
                    utc_ms: None,
                },
            })
        });
        let fresh = observed.elapsed() <= READY_CUTOFF && request.open();
        let ready = staged.is_ok()
            && fresh
            && LinuxTest::<NativeLinuxFence>::ready(&mut entry.session).unwrap_or(false);
        side.scope_request(None);
        ready
    }

    fn release(&mut self, boot: BootIdentity, how: Release, request: &Request) -> bool {
        let route = match how {
            Release::Graceful => ReleaseRouteKind::Graceful,
            Release::Force => ReleaseRouteKind::Force,
            Release::Recover => ReleaseRouteKind::Recover,
        };
        let Ok(fence) = self.fence() else {
            return false;
        };
        let Some(entry) = self.boots.get_mut(&boot) else {
            return false;
        };
        fence.scope_request(Some(Self::scope(request, route, None, (boot, entry.key))));
        let closed = LinuxTest::<NativeLinuxFence>::stop(&mut entry.session)
            .and_then(|()| LinuxTest::<NativeLinuxFence>::release(&mut entry.session))
            .is_ok();
        fence.scope_request(None);
        if closed {
            self.boots.remove(&boot);
            self.fences.close(boot);
        }
        closed
    }

    fn dispose(&mut self, offline: OfflineTestVm, request: &Request) -> bool {
        request.open() && self.media.dispose(&offline).unwrap_or(false)
    }
}
