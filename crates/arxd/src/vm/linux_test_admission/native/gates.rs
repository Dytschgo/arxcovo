//! Exec and Resume gates for the guest fence. Separate write-ahead intents,
//! a spent marker cached before each consuming send, and guards held only
//! across the single possible `sendmsg` or QMP write/flush poll.
//!
//! ADR 0101 A.5–A.6 (D2-2 C4): every remote re-observation (scope, attempt
//! row, leaf, endpoints) finishes first; the operation's shared generation
//! section is taken **last** and held through exactly one local effect: the
//! GO `sendmsg`, one QMP write/flush poll (through the fenced monitor stream)
//! or the publication of paused state. **Unverified on real hardware.**
#![forbid(unsafe_code)]

use std::{cell::Cell, io};

use tokio::{
    io::{ReadHalf, WriteHalf},
    runtime::Handle,
};

use super::super::{
    Binding, Dispatch, EndpointBinding, Gate, PausedProof, Refusal, ReleaseGate, Result,
    owner_custody::{EndpointLeases, EndpointObservationStage as Stage},
};
use super::{
    AttemptPhase, AttemptTransition, GuestChild, NativeLinuxFence, RequestScope,
    fence::{GuestEntry, Placement},
};
use crate::{
    service::linux_test_installed::peer::{
        OperationContext,
        use_time::{EffectSection, effect_section},
    },
    vm::{
        linux_bootstrap::channel::{GuardedSend, Wait},
        linux_test_live::PrivateStream,
        qemu_distribution::EnrolledLinuxDistribution,
        qmp::{ChannelError, Qmp, test_vm_start::ContinueError},
    },
};

#[cfg(test)]
pub(super) mod tests;

pub(in crate::vm) type GuestStream = Box<dyn PrivateStream>;
pub(in crate::vm) type GuestQmp = Qmp<ReadHalf<GuestStream>, WriteHalf<GuestStream>>;

/// The original monitor stream of one boot and the runtime that drives it
/// from the custody thread (never from a runtime worker).
pub(in crate::vm) struct MonitorSlot {
    handle: Handle,
    distribution: EnrolledLinuxDistribution,
    stream: Option<GuestStream>,
    qmp: Option<GuestQmp>,
}

impl MonitorSlot {
    pub(in crate::vm) fn new(
        handle: Handle,
        distribution: EnrolledLinuxDistribution,
        stream: GuestStream,
    ) -> Self {
        let (stream, qmp) = (Some(stream), None);
        Self {
            handle,
            distribution,
            stream,
            qmp,
        }
    }
}

fn refused(reason: Refusal) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("{reason:?}"))
}

/// Both name the same operation (or neither carries one, as in unregistered tests).
fn same_operation(a: Option<&OperationContext>, b: Option<&OperationContext>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.same(b),
        (None, None) => true,
        _ => false,
    }
}

/// Fields drop in declaration order. Release the generation lock before the start
/// guard can wait for the public effects mutex, including on unwind.
struct EffectGuard {
    _section: Option<EffectSection>,
    _started: Box<dyn Send>,
}

impl NativeLinuxFence {
    /// Points this handle at an existing attempt (a sidecar for the bridge).
    pub(in crate::vm) fn select(&mut self, key: super::super::owner_custody::AttemptKey) {
        self.key = Some(key);
    }

    pub(in crate::vm) fn binding(&self) -> Result<Binding> {
        let entry = self.entry()?;
        let e = entry.lock().map_err(|_| Refusal::Binding)?;
        Ok((*e.binding).clone())
    }

    pub(in crate::vm) fn endpoints(&self) -> Result<EndpointBinding> {
        let entry = self.entry()?;
        let e = entry.lock().map_err(|_| Refusal::Binding)?;
        Ok(e.endpoints)
    }

    /// Connects both registered endpoints after exec and leases them once;
    /// the retirement stays in the registry for closure.
    pub(in crate::vm) fn lease(&self) -> Result<EndpointLeases> {
        self.open_request()?;
        let _op = self.entered()?;
        let entry = self.entry()?;
        let mut e = entry.lock().map_err(|_| Refusal::Network)?;
        let (issuer, key) = (&self.parts.issuer, e.key());
        if e.leased.is_some() || !matches!(e.placement, Placement::Registered { .. }) {
            return Err(Refusal::Network);
        }
        if issuer.endpoint_slot_closed(key)? {
            issuer.connect_registered_endpoints(&e.binding, key)?;
        }
        let (leases, retirement) = issuer.lease_endpoints(&e.binding, key)?;
        e.leased = Some(retirement);
        Ok(leases)
    }

    pub(in crate::vm) fn attach_monitor(&self, slot: MonitorSlot) -> Result<()> {
        let entry = self.entry()?;
        let mut e = entry.lock().map_err(|_| Refusal::Paused)?;
        if e.monitor.is_some() || e.leased.is_none() {
            return Err(Refusal::Paused);
        }
        e.monitor = Some(slot);
        Ok(())
    }

    /// The negotiated QMP after a confirmed `cont`, handed over exactly once.
    pub(in crate::vm) fn take_running(&self) -> Option<GuestQmp> {
        let entry = self.entry().ok()?;
        let mut e = entry.lock().ok()?;
        (e.spent.1 && e.paused.is_some()).then_some(())?;
        e.monitor.as_mut()?.qmp.take()
    }

    pub(super) fn journal_gate_inner(&mut self, child: &GuestChild, gate: Gate) -> Result<()> {
        let request = self.open_request()?;
        let entry = self.entry()?;
        let mut e = entry.lock().map_err(|_| Refusal::Ledger)?;
        self.check_child(&e, child)?;
        match gate {
            Gate::Exec if e.spent.0 || e.go.is_none() => Err(Refusal::Spent),
            Gate::Exec => self.commit(&mut e, AttemptTransition::ExecIntent).map(drop),
            Gate::Resume if e.spent.1 || !e.spent.0 => Err(Refusal::Spent),
            Gate::Resume => {
                self.observe_paused(&mut e, &request)?;
                self.commit(&mut e, AttemptTransition::PausedObserved)?;
                self.commit(&mut e, AttemptTransition::ResumeIntent)
                    .map(drop)
            }
        }
    }

    /// Prelaunch handshake and KVM observation by the cutoff on the original
    /// monitor, then a re-observation of the original child under the issuer.
    fn observe_paused(&self, e: &mut GuestEntry, request: &RequestScope) -> Result<()> {
        let Placement::Registered { identity, .. } = e.placement else {
            return Err(Refusal::Child);
        };
        let slot = e.monitor.as_mut().ok_or(Refusal::Paused)?;
        let stream = slot.stream.take().ok_or(Refusal::Paused)?;
        let (reader, writer) = tokio::io::split(stream);
        let cutoff = tokio::time::Instant::from_std(request.deadline);
        let (cancel, dist) = (&request.cancel, slot.distribution);
        let observed = slot.handle.block_on(async {
            let mut qmp =
                Qmp::handshake_prelaunch_with_distribution(reader, writer, cancel, cutoff, dist)
                    .await?;
            qmp.observe_kvm_prelaunch(cancel, cutoff).await?;
            Ok::<_, ChannelError>(qmp)
        });
        slot.qmp = Some(observed.map_err(|_| Refusal::Paused)?);
        {
            let _op = self.entered()?;
            self.parts.issuer.child(&e.binding, e.key())?;
        }
        // Local publication of paused state under a shared section that revalidates the
        // same operation; a pause conveys no permission beyond it. The request slot is
        // pinned before the section; inside it every check is nonblocking, and the worker's
        // own cancellation (distinct from the operation's latch) is sampled again after the
        // child observation.
        let operation = request.context.as_ref();
        let epoch = self.pin_operation(operation).ok_or(Refusal::Paused)?;
        let section = effect_section(operation).map_err(|_| Refusal::Paused)?;
        if !self.still_open(epoch, request) {
            return Err(Refusal::Paused);
        }
        e.paused = Some(PausedProof {
            process: identity,
            peer: e.endpoints.monitor,
            kvm_present_enabled: true,
            non_running_prelaunch: true,
        });
        // Retire any previous context only after the generation lock is released.
        let previous = std::mem::replace(&mut e.paused_operation, request.context.clone());
        drop(section);
        drop(previous);
        Ok(())
    }

    pub(super) fn release_gate_inner(
        &mut self,
        child: &GuestChild,
        gate: Gate,
        permit: ReleaseGate,
    ) -> Dispatch {
        let request = match self.open_request() {
            Ok(request) => request,
            Err(reason) => return Dispatch::Refused(reason),
        };
        let Ok(entry) = self.entry() else {
            return Dispatch::Refused(Refusal::Child);
        };
        let Ok(mut e) = entry.lock() else {
            return Dispatch::Refused(Refusal::Child);
        };
        if let Err(reason) = self.check_child(&e, child) {
            return Dispatch::Refused(reason);
        }
        let stored = Cell::new(None);
        let outcome = match gate {
            Gate::Exec => self.send_go(&mut e, &request, &permit, &stored),
            Gate::Resume => self.continue_guest(&mut e, &request, &permit, &stored),
        };
        let (confirm, evidence): (_, &[u8]) = match gate {
            Gate::Exec => (AttemptTransition::GoConfirmed, b"go-uncertain"),
            Gate::Resume => (AttemptTransition::RunningConfirmed, b"cont-uncertain"),
        };
        let settled = outcome.and_then(|()| {
            let now = stored.get().ok_or(None)?;
            let released = permit.authorize(now).map_err(|_| None)?;
            self.commit(&mut e, confirm).map_err(|_| None)?;
            Ok(released)
        });
        match settled {
            Ok(released) => Dispatch::Sent(released),
            Err(Some(reason)) => Dispatch::Refused(reason),
            Err(None) => {
                let _ = self.commit(&mut e, AttemptTransition::Quarantine(evidence.to_vec()));
                Dispatch::Uncertain
            }
        }
    }

    /// The gate's write-ahead intent is the durable phase (re-read, so a
    /// lost ACK still counts and a refused write never does).
    fn intent_durable(&self, e: &mut GuestEntry, gate: Gate) -> bool {
        let intent = match gate {
            Gate::Exec => AttemptPhase::ExecIntent,
            Gate::Resume => AttemptPhase::ResumeIntent,
        };
        self.reread(e).is_ok_and(|rec| rec.phase == intent)
    }

    /// Final predicate at the effect: writer permit, one clock sample, the
    /// borrowed `ReleaseGate` check, the request cutoff, the attempt row, the
    /// leaf rebind and the endpoints, all **before** the shared section. The
    /// GO `sendmsg` takes the section here, last; a connected QMP poll takes
    /// it in the fenced monitor stream, after this guard returns. No RPC,
    /// journal I/O or wait happens while it is held.
    fn effect_guard(
        &self,
        e: &GuestEntry,
        request: &RequestScope,
        permit: &ReleaseGate,
        stored: &Cell<Option<super::super::ClockReading>>,
        connected: bool,
    ) -> Result<(Box<dyn Send>, super::fence::WriterHeld<'_>)> {
        // The request slot is pinned before anything is held; the section's final check
        // compares its epoch without a lock.
        let epoch = self
            .pin_operation(request.context.as_ref())
            .ok_or(Refusal::Cancelled)?;
        // A1: the one-shot start fence first; unbound refuses every effect.
        let start = request.start.as_ref().ok_or(Refusal::GateClosed)?;
        let started = start.acquire().map_err(|_| Refusal::GateClosed)?;
        let held = self.writer()?;
        let now = self.sample()?;
        permit.check(now)?;
        if request.cancel.is_cancelled() || now.monotonic >= request.deadline {
            return Err(Refusal::Cancelled);
        }
        // Actor/issuer/writer generation: the live authority still reads the row.
        let auth = self.authority()?;
        {
            let _op = self.entered()?;
            self.parts
                .journal
                .read_attempt(&e.query, &auth)?
                .ok_or(Refusal::Ledger)?;
        }
        e.leaf.rebind()?;
        if connected {
            let _op = self.entered()?;
            self.parts
                .issuer
                .endpoints(&e.binding, Stage::Connected, e.key())?;
        }
        let section = if connected {
            None
        } else {
            let section =
                effect_section(request.context.as_ref()).map_err(|_| Refusal::Cancelled)?;
            Some(section)
        };
        // Nonblocking only from here: a held section never waits on a lock.
        if !self.still_open(epoch, request) {
            return Err(Refusal::Cancelled);
        }
        stored.set(Some(now));
        Ok((
            Box::new(EffectGuard {
                _section: section,
                _started: started,
            }),
            held,
        ))
    }

    /// `Err(None)` means a possible delivery; `Err(Some(_))` a refusal.
    fn send_go(
        &self,
        e: &mut GuestEntry,
        request: &RequestScope,
        permit: &ReleaseGate,
        stored: &Cell<Option<super::super::ClockReading>>,
    ) -> std::result::Result<(), Option<Refusal>> {
        if e.spent.0 || e.go.is_none() {
            return Err(Some(Refusal::Spent));
        }
        if !self.intent_durable(e, Gate::Exec) {
            return Err(Some(Refusal::Ledger));
        }
        let go = e.go.take().ok_or(Some(Refusal::Spent))?;
        e.spent.0 = true;
        let cancelled = || request.cancel.is_cancelled();
        let wait = Wait::new(request.deadline, &cancelled).immediate();
        let reason = Cell::new(Refusal::Cancelled);
        let entry: &GuestEntry = e;
        let sent = go.send_go_guarded(&wait, || {
            self.effect_guard(entry, request, permit, stored, false)
                .inspect_err(|r| reason.set(*r))
                .map_err(refused)
        });
        match sent {
            GuardedSend::Delivered => Ok(()),
            GuardedSend::Refused(_) => Err(Some(reason.get())),
            GuardedSend::Uncertain(_) => Err(None),
        }
    }

    /// `Qmp::release_test_vm_hold` with a real per-poll guard.
    fn continue_guest(
        &self,
        e: &mut GuestEntry,
        request: &RequestScope,
        permit: &ReleaseGate,
        stored: &Cell<Option<super::super::ClockReading>>,
    ) -> std::result::Result<(), Option<Refusal>> {
        if e.spent.1 || e.paused.is_none() {
            return Err(Some(Refusal::Spent));
        }
        if !self.intent_durable(e, Gate::Resume) {
            return Err(Some(Refusal::Ledger));
        }
        // The pause was published under this same operation; a later one never resumes it.
        if !same_operation(e.paused_operation.as_ref(), request.context.as_ref()) {
            return Err(Some(Refusal::Paused));
        }
        let mut slot = e.monitor.take().ok_or(Some(Refusal::Paused))?;
        e.spent.1 = true;
        let reason = Cell::new(Refusal::Cancelled);
        let by = tokio::time::Instant::from_std(request.deadline);
        let entry: &GuestEntry = e;
        let result = match slot.qmp.as_mut() {
            Some(qmp) => {
                slot.handle
                    .block_on(qmp.release_test_vm_hold(&request.cancel, by, || {
                        self.effect_guard(entry, request, permit, stored, true)
                            .inspect_err(|r| reason.set(*r))
                            .map_err(|_| ChannelError::Refused)
                    }))
            }
            None => Err(ContinueError::Refused(ChannelError::Closed)),
        };
        e.monitor = Some(slot);
        match result {
            Ok(()) => Ok(()),
            Err(ContinueError::Refused(_)) => Err(Some(reason.get())),
            Err(ContinueError::Uncertain(_)) => Err(None),
        }
    }
}
