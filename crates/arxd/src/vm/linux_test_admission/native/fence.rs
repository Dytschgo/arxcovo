//! `NativeLinuxFence`: the guest `LinuxFence + HeldControls` over the issuer,
//! the guest journal and F-3 producers. A durable-keyed registry outside the
//! moved fence keeps custody when an operation errs or its reply is lost.
#![forbid(unsafe_code)]

use std::{
    cell::Cell,
    collections::BTreeMap,
    io::Read,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use super::super::{
    AdmissionError, Binding, BootSubject, Check, ChildCustody, ClockReading, Control, Dispatch,
    Disposition, EndpointBinding, FileIdentity, Gate, GuestAck, HeldControls, HeldImmutable, Id,
    Idle, LinuxFence, Owner, Refusal, ReleaseGate, Result, Snapshot, StopProof, TimePair,
    VerityRole,
    owner_custody::{AttemptKey, InstalledIssuer},
};
pub(super) use super::evidence::GuestEntry;
use super::{
    AttemptRecord, AttemptTransition, CgroupRootCandidate, GuestJournal, GuestProducers,
    LedgerAuthority, LocalGuestJournal, ReleaseRouteKind, ReplayQuery, UnavailableGuestProducers,
    VmStoreHandle,
    evidence::{self, AtZero, charge, verify_root},
};
use crate::{
    service::{
        Shutdown,
        linux_test_installed::peer::{OperationContext, Purpose, ScopeGuard},
    },
    vm::{
        linux_cgroup_controls::{ControlFence, HeldCgroup},
        linux_cgroup_spawn::native::{Child as Spawned, UncertainSpawn},
        linux_test_live::native::WriteFence,
    },
};

#[cfg(test)]
pub(super) mod tests;

const HIER: Refusal = Refusal::Hierarchy;

/// Composition inputs; F-3 builds them from the installed slot.
#[derive(Clone)]
pub(in crate::vm) struct FenceParts {
    pub(in crate::vm) issuer: Arc<InstalledIssuer>,
    pub(in crate::vm) journal: Arc<dyn GuestJournal>,
    pub(in crate::vm) producers: Arc<dyn GuestProducers>,
    pub(in crate::vm) installation: Id,
    pub(in crate::vm) principal: String,
}

impl FenceParts {
    /// The dormant production default: the local journal over the shared
    /// store handle and unavailable producers, which refuse every gate.
    pub(in crate::vm) fn dormant(
        issuer: Arc<InstalledIssuer>,
        store: Arc<dyn VmStoreHandle>,
        installation: Id,
        principal: String,
    ) -> Result<Self> {
        Ok(Self {
            issuer,
            journal: Arc::new(LocalGuestJournal::new(store)?),
            producers: Arc::new(UnavailableGuestProducers),
            installation,
            principal,
        })
    }
}

/// One operation's request: cancellation, cutoff, release mode and the
/// start fence that guards each Go `sendmsg` and `cont` poll (A1).
///
/// `context` is the operation's one non-renewable ADR 0101 A context: its
/// original registration, generation, request, attempt and issuer view. A
/// scoped context is checked at every gate (cancellation, revocation, its
/// shared cutoff) and must be a well-formed guest operation bound to an
/// issuer view; an enrollment-only context never authorizes guest use. C4
/// enters it around every issuer call and local effect of the operation.
#[derive(Clone)]
pub(in crate::vm) struct RequestScope {
    pub(in crate::vm) cancel: Shutdown,
    pub(in crate::vm) deadline: Instant,
    pub(in crate::vm) route: ReleaseRouteKind,
    pub(in crate::vm) start: Option<Arc<dyn WriteFence>>,
    pub(in crate::vm) context: Option<OperationContext>,
}

/// A scoped operation context still authorizes guest use at `now`.
fn context_open(context: Option<&OperationContext>, now: Instant) -> bool {
    context.is_none_or(|context| {
        let binding = context.binding();
        binding.purpose == Purpose::Operation && binding.well_formed() && context.check(now).is_ok()
    })
}

/// Registry shared by every fence of one custody, keyed by attempt.
#[derive(Default)]
pub(in crate::vm) struct Shared {
    entries: Mutex<BTreeMap<AttemptKey, Arc<Mutex<GuestEntry>>>>,
    writer: Mutex<()>,
    request: Mutex<Option<RequestScope>>,
    /// Bumped (under `request`) at every installation: a section's final check reads it
    /// lock-free to know the request slot still holds the operation pinned before it.
    epoch: AtomicU64,
}

#[cfg(test)]
impl Shared {
    /// The request slot itself, for tests that contend it.
    pub(super) fn request_slot(&self) -> &Mutex<Option<RequestScope>> {
        &self.request
    }
}

/// The installed writer permit: excludes competing leaf writes and closure
/// observations for this custody while it is held.
pub(super) struct WriterHeld<'a>(MutexGuard<'a, ()>);

pub(super) struct GuestWriterFence(Arc<Shared>);

impl ControlFence for GuestWriterFence {
    type Permit<'a> = WriterHeld<'a>;
    fn permit(&self) -> Result<WriterHeld<'_>> {
        self.0.writer.lock().map(WriterHeld).map_err(|_| HIER)
    }
}

/// The original child as the direct parent published it.
pub(super) enum Placement {
    Unplaced,
    NeverCreated,
    Unregistered(Spawned),
    Uncertain(UncertainSpawn),
    Registered { identity: Id, pid: u32 },
}

/// Non-cloneable address of the original child; never a process handle.
pub(in crate::vm) struct GuestChild {
    key: AttemptKey,
    identity: Id,
}

impl GuestChild {
    pub(super) fn new(key: AttemptKey, identity: Id) -> Self {
        Self { key, identity }
    }
    pub(super) fn key(&self) -> AttemptKey {
        self.key
    }
}

impl ChildCustody for GuestChild {
    fn identity(&self) -> Id {
        self.identity
    }
}

#[derive(Clone, Copy)]
pub(super) enum Spawner {
    Cgroup,
    #[cfg(test)]
    PidfdOnly,
}

pub(in crate::vm) struct NativeLinuxFence {
    pub(super) parts: FenceParts,
    pub(super) shared: Arc<Shared>,
    query: Option<ReplayQuery>,
    pub(super) key: Option<AttemptKey>,
    controls: Option<HeldCgroup<GuestWriterFence>>,
    clock: Cell<(Option<ClockReading>, bool)>,
    pub(super) spawner: Spawner,
}

impl NativeLinuxFence {
    pub(in crate::vm) fn open(parts: FenceParts) -> Result<Self> {
        Self::attach(parts, Arc::default())
    }

    /// A fresh operation fence over an existing custody registry.
    pub(in crate::vm) fn attach(parts: FenceParts, shared: Arc<Shared>) -> Result<Self> {
        if parts.installation == [0; 16] || !(1..=256).contains(&parts.principal.len()) {
            return Err(Refusal::Binding);
        }
        Ok(Self {
            parts,
            shared,
            query: None,
            key: None,
            controls: None,
            clock: Cell::new((None, false)),
            spawner: Spawner::Cgroup,
        })
    }

    /// Installs (or clears) the current operation's request for every
    /// fence of this custody; the custody worker runs one at a time.
    pub(in crate::vm) fn scope_request(&self, request: Option<RequestScope>) {
        if let Ok(mut slot) = self.shared.request.lock() {
            *slot = request;
            self.shared.epoch.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// **Before** a shared section (it locks the request slot): the slot still holds the
    /// operation `context` (or, unregistered, none), and the slot's epoch read with it.
    pub(super) fn pin_operation(&self, context: Option<&OperationContext>) -> Option<u64> {
        let slot = self.shared.request.lock().ok()?;
        let current = slot.as_ref().and_then(|request| request.context.as_ref());
        let same = match (current, context) {
            (Some(a), Some(b)) => a.same(b),
            (None, None) => true,
            _ => false,
        };
        same.then(|| self.shared.epoch.load(Ordering::SeqCst))
    }

    /// The final check **inside** a shared section, nonblocking only (no mutex, no
    /// `RwLock`): no request was installed since `epoch`, the worker's own cancellation
    /// (its distinct signal) and deadline sampled now, and the operation's lock-free check.
    pub(super) fn still_open(&self, epoch: u64, request: &RequestScope) -> bool {
        let now = Instant::now();
        self.shared.epoch.load(Ordering::SeqCst) == epoch
            && !request.cancel.cancelled_now()
            && now < request.deadline
            && request
                .context
                .as_ref()
                .is_none_or(|context| context.check(now).is_ok())
    }

    pub(super) fn request(&self) -> Option<RequestScope> {
        self.shared.request.lock().ok()?.clone()
    }

    /// The current request's operation context, if any.
    pub(in crate::vm) fn operation(&self) -> Option<OperationContext> {
        self.request().and_then(|request| request.context)
    }

    /// Enters the current operation's context on this thread for synchronous issuer
    /// calls, so nested exchanges inherit its binding and earliest cutoff.
    pub(in crate::vm) fn entered(&self) -> Result<Option<ScopeGuard>> {
        self.operation()
            .map(|op| op.enter().map_err(|_| Refusal::Binding))
            .transpose()
    }

    /// Fails closed once any clock sample failed or regressed.
    pub(super) fn sample(&self) -> Result<ClockReading> {
        let (last, failed) = self.clock.get();
        let next = self.parts.producers.clock();
        match (next, last) {
            (Ok(now), Some(prior))
                if !failed && now.monotonic >= prior.monotonic && now.utc_ms >= prior.utc_ms =>
            {
                self.clock.set((Some(now), false));
                Ok(now)
            }
            (Ok(now), None) if !failed => {
                self.clock.set((Some(now), false));
                Ok(now)
            }
            (Err(reason), _) => {
                self.clock.set((last, true));
                Err(reason)
            }
            _ => {
                self.clock.set((last, true));
                Err(Refusal::Deadline)
            }
        }
    }

    /// The request is current: clock live, not cancelled, before its cutoff.
    pub(super) fn open_request(&self) -> Result<RequestScope> {
        let request = self.request().ok_or(Refusal::Cancelled)?;
        let now = self.sample()?;
        if request.cancel.is_cancelled()
            || now.monotonic >= request.deadline
            || !context_open(request.context.as_ref(), Instant::now())
        {
            return Err(Refusal::Cancelled);
        }
        Ok(request)
    }

    pub(super) fn entry(&self) -> Result<Arc<Mutex<GuestEntry>>> {
        let key = self.key.ok_or(Refusal::Binding)?;
        self.lookup(key)
    }

    pub(super) fn lookup(&self, key: AttemptKey) -> Result<Arc<Mutex<GuestEntry>>> {
        let map = self.shared.entries.lock().map_err(|_| Refusal::Ledger)?;
        map.get(&key).cloned().ok_or(Refusal::Binding)
    }

    pub(super) fn register(&mut self, entry: GuestEntry) -> Result<()> {
        let key = entry.key();
        let mut map = self.shared.entries.lock().map_err(|_| Refusal::Ledger)?;
        if map.contains_key(&key) {
            return Err(Refusal::Spent);
        }
        map.insert(key, Arc::new(Mutex::new(entry)));
        self.key = Some(key);
        Ok(())
    }

    pub(super) fn writer(&self) -> Result<WriterHeld<'_>> {
        self.shared.writer.lock().map(WriterHeld).map_err(|_| HIER)
    }

    pub(super) fn authority(&self) -> Result<LedgerAuthority> {
        let _op = self.entered()?;
        Ok(LedgerAuthority {
            scope: self.parts.issuer.scope()?,
            storage_writer: self.parts.producers.writer()?,
        })
    }

    /// Commits `tr` at the known revision; a lost ACK re-reads the row.
    pub(super) fn commit(
        &self,
        e: &mut GuestEntry,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        // The operation stays entered through the journal call so its nested exchange
        // keeps the operation's earliest cutoff (ADR 0101 A.5).
        let _op = self.entered()?;
        let auth = self.authority()?;
        let (op, rev) = e.record.ok_or(Refusal::Ledger)?;
        let target = (self.parts.installation, op, rev);
        match self.parts.journal.transition(target, &auth, tr) {
            Ok(rec) => {
                e.record = Some((op, rec.revision));
                Ok(rec)
            }
            Err(reason) => {
                let _ = self.reread(e);
                Err(reason)
            }
        }
    }

    pub(super) fn reread(&self, e: &mut GuestEntry) -> Result<AttemptRecord> {
        let _op = self.entered()?;
        let auth = self.authority()?;
        let rec = self.parts.journal.read_attempt(&e.query, &auth)?;
        let rec = rec.ok_or(Refusal::Ledger)?;
        e.record = Some((rec.operation_id(), rec.revision));
        Ok(rec)
    }

    /// Prepares this attempt after `prior_disposition` found no record:
    /// re-derives the binding, endpoints and held cgroup custody.
    pub(in crate::vm) fn prepare(&mut self) -> Result<(Box<Binding>, EndpointBinding)> {
        let query = self.query.clone().ok_or(Refusal::Binding)?;
        self.sample()?;
        // The records proxy re-attests the missing owner scope on this thread.
        let _op = self.entered()?;
        let binding = self.parts.producers.binding(&query)?;
        if binding.owner != query.owner || binding.subject != query.subject {
            return Err(Refusal::Binding);
        }
        let ends = self.parts.issuer.derive_endpoints(&binding)?;
        let candidate: CgroupRootCandidate = self.parts.producers.cgroup_root(&binding)?;
        let fence = GuestWriterFence(Arc::clone(&self.shared));
        let (controls, leaf, path) = verify_root(candidate, &binding, fence)?;
        let mut entry = GuestEntry::new(binding.clone(), query, ends, leaf);
        entry.cgroup_path = path;
        self.register(entry)?;
        self.controls = Some(controls);
        Ok((Box::new(binding), ends))
    }

    /// The live bridge stages one verified readiness witness for `ready`.
    pub(in crate::vm) fn stage_ack(&self, ack: GuestAck) -> Result<()> {
        let entry = self.entry()?;
        let mut e = entry.lock().map_err(|_| Refusal::Binding)?;
        e.ack = Some(ack);
        Ok(())
    }

    pub(super) fn check_child(&self, e: &GuestEntry, child: &GuestChild) -> Result<()> {
        match e.placement {
            Placement::Registered { identity, .. }
                if child.key == e.key()
                    && identity == child.identity
                    && Some(child.key) == self.key =>
            {
                Ok(())
            }
            _ => Err(Refusal::Child),
        }
    }

    #[cfg(test)]
    pub(super) fn use_pidfd_spawner(&mut self) {
        self.spawner = Spawner::PidfdOnly;
    }
}

impl HeldControls for NativeLinuxFence {
    fn read(&self, directory: FileIdentity, control: Control) -> Result<impl Read> {
        self.controls.as_ref().ok_or(HIER)?.read(directory, control)
    }
    fn write_leaf(&mut self, leaf: FileIdentity, control: Control, value: &str) -> Result<()> {
        self.controls
            .as_mut()
            .ok_or(HIER)?
            .write_leaf(leaf, control, value)
    }
}

impl LinuxFence for NativeLinuxFence {
    type Child = GuestChild;

    fn prior_disposition(
        &mut self,
        owner: Owner,
        subject: &BootSubject,
    ) -> Result<Option<Disposition>> {
        self.sample()?;
        let _op = self.entered()?;
        let query = self.parts.producers.query(owner, subject)?;
        if query.installation != self.parts.installation
            || query.principal != self.parts.principal
            || query.owner != owner
            || query.subject != *subject
        {
            return Err(Refusal::Binding);
        }
        let found = self
            .parts
            .journal
            .authenticate_replay(&query, &self.authority()?)?;
        self.key = Some(AttemptKey::from_subject(*subject));
        self.query = Some(query);
        Ok(found)
    }

    /// A failed or regressed sample latches; every gate then refuses. The
    /// projection is the last good sample, never a zero wall clock; with no
    /// good sample the wall clock is out of range, so every window refuses.
    fn now(&self) -> ClockReading {
        self.sample().unwrap_or_else(|_| {
            self.clock.get().0.unwrap_or(ClockReading {
                utc_ms: i64::MAX,
                monotonic: Instant::now(),
            })
        })
    }

    fn snapshot(&mut self, stage: Check) -> Result<Snapshot> {
        self.sample()?;
        let entry = self.entry()?;
        let e = entry.lock().map_err(|_| Refusal::Binding)?;
        let held = self.held(&e, stage)?;
        let producers = Arc::clone(&self.parts.producers);
        let _op = self.entered()?;
        evidence::snapshot(
            producers.as_ref(),
            &e.query,
            &e.binding,
            stage,
            held,
            || self.sample(),
        )
    }

    fn held_immutable(&self, role: VerityRole) -> Result<(HeldImmutable, impl Read)> {
        let entry = self.entry()?;
        let e = entry.lock().map_err(|_| Refusal::Assets)?;
        let _op = self.entered()?;
        let media = self.parts.producers.media()?;
        let (held, file) = media.held_immutable(&e.binding, role)?;
        Ok((held, AtZero::new(file)))
    }

    fn final_idle(&mut self, binding: &Binding, snapshot: &Snapshot) -> Result<Idle> {
        self.sample()?;
        let entry = self.entry()?;
        let e = entry.lock().map_err(|_| Refusal::IdleUnverified)?;
        if *e.binding != *binding || snapshot.binding != *binding {
            return Err(Refusal::Binding);
        }
        let _op = self.entered()?;
        self.parts.producers.idle(binding)
    }

    fn reserve(&mut self, binding: &Binding) -> std::result::Result<(), AdmissionError> {
        self.open_request()?;
        let entry = self.entry()?;
        let mut e = entry.lock().map_err(|_| Refusal::Ledger)?;
        let _op = self.entered()?;
        let req = self.parts.producers.reservation(binding)?;
        if *e.binding != *binding
            || req.query != e.query
            || req.leaf != binding.hierarchy.leaf()?
            || req.endpoints != e.endpoints
            || req.charge != charge(binding)?
            || e.record.is_some()
        {
            return Err(Refusal::Binding.into());
        }
        let rec = self.parts.journal.reserve(&req, &self.authority()?)?;
        e.record = Some((rec.operation_id(), rec.revision));
        Ok(())
    }

    fn place_bootstrap(&mut self, binding: &Binding) -> Result<GuestChild> {
        let _op = self.entered()?;
        self.place(binding)
    }

    fn journal_gate(&mut self, child: &GuestChild, gate: Gate) -> Result<()> {
        self.journal_gate_inner(child, gate)
    }

    fn release_gate(&mut self, child: &GuestChild, gate: Gate, permit: ReleaseGate) -> Dispatch {
        self.release_gate_inner(child, gate, permit)
    }

    fn guest_ack(&mut self) -> Result<Option<GuestAck>> {
        let entry = self.entry()?;
        let mut e = entry.lock().map_err(|_| Refusal::Binding)?;
        let Some(ack) = e.ack.take() else {
            return Ok(None);
        };
        if ack.subject != e.binding.subject || ack.endpoint != e.endpoints.guest {
            return Err(Refusal::Binding);
        }
        Ok(Some(ack))
    }

    fn quiesce(&mut self, binding: &Binding, child: Option<&GuestChild>) -> StopProof {
        self.quiesce_inner(binding, child)
            .map_or(StopProof::Unconfirmed, StopProof::Closed)
    }

    fn settle(&mut self, binding: &Binding, disposition: Disposition) -> Result<()> {
        self.settle_inner(binding, disposition)
    }

    fn renew_watchdog(&mut self, child: &GuestChild, deadline: TimePair) -> Result<()> {
        let entry = self.entry()?;
        let e = entry.lock().map_err(|_| Refusal::Child)?;
        self.check_child(&e, child)?;
        let watchdog = e.watchdog.as_ref().ok_or(Refusal::Child)?;
        if watchdog.fired() {
            return Err(Refusal::Child);
        }
        watchdog.renew(deadline)?;
        (!watchdog.fired()).then_some(()).ok_or(Refusal::Child)
    }
}
