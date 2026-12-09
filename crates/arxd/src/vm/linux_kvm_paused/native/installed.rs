//! Installed qualifier composition seam (F-3 qualifier row).
//!
//! [`open_installed`] is the actor-side factory: it holds the cgroup2 root, procfs and a
//! write-only `/dev/null` and builds `NativeQualifierHost<E>` for the protected provider. The
//! actor never implements `JournalAuthority`; the service runs `Supervisor<H, J>` with its own
//! protected journal. [`OpaqueHost`] is the narrow proxy `H` the service drives: assets, leaf
//! and child handles are unforgeable, non-cloneable references into this host session's
//! registry, so a stale or foreign handle refuses with no effect. It also keeps the
//! service-side release gate: [`OpaqueHost::qualified`] requires the same fresh attempt's
//! durable `Qualified` terminal, an authenticated Ready carrying the pinned
//! `QUALIFIER_POLICY_SHA256`, and the attributable reap of its paused child. Recovery or an
//! earlier attempt cannot qualify. F-3d splits the proxy across the authenticated actor socket
//! (`vm::linux_installed::qualifier`); [`ActorQualifier`] is the actor's protected provider.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    sync::Arc,
    task::Poll,
};

use rustix::fs::{self as rfs, Mode, OFlags};
use tokio::{runtime::Handle as Runtime, time::Instant};

use super::{
    AssetEnrollment, Birth, InstalledQualifier, NativeQualifierHost, Resources, WorkloadSample,
};
use crate::{
    service::Shutdown,
    vm::{
        linux_bootstrap::{handoff, native::Enrollment},
        linux_cgroup_controls::ControlFence,
        linux_installed::BootstrapStager,
        linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
        linux_kvm_worker::{
            AttemptId, Disposition, Error, ExecIdentity, GoDelivery, Kill, LeafBinding,
            LeafCreation, LeafKey, LeafOccupancy, Limits, Plan, ProcessKey, ProcessState, Ready,
            Scope, Spawn, SupervisorQualifierHost, Token, Wait, WorkerBinding, WorkerPoll,
        },
        linux_test_admission::{
            Hierarchy, Refusal as AdmissionRefusal, Result as AdmissionResult,
            owner_custody::{InstalledIssuer, InstalledOwnerScope},
        },
        qemu_args::KVM_PAUSED_ARGS,
    },
};

/// Builds the actor-local native qualifier host over freshly held kernel roots.
pub(in crate::vm) fn open_installed<E: InstalledQualifier>(
    enrolled: E,
    runtime: Runtime,
) -> Result<NativeQualifierHost<E>, Error> {
    let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let open = |path: &str| {
        rfs::open(path, dir, Mode::empty())
            .map(std::fs::File::from)
            .map_err(|_| Error::Invalid)
    };
    let cgroup = open("/sys/fs/cgroup")?;
    if rfs::fstatfs(&cgroup).map_err(|_| Error::Invalid)?.f_type != libc::CGROUP2_SUPER_MAGIC {
        return Err(Error::Invalid);
    }
    let null = OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .map_err(|_| Error::Invalid)?;
    NativeQualifierHost::new(enrolled, cgroup, open("/proc")?, null, runtime)
}

/// An opaque reference to one actor-held object of this host session.
pub(in crate::vm) struct Ref {
    session: Token,
    slot: u64,
}

impl Ref {
    /// Wire form for the service's remote handle; it names a slot and authorizes nothing.
    pub(in crate::vm) fn wire(&self) -> (Token, u64) {
        (self.session, self.slot)
    }

    /// A remote handle as sent back by the service; the host refuses another session's.
    pub(in crate::vm) fn from_wire((session, slot): (Token, u64)) -> Self {
        Self { session, slot }
    }
}

#[derive(Clone, Copy, Default)]
struct Evidence {
    policy: bool,
    reaped: bool,
}

/// Narrow proxy over an actor-held qualifier host with attempt-scoped opaque handles.
pub(in crate::vm) struct OpaqueHost<H: SupervisorQualifierHost> {
    inner: H,
    session: Token,
    next: u64,
    assets: HashMap<u64, H::Assets>,
    leaves: HashMap<u64, H::Leaf>,
    children: HashMap<u64, (AttemptId, H::Child)>,
    evidence: HashMap<Token, Evidence>,
}

impl<H: SupervisorQualifierHost> OpaqueHost<H> {
    pub(in crate::vm) fn new(inner: H) -> Result<Self, Error> {
        let mut session = [0; 16];
        getrandom::fill(&mut session).map_err(|_| Error::Invalid)?;
        Ok(Self {
            inner,
            session,
            next: 0,
            assets: HashMap::new(),
            leaves: HashMap::new(),
            children: HashMap::new(),
            evidence: HashMap::new(),
        })
    }

    fn mint(&mut self) -> Ref {
        self.next += 1;
        Ref {
            session: self.session,
            slot: self.next,
        }
    }

    fn slot(&self, handle: &Ref) -> Option<u64> {
        (handle.session == self.session).then_some(handle.slot)
    }

    fn leaf(&self, handle: &Ref) -> Option<&H::Leaf> {
        self.leaves.get(&self.slot(handle)?)
    }

    /// The release receipt gate for `attempt` with its durable terminal `disposition`.
    pub(in crate::vm) fn qualified(
        &self,
        attempt: AttemptId,
        disposition: Disposition,
    ) -> Result<(), Error> {
        let seen = self.evidence.get(&attempt.0).copied().unwrap_or_default();
        (disposition == Disposition::Qualified && seen.policy && seen.reaped)
            .then_some(())
            .ok_or(Error::Invalid)
    }
}

impl<H: SupervisorQualifierHost> SupervisorQualifierHost for OpaqueHost<H> {
    type Assets = Ref;
    type Leaf = Ref;
    type Child = Ref;

    fn attest_scope(&mut self) -> Result<Scope, Error> {
        self.inner.attest_scope()
    }

    fn bind_cancel(&mut self, cancel: Shutdown) {
        self.inner.bind_cancel(cancel);
    }

    fn pin_assets(&mut self, plan: &Plan) -> Result<Ref, Error> {
        let assets = self.inner.pin_assets(plan)?;
        let handle = self.mint();
        self.assets.insert(handle.slot, assets);
        Ok(handle)
    }

    fn create_leaf(&mut self, scope: &Scope, name: &str, limits: Limits) -> LeafCreation<Ref> {
        match self.inner.create_leaf(scope, name, limits) {
            LeafCreation::Bound(leaf, key) => {
                let handle = self.mint();
                self.leaves.insert(handle.slot, leaf);
                LeafCreation::Bound(handle, key)
            }
            LeafCreation::NeverCreated => LeafCreation::NeverCreated,
            LeafCreation::Collision => LeafCreation::Collision,
            LeafCreation::Unknown => LeafCreation::Unknown,
        }
    }

    fn bind_leaf(&mut self, scope: &Scope, name: &str, key: Option<LeafKey>) -> LeafBinding<Ref> {
        match self.inner.bind_leaf(scope, name, key) {
            LeafBinding::Exact(leaf) => {
                let handle = self.mint();
                self.leaves.insert(handle.slot, leaf);
                LeafBinding::Exact(handle)
            }
            LeafBinding::Missing => LeafBinding::Missing,
            LeafBinding::Collision => LeafBinding::Collision,
            LeafBinding::Unknown => LeafBinding::Unknown,
        }
    }

    fn clone_gated(
        &mut self,
        leaf: &Ref,
        assets: &Ref,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Spawn<Ref> {
        let (Some(leaf), Some(assets)) = (self.slot(leaf), self.slot(assets)) else {
            return Spawn::NeverCreated;
        };
        let (Some(leaf), Some(assets)) = (self.leaves.get(&leaf), self.assets.get(&assets)) else {
            return Spawn::NeverCreated;
        };
        match self.inner.clone_gated(leaf, assets, binding, deadline) {
            Spawn::Child(child) => {
                let handle = self.mint();
                self.children.insert(handle.slot, (binding.attempt, child));
                self.evidence.insert(binding.attempt.0, Evidence::default());
                Spawn::Child(handle)
            }
            Spawn::NeverCreated => Spawn::NeverCreated,
            Spawn::Unknown => Spawn::Unknown,
        }
    }

    fn identify(&mut self, child: &Ref) -> Option<ProcessKey> {
        let slot = self.slot(child)?;
        let (_, child) = self.children.get(&slot)?;
        self.inner.identify(child)
    }

    fn read_ready(&mut self, child: &Ref) -> Poll<Option<Ready>> {
        let Some(slot) = self.slot(child) else {
            return Poll::Ready(None);
        };
        let Some((attempt, child)) = self.children.get(&slot) else {
            return Poll::Ready(None);
        };
        let attempt = *attempt;
        match self.inner.read_ready(child) {
            Poll::Ready(Some(ready))
                if ready.policy_sha256 == QUALIFIER_POLICY_SHA256
                    && ready.binding.attempt == attempt =>
            {
                self.evidence.entry(attempt.0).or_default().policy = true;
                Poll::Ready(Some(ready))
            }
            Poll::Ready(_) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn worker_alive(&mut self, binding: WorkerBinding) -> bool {
        self.inner.worker_alive(binding)
    }

    fn issue_go(&mut self, child: &Ref, binding: WorkerBinding, deadline: Instant) -> GoDelivery {
        let Some(slot) = self.slot(child) else {
            return GoDelivery::NeverSent;
        };
        match self.children.get(&slot) {
            Some((_, child)) => self.inner.issue_go(child, binding, deadline),
            None => GoDelivery::NeverSent,
        }
    }

    fn observe_exec(&mut self, child: &Ref) -> Poll<Option<ExecIdentity>> {
        let Some(slot) = self.slot(child) else {
            return Poll::Ready(None);
        };
        match self.children.get(&slot) {
            Some((_, child)) => self.inner.observe_exec(child),
            None => Poll::Ready(None),
        }
    }

    fn handoff_qmp(
        &mut self,
        child: &Ref,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Result<(), Error> {
        let slot = self.slot(child).ok_or(Error::Invalid)?;
        let (_, child) = self.children.get(&slot).ok_or(Error::Invalid)?;
        self.inner.handoff_qmp(child, binding, deadline)
    }

    fn worker_report(&mut self, binding: WorkerBinding) -> WorkerPoll {
        self.inner.worker_report(binding)
    }

    fn close_channels(&mut self, binding: WorkerBinding, child: Option<&Ref>) {
        let held = match child {
            None => None,
            // A foreign or stale child handle reaches no inner effect.
            Some(child) => match self.slot(child).and_then(|s| self.children.get(&s)) {
                Some((_, held)) => Some(held),
                None => return,
            },
        };
        self.inner.close_channels(binding, held);
    }

    fn kill_leaf(&mut self, leaf: &Ref, exact_child: ProcessKey) -> Result<Kill, Error> {
        let slot = self.slot(leaf).ok_or(Error::Invalid)?;
        let leaf = self.leaves.get(&slot).ok_or(Error::Invalid)?;
        self.inner.kill_leaf(leaf, exact_child)
    }

    fn foreign_membership(&self, leaf: &Ref) -> bool {
        // An unresolvable handle can never prove the leaf free of aliens.
        self.leaf(leaf)
            .is_none_or(|leaf| self.inner.foreign_membership(leaf))
    }

    fn ready_for_start(&self) -> bool {
        self.inner.ready_for_start()
    }

    fn retire_quarantined(&mut self, attempt: AttemptId) {
        self.inner.retire_quarantined(attempt);
        self.children.retain(|_, (owner, _)| *owner != attempt);
    }

    fn try_reap(&mut self, child: &Ref) -> Wait {
        let Some(slot) = self.slot(child) else {
            return Wait::Error;
        };
        let Some((attempt, child)) = self.children.get(&slot) else {
            return Wait::Error;
        };
        let attempt = *attempt;
        let wait = self.inner.try_reap(child);
        if let Wait::Consumed(reap) = &wait
            && reap.process.attempt == attempt
        {
            self.evidence.entry(attempt.0).or_default().reaped = true;
        }
        wait
    }

    fn populated(&mut self, leaf: &Ref, occupancy: LeafOccupancy) -> Option<bool> {
        let slot = self.slot(leaf)?;
        let leaf = self.leaves.get(&slot)?;
        self.inner.populated(leaf, occupancy)
    }

    fn classify_process(&mut self, scope: &Scope, child: ProcessKey) -> ProcessState {
        self.inner.classify_process(scope, child)
    }

    fn prove_no_spawn(&mut self, attempt: AttemptId) -> bool {
        self.inner.prove_no_spawn(attempt)
    }

    fn reconcile_holds(&mut self, original: &Scope, current: &Scope, plan: &Plan) -> bool {
        self.inner.reconcile_holds(original, current, plan)
    }

    fn release_holds(
        &mut self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        assets: &mut Option<Ref>,
    ) -> bool {
        let slot = match assets.as_ref() {
            None => None,
            // A foreign or stale handle reaches no inner effect and reports no release.
            Some(handle) => match self.slot(handle).filter(|s| self.assets.contains_key(s)) {
                Some(slot) => Some(slot),
                None => return false,
            },
        };
        let mut held = slot.and_then(|slot| self.assets.remove(&slot));
        let released = self.inner.release_holds(original, current, plan, &mut held);
        match (slot, held) {
            (Some(slot), Some(still)) => {
                self.assets.insert(slot, still);
            }
            _ => *assets = None,
        }
        released
    }

    fn remove_if_same_empty(&mut self, scope: &Scope, name: &str, key: LeafKey) -> bool {
        self.inner.remove_if_same_empty(scope, name, key)
    }
}

/// The actor's protected qualifier provider (F-3d). Owner scope and bootstrap staging are real;
/// the writer permit, held asset anchors, resource reads, the installed watchdog and workload
/// observation are named F-3e dependencies and refuse, so no qualification can run and nothing
/// is spawned. It never sends guest Resume: the qualifier path stops at the paused child.
pub(in crate::vm) struct ActorQualifier {
    issuer: Arc<InstalledIssuer>,
    stager: Arc<dyn BootstrapStager>,
}

impl ActorQualifier {
    pub(in crate::vm) fn new(
        issuer: Arc<InstalledIssuer>,
        stager: Arc<dyn BootstrapStager>,
    ) -> Self {
        Self { issuer, stager }
    }
}

impl ControlFence for ActorQualifier {
    type Permit<'a> = ();
    fn permit(&self) -> AdmissionResult<()> {
        Err(AdmissionRefusal::GateClosed)
    }
}

impl InstalledQualifier for ActorQualifier {
    fn owner_scope(&self) -> Result<InstalledOwnerScope, Error> {
        self.issuer.scope().map_err(|_| Error::Stale)
    }
    fn journal_scope(&self) -> Result<Scope, Error> {
        Err(Error::Invalid)
    }
    fn resources(&self, _: &str, _: &Hierarchy, _: Option<&Birth>) -> Result<Resources, Error> {
        Err(Error::Invalid)
    }
    fn assets(&self, _: &Plan) -> Result<AssetEnrollment<'_>, Error> {
        Err(Error::Invalid)
    }
    /// Stages the one-use record for the child end's `SO_COOKIE` before `clone3`; the staged
    /// argv must be exactly the reviewed paused-qualifier plan.
    fn stage_bootstrap(&self, enrollment: Enrollment) -> Result<(), Error> {
        if !handoff::reviewed(&enrollment) {
            return Err(Error::Invalid);
        }
        let record = handoff::encode(&enrollment).map_err(|_| Error::Invalid)?;
        self.stager
            .stage(
                enrollment.child_cookie,
                &record,
                &enrollment.argv,
                KVM_PAUSED_ARGS,
            )
            .map_err(|_| Error::Invalid)
    }
    fn arm_watchdog(&self, _: WorkerBinding, _: &File, _: Instant) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn observe_workload(&self, _: &Birth) -> Result<Option<WorkloadSample>, Error> {
        Err(Error::Invalid)
    }
    fn termination_isolated(&self, _: &Birth) -> bool {
        false
    }
    fn reconcile_anchors(&self, _: &Scope, _: &Scope, _: &Plan) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn release_anchors(&self, _: &Scope, _: &Scope, _: &Plan) -> Result<(), Error> {
        Err(Error::Invalid)
    }
}
