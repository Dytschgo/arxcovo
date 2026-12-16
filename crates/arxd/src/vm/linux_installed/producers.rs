//! The actor's guest producers (alignment §4.7/§4.9): the facts only the actor can observe are
//! real here — the clock is the actor's `PairedClock` (the same sampler as the service's
//! release clock, never a fallback), the child probe reads the actor's own unreaped child, the
//! cgroup root is the held delegated hierarchy down to the bound leaf, and the watchdog kills
//! exactly the attempt leaf.
//! Facts that come from the service's protected records (subject, query, binding, reservation,
//! host and idle samples, network receipt, distribution) and from storage custody (writer,
//! storage sample, media) use the nested records proxy. Missing service producers
//! refuse admission before any effect.
#![forbid(unsafe_code)]

use super::{
    journal::RecordsProxy,
    kernel::{self, ActorCgroup, LeafWatchdog},
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::linux_test_installed::clock::PairedClock,
    vm::{
        ClockReading, Id, VmPolicy,
        linux_test_admission::{
            Binding, BootSubject, HostSample, Idle, Owner, Refusal, Result, ScopeRole,
            StorageSample,
            native::{
                CgroupRootCandidate, ChildProbe, GuestMediaSource, GuestProducers, GuestWatchdog,
                ReplayQuery, ReserveAttempt, StorageWriterGrant,
            },
            network::NetworkReceipt,
        },
        qemu_distribution::EnrolledLinuxDistribution,
    },
};
use std::sync::Arc;

/// Actor-local producers over the held cgroup hierarchy and the shared paired clock.
pub(super) struct ActorGuestProducers {
    clock: Arc<PairedClock>,
    cgroup: Arc<ActorCgroup>,
    service: Arc<RecordsProxy>,
}

impl ActorGuestProducers {
    pub(super) fn new(
        clock: Arc<PairedClock>,
        cgroup: Arc<ActorCgroup>,
        service: Arc<RecordsProxy>,
    ) -> Self {
        Self {
            clock,
            cgroup,
            service,
        }
    }
}

/// The bound attempt leaf's identity: the hierarchy's last scope, which must be the leaf.
fn leaf_identity(binding: &Binding) -> Result<(u64, Id)> {
    let leaf = binding
        .hierarchy
        .scopes()
        .last()
        .ok_or(Refusal::Hierarchy)?;
    (leaf.role == ScopeRole::Leaf)
        .then_some((leaf.directory.volume, leaf.directory.file))
        .ok_or(Refusal::Hierarchy)
}

impl GuestProducers for ActorGuestProducers {
    fn clock(&self) -> Result<ClockReading> {
        self.clock
            .sample()
            .map(|s| s.vm())
            .map_err(|_| Refusal::GateClosed)
    }
    fn subject(&self, boot: &BootIdentity) -> Result<(Owner, BootSubject, VmPolicy)> {
        self.service.subject(boot)
    }
    fn query(&self, owner: Owner, subject: &BootSubject) -> Result<ReplayQuery> {
        self.service.query(owner, subject)
    }
    fn binding(&self, query: &ReplayQuery) -> Result<Binding> {
        self.service.binding(query)
    }
    fn reservation(&self, binding: &Binding) -> Result<ReserveAttempt> {
        self.service.reservation(binding)
    }
    fn writer(&self) -> Result<StorageWriterGrant> {
        self.service.writer()
    }
    fn host(&self, binding: &Binding) -> Result<HostSample> {
        self.service.host(binding)
    }
    fn idle(&self, binding: &Binding) -> Result<Idle> {
        self.service.idle(binding)
    }
    fn storage(&self, binding: &Binding) -> Result<StorageSample> {
        self.service.storage(binding)
    }
    fn network(&self, binding: &Binding) -> Result<NetworkReceipt> {
        self.service.network(binding)
    }
    fn child(&self, _: &Binding, child: Id) -> Result<ChildProbe> {
        kernel::child_probe(child)
    }
    fn watchdog(&self, binding: &Binding) -> Result<Arc<dyn GuestWatchdog>> {
        let leaf = leaf_identity(binding)?;
        Ok(Arc::new(LeafWatchdog::new(Arc::clone(&self.cgroup), leaf)))
    }
    fn media(&self) -> Result<Arc<dyn GuestMediaSource>> {
        Ok(self.service.clone())
    }
    /// The held hierarchy down to the bound attempt leaf, located in the delegated
    /// `actor/workloads` parent by its reserved identity only.
    fn cgroup_root(&self, binding: &Binding) -> Result<CgroupRootCandidate> {
        let leaf = leaf_identity(binding)?;
        self.cgroup
            .root_candidate(leaf)
            .map_err(|_| Refusal::Hierarchy)
    }
    fn distribution(&self, binding: &Binding) -> Result<EnrolledLinuxDistribution> {
        self.service.distribution(binding)
    }
}
