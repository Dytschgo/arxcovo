//! Installing-owner provenance for the dormant Linux TEST admission path.
//!
//! Issuance is private to this module and its descendants. The production
//! native issuer lives in private `native` and owns the protected enrollment
//! and kernel handles. Other VM modules can consume proofs. This slice keeps
//! registration dormant.
#![forbid(unsafe_code)]

use super::{
    Binding, BootSubject, ChildCustody, EndpointBinding, FileIdentity, Id, Owner, Refusal, Result,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct Invocation {
    pub(in crate::vm) id: Id,
    pub(in crate::vm) process: Id,
    pub(in crate::vm) image: FileIdentity,
}

impl Invocation {
    fn valid(self) -> bool {
        self.id != [0; 16] && self.process != [0; 16] && self.image.file != [0; 16]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ScopeIdentity {
    pub(in crate::vm) enrollment: Id,
    pub(in crate::vm) issuer_epoch: Id,
    pub(in crate::vm) service: Invocation,
    pub(in crate::vm) actor: Invocation,
    pub(in crate::vm) boot: Id,
    pub(in crate::vm) pid_namespace: Id,
    pub(in crate::vm) user_namespace: Id,
    pub(in crate::vm) cgroup_namespace: Id,
    pub(in crate::vm) mount_namespace: Id,
    pub(in crate::vm) policy_generation: u64,
    pub(in crate::vm) workload_policy: [u8; 32],
    pub(in crate::vm) writer_epoch: Id,
    pub(in crate::vm) owner: Owner,
}

/// Only the protected issuer may source enrollment and resolve the original
/// service and direct actor. The observed actor must be authenticated, live
/// and running the enrolled image. An owner-shell session cannot implement
/// this contract from request values or same-UID credentials alone.
trait ScopeWitness {
    fn enrollment(&self) -> Result<ScopeIdentity>;
    fn observe_invocations(&self) -> Result<ScopeIdentity>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct InstalledOwnerScope(ScopeIdentity);

impl InstalledOwnerScope {
    fn attest(witness: &impl ScopeWitness) -> Result<Self> {
        let expected = witness.enrollment()?;
        let observed = witness.observe_invocations()?;
        if expected == observed && expected.valid() {
            Ok(Self(expected))
        } else {
            Err(Refusal::Binding)
        }
    }

    /// The B2 service witness (ADR 0100 Decision 3): the supervisor's own scope over one
    /// accepted actor session a join assembled, before anything is published.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(in crate::vm) fn attest_accepted(
        session: &crate::service::linux_test_installed::ActorSession,
    ) -> Result<Self> {
        Self::attest(&service::ServiceScopeProbe::new(session)?)
    }

    pub(in crate::vm) fn identity(self) -> ScopeIdentity {
        self.0
    }

    pub(super) fn check(self, binding: &Binding) -> Result<()> {
        let scope = self.0;
        if scope.owner == binding.owner
            && scope.issuer_epoch == binding.issuer_epoch
            && scope.writer_epoch == binding.claim.writer_epoch
            && scope.boot == binding.hierarchy.boot
            && scope.cgroup_namespace == binding.hierarchy.namespace
        {
            Ok(())
        } else {
            Err(Refusal::Binding)
        }
    }
}

impl ScopeIdentity {
    fn valid(self) -> bool {
        self.owner.eligible()
            && self.service.valid()
            && self.actor.valid()
            && self.service.id != self.actor.id
            && self.service.process != self.actor.process
            && self.policy_generation != 0
            && self.workload_policy != [0; 32]
            && [
                self.owner.peer,
                self.owner.session,
                self.enrollment,
                self.issuer_epoch,
                self.boot,
                self.pid_namespace,
                self.user_namespace,
                self.cgroup_namespace,
                self.mount_namespace,
                self.writer_epoch,
            ]
            .into_iter()
            .all(|id| id != [0; 16])
    }
}

/// The five masks are ordered Inh, Prm, Eff, Bnd, Amb as in procfs.
/// Supplemental groups are represented by the observed count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct Credentials {
    pub(in crate::vm) uids: [u32; 4],
    pub(in crate::vm) gids: [u32; 4],
    pub(in crate::vm) masks: [u64; 5],
    pub(in crate::vm) no_new_privs: u8,
    pub(in crate::vm) groups: usize,
}

impl Credentials {
    pub(in crate::vm) fn check(self, uid: u32, gid: u32) -> Result<()> {
        if self.uids == [uid; 4]
            && self.gids == [gid; 4]
            && self.masks == [0; 5]
            && self.no_new_privs == 1
            && self.groups == 0
        {
            Ok(())
        } else {
            Err(Refusal::Child)
        }
    }
}

/// A fresh sample must be bracketed by liveness of the original held process,
/// verify exact birth and leaf, and cover every workload thread. The policy
/// identifier describes the effective installed restrictions on this process
/// (credentials, scheduling, namespaces, cgroup controls and elevation).
trait ChildWitness: ChildCustody {
    fn observe_owner_child(&self) -> Result<ChildEvidence>;
}

struct ChildEvidence {
    scope: InstalledOwnerScope,
    subject: BootSubject,
    identity: Id,
    leaf: FileIdentity,
    credentials: Credentials,
    workload_policy: [u8; 32],
}

#[derive(Clone)]
pub(in crate::vm) struct OwnerChildProof {
    scope: InstalledOwnerScope,
    subject: BootSubject,
    child: Id,
    leaf: FileIdentity,
    credentials: Credentials,
    workload_policy: [u8; 32],
}

impl OwnerChildProof {
    fn observe(binding: &Binding, held: &impl ChildWitness) -> Result<Self> {
        let observed = held.observe_owner_child()?;
        let proof = Self {
            scope: observed.scope,
            subject: observed.subject,
            child: observed.identity,
            leaf: observed.leaf,
            credentials: observed.credentials,
            workload_policy: observed.workload_policy,
        };
        proof.check(binding, held.identity(), binding.hierarchy.leaf()?)?;
        Ok(proof)
    }

    pub(super) fn check(&self, binding: &Binding, child: Id, leaf: FileIdentity) -> Result<()> {
        if self.scope != binding.owner_scope
            || self.subject != binding.subject
            || self.child != child
            || self.leaf != leaf
            || self.workload_policy != self.scope.0.workload_policy
        {
            return Err(Refusal::Child);
        }
        self.credentials
            .check(binding.owner.uid, binding.owner.primary_gid)
    }
}

/// Observations come from held private endpoints and the installed policy.
/// After exec, each kernel peer must be checked against the live birth.
/// Keep a fresh sample through each guarded check.
trait EndpointWitness {
    fn observe_endpoints(&self) -> Result<EndpointEvidence>;
}

struct EndpointEvidence {
    scope: InstalledOwnerScope,
    subject: BootSubject,
    endpoints: EndpointBinding,
    stage: EndpointStage,
}

enum EndpointStage {
    Private,
    Connected { monitor_peer: Id, guest_peer: Id },
}

#[derive(Clone)]
pub(in crate::vm) struct EndpointProof {
    scope: InstalledOwnerScope,
    subject: BootSubject,
    endpoints: EndpointBinding,
    connected: Option<Id>,
}

impl EndpointProof {
    fn observe(
        binding: &Binding,
        endpoints: EndpointBinding,
        live_child: Option<&impl ChildCustody>,
        witness: &impl EndpointWitness,
    ) -> Result<Self> {
        let observed = witness.observe_endpoints()?;
        let connected = match observed.stage {
            EndpointStage::Private => None,
            EndpointStage::Connected {
                monitor_peer,
                guest_peer,
            } if monitor_peer == guest_peer && monitor_peer != [0; 16] => Some(monitor_peer),
            EndpointStage::Connected { .. } => return Err(Refusal::Network),
        };
        let proof = Self {
            scope: observed.scope,
            subject: observed.subject,
            endpoints: observed.endpoints,
            connected,
        };
        proof.check(binding, endpoints, live_child.map(ChildCustody::identity))?;
        Ok(proof)
    }

    pub(super) fn check(
        &self,
        binding: &Binding,
        endpoints: EndpointBinding,
        peer: Option<Id>,
    ) -> Result<()> {
        if self.scope != binding.owner_scope
            || self.subject != binding.subject
            || self.endpoints != endpoints
            || endpoints.monitor == endpoints.guest
            || endpoints.monitor == [0; 16]
            || endpoints.guest == [0; 16]
            || self.connected != peer
        {
            return Err(Refusal::Network);
        }
        Ok(())
    }
}

#[cfg(test)]
mod census;

#[cfg(test)]
pub(in crate::vm) mod fixtures;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod native;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod service;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) use native::{
    AsyncLease, AttemptKey, ChildClosureReceipt, ChildToken, EndpointLeases,
    EndpointObservationStage, EndpointRetirement, InstalledIssuer, LeasedStream, SpawnPolicy,
};

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) use native::transfer_tests;
