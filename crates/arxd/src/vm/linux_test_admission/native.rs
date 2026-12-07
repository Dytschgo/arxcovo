//! Native Linux guest admission ledger types and future live fence boundary.
//!
//! Part 1 (R1) supplies the service-side private guest-attempt ledger and its
//! unit tests. Part 2 (R2) adds `NativeLinuxFence` and live execution modules.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use super::{
    BootSubject, Disposition, EndpointBinding, Id, Owner, Refusal, Result,
    owner_custody::ScopeIdentity,
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    store::vm::linux_test::BootEpoch,
    vm::{Action, paths::FileIdentity},
};

pub(in crate::vm) mod ledger;

#[cfg(test)]
mod tests;

pub(in crate::vm) const FLAG_BIRTH_UNCERTAIN: u32 = 1 << 0;
pub(in crate::vm) const FLAG_EXEC_INTENT: u32 = 1 << 1;
pub(in crate::vm) const FLAG_GO_CONFIRMED: u32 = 1 << 2;
pub(in crate::vm) const FLAG_PAUSED_OBSERVED: u32 = 1 << 3;
pub(in crate::vm) const FLAG_RESUME_INTENT: u32 = 1 << 4;
pub(in crate::vm) const FLAG_RUNNING_CONFIRMED: u32 = 1 << 5;
pub(in crate::vm) const FLAG_STOP_INTENT: u32 = 1 << 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub(in crate::vm) enum AttemptPhase {
    Reserved = 0,
    LeafConfigured = 1,
    SpawnIntent = 2,
    BirthRecorded = 3,
    BirthUncertain = 4,
    Ready = 5,
    ExecIntent = 6,
    GoConfirmed = 7,
    PausedObserved = 8,
    ResumeIntent = 9,
    RunningConfirmed = 10,
    StopIntent = 11,
    Closed = 12,
    SettledReleased = 13,
    SettledDirty = 14,
    Quarantined = 15,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub(in crate::vm) enum ReleaseRouteKind {
    Graceful = 1,
    Force = 2,
    Recover = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub(in crate::vm) enum ReapEvidenceKind {
    NeverPlaced = 1,
    Reaped = 2,
    Uncertain = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(in crate::vm) struct ResourceCharge {
    pub(in crate::vm) vcpus: u32,
    pub(in crate::vm) memory_bytes: u64,
    pub(in crate::vm) tasks: u64,
    pub(in crate::vm) disk_bytes: u64,
    pub(in crate::vm) inodes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(in crate::vm) struct TransitionScope {
    pub(in crate::vm) enrollment: Id,
    pub(in crate::vm) issuer_epoch: Id,
    pub(in crate::vm) writer_epoch: Id,
    pub(in crate::vm) policy_generation: u64,
}

impl TransitionScope {
    pub(in crate::vm) fn from_scope(s: &ScopeIdentity) -> Self {
        Self {
            enrollment: s.enrollment,
            issuer_epoch: s.issuer_epoch,
            writer_epoch: s.writer_epoch,
            policy_generation: s.policy_generation,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ReplayQuery {
    pub(in crate::vm) installation: Id,
    pub(in crate::vm) principal: String,
    pub(in crate::vm) owner: Owner,
    pub(in crate::vm) boot: BootIdentity,
    pub(in crate::vm) subject: BootSubject,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ReserveAttempt {
    pub(in crate::vm) query: ReplayQuery,
    pub(in crate::vm) scope: ScopeIdentity,
    pub(in crate::vm) prep_operation: Id,
    pub(in crate::vm) run_epoch: BootEpoch,
    pub(in crate::vm) leaf: FileIdentity,
    pub(in crate::vm) charge: ResourceCharge,
    pub(in crate::vm) endpoints: EndpointBinding,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) enum AttemptTransition {
    LeafConfigured,
    SpawnIntent,
    BirthRecorded(Id),
    BirthUncertain(Option<Id>),
    Ready,
    ExecIntent,
    GoConfirmed,
    PausedObserved,
    ResumeIntent,
    RunningConfirmed,
    StopIntent(ReleaseRouteKind),
    RecordForeignMember(Vec<u8>),
    MarkClosed(ReleaseRouteKind, ReapEvidenceKind, Vec<u8>),
    SettleRuntime(Disposition),
    Quarantine(Vec<u8>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm) struct AttemptRecord {
    pub(super) v: u8,
    pub(in crate::vm) installation: Id,
    pub(in crate::vm) principal: String,
    pub(in crate::vm) owner: (u32, u32, Id, Id),
    pub(in crate::vm) boot: BootIdentity,
    pub(in crate::vm) subject_meta: (Id, Id, u8, Id, Id),
    pub(in crate::vm) run_meta: (Id, i64, i64, Id, Id),
    pub(in crate::vm) scope: TransitionScope,
    pub(in crate::vm) host_actor_leaf: (Id, Id, u64, Id),
    pub(in crate::vm) charge: ResourceCharge,
    pub(in crate::vm) endpoints: (Id, Id),
    pub(in crate::vm) revision: i64,
    pub(in crate::vm) phase: AttemptPhase,
    pub(in crate::vm) disposition_code: u8,
    pub(in crate::vm) child_birth: Option<Id>,
    pub(in crate::vm) flags: u32,
    pub(in crate::vm) foreign_member_evidence: Option<Vec<u8>>,
    pub(in crate::vm) sticky_charge: bool,
    pub(in crate::vm) release_route: Option<ReleaseRouteKind>,
    pub(in crate::vm) reap_evidence: Option<ReapEvidenceKind>,
    pub(in crate::vm) terminal_evidence: Option<Vec<u8>>,
}

impl AttemptRecord {
    pub(in crate::vm) fn operation_id(&self) -> Id {
        self.subject_meta.1
    }

    pub(in crate::vm) fn has_flag(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    pub(in crate::vm) fn disposition(&self) -> Result<Disposition> {
        match self.disposition_code {
            0 => Ok(Disposition::Pending),
            1 => Ok(Disposition::Released),
            2 => Ok(Disposition::Dirty),
            3 => Ok(Disposition::Quarantined),
            _ => Err(Refusal::Ledger),
        }
    }

    pub(super) fn matches_query(&self, q: &ReplayQuery) -> bool {
        let owner = (
            q.owner.uid,
            q.owner.primary_gid,
            q.owner.peer,
            q.owner.session,
        );
        encode_action(q.subject.action).is_ok_and(|act| {
            self.installation == q.installation
                && self.principal == q.principal
                && self.owner == owner
                && self.boot == q.boot
                && self.subject_meta
                    == (
                        q.subject.store,
                        q.subject.operation,
                        act,
                        q.subject.phase,
                        q.subject.boot_nonce,
                    )
        })
    }
}

pub(super) fn encode_action(action: Action) -> Result<u8> {
    match action {
        Action::Clone => Ok(1),
        Action::Start => Ok(3),
        Action::SealTemplate => Ok(8),
        _ => Err(Refusal::Binding),
    }
}

/// Dormant R1→R2 custody seam referencing the opaque VM-internal issuer types
/// re-exported from [`super::owner_custody`].
pub(in crate::vm) struct NativeCustodySeam {
    issuer: super::owner_custody::InstalledIssuer,
}

impl NativeCustodySeam {
    pub(in crate::vm) fn open_installed(peer: &std::os::unix::net::UnixStream) -> Result<Self> {
        Ok(Self {
            issuer: super::owner_custody::InstalledIssuer::open_installed(peer)?,
        })
    }

    pub(in crate::vm) fn register_child(
        &self,
        binding: &super::Binding,
        child: crate::vm::linux_cgroup_spawn::native::Child,
        policy: super::owner_custody::SpawnPolicy<'_>,
    ) -> Result<super::owner_custody::ChildToken> {
        self.issuer.register_spawned_child(binding, child, policy)
    }

    pub(in crate::vm) fn observe_endpoints(
        &self,
        binding: &super::Binding,
        stage: super::owner_custody::EndpointObservationStage,
        key: super::owner_custody::AttemptKey,
    ) -> Result<super::owner_custody::EndpointProof> {
        self.issuer.endpoints(binding, stage, key)
    }
}
