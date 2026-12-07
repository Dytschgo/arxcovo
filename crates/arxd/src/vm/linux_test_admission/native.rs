//! Native Linux guest admission ledger types and future live fence boundary.
#![forbid(unsafe_code)]

use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::{
    BootSubject, Disposition, EndpointBinding, Id, Owner, Refusal, Result,
    owner_custody::{AttemptKey, ChildClosureReceipt, InstalledOwnerScope, ScopeIdentity},
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    store::vm::linux_test::BootEpoch,
    vm::{Action, linux_cgroup_spawn::WaitOutcome as Wait, paths::FileIdentity},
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
pub(in crate::vm) const FLAG_BIRTH_RECORDED: u32 = 1 << 7;
pub(in crate::vm) const FLAG_SPAWN_INTENT: u32 = 1 << 8;
pub(super) const ALL_KNOWN_FLAGS: u32 = 0x1ff;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct StorageWriterGrant {
    pub(in crate::vm) binding: [u8; 32],
    pub(in crate::vm) epoch: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct LedgerAuthority {
    pub(in crate::vm) scope: InstalledOwnerScope,
    pub(in crate::vm) storage_writer: StorageWriterGrant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ActiveCapacityCharge {
    pub(in crate::vm) charge: ResourceCharge,
    pub(in crate::vm) phase: AttemptPhase,
    pub(in crate::vm) sticky_charge: bool,
}

/// Producer-sealed `MarkClosed` evidence: no visible field, serde or caller-fact
/// constructor. `reaped` needs the issuer's sealed `ChildClosureReceipt`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ClosureEvidence(Closure);

/// Persisted closure form; private, so siblings can neither name nor submit it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Closure {
    NeverPlaced,
    Reaped(Id, Id, (Id, Id, u64, Id)),
    OtherBoot(Id),
}

impl ClosureEvidence {
    pub(in crate::vm) const NEVER_PLACED: Self = Self(Closure::NeverPlaced);
    pub(in crate::vm) fn reaped(receipt: ChildClosureReceipt) -> Result<Self> {
        let (key, child, origin, outcome) = receipt.parts();
        matches!(outcome, Wait::Exited(_) | Wait::Killed(_) | Wait::Dumped(_))
            .then_some(Self(Closure::Reaped(key.spawn_attempt_id(), child, origin)))
            .ok_or(Refusal::CleanupUnconfirmed)
    }
    pub(in crate::vm) fn other_boot(current: &InstalledOwnerScope) -> Self {
        Self(Closure::OtherBoot(current.identity().boot))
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

impl ReplayQuery {
    pub(super) fn validate(&self) -> Result<()> {
        if self.principal.is_empty()
            || self.principal.len() > 256
            || !self.owner.eligible()
            || self.subject.vm != self.boot.vm.vm_id
            || self.subject.generation != self.boot.vm.generation
        {
            return Err(Refusal::Binding);
        }
        nonzero(&[
            self.installation,
            self.owner.peer,
            self.owner.session,
            self.boot.vm.owner,
            self.boot.vm.vm_id,
            self.boot.vm.generation,
            self.boot.vm.claim,
            self.boot.boot_id,
            self.subject.store,
            self.subject.operation,
            self.subject.phase,
            self.subject.boot_nonce,
        ])?;
        encode_action(self.subject.action).map(|_| ())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ReserveAttempt {
    pub(in crate::vm) query: ReplayQuery,
    pub(in crate::vm) prep_operation: Id,
    pub(in crate::vm) run_epoch: BootEpoch,
    pub(in crate::vm) leaf: FileIdentity,
    pub(in crate::vm) charge: ResourceCharge,
    pub(in crate::vm) endpoints: EndpointBinding,
}

impl ReserveAttempt {
    pub(super) fn validate(&self, auth: &LedgerAuthority) -> Result<()> {
        self.query.validate()?;
        let s = auth.scope.identity();
        let c = self.charge;
        if s.owner != self.query.owner
            || self.prep_operation != self.query.boot.vm.claim
            || [c.memory_bytes, c.tasks, c.disk_bytes, c.inodes].contains(&0)
            || c.vcpus == 0
            || self.run_epoch.epoch <= 0
            || self.run_epoch.request.activity <= 0
            || self.endpoints.monitor == self.endpoints.guest
            || self.run_epoch.request.operation != self.query.subject.operation
            || self.run_epoch.request.boot != self.query.boot.boot_id
        {
            return Err(Refusal::Binding);
        }
        nonzero(&[
            self.prep_operation,
            self.run_epoch.request.worker,
            self.run_epoch.request.transport,
            self.leaf.file,
            self.endpoints.monitor,
            self.endpoints.guest,
        ])
    }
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
    MarkClosed(ReleaseRouteKind, ClosureEvidence),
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
    pub(in crate::vm) storage_writer_epoch: i64,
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
    pub(in crate::vm) stop_route: Option<ReleaseRouteKind>,
    pub(in crate::vm) release_route: Option<ReleaseRouteKind>,
    closure: Option<Closure>,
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
        let own = (
            q.owner.uid,
            q.owner.primary_gid,
            q.owner.peer,
            q.owner.session,
        );
        encode_action(q.subject.action).is_ok_and(|act| {
            self.installation == q.installation
                && self.principal == q.principal
                && self.owner == own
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
    fn attempt_id(&self) -> Id {
        let (store, operation, _, phase, boot_nonce) = self.subject_meta;
        let (vm, generation) = (self.boot.vm.vm_id, self.boot.vm.generation);
        // The attempt key binds store, operation, VM, generation and nonce only.
        let subject = BootSubject {
            store,
            operation,
            action: Action::Start,
            phase,
            vm,
            generation,
            boot_nonce,
        };
        AttemptKey::from_subject(subject).spawn_attempt_id()
    }
    fn closure_compatible(&self, route: ReleaseRouteKind, c: Closure) -> bool {
        match c {
            // Durable non-acquisition: spawn intent is write-ahead, so no
            // spawn/birth/release flag and no foreign member means no child.
            Closure::NeverPlaced => {
                self.child_birth.is_none()
                    && self.flags & !FLAG_STOP_INTENT == 0
                    && self.foreign_member_evidence.is_none()
            }
            Closure::Reaped(_, child, _) => self.child_birth == Some(child),
            Closure::OtherBoot(boot) => {
                route == ReleaseRouteKind::Recover && boot != self.host_actor_leaf.0
            }
        }
    }
    pub(super) fn reap_consistent(&self) -> bool {
        matches!(
            (self.closure, self.release_route),
            (Some(c), Some(route)) if self.closure_compatible(route, c)
        )
    }
    /// Same boot needs the original parent's exact receipt or durable non-acquisition;
    /// foreign/quarantine evidence stays charged. Other boot: reconciled `Recover` only.
    pub(super) fn validate_closure(
        &self,
        route: ReleaseRouteKind,
        ev: ClosureEvidence,
        reconciling: bool,
        current: &ScopeIdentity,
        sticky_foreign: bool,
    ) -> Result<()> {
        let same_boot = current.boot == self.host_actor_leaf.0;
        let clean_history =
            self.foreign_member_evidence.is_none() && self.terminal_evidence.is_none();
        let evidence_ok = match ev.0 {
            Closure::NeverPlaced => clean_history,
            Closure::Reaped(attempt, _, origin) => {
                same_boot
                    && clean_history
                    && origin == self.host_actor_leaf
                    && attempt == self.attempt_id()
            }
            Closure::OtherBoot(boot) => reconciling && !same_boot && boot == current.boot,
        };
        let phase_ok = if reconciling {
            !matches!(
                self.phase,
                AttemptPhase::Closed | AttemptPhase::SettledReleased | AttemptPhase::SettledDirty
            )
        } else {
            self.phase == AttemptPhase::StopIntent && !self.sticky_charge
        };
        let route_ok = match route {
            ReleaseRouteKind::Graceful => {
                !reconciling
                    && !sticky_foreign
                    && self.stop_route == Some(ReleaseRouteKind::Graceful)
            }
            ReleaseRouteKind::Force | ReleaseRouteKind::Recover => {
                self.stop_route != Some(ReleaseRouteKind::Graceful) || reconciling || sticky_foreign
            }
        };
        (phase_ok && evidence_ok && route_ok && self.closure_compatible(route, ev.0))
            .then_some(())
            .ok_or(Refusal::CleanupUnconfirmed)
    }

    pub(super) fn new_reserved(req: &ReserveAttempt, auth: &LedgerAuthority) -> Result<Self> {
        let (q, s, re) = (&req.query, auth.scope.identity(), req.run_epoch);
        let act = encode_action(q.subject.action)?;
        Ok(Self {
            v: 1,
            installation: q.installation,
            principal: q.principal.clone(),
            owner: (
                q.owner.uid,
                q.owner.primary_gid,
                q.owner.peer,
                q.owner.session,
            ),
            boot: q.boot,
            subject_meta: (
                q.subject.store,
                q.subject.operation,
                act,
                q.subject.phase,
                q.subject.boot_nonce,
            ),
            run_meta: (
                req.prep_operation,
                re.epoch,
                re.request.activity,
                re.request.worker,
                re.request.transport,
            ),
            scope: TransitionScope::from_scope(&s),
            storage_writer_epoch: auth.storage_writer.epoch,
            host_actor_leaf: (s.boot, s.actor.id, req.leaf.volume, req.leaf.file),
            charge: req.charge,
            endpoints: (req.endpoints.monitor, req.endpoints.guest),
            revision: 1,
            phase: AttemptPhase::Reserved,
            disposition_code: 0,
            child_birth: None,
            flags: 0,
            foreign_member_evidence: None,
            sticky_charge: false,
            stop_route: None,
            release_route: None,
            closure: None,
            terminal_evidence: None,
        })
    }
}

pub(super) fn nonzero(ids: &[Id]) -> Result<()> {
    ids.iter()
        .all(|id| *id != [0; 16])
        .then_some(())
        .ok_or(Refusal::Binding)
}

pub(super) fn encode_action(action: Action) -> Result<u8> {
    match action {
        Action::Clone => Ok(1),
        Action::Start => Ok(3),
        Action::SealTemplate => Ok(8),
        _ => Err(Refusal::Binding),
    }
}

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
    ) -> std::result::Result<
        super::owner_custody::ChildToken,
        (Refusal, crate::vm::linux_cgroup_spawn::native::Child),
    > {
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
    pub(in crate::vm) fn wait_and_retire(
        &self,
        key: super::owner_custody::AttemptKey,
        until: Instant,
    ) -> Result<super::owner_custody::ChildClosureReceipt> {
        self.issuer.wait_and_retire(key, until)
    }
}
