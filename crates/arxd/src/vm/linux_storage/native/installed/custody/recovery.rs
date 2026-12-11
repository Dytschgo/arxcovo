//! Prior-boot dispatch and transaction boundaries owned by the supervisor.
#![forbid(unsafe_code)]

use super::{
    helper::{
        WriterLink,
        effect_wire::{Activation, Effect, PreparedStep, Reply, Work},
    },
    session::Target,
};
#[cfg(test)]
use crate::vm::linux_storage::native::qualification::ProbePlan;
use crate::{
    store::vm::{VmStore, installed_linux::PreparedCloneCustody},
    vm::{
        Id, InstalledCreatePlan,
        linux_storage::{
            clone::writer::{Allocation, ClaimScope, WriterEpoch, load_claim, receipt},
            native::installed::UNCONFIRMED,
            preparation::PreparationPhase,
        },
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{os::fd::OwnedFd, time::Instant};

/// Each work item is authorized and confirmed against the current lease.
/// The adapter may commit a checkpoint for one operation before asking for
/// its successor. It never receives the helper port or the store mutex.
pub(in crate::vm::linux_storage) trait EffectJournal {
    fn authorize(
        &mut self,
        db: &Connection,
        activation: Activation,
    ) -> Result<(Work, Option<OwnedFd>)>;
    fn confirm(&mut self, db: &Connection, activation: Activation, reply: &Reply) -> Result<()>;
}

pub(in crate::vm::linux_storage) type Dispatch<'a> =
    dyn FnMut(&mut dyn EffectJournal) -> Result<Reply> + 'a;

/// The protected `SQLite` adapter is supplied by Step 3c-3. All callbacks run
/// on the borrowed connection. They return owned readbacks for dispatch.
pub(in crate::vm::linux_storage) trait RecoveryJournal: Send {
    #[cfg(test)]
    fn plan_probe(
        &self,
        _db: &Connection,
        _scope: ClaimScope,
        _bytes: u64,
        _objects: u64,
    ) -> Result<ProbePlan> {
        Err(UNCONFIRMED.into())
    }

    #[cfg(test)]
    fn probe(&self, _plan: &ProbePlan, _effect: &mut Dispatch<'_>) -> Result<()> {
        Err(UNCONFIRMED.into())
    }

    fn prepare(
        &self,
        _plan: &InstalledCreatePlan,
        _effect: &mut Dispatch<'_>,
    ) -> Result<PreparedCloneCustody> {
        Err(UNCONFIRMED.into())
    }

    /// Record the committed lease alongside the epoch, including an
    /// unallocated probe scope. This callback does not call the manager.
    fn open_writer(
        &self,
        _db: &Connection,
        _epoch: WriterEpoch,
        _scope: ClaimScope,
        _allocation: Option<Allocation>,
    ) -> Result<Activation> {
        Err(UNCONFIRMED.into())
    }

    fn open(&self, db: &Connection, prior: &Recovery) -> Result<Activation>;

    /// Commit the exact intent/checkpoint before returning. For a prepared
    /// claim, resume the checkpoint sequence after validating survivors.
    fn authorize(
        &self,
        db: &Connection,
        prior: &Recovery,
        activation: Activation,
        effect: RecoveryEffect,
    ) -> Result<Work>;

    /// Recheck the same lease and released owner after the helper returns.
    /// Only the final independently confirmed absence may settle the claim.
    fn confirm(
        &self,
        db: &Connection,
        prior: &Recovery,
        activation: Activation,
        effect: RecoveryEffect,
        reply: &Reply,
    ) -> Result<()>;

    fn next_prepared(
        &self,
        db: &Connection,
        prior: &Recovery,
        activation: Activation,
    ) -> Result<RecoveryEffect>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm::linux_storage) enum RecoveryEffect {
    InspectFlat,
    RemoveFlat(Id),
    SyncFlat,
    RemovePrepared(PreparedStep),
    SyncPrepared,
}

impl RecoveryEffect {
    fn matches(self, effect: &Effect) -> bool {
        match (self, effect) {
            (Self::InspectFlat, Effect::InspectFlat)
            | (Self::SyncFlat, Effect::SyncFlatAbsence)
            | (Self::SyncPrepared, Effect::SyncPreparedAbsence) => true,
            (Self::RemoveFlat(identity), Effect::RemoveFlat { object }) => identity == *object,
            (Self::RemovePrepared(next), Effect::RemovePrepared { step }) => next == *step,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm::linux_storage) enum Layout {
    Pending,
    Identified,
    Linking,
    Active,
    Preparing,
    Prepared,
}

impl Layout {
    fn read(state: &str) -> Result<Self> {
        match state {
            "pending" => Ok(Self::Pending),
            "identified" => Ok(Self::Identified),
            "linking" => Ok(Self::Linking),
            "active" => Ok(Self::Active),
            "preparing" => Ok(Self::Preparing),
            "prepared" => Ok(Self::Prepared),
            _ => Err(UNCONFIRMED.into()),
        }
    }

    fn prepared(self) -> bool {
        matches!(self, Self::Preparing | Self::Prepared)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm::linux_storage) struct Recovery {
    pub(in crate::vm::linux_storage) boot: Id,
    pub(in crate::vm::linux_storage) binding: [u8; 32],
    pub(in crate::vm::linux_storage) epoch: i64,
    pub(in crate::vm::linux_storage) journal: [u8; 32],
    pub(in crate::vm::linux_storage) scope: ClaimScope,
    pub(in crate::vm::linux_storage) allocation: Allocation,
    pub(in crate::vm::linux_storage) layout: Layout,
    pub(in crate::vm::linux_storage) identity: Option<Id>,
    pub(in crate::vm::linux_storage) intent: bool,
}

impl Recovery {
    pub(super) fn read(
        db: &Connection,
        journal: [u8; 32],
        boot: Id,
        target: Target,
    ) -> Result<Option<Self>> {
        if target.allocation.is_none() {
            return Ok(None);
        }
        let current = Self::held(db, journal, target)?;
        Ok((current.boot != boot).then_some(current))
    }

    pub(super) fn held(db: &Connection, journal: [u8; 32], target: Target) -> Result<Self> {
        let allocation = target.allocation.ok_or(UNCONFIRMED)?;
        let (predecessor, binding, epoch): (Id, [u8; 32], i64) = writer(db, journal)?;
        let held = load_claim(db, allocation, journal)?;
        ensure!(
            held.scope == target.scope && predecessor != [0; 16] && epoch > 0,
            UNCONFIRMED
        );
        Ok(Self {
            boot: predecessor,
            binding,
            epoch,
            journal,
            scope: held.scope,
            allocation,
            layout: Layout::read(&held.state)?,
            identity: held.identity.map(|object| object.0),
            intent: held.intent,
        })
    }

    pub(in crate::vm::linux_storage) fn check(&self, db: &Connection) -> Result<()> {
        ensure!(
            writer(db, self.journal)? == (self.boot, self.binding, self.epoch),
            UNCONFIRMED
        );
        let held = load_claim(db, self.allocation, self.journal)?;
        ensure!(
            held.scope == self.scope
                && Layout::read(&held.state)? == self.layout
                && held.identity.map(|object| object.0) == self.identity,
            UNCONFIRMED
        );
        Ok(())
    }

    pub(super) fn activate(
        &self,
        store: &VmStore,
        journal: &dyn RecoveryJournal,
    ) -> Result<Activation> {
        store.transact(|db| {
            self.check(db)?;
            let active = journal.open(db, self)?;
            active.validate()?;
            ensure!(
                active.previous_boot == Some(self.boot) && active.epoch == self.epoch,
                UNCONFIRMED
            );
            self.check(db)?;
            Ok(active)
        })
    }

    fn flat_effect(self, reply: Reply) -> Result<RecoveryEffect> {
        match reply {
            Reply::Flat {
                object: Some(object),
                live_objects: 1,
                charged_bytes,
                named_bytes,
            } if self.identity == Some(object)
                && object != [0; 16]
                && matches!(self.layout, Layout::Linking | Layout::Active)
                && charged_bytes == named_bytes =>
            {
                Ok(RecoveryEffect::RemoveFlat(object))
            }
            Reply::Flat {
                object: None,
                live_objects: 0,
                charged_bytes: 0,
                named_bytes: 0,
            } if match self.layout {
                Layout::Pending => self.identity.is_none() && !self.intent,
                Layout::Identified => self.known_identity() && !self.intent,
                Layout::Linking => self.known_identity(),
                Layout::Active => self.known_identity() && self.intent,
                Layout::Preparing | Layout::Prepared => false,
            } =>
            {
                Ok(RecoveryEffect::SyncFlat)
            }
            _ => Err(UNCONFIRMED.into()),
        }
    }

    fn known_identity(self) -> bool {
        self.identity.is_some_and(|identity| identity != [0; 16])
    }
}

fn writer(db: &Connection, journal: [u8; 32]) -> Result<(Id, [u8; 32], i64)> {
    db.query_row(
        "SELECT boot_id,binding,epoch FROM linux_test_writer_v1 WHERE singleton=1 AND journal=?1",
        params![journal],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()?
    .ok_or_else(|| UNCONFIRMED.into())
}

pub(super) fn run(
    store: &VmStore,
    journal: &dyn RecoveryJournal,
    prior: &Recovery,
    active: Activation,
    link: &mut WriterLink,
    by: Instant,
) -> Result<()> {
    let health = link.health();
    let outcome = recover_with(
        store,
        journal,
        prior,
        active,
        |work| link.perform(active, work, None, by),
        || {
            health.check()?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            Ok(())
        },
    );
    if outcome.is_err() {
        link.fence();
    }
    outcome
}

fn recover_with(
    store: &VmStore,
    journal: &dyn RecoveryJournal,
    prior: &Recovery,
    active: Activation,
    mut exchange: impl FnMut(Work) -> Result<Reply>,
    fence: impl Fn() -> Result<()>,
) -> Result<()> {
    let mut step = |effect: RecoveryEffect| -> Result<Reply> {
        let work = store.transact(|db| {
            prior.check(db)?;
            let work = journal.authorize(db, prior, active, effect)?;
            ensure!(
                work.allocation == prior.allocation
                    && work.owner.is_some()
                    && effect.matches(&work.effect),
                UNCONFIRMED
            );
            if matches!(effect, RecoveryEffect::RemoveFlat(_)) {
                ensure!(
                    load_claim(db, prior.allocation, prior.journal)?.intent,
                    UNCONFIRMED
                );
            }
            if matches!(effect, RecoveryEffect::RemovePrepared(_)) {
                let readback = work.prepared.as_ref().ok_or(UNCONFIRMED)?;
                ensure!(
                    matches!(
                        (prior.layout, readback.phase),
                        (Layout::Preparing, PreparationPhase::InProgress)
                            | (Layout::Prepared, PreparationPhase::Complete)
                    ),
                    UNCONFIRMED
                );
            }
            Ok(work)
        })?;
        let reply = exchange(work)?;
        ensure!(
            matches!(
                (effect, &reply),
                (RecoveryEffect::InspectFlat, Reply::Flat { .. })
                    | (
                        RecoveryEffect::RemoveFlat(_)
                            | RecoveryEffect::SyncFlat
                            | RecoveryEffect::RemovePrepared(_)
                            | RecoveryEffect::SyncPrepared,
                        Reply::Complete
                    )
            ),
            UNCONFIRMED
        );
        store.transact_guarded(
            |db| {
                prior.check(db)?;
                journal.confirm(db, prior, active, effect, &reply)?;
                ensure!(
                    writer(db, prior.journal)? == (prior.boot, prior.binding, prior.epoch),
                    UNCONFIRMED
                );
                let settled = receipt(db, prior.allocation, prior.journal)?;
                let terminal = matches!(
                    effect,
                    RecoveryEffect::RemoveFlat(_)
                        | RecoveryEffect::SyncFlat
                        | RecoveryEffect::SyncPrepared
                );
                ensure!(settled == terminal, UNCONFIRMED);
                Ok(())
            },
            |db| {
                ensure!(
                    writer(db, prior.journal)? == (prior.boot, prior.binding, prior.epoch),
                    UNCONFIRMED
                );
                fence()
            },
        )?;
        Ok(reply)
    };
    if prior.layout.prepared() {
        // Three leaves, one slot and the final sync/zero-charge confirmation.
        let mut previous = None;
        for _ in 0..5 {
            let next = store.read_only(|db| {
                prior.check(db)?;
                journal.next_prepared(db, prior, active)
            })?;
            ensure!(
                matches!(
                    next,
                    RecoveryEffect::RemovePrepared(_) | RecoveryEffect::SyncPrepared
                ),
                UNCONFIRMED
            );
            if let RecoveryEffect::RemovePrepared(step) = next {
                ensure!(previous.is_none_or(|last| step > last), UNCONFIRMED);
                previous = Some(step);
            }
            step(next)?;
            if next == RecoveryEffect::SyncPrepared {
                return Ok(());
            }
        }
        return Err(UNCONFIRMED.into());
    }
    let observation = step(RecoveryEffect::InspectFlat)?;
    step(prior.flat_effect(observation)?)?;
    Ok(())
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;
