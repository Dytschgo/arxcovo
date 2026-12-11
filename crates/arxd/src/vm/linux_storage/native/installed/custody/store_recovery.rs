//! The store half of a recovery or expiry exchange. All methods here run
//! on a borrowed connection. The custody loop owns the helper exchange.
#![forbid(unsafe_code)]

use super::{
    helper::effect_wire::{Activation, Effect, PreparedStep, Reply, Work},
    helper::manager::FenceProof,
    journal::{GrantCandidate, GrantRecord, StorageTx, SupervisorJournal},
    recovery::{Layout, Recovery, RecoveryEffect, RecoveryJournal},
};
use crate::{
    store::vm::{
        VmStore,
        installed_linux::{InstalledScope, complete_expiry_outbox},
        linux_test::{
            ReleaseOwner, ReleaseRoute, designate_disposal, pin_flat_disposal,
            qualification::{self, Reservation, StartOutcome},
            require_disposal_release, settle_released, settle_released_scoped,
        },
    },
    vm::{
        linux_preparation::{CleanupClaim, DisposalProgress, PreparationLeaf},
        linux_storage::{
            clone::writer::load_claim,
            native::installed::UNCONFIRMED,
            preparation::{
                ClaimTransactions, claim_released, disposal_progress, next_disposal_checkpoint,
            },
        },
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use std::cell::Cell;

pub(super) struct StoreRecovery<'a> {
    leases: SupervisorJournal<'a>,
    scope: &'a InstalledScope,
    now: i64,
    candidate: Option<(Activation, GrantCandidate)>,
    expected_owner: Option<ReleaseOwner>,
    acknowledged: Cell<Option<PreparedStep>>,
    private: Option<(Reservation, Option<FenceProof>)>,
}

impl<'a> StoreRecovery<'a> {
    pub(super) fn new(
        store: &'a VmStore,
        scope: &'a InstalledScope,
        now: i64,
        candidate: Option<(Activation, GrantCandidate)>,
        expected_owner: Option<ReleaseOwner>,
    ) -> Self {
        Self {
            leases: SupervisorJournal(store),
            scope,
            now,
            candidate,
            expected_owner,
            acknowledged: Cell::new(None),
            private: None,
        }
    }

    pub(super) fn private(mut self, reservation: Reservation, proof: Option<FenceProof>) -> Self {
        self.private = Some((reservation, proof));
        self
    }

    fn settle(&self, db: &Connection, prior: &Recovery, owner: ReleaseOwner) -> Result<()> {
        let operation = prior.allocation.operation;
        if let Some((reservation, _)) = self.private {
            qualification::pin_cleanup(db, reservation, owner.activity, true)?;
            return settle_released(db, operation, owner, self.now);
        }
        settle_released_scoped(db, operation, owner, self.scope, self.now)?;
        if owner.route == ReleaseRoute::Expiry {
            let vm = db.query_row(
                "SELECT vm FROM linux_test_disposal_v1 WHERE operation=?1",
                [operation],
                |row| row.get(0),
            )?;
            complete_expiry_outbox(db, self.scope, vm)?;
        }
        Ok(())
    }

    fn installed(&self, db: &Connection, prior: &Recovery) -> Result<()> {
        let claim = prior.allocation;
        if let Some((reservation, _)) = self.private {
            ensure!(
                qualification::reservation(db, reservation.id)? == Some(reservation)
                    && reservation.journal == prior.journal
                    && super::session::qualification::assigned(reservation).allocation
                        == Some(claim)
                    && super::session::qualification::assigned(reservation).scope == prior.scope
                    && !matches!(prior.layout, Layout::Preparing | Layout::Prepared),
                UNCONFIRMED
            );
            return Ok(());
        }
        let matches = db.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM installed_linux_vms v
                JOIN installed_linux_operations o ON o.operation_id=v.create_operation
                  AND o.enrollment_id=v.enrollment_id AND o.owner_id=v.owner_id
                  AND o.principal=v.principal AND o.vm_id=v.vm_id
                JOIN linux_test_allocation_v1 a ON a.vm=v.vm_id AND a.operation=v.create_operation
                  AND a.activity_id=v.create_activity_id AND a.generation=v.generation
                  AND a.scope_id=v.claim_scope AND a.principal=v.principal
                WHERE v.enrollment_id=?1 AND v.owner_id=?2 AND v.principal=?3
                  AND v.credential_incarnation=?4
                  AND v.generation=?5 AND v.create_operation=?6 AND v.claim_scope=?7
                  AND v.template_id=?8 AND v.golden_generation=?9)",
            params![
                self.scope.enrollment_id,
                self.scope.owner_id,
                self.scope.principal,
                self.scope.credential_incarnation,
                claim.generation,
                claim.operation,
                prior.scope.id,
                self.scope.template_id,
                self.scope.golden_generation
            ],
            |r| r.get::<_, bool>(0),
        )?;
        ensure!(matches, UNCONFIRMED);
        Ok(())
    }

    fn grant(&self, db: &Connection, prior: &Recovery, active: Activation) -> Result<GrantRecord> {
        prior.check(db)?;
        self.installed(db, prior)?;
        let tx = StorageTx::within(db);
        let record = self.leases.current(tx, active.lease)?;
        let pin = record.pin;
        ensure!(
            active.epoch == prior.epoch
                && pin.generation == active.generation
                && pin.assignment.scope == prior.scope
                && pin.assignment.allocation == Some(prior.allocation)
                && pin.assignment.enrollment.journal == prior.journal,
            UNCONFIRMED
        );
        if let Some((activation, candidate)) = self.candidate {
            ensure!(
                active == activation && pin == candidate.pin && record.facts == candidate.facts,
                UNCONFIRMED
            );
            if let Some(cleanup) = active.cleanup {
                let (reservation, Some(proof)) = self.private.ok_or(UNCONFIRMED)? else {
                    return Err(UNCONFIRMED.into());
                };
                let (attempt, outcome) =
                    qualification::start_attempt(db, reservation.id)?.ok_or(UNCONFIRMED)?;
                let saved = qualification::writer_pin(db, reservation)?;
                ensure!(
                    cleanup.preparation == reservation.id
                        && cleanup.predecessor == saved
                        && cleanup.owner == self.expected_owner.ok_or(UNCONFIRMED)?
                        && proof.predecessor == saved
                        && proof.challenge == cleanup.challenge
                        && proof.supervisor == cleanup.supervisor
                        && attempt.challenge == proof.challenge
                        && attempt.supervisor == proof.supervisor
                        && attempt.boot == saved.boot
                        && attempt.scope == prior.scope.id
                        && outcome == StartOutcome::Started(proof.helper)
                        && pin.assignment.enrollment.boot == saved.boot
                        && cleanup.allocation == prior.allocation
                        && cleanup.scope == prior.scope.id
                        && cleanup.anchor == prior.scope.anchor
                        && cleanup.journal == prior.journal,
                    UNCONFIRMED
                );
                active.validate()?;
                require_disposal_release(
                    db,
                    prior.allocation.operation,
                    prior.scope.id,
                    cleanup.owner,
                )?;
            } else {
                let readback =
                    self.leases
                        .prior_boot(tx, active.lease, candidate.volume.ext4_uuid)?;
                readback.require(&pin, prior.boot)?;
            }
        } else {
            ensure!(
                active.previous_boot.is_none()
                    && pin.assignment.enrollment.binding == prior.binding
                    && pin.assignment.enrollment.boot == prior.boot
                    && record
                        .bound_writer_epoch
                        .is_none_or(|epoch| epoch == active.epoch),
                UNCONFIRMED
            );
        }
        Ok(record)
    }
}

impl RecoveryJournal for StoreRecovery<'_> {
    fn open(&self, db: &Connection, prior: &Recovery) -> Result<Activation> {
        self.installed(db, prior)?;
        let (active, candidate) = self.candidate.ok_or(UNCONFIRMED)?;
        let tx = StorageTx::within(db);
        self.leases
            .grant(tx, &candidate.pin.assignment, candidate)?;
        self.grant(db, prior, active)?;
        Ok(active)
    }

    fn authorize(
        &self,
        db: &Connection,
        prior: &Recovery,
        active: Activation,
        next: RecoveryEffect,
    ) -> Result<Work> {
        let record = self.grant(db, prior, active)?;
        let tx = StorageTx::within(db);
        let allocation = prior.allocation;
        let journal = prior.journal;
        let scope = prior.scope;
        let (owner, effect, prepared) = match next {
            RecoveryEffect::RemovePrepared(_) | RecoveryEffect::SyncPrepared => {
                let CleanupClaim::Released(claim) = claim_released(
                    &Borrowed(db),
                    allocation,
                    journal,
                    self.now,
                    |db, selected| {
                        let held = load_claim(db, allocation, journal)?;
                        if let Some((scope, owner)) = selected {
                            ensure!(scope == held.scope, UNCONFIRMED);
                            self.leases
                                .released(tx, active.lease)?
                                .require(&record.pin, Some(owner))?;
                        }
                        Ok(held)
                    },
                )?
                else {
                    return Err(UNCONFIRMED.into());
                };
                let (effect, prepared) = if let RecoveryEffect::RemovePrepared(step) = next {
                    let checkpoint = checkpoint_for(step);
                    let readback = claim.readback(checkpoint)?;
                    let before = disposal_progress(db, scope)?;
                    ensure!(
                        db.execute(
                            "UPDATE linux_test_preparation_v1 SET progress=?2
                             WHERE scope_id=?1 AND progress=?3 AND cleanup_owner=?4",
                            params![scope.id, progress_code(step), before, claim.owner.activity],
                        )? == 1,
                        UNCONFIRMED
                    );
                    (Effect::RemovePrepared { step }, Some(readback))
                } else {
                    ensure!(
                        next_disposal_checkpoint(
                            db,
                            scope,
                            self.acknowledged.get().map(progress_code)
                        )?
                        .is_none(),
                        UNCONFIRMED
                    );
                    (Effect::SyncPreparedAbsence, None)
                };
                (claim.owner, effect, prepared)
            }
            _ => {
                ensure!(
                    active.previous_boot.is_some() || active.cleanup.is_some(),
                    UNCONFIRMED
                );
                let owner = designate_disposal(db, allocation.operation, scope.id, self.now)?
                    .ok_or(UNCONFIRMED)?;
                self.leases
                    .released(tx, active.lease)?
                    .require(&record.pin, Some(owner))?;
                pin_flat_disposal(db, allocation.operation, scope.id, owner)?;
                let effect = match next {
                    RecoveryEffect::InspectFlat => Effect::InspectFlat,
                    RecoveryEffect::SyncFlat => Effect::SyncFlatAbsence,
                    RecoveryEffect::RemoveFlat(object) => {
                        ensure!(
                            db.execute(
                                "UPDATE linux_test_allocation_v1 SET dispose_intent=1
                                 WHERE operation=?1 AND scope_id=?2 AND identity=?3
                                   AND state IN ('linking','active') AND flat_cleanup_owner=?4",
                                params![allocation.operation, scope.id, object, owner.activity],
                            )? == 1,
                            UNCONFIRMED
                        );
                        let intent = self.leases.disposal_intent(tx, active.lease)?;
                        ensure!(
                            intent.object.0 == object && intent.owner == owner,
                            UNCONFIRMED
                        );
                        Effect::RemoveFlat { object }
                    }
                    _ => return Err(UNCONFIRMED.into()),
                };
                (owner, effect, None)
            }
        };
        ensure!(
            self.expected_owner.is_none_or(|expected| expected == owner),
            UNCONFIRMED
        );
        Ok(Work {
            effect,
            allocation,
            grant: record.facts,
            owner: Some(owner),
            prepared,
        })
    }

    fn confirm(
        &self,
        db: &Connection,
        prior: &Recovery,
        active: Activation,
        effect: RecoveryEffect,
        _: &Reply,
    ) -> Result<()> {
        let record = self.grant(db, prior, active)?;
        let tx = StorageTx::within(db);
        let owner = self
            .leases
            .released(tx, active.lease)?
            .owner
            .ok_or(UNCONFIRMED)?;
        ensure!(
            self.expected_owner.is_none_or(|expected| expected == owner),
            UNCONFIRMED
        );
        require_disposal_release(db, prior.allocation.operation, prior.scope.id, owner)?;
        match effect {
            RecoveryEffect::InspectFlat => Ok(()),
            RecoveryEffect::RemovePrepared(step) => {
                ensure!(
                    disposal_progress(db, prior.scope)? == progress_code(step),
                    UNCONFIRMED
                );
                self.acknowledged.set(Some(step));
                Ok(())
            }
            RecoveryEffect::RemoveFlat(object) => {
                let intent = self.leases.disposal_intent(tx, active.lease)?;
                ensure!(
                    intent.pin == record.pin && intent.object.0 == object && intent.owner == owner,
                    UNCONFIRMED
                );
                self.settle(db, prior, owner)
            }
            RecoveryEffect::SyncFlat | RecoveryEffect::SyncPrepared => {
                self.settle(db, prior, owner)
            }
        }
    }

    fn next_prepared(
        &self,
        db: &Connection,
        prior: &Recovery,
        active: Activation,
    ) -> Result<RecoveryEffect> {
        ensure!(
            matches!(prior.layout, Layout::Preparing | Layout::Prepared),
            UNCONFIRMED
        );
        self.grant(db, prior, active)?;
        let step =
            next_disposal_checkpoint(db, prior.scope, self.acknowledged.get().map(progress_code))?;
        Ok(step.map_or(RecoveryEffect::SyncPrepared, |step| {
            RecoveryEffect::RemovePrepared(match step {
                DisposalProgress::Leaf(PreparationLeaf::Seed) => PreparedStep::Seed,
                DisposalProgress::Leaf(PreparationLeaf::Vars) => PreparedStep::Vars,
                DisposalProgress::Leaf(PreparationLeaf::Disk) => PreparedStep::Disk,
                DisposalProgress::Slot => PreparedStep::Slot,
                DisposalProgress::NotStarted => {
                    unreachable!("only recorded disposal checkpoints are returned")
                }
            })
        }))
    }
}

struct Borrowed<'a>(&'a Connection);

impl ClaimTransactions for Borrowed<'_> {
    fn transact<T>(&self, run: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        run(self.0)
    }
}

fn checkpoint_for(step: PreparedStep) -> DisposalProgress {
    match step {
        PreparedStep::Seed => DisposalProgress::Leaf(PreparationLeaf::Seed),
        PreparedStep::Vars => DisposalProgress::Leaf(PreparationLeaf::Vars),
        PreparedStep::Disk => DisposalProgress::Leaf(PreparationLeaf::Disk),
        PreparedStep::Slot => DisposalProgress::Slot,
    }
}

fn progress_code(step: PreparedStep) -> u8 {
    match step {
        PreparedStep::Seed => 1,
        PreparedStep::Vars => 2,
        PreparedStep::Disk => 3,
        PreparedStep::Slot => 4,
    }
}
