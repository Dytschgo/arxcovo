//! Checkpoint each confirmed member before authorizing the next helper effect.
#![forbid(unsafe_code)]

use super::super::super::{
    helper::{
        effect_wire::{Activation, PreparedReadback},
        media::Inputs,
    },
    recovery::EffectJournal,
};
use super::{
    Admission, Allocation, ArtifactEvidence, Connection, Effect, PreparedCloneCustody, Reply,
    UNCONFIRMED, Work,
};
use crate::{
    store::vm::installed_linux::PreparationMember,
    vm::{
        Id,
        linux_preparation::{Checkpoint, PreparationLeaf},
        linux_storage::preparation::PreparationPhase,
        paths::FileIdentity,
    },
};
use anyhow::{Result, ensure};
use std::{os::fd::OwnedFd, time::UNIX_EPOCH};

type Member = (Checkpoint, Id);

fn member((checkpoint, incarnation): Member) -> Result<PreparationMember> {
    let (Checkpoint::Root(identity) | Checkpoint::Slot(identity) | Checkpoint::Leaf(_, identity)) =
        checkpoint;
    let created = identity.created.duration_since(UNIX_EPOCH)?;
    Ok(PreparationMember {
        volume: identity.volume,
        file: identity.file,
        created_secs: created.as_secs(),
        created_nanos: created.subsec_nanos(),
        incarnation,
    })
}

pub(super) fn checkpoints(
    db: &Connection,
    scope: Id,
    expected: &[PreparationMember],
) -> Result<()> {
    let saved = db.query_row(
        "SELECT root,slot,seed,vars,disk FROM linux_test_preparation_v1
        WHERE scope_id=?1 AND progress=0 AND cleanup_owner IS NULL",
        [scope],
        |r| {
            Ok([
                r.get::<_, Option<[u8; 52]>>(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            ])
        },
    )?;
    ensure!(expected.len() <= saved.len(), UNCONFIRMED);
    for (index, actual) in saved.into_iter().enumerate() {
        ensure!(
            actual
                == expected
                    .get(index)
                    .copied()
                    .map(PreparationMember::encode)
                    .transpose()?,
            UNCONFIRMED
        );
    }
    Ok(())
}

struct Step<'a> {
    admission: &'a Admission,
    claim: Allocation,
    members: &'a mut Vec<Member>,
    effect: Effect,
    input: Option<OwnedFd>,
}

impl Step<'_> {
    fn verify(&self, db: &Connection, active: &Activation) -> Result<()> {
        ensure!(*active == self.admission.session.activation, UNCONFIRMED);
        self.admission.preparing(db, self.claim)?;
        let expected = self
            .members
            .iter()
            .copied()
            .map(member)
            .collect::<Result<Vec<_>>>()?;
        checkpoints(db, self.admission.session.target.scope.id, &expected)
    }
}

impl EffectJournal for Step<'_> {
    fn authorize(
        &mut self,
        db: &Connection,
        active: Activation,
    ) -> Result<(Work, Option<OwnedFd>)> {
        self.verify(db, &active)?;
        let prepared = self.members.last().map(|item| PreparedReadback {
            phase: PreparationPhase::InProgress,
            target: item.0,
            members: self.members.clone(),
        });
        Ok((
            Work {
                allocation: self.claim,
                effect: self.effect.clone(),
                grant: self.admission.grant.facts,
                owner: None,
                prepared,
            },
            self.input.take(),
        ))
    }

    fn confirm(&mut self, db: &Connection, active: Activation, reply: &Reply) -> Result<()> {
        self.verify(db, &active)?;
        ensure!(self.effect.accepts(reply), UNCONFIRMED);
        if let Reply::Member {
            checkpoint,
            incarnation,
        } = *reply
        {
            if matches!(checkpoint, Checkpoint::Root(_)) {
                ensure!(
                    incarnation == self.admission.session.target.scope.anchor,
                    UNCONFIRMED
                );
            }
            let item = (checkpoint, incarnation);
            let next = member(item)?;
            for previous in self.members.iter().copied() {
                let prior = member(previous)?;
                ensure!(
                    prior.volume == next.volume
                        && prior.file != next.file
                        && prior.incarnation != next.incarnation,
                    UNCONFIRMED
                );
            }
            let column = ["root", "slot", "seed", "vars", "disk"]
                .get(self.members.len())
                .ok_or(UNCONFIRMED)?;
            let update = format!(
                "UPDATE linux_test_preparation_v1 SET {column}=?1
                 WHERE scope_id=?2 AND {column} IS NULL"
            );
            let scope = self.admission.session.target.scope.id;
            ensure!(
                db.execute(&update, rusqlite::params![next.encode()?, scope])? == 1,
                UNCONFIRMED
            );
            self.members.push(item);
            self.verify(db, &active)?;
        }
        Ok(())
    }
}

pub(in super::super) fn prepare(
    admission: &Admission,
    claim: Allocation,
    inputs: Inputs,
    mut dispatch: impl FnMut(&mut dyn EffectJournal) -> Result<Reply>,
) -> Result<PreparedCloneCustody> {
    let mut members = Vec::with_capacity(5);
    let mut step = |effect, input| {
        dispatch(&mut Step {
            admission,
            claim,
            members: &mut members,
            effect,
            input,
        })
    };
    step(Effect::InspectPreparationRoot, None)?;
    step(Effect::CreatePreparedSlot, None)?;
    let roles = [
        PreparationLeaf::Seed,
        PreparationLeaf::Vars,
        PreparationLeaf::Disk,
    ];
    for ((role, fd), pin) in roles.into_iter().zip(inputs.files).zip(inputs.pins) {
        step(
            Effect::CreatePreparedLeaf {
                role,
                length: pin.size,
                sha256: pin.sha256,
            },
            Some(fd),
        )?;
    }
    ensure!(
        step(Effect::FinishPrepared, None)? == Reply::Complete,
        UNCONFIRMED
    );
    let [root, slot, seed_member, vars_member, disk_member]: [_; 5] = members
        .into_iter()
        .map(member)
        .collect::<Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| UNCONFIRMED)?;
    let evidence = |item: PreparationMember, pin| ArtifactEvidence {
        identity: FileIdentity {
            volume: item.volume,
            file: item.file,
        },
        directory: slot.file,
        pin,
    };
    let [seed, vars, disk] = inputs.pins;
    Ok(PreparedCloneCustody {
        root,
        slot,
        seed_member,
        vars_member,
        disk_member,
        seed,
        evidence: [evidence(disk_member, disk), evidence(vars_member, vars)],
    })
}
