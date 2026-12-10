//! Credential-sensitive operations for a committed native helper lease.
#![forbid(unsafe_code)]

use super::{
    effect_wire::{Activation, Effect, PreparedStep, Reply, Work},
    local_journal::LocalJournal,
};
use crate::vm::{
    linux_preparation::{Checkpoint, PreparationLeaf},
    linux_storage::{
        clone::writer::{
            ClaimScope, ObjectIdentity, Presence, StorageEffects, WriterCustody, WriterEpoch,
        },
        native::{
            effects::NativeWriter, effects::owner_authority::contract::LeasePin,
            installed::UNCONFIRMED, lease::GrantFacts, provisioning::PinnedEnrollment,
            qualification::MAX_PROBE_BYTES,
        },
        preparation::PreparedStorage,
    },
};
use anyhow::{Result, ensure};
use rustix::fs::{self, FileType, OFlags, SealFlags};
use sha2::{Digest, Sha256};
use std::{fs::File, os::fd::OwnedFd, os::unix::fs::FileExt};

pub(super) struct NativeSession<'a> {
    writer: NativeWriter<'a>,
    pin: LeasePin,
    facts: GrantFacts,
    epoch: WriterEpoch,
    staged: Option<(File, ObjectIdentity)>,
}

/// Protected helper-local producers construct this after receiving their
/// volume and quota descriptors. This value never travels over the wire.
pub(super) struct NativeStart<'a> {
    pub(super) enrollment: &'a PinnedEnrollment<'a>,
    pub(super) journal: &'a LocalJournal,
    pub(super) pin: LeasePin,
    pub(super) facts: GrantFacts,
    pub(super) epoch: WriterEpoch,
}

impl<'a> NativeSession<'a> {
    pub(super) fn open(
        input: &NativeStart<'a>,
        active: Activation,
        scope: ClaimScope,
    ) -> Result<Self> {
        let NativeStart {
            enrollment,
            pin,
            facts,
            epoch,
            ..
        } = *input;
        ensure!(
            epoch.number == active.epoch
                && (pin.lease, pin.generation) == (active.lease, active.generation)
                && pin.assignment.scope == scope
                && pin.assignment.enrollment.binding == epoch.binding,
            UNCONFIRMED
        );
        let writer = enrollment.acquire(pin.assignment.enrollment.workspace, epoch.binding)?;
        if let Some(previous) = active.previous_boot {
            writer.verify_previous_boot_recovery(previous)?;
        }
        Ok(Self {
            writer,
            pin,
            facts,
            epoch,
            staged: None,
        })
    }

    pub(super) fn perform(
        &mut self,
        active: Activation,
        scope: ClaimScope,
        work: Work,
        mut descriptors: Vec<OwnedFd>,
    ) -> Result<Reply> {
        work.effect.check(active)?;
        ensure!(
            active.epoch == self.epoch.number
                && (active.lease, active.generation) == (self.pin.lease, self.pin.generation)
                && self.pin.assignment.scope == scope
                && self.pin.assignment.allocation == Some(work.allocation)
                && self.facts == work.grant
                && descriptors.len()
                    == usize::from(matches!(work.effect, Effect::WriteFlat { .. })),
            UNCONFIRMED
        );
        self.writer.check(self.epoch.binding)?;
        self.writer.check_scope(work.allocation, scope)?;
        if let Some(previous_boot) = active.previous_boot {
            self.writer.verify_previous_boot_recovery(previous_boot)?;
        }
        if matches!(
            work.effect,
            Effect::StageFlat | Effect::PublishFlat { .. } | Effect::WriteFlat { .. }
        ) {
            ensure!(work.owner.is_none() && work.prepared.is_none(), UNCONFIRMED);
        } else {
            ensure!(
                work.owner.is_some()
                    && work.prepared.is_some()
                        == matches!(work.effect, Effect::RemovePrepared { .. }),
                UNCONFIRMED
            );
        }
        match work.effect {
            Effect::StageFlat => {
                ensure!(self.staged.is_none(), UNCONFIRMED);
                let (file, identity) = self.writer.stage_empty(scope)?;
                self.staged = Some((file, identity));
                Ok(Reply::Staged { object: identity.0 })
            }
            Effect::PublishFlat { object } => {
                let (file, identity) = self.staged.take().ok_or(UNCONFIRMED)?;
                ensure!(identity.0 == object, UNCONFIRMED);
                self.writer
                    .publish(work.allocation, scope, file, identity)?;
                Ok(Reply::Complete)
            }
            Effect::WriteFlat {
                object,
                length,
                sha256,
            } => {
                ensure!(self.staged.is_none(), UNCONFIRMED);
                let fd = descriptors.pop().ok_or(UNCONFIRMED)?;
                let bytes = read_input(fd, length, sha256)?;
                self.writer
                    .write(work.allocation, scope, ObjectIdentity(object), &bytes)?;
                Ok(Reply::Complete)
            }
            _ => self.recover(scope, work),
        }
    }

    fn recover(&mut self, scope: ClaimScope, work: Work) -> Result<Reply> {
        ensure!(self.staged.is_none(), UNCONFIRMED);
        let allocation = work.allocation;
        let owner = work.owner.ok_or(UNCONFIRMED)?;
        self.writer
            .verify_disposal_owner(allocation, scope, owner)?;
        match work.effect {
            Effect::InspectFlat => {
                let fresh = self.writer.observe_allocation(allocation, scope)?;
                let (object, named_bytes) = match self.writer.presence(allocation, scope)? {
                    Presence::Absent => (None, 0),
                    Presence::Owned(identity, bytes) => (Some(identity.0), bytes),
                    Presence::Foreign => return Err(UNCONFIRMED.into()),
                };
                Ok(Reply::Flat {
                    object,
                    live_objects: fresh.live_objects,
                    charged_bytes: fresh.charged_bytes,
                    named_bytes,
                })
            }
            Effect::RemoveFlat { object } => {
                self.writer
                    .remove(allocation, scope, ObjectIdentity(object), owner)?;
                self.writer.sync_parent(allocation, scope)?;
                self.flat_absence(&work, scope)?;
                Ok(Reply::Complete)
            }
            Effect::SyncFlatAbsence => {
                // No mutating lookup or unlink is possible for this verb.
                self.flat_absence(&work, scope)?;
                self.writer.sync_parent(allocation, scope)?;
                self.flat_absence(&work, scope)?;
                Ok(Reply::Complete)
            }
            Effect::RemovePrepared { step } => {
                let readback = work.prepared.ok_or(UNCONFIRMED)?;
                let expected = match step {
                    PreparedStep::Seed => Some(PreparationLeaf::Seed),
                    PreparedStep::Vars => Some(PreparationLeaf::Vars),
                    PreparedStep::Disk => Some(PreparationLeaf::Disk),
                    PreparedStep::Slot => None,
                };
                ensure!(
                    match readback.target {
                        Checkpoint::Leaf(role, _) => Some(role) == expected,
                        Checkpoint::Slot(_) => expected.is_none(),
                        Checkpoint::Root(_) => false,
                    },
                    UNCONFIRMED
                );
                self.writer.remove_checkpoint(
                    allocation,
                    scope,
                    readback.target,
                    &readback.members,
                    readback.phase,
                )?;
                Ok(Reply::Complete)
            }
            Effect::SyncPreparedAbsence => {
                self.writer.sync_preparation_absence(allocation, scope)?;
                let remaining = self.writer.observe_allocation(allocation, scope)?;
                ensure!(
                    remaining.live_objects == 0 && remaining.charged_bytes == 0,
                    UNCONFIRMED
                );
                Ok(Reply::Complete)
            }
            _ => Err(UNCONFIRMED.into()),
        }
    }

    fn flat_absence(&self, work: &Work, scope: ClaimScope) -> Result<()> {
        ensure!(
            self.writer.presence(work.allocation, scope)? == Presence::Absent,
            UNCONFIRMED
        );
        let remaining = self.writer.observe_allocation(work.allocation, scope)?;
        ensure!(
            remaining.live_objects == 0 && remaining.charged_bytes == 0,
            UNCONFIRMED
        );
        Ok(())
    }
}

fn read_input(fd: OwnedFd, length: u64, digest: [u8; 32]) -> Result<Vec<u8>> {
    ensure!((1..=MAX_PROBE_BYTES).contains(&length), UNCONFIRMED);
    let stat = fs::fstat(&fd)?;
    let flags = fs::fcntl_getfl(&fd)?;
    let immutable = SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && !flags.intersects(OFlags::PATH | OFlags::ACCMODE)
            && u64::try_from(stat.st_size)? == length
            && fs::fcntl_get_seals(&fd)?.contains(immutable),
        UNCONFIRMED
    );
    let mut bytes = vec![0; usize::try_from(length)?];
    File::from(fd).read_exact_at(&mut bytes, 0)?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    ensure!(actual == digest, UNCONFIRMED);
    Ok(bytes)
}
