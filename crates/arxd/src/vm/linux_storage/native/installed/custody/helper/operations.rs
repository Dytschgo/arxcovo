//! Credential-sensitive operations for a committed native helper lease.
#![forbid(unsafe_code)]

use super::{
    effect_wire::{Activation, Effect, PreparedStep, Reply, Work},
    local_journal::LocalJournal,
};
use crate::vm::{
    linux_preparation::{Checkpoint, PreparationLeaf},
    linux_storage::{
        clone::writer::{ClaimScope, ObjectIdentity, Presence, StorageEffects, WriterEpoch},
        native::{
            effects::{
                NativeAuthority, NativeWriter, owner_authority::contract::LeasePin,
                prepare_create::Preparation,
            },
            installed::UNCONFIRMED,
            lease::GrantFacts,
            qualification::MAX_PROBE_BYTES,
        },
        preparation::{PreparationPhase, PreparedStorage},
    },
};
use anyhow::{Result, ensure};
use rustix::fs::{self, FileType, OFlags, SealFlags};
use sha2::{Digest, Sha256};
use std::{fs::File, os::fd::OwnedFd, os::unix::fs::FileExt, time::Instant};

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
    pub(super) authority: &'a dyn NativeAuthority,
    pub(super) journal: &'a LocalJournal,
    pub(super) pin: LeasePin,
    pub(super) facts: GrantFacts,
    pub(super) epoch: WriterEpoch,
}

impl<'a> NativeSession<'a> {
    #[cfg(test)]
    pub(super) fn fixture(
        writer: NativeWriter<'a>,
        pin: &LeasePin,
        facts: GrantFacts,
        epoch: WriterEpoch,
    ) -> Self {
        Self {
            writer,
            pin: *pin,
            facts,
            epoch,
            staged: None,
        }
    }

    pub(super) fn open(
        input: &NativeStart<'a>,
        active: Activation,
        scope: ClaimScope,
    ) -> Result<Self> {
        let NativeStart {
            authority,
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
        let enrollment = pin.assignment.enrollment;
        let writer = NativeWriter::from_fence(
            authority.lock()?,
            enrollment.workspace,
            epoch.binding,
            enrollment.ext4_uuid,
        )?;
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

    pub(super) fn bind(
        &mut self,
        claim: crate::vm::linux_storage::clone::writer::Allocation,
    ) -> Result<()> {
        ensure!(
            self.pin.assignment.allocation.is_none() && self.staged.is_none(),
            UNCONFIRMED
        );
        self.writer.bind_reservation(self.epoch, claim)?;
        self.pin.assignment.allocation = Some(claim);
        self.writer.check_scope(claim, self.pin.assignment.scope)?;
        Ok(())
    }

    pub(super) fn perform_frame(
        &mut self,
        active: &Activation,
        scope: ClaimScope,
        work: Work,
        descriptors: Vec<OwnedFd>,
        by: Instant,
    ) -> Result<(Reply, Option<Vec<File>>)> {
        if let Effect::BirthMedia { seed } = work.effect {
            self.validate(active, scope, &work, descriptors.len())?;
            let readback = work.prepared.ok_or(UNCONFIRMED)?;
            ensure!(
                self.staged.is_none()
                    && work.owner.is_none()
                    && matches!(readback.phase, PreparationPhase::Complete)
                    && readback
                        .members
                        .last()
                        .is_some_and(|m| m.0 == readback.target),
                UNCONFIRMED
            );
            self.writer.check_scope(work.allocation, scope)?;
            let files = Preparation {
                writer: &self.writer,
                allocation: work.allocation,
                scope,
            }
            .birth_media(&readback.members, seed)?;
            self.writer.check_scope(work.allocation, scope)?;
            return Ok((Reply::Media, Some(Vec::from(files))));
        }
        if let Effect::MeasureSeed {
            generation,
            volume,
            file,
            size,
        } = work.effect
        {
            // ADR 0101 B08-B: read-only, idempotent and descriptor-free. The
            // name is derived from this lease's own pinned allocation.
            self.validate(active, scope, &work, descriptors.len())?;
            let readback = work.prepared.ok_or(UNCONFIRMED)?;
            ensure!(
                self.staged.is_none()
                    && work.owner.is_none()
                    && generation == work.allocation.generation
                    && matches!(readback.phase, PreparationPhase::Complete)
                    && readback
                        .members
                        .last()
                        .is_some_and(|m| m.0 == readback.target),
                UNCONFIRMED
            );
            self.writer.check_scope(work.allocation, scope)?;
            let verity = Preparation {
                writer: &self.writer,
                allocation: work.allocation,
                scope,
            }
            .measure_seed(
                &readback.members,
                generation,
                crate::vm::paths::FileIdentity { volume, file },
                size,
                #[cfg(test)]
                None,
            )?;
            self.writer.check_scope(work.allocation, scope)?;
            return Ok((Reply::Measured { verity }, None));
        }
        if let Effect::RestartMedia { seed } = work.effect {
            self.validate(active, scope, &work, descriptors.len())?;
            let owner = work.owner.ok_or(UNCONFIRMED)?;
            let readback = work.prepared.ok_or(UNCONFIRMED)?;
            ensure!(
                self.staged.is_none()
                    && owner.boot.is_some()
                    && matches!(readback.phase, PreparationPhase::Complete)
                    && readback
                        .members
                        .last()
                        .is_some_and(|m| m.0 == readback.target),
                UNCONFIRMED
            );
            self.writer
                .verify_release_owner(work.allocation, scope, owner)?;
            let files = Preparation {
                writer: &self.writer,
                allocation: work.allocation,
                scope,
            }
            .restart_media(&readback.members, seed)?;
            self.writer
                .verify_release_owner(work.allocation, scope, owner)?;
            return Ok((Reply::Media, Some(Vec::from(files))));
        }
        self.perform(*active, scope, work, descriptors, by)
            .map(|reply| (reply, None))
    }

    fn validate(
        &self,
        active: &Activation,
        scope: ClaimScope,
        work: &Work,
        count: usize,
    ) -> Result<()> {
        work.effect.check(*active)?;
        ensure!(
            active.epoch == self.epoch.number
                && (active.lease, active.generation) == (self.pin.lease, self.pin.generation)
                && self.pin.assignment.scope == scope
                && self.pin.assignment.allocation == work.assignment()?
                && self.facts == work.grant
                && count == usize::from(work.effect.takes_input()),
            UNCONFIRMED
        );
        self.writer.check(self.epoch.binding)?;
        Ok(())
    }

    pub(super) fn perform(
        &mut self,
        active: Activation,
        scope: ClaimScope,
        work: Work,
        mut descriptors: Vec<OwnedFd>,
        by: Instant,
    ) -> Result<Reply> {
        self.validate(&active, scope, &work, descriptors.len())?;
        if let Effect::InspectProbe {
            check: super::effect_wire::ProbeCheck::Admission { bytes, objects },
        } = work.effect
        {
            ensure!(work.owner.is_none() && work.prepared.is_none(), UNCONFIRMED);
            self.writer.check_admission()?;
            self.writer.check_headroom(bytes, objects)?;
            return Ok(Reply::Complete);
        }
        self.writer.check_scope(work.allocation, scope)?;
        if let Some(cleanup) = active.cleanup {
            let enrollment = self.pin.assignment.enrollment;
            ensure!(
                cleanup.allocation == work.allocation
                    && cleanup.scope == scope.id
                    && cleanup.anchor == scope.anchor
                    && cleanup.journal == enrollment.journal
                    && cleanup.predecessor.boot == enrollment.boot
                    && work.owner == Some(cleanup.owner),
                UNCONFIRMED
            );
        }
        if let Some(previous_boot) = active.previous_boot {
            self.writer.verify_previous_boot_recovery(previous_boot)?;
        }
        match work.effect {
            Effect::InspectProbe { check } => {
                use super::effect_wire::ProbeCheck;
                ensure!(work.owner.is_none() && work.prepared.is_none(), UNCONFIRMED);
                let observation = self.inspect_flat(work.allocation, scope)?;
                if let ProbeCheck::Baseline { bytes, oversized } = check {
                    ensure!(
                        observation
                            == Reply::Flat {
                                object: None,
                                live_objects: 0,
                                charged_bytes: 0,
                                named_bytes: 0
                            },
                        UNCONFIRMED
                    );
                    self.writer.check_empty_plan(scope)?;
                    self.writer.check_headroom(bytes, 1)?;
                    ensure!(
                        self.writer.check_headroom(oversized, 1).is_err(),
                        UNCONFIRMED
                    );
                }
                Ok(observation)
            }
            Effect::StageFlat => {
                ensure!(
                    self.staged.is_none() && work.owner.is_none() && work.prepared.is_none(),
                    UNCONFIRMED
                );
                let (file, identity) = self.writer.stage_empty(scope)?;
                self.staged = Some((file, identity));
                Ok(Reply::Staged { object: identity.0 })
            }
            Effect::PublishFlat { object } => {
                ensure!(work.owner.is_none() && work.prepared.is_none(), UNCONFIRMED);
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
                ensure!(
                    self.staged.is_none() && work.owner.is_none() && work.prepared.is_none(),
                    UNCONFIRMED
                );
                let fd = descriptors.pop().ok_or(UNCONFIRMED)?;
                let bytes = read_input(fd, length, sha256)?;
                self.writer
                    .write(work.allocation, scope, ObjectIdentity(object), &bytes)?;
                Ok(Reply::Complete)
            }
            Effect::InspectPreparationRoot
            | Effect::CreatePreparedSlot
            | Effect::CreatePreparedLeaf { .. }
            | Effect::FinishPrepared => self.prepare(scope, work, descriptors.pop(), by),
            _ => self.dispose(scope, work),
        }
    }

    fn prepare(
        &self,
        scope: ClaimScope,
        work: Work,
        input: Option<OwnedFd>,
        by: Instant,
    ) -> Result<Reply> {
        ensure!(self.staged.is_none() && work.owner.is_none(), UNCONFIRMED);
        let preparation = Preparation {
            writer: &self.writer,
            allocation: work.allocation,
            scope,
        };
        if work.effect == Effect::InspectPreparationRoot {
            ensure!(work.prepared.is_none(), UNCONFIRMED);
            let (checkpoint, incarnation) = preparation.root()?;
            return Ok(Reply::Member {
                checkpoint,
                incarnation,
            });
        }
        let readback = work.prepared.ok_or(UNCONFIRMED)?;
        ensure!(
            matches!(readback.phase, PreparationPhase::InProgress)
                && readback
                    .members
                    .last()
                    .is_some_and(|item| item.0 == readback.target),
            UNCONFIRMED
        );
        let (checkpoint, incarnation) = match work.effect {
            Effect::CreatePreparedSlot => {
                let [root] = readback.members.as_slice() else {
                    return Err(UNCONFIRMED.into());
                };
                preparation.create_slot(*root)?
            }
            Effect::CreatePreparedLeaf {
                role,
                length,
                sha256,
            } => {
                ensure!(length <= self.facts.peak.charged_bytes, UNCONFIRMED);
                let file = sealed_input(input.ok_or(UNCONFIRMED)?, length)?;
                check_digest(&file, length, sha256, by)?;
                preparation.create_leaf(
                    &readback.members,
                    role,
                    &file,
                    crate::vm::paths::ArtifactPin {
                        size: length,
                        sha256,
                    },
                    by,
                    #[cfg(test)]
                    None,
                )?
            }
            Effect::FinishPrepared => {
                preparation.finish(&readback.members)?;
                return Ok(Reply::Complete);
            }
            _ => return Err(UNCONFIRMED.into()),
        };
        Ok(Reply::Member {
            checkpoint,
            incarnation,
        })
    }

    fn dispose(&mut self, scope: ClaimScope, work: Work) -> Result<Reply> {
        ensure!(
            self.staged.is_none()
                && work.prepared.is_some() == matches!(work.effect, Effect::RemovePrepared { .. }),
            UNCONFIRMED
        );
        let allocation = work.allocation;
        let owner = work.owner.ok_or(UNCONFIRMED)?;
        self.writer
            .verify_disposal_owner(allocation, scope, owner)?;
        match work.effect {
            Effect::InspectFlat => self.inspect_flat(allocation, scope),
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

    fn inspect_flat(
        &self,
        allocation: crate::vm::linux_storage::clone::writer::Allocation,
        scope: ClaimScope,
    ) -> Result<Reply> {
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
    let file = sealed_input(fd, length)?;
    let mut bytes = vec![0; usize::try_from(length)?];
    file.read_exact_at(&mut bytes, 0)?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    ensure!(actual == digest, UNCONFIRMED);
    Ok(bytes)
}

fn sealed_input(fd: OwnedFd, length: u64) -> Result<File> {
    validate_sealed(&fd, length)?;
    Ok(File::from(fd))
}

pub(super) fn validate_sealed(fd: &impl std::os::fd::AsFd, length: u64) -> Result<()> {
    ensure!(immutable_size(fd)? == length, UNCONFIRMED);
    Ok(())
}

pub(super) fn immutable_size(fd: &impl std::os::fd::AsFd) -> Result<u64> {
    let immutable = SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
    ensure!(fs::fcntl_get_seals(fd)?.contains(immutable), UNCONFIRMED);
    let stat = fs::fstat(fd)?;
    let flags = fs::fcntl_getfl(fd)?;
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && !flags.intersects(OFlags::PATH | OFlags::ACCMODE),
        UNCONFIRMED
    );
    Ok(u64::try_from(stat.st_size)?)
}

pub(super) fn check_digest(
    file: &File,
    length: u64,
    expected: [u8; 32],
    by: Instant,
) -> Result<()> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 65_536];
    let mut offset = 0;
    while offset < length {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let count = usize::try_from((length - offset).min(65_536))?;
        file.read_exact_at(&mut buffer[..count], offset)?;
        hash.update(&buffer[..count]);
        offset += u64::try_from(count)?;
    }
    let actual: [u8; 32] = hash.finalize().into();
    ensure!(actual == expected && Instant::now() < by, UNCONFIRMED);
    Ok(())
}
