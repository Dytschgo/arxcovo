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
                // The probe's own claim is live: no cleanup released it yet.
                let observation = self.inspect_flat(work.allocation, scope, false)?;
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
            Effect::InspectFlat => self.inspect_flat(allocation, scope, true),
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

    /// The claim's usage and named leaf. Every caller but the live qualification probe sets
    /// `require_released`, the journal's proof that the claim was released for disposal.
    fn inspect_flat(
        &self,
        allocation: crate::vm::linux_storage::clone::writer::Allocation,
        scope: ClaimScope,
        require_released: bool,
    ) -> Result<Reply> {
        let fresh = if require_released {
            self.writer.observe_allocation(allocation, scope)?
        } else {
            self.writer.observe_live_allocation(allocation, scope)?
        };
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

#[cfg(test)]
mod tests {
    use super::super::{effect_wire::ProbeCheck, local_journal::FrameUse};
    use super::*;
    use crate::{
        store::vm::linux_test::{ReleaseOwner, ReleaseRoute},
        vm::{
            Id,
            linux_storage::{
                UNKNOWN,
                clone::{
                    enrollment::MetadataPermit,
                    writer::{ClaimAllocation, Denied},
                },
                native::{
                    directory_identity,
                    effects::{
                        fixture_incarnation, leaf_name,
                        owner_authority::{
                            InstalledOwnerAuthority, OwnerDirectories, OwnerMetadata,
                            contract::Assignment, quota::linux::fixture_serve,
                        },
                    },
                    lease::{
                        QuotaChannel, SupervisorIssuer, VolumeFacts, VolumeProbe,
                        tests::{ALLOCATION, assignment, live, pin},
                    },
                    provisioning::metadata::{
                        MetadataFence, MetadataObservation, MetadataObserver,
                    },
                },
            },
            runtime::NativeRefusal,
        },
    };
    use std::{
        fs::Permissions,
        io::Write,
        net::Shutdown,
        os::{
            fd::{AsFd, BorrowedFd},
            unix::{
                fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
                net::UnixDatagram,
            },
        },
        path::Path,
        time::Duration,
    };

    const EMPTY: Reply = Reply::Flat {
        object: None,
        live_objects: 0,
        charged_bytes: 0,
        named_bytes: 0,
    };
    const BASELINE: Effect = Effect::InspectProbe {
        check: ProbeCheck::Baseline {
            bytes: 4096,
            oversized: 1 << 30,
        },
    };
    const OBSERVATION: Effect = Effect::InspectProbe {
        check: ProbeCheck::Observation,
    };
    const OWNER: ReleaseOwner = ReleaseOwner {
        activity: 55,
        route: ReleaseRoute::Staging,
        boot: None,
    };

    struct Idle;

    impl MetadataPermit for Idle {
        fn check(&self) -> Result<(), NativeRefusal> {
            Ok(())
        }
    }

    impl MetadataFence for Idle {
        fn observe(&self, _: BorrowedFd<'_>) -> Result<MetadataObservation, NativeRefusal> {
            Err(UNKNOWN)
        }
    }

    impl MetadataObserver for Idle {
        fn exclude_balance(
            &self,
            _: BorrowedFd<'_>,
            _: Id,
            _: u64,
        ) -> Result<Box<dyn MetadataFence + '_>, NativeRefusal> {
            Ok(Box::new(Self))
        }
    }

    struct Volume(VolumeFacts);

    impl VolumeProbe for Volume {
        fn observe(&self) -> Result<VolumeFacts, Denied> {
            Ok(self.0)
        }
    }

    /// Ends the quota responder, also when the case panics.
    struct Stop<'a>(&'a UnixDatagram);

    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            let _ = self.0.shutdown(Shutdown::Both);
        }
    }

    struct Case<'a> {
        session: NativeSession<'a>,
        journal: &'a LocalJournal,
        active: Activation,
        sequence: u64,
        by: Instant,
    }

    impl<'a> Case<'a> {
        fn scope(&self) -> ClaimScope {
            self.session.pin.assignment.scope
        }

        /// The next frame of the real journal, as the worker opens it around each effect.
        fn frame(
            &mut self,
            effect: Effect,
            owner: Option<ReleaseOwner>,
        ) -> Result<(Work, FrameUse<'a>)> {
            self.sequence += 1;
            let work = Work {
                effect,
                allocation: ALLOCATION,
                grant: self.session.facts,
                owner,
                prepared: None,
            };
            let frame = self
                .journal
                .begin(self.active, self.sequence, &work, self.by)?;
            Ok((work, frame))
        }

        fn perform(&mut self, effect: Effect, owner: Option<ReleaseOwner>) -> Result<Reply> {
            let (work, _frame) = self.frame(effect, owner)?;
            let scope = self.scope();
            self.session
                .perform(self.active, scope, work, Vec::new(), self.by)
        }
    }

    /// The fixture assignment, bound to the live identities of the two directories.
    fn enrolled(workspace: &File, anchor: &File) -> Result<Assignment> {
        let identity = directory_identity(workspace.as_fd()).map_err(|_| UNCONFIRMED)?;
        let incarnation = |file: &File| -> Result<Id> {
            let id = fixture_incarnation(file.as_fd(), identity.mount);
            Ok(id.map_err(|_| UNCONFIRMED)?.0)
        };
        let mut target = assignment();
        target.allocation = Some(ALLOCATION);
        target.limits.bytes = 1 << 20;
        target.enrollment.workspace = identity;
        target.enrollment.workspace_incarnation = incarnation(workspace)?;
        target.enrollment.outer.mount = identity.mount + 1;
        target.enrollment.outer.device = (identity.device.0 + 1, identity.device.1);
        target.scope.anchor = incarnation(anchor)?;
        Ok(target)
    }

    /// Creates the probe's named leaf and returns the bytes charged to it.
    fn write_leaf(claim: &Path) -> Result<u64> {
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(claim.join(leaf_name(ALLOCATION.key, "disk").to_str()?))?;
        file.write_all(&[7; 4096])?;
        file.sync_all()?;
        Ok(file.metadata()?.blocks() * 512)
    }

    /// One session over the real journal, issuer, lease, fence and writer, on a claim that
    /// holds nothing or one named leaf. Only the volume facts, the quota count and the
    /// kernel credentials are fixtures. A refusal latches the lease, so each needs its own.
    fn with_case(leaf: bool, check: impl FnOnce(&mut Case<'_>) -> Result<()>) -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
        let claim = directory.path().join("claim");
        std::fs::create_dir(&claim)?;
        std::fs::set_permissions(&claim, Permissions::from_mode(0o2770))?;
        let (workspace, anchor) = (File::open(directory.path())?, File::open(&claim)?);

        let target = enrolled(&workspace, &anchor)?;
        let mut usage = ClaimAllocation {
            live_objects: target.scope.baseline_objects,
            charged_bytes: target.scope.baseline_bytes,
        };
        if leaf {
            usage.live_objects += 1;
            usage.charged_bytes += write_leaf(&claim)?;
        }

        let pin = pin(&target);
        let facts = GrantFacts {
            unlinked_bytes: 0,
            reserved_bytes: 0,
            live_inodes: 1,
            peak: ClaimAllocation {
                live_objects: 4,
                charged_bytes: 8192,
            },
            legacy_mounts: live().legacy_mounts,
            backing: live().backing,
        };
        let epoch = WriterEpoch {
            binding: target.enrollment.binding,
            number: 6,
        };
        let active = Activation {
            epoch: epoch.number,
            lease: pin.lease,
            generation: pin.generation,
            previous_boot: None,
            cleanup: None,
        };
        let key = [11; 32];
        let (socket, observer) = UnixDatagram::pair()?;
        let journal = LocalJournal::new(&pin, facts, epoch, QuotaChannel { key, socket });
        let volume = Volume(VolumeFacts {
            workspace: target.enrollment.workspace,
            outer: target.enrollment.outer,
            ..live()
        });
        let issuer = SupervisorIssuer {
            journal: &journal,
            volume: &volume,
            modes: &[],
        };
        let authority = InstalledOwnerAuthority::new(
            target.enrollment,
            target.allocation,
            target.scope,
            target.limits,
            OwnerDirectories {
                workspace: workspace.as_fd(),
                anchor_name: c"claim",
                anchor: anchor.as_fd(),
                runtime: None,
            },
            &issuer,
            OwnerMetadata {
                observer: &Idle,
                outer: workspace.as_fd(),
                fsid: target.enrollment.outer_fsid,
                profile: target.enrollment.metadata_profile,
            },
        )?
        .with_fixture_kernel();
        std::thread::scope(|threads| {
            threads.spawn(|| fixture_serve(&observer, &pin, &key, usage));
            let _stop = Stop(&observer);
            let by = Instant::now() + Duration::from_secs(20);
            let writer = {
                let _frame = journal.begin_activation(active, by)?;
                NativeWriter::from_fixture(authority.lock()?, target.enrollment)?
            };
            check(&mut Case {
                session: NativeSession::fixture(writer, &pin, facts, epoch),
                journal: &journal,
                active,
                sequence: 1,
                by,
            })
        })
    }

    #[test]
    fn a_live_probe_claim_is_inspected_without_a_release() -> Result<()> {
        with_case(false, |case| {
            assert_eq!(case.perform(BASELINE, None)?, EMPTY);
            assert_eq!(case.perform(OBSERVATION, None)?, EMPTY);
            assert!(case.perform(OBSERVATION, Some(OWNER)).is_err());
            Ok(())
        })?;
        with_case(true, |case| {
            let Reply::Flat {
                object: Some(_),
                live_objects: 1,
                charged_bytes,
                named_bytes,
            } = case.perform(OBSERVATION, None)?
            else {
                panic!("the named probe leaf was not observed");
            };
            assert_eq!(charged_bytes, named_bytes);
            // The baseline still requires the empty claim.
            assert!(case.perform(BASELINE, None).is_err());
            Ok(())
        })?;
        // The live read is bound to the exact assignment and scope.
        with_case(false, |case| {
            let (_, _frame) = case.frame(OBSERVATION, None)?;
            let (writer, scope) = (&case.session.writer, case.scope());
            let mut other = ALLOCATION;
            other.activity += 1;
            assert!(writer.observe_live_allocation(other, scope).is_err());
            let mut foreign = scope;
            foreign.gid += 1;
            assert!(writer.observe_live_allocation(ALLOCATION, foreign).is_err());
            writer.observe_live_allocation(ALLOCATION, scope)?;
            Ok(())
        })
    }

    #[test]
    fn disposal_still_requires_the_journaled_release() -> Result<()> {
        for effect in [Effect::InspectFlat, Effect::SyncPreparedAbsence] {
            with_case(false, |case| {
                assert!(case.perform(effect.clone(), None).is_err(), "{effect:?}");
                Ok(())
            })?;
            with_case(false, |case| {
                case.perform(effect.clone(), Some(OWNER))?;
                Ok(())
            })?;
        }
        // A normal activation refuses `SyncFlatAbsence` itself, so take its readback directly.
        for owner in [None, Some(OWNER)] {
            with_case(false, |case| {
                let (work, _frame) = case.frame(Effect::SyncFlatAbsence, owner)?;
                let absent = case.session.flat_absence(&work, case.scope());
                assert_eq!(absent.is_ok(), owner.is_some());
                Ok(())
            })?;
        }
        // Below the owner check, the release itself is still what refuses.
        with_case(false, |case| {
            let (_, _frame) = case.frame(Effect::InspectFlat, None)?;
            let (writer, scope) = (&case.session.writer, case.scope());
            writer.observe_live_allocation(ALLOCATION, scope)?;
            assert!(writer.observe_allocation(ALLOCATION, scope).is_err());
            Ok(())
        })?;
        with_case(false, |case| {
            let (_, _frame) = case.frame(Effect::InspectFlat, None)?;
            let scope = case.scope();
            assert_eq!(case.session.inspect_flat(ALLOCATION, scope, false)?, EMPTY);
            assert!(case.session.inspect_flat(ALLOCATION, scope, true).is_err());
            Ok(())
        })
    }
}
