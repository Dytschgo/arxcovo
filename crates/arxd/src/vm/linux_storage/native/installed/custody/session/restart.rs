//! Re-attest a stopped clone under the current writer, without changing its charge.
#![forbid(unsafe_code)]

use super::{
    super::journal::GrantRecord,
    Custody, Session, StorageTx, SupervisorJournal, UNCONFIRMED, WriterBinding, active_grant,
    held_target,
    helper::effect_wire::{Effect, PreparedReadback, Work},
    no_open_attempt,
};
use crate::{
    store::vm::{
        installed_linux::load_scoped_vm,
        linux_committed::proof::CommittedClone,
        linux_test::{ReleaseOwner, ReleaseRoute},
    },
    vm::{
        Id,
        linux_preparation::{Checkpoint, PreparationLeaf},
        linux_storage::{
            clone::writer::{Allocation, load_claim},
            preparation::{PreparationPhase, restart_members},
        },
        qemu_img::{CLUSTER, inspect_header_name},
        template::linux_prepare::{linked_media_fits, recovery::identity},
    },
};
use anyhow::{Result, ensure};
use rustix::fs::{self, OFlags};
use std::{
    fs::File,
    os::{fd::AsFd, unix::fs::FileExt},
    path::PathBuf,
    time::Instant,
};

/// Which caller reads the snapshot. Birth and the read-only seed measurement
/// both require the current unreleased boot. Only birth needs its open attempt.
#[derive(Clone, Copy)]
enum Media {
    Restart,
    Birth(crate::store::vm::linux_test::BootEpoch),
    Measure(crate::store::vm::linux_test::BootEpoch),
}

#[derive(PartialEq, Eq)]
pub(super) struct Snapshot {
    pub(super) grant: GrantRecord,
    owner: Option<ReleaseOwner>,
    members: [(Checkpoint, Id); 5],
    backing: PathBuf,
}

impl Custody<'_> {
    pub(super) fn restart(
        &mut self,
        session: &Session,
        binding: WriterBinding,
        committed: &CommittedClone,
        by: Instant,
    ) -> Result<(File, File)> {
        ensure!(
            binding == session.binding
                && session.activation.epoch == binding.epoch.number
                && session.activation.previous_boot.is_none()
                && session.activation.cleanup.is_none(),
            UNCONFIRMED
        );
        let before = self.restart_snapshot(session, committed, by)?;
        let work = Work {
            effect: Effect::RestartMedia {
                seed: committed.seed,
            },
            allocation: session.target.allocation.ok_or(UNCONFIRMED)?,
            grant: before.grant.facts,
            owner: Some(before.owner.ok_or(UNCONFIRMED)?),
            prepared: Some(PreparedReadback {
                phase: PreparationPhase::Complete,
                target: before.members[4].0,
                members: before.members.to_vec(),
            }),
        };
        // No database guard can survive restart_snapshot. The helper may
        // consult its quota observer while reopening the exact named members.
        let files = self.slot.current_mut()?.restart_media(
            session.target.scope,
            &session.activation,
            work,
            by,
        )?;
        let result = (|| {
            before.check_files(committed, &files)?;
            ensure!(
                self.restart_snapshot(session, committed, by)? == before,
                UNCONFIRMED
            );
            self.slot.current()?.check()?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            let [disk, vars] = files;
            Ok((disk, vars))
        })();
        if result.is_err() {
            self.slot.current_mut()?.fence();
        }
        result
    }

    pub(super) fn birth(
        &mut self,
        session: &Session,
        binding: WriterBinding,
        committed: &CommittedClone,
        boot: crate::store::vm::linux_test::BootEpoch,
        by: Instant,
    ) -> Result<[File; 3]> {
        ensure!(
            binding == session.binding
                && session.activation.epoch == binding.epoch.number
                && session.activation.previous_boot.is_none()
                && session.activation.cleanup.is_none(),
            UNCONFIRMED
        );
        let _admission = self.store.storage_admission()?;
        let before = self.media_snapshot(session, committed, Media::Birth(boot), by)?;
        let work = Work {
            effect: Effect::BirthMedia {
                seed: committed.seed,
            },
            allocation: session.target.allocation.ok_or(UNCONFIRMED)?,
            grant: before.grant.facts,
            owner: None,
            prepared: Some(PreparedReadback {
                phase: PreparationPhase::Complete,
                target: before.members[4].0,
                members: before.members.to_vec(),
            }),
        };
        let [disk, vars, seed] = self.slot.current_mut()?.birth_media(
            session.target.scope,
            &session.activation,
            work,
            by,
        )?;
        let result = (|| {
            let files = [disk, vars];
            before.check_files(committed, &files)?;
            ensure!(
                before.members[2].0 == Checkpoint::Leaf(PreparationLeaf::Seed, identity(&seed)?)
                    && fs::fcntl_getfl(&seed)? & OFlags::ACCMODE == OFlags::RDONLY
                    && self.media_snapshot(session, committed, Media::Birth(boot), by)? == before,
                UNCONFIRMED
            );
            self.slot.current()?.check()?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            let [disk, vars] = files;
            Ok([disk, vars, seed])
        })();
        if result.is_err() {
            self.slot.current_mut()?.fence();
        }
        result
    }

    pub(super) fn restart_snapshot(
        &self,
        session: &Session,
        committed: &CommittedClone,
        by: Instant,
    ) -> Result<Snapshot> {
        self.media_snapshot(session, committed, Media::Restart, by)
    }

    /// ADR 0101 B08-B: ask the authenticated writer to measure the recorded seed.
    /// Only identifiers cross the link. The supervisor opens no workspace path,
    /// receives no descriptor and changes no row.
    pub(super) fn measure_seed(
        &mut self,
        session: &Session,
        binding: WriterBinding,
        committed: &CommittedClone,
        boot: crate::store::vm::linux_test::BootEpoch,
        effect: Effect,
        by: Instant,
    ) -> Result<[u8; 32]> {
        // Refuse malformed identifiers before any link use, so the writer is not fenced.
        ensure!(effect.seed_identifiers_valid(), UNCONFIRMED);
        let Effect::MeasureSeed {
            generation,
            volume,
            file,
            size,
        } = effect
        else {
            return Err(UNCONFIRMED.into());
        };
        ensure!(
            binding == session.binding
                && session.activation.epoch == binding.epoch.number
                && session.activation.previous_boot.is_none()
                && session.activation.cleanup.is_none()
                && generation == committed.slots.disk.generation
                && size == committed.seed.size,
            UNCONFIRMED
        );
        let _admission = self.store.storage_admission()?;
        let before = self.media_snapshot(session, committed, Media::Measure(boot), by)?;
        let Checkpoint::Leaf(PreparationLeaf::Seed, recorded) = before.members[2].0 else {
            return Err(UNCONFIRMED.into());
        };
        ensure!(
            (recorded.volume, recorded.file) == (volume, file),
            UNCONFIRMED
        );
        let work = Work {
            effect,
            allocation: session.target.allocation.ok_or(UNCONFIRMED)?,
            grant: before.grant.facts,
            owner: None,
            prepared: Some(PreparedReadback {
                phase: PreparationPhase::Complete,
                target: before.members[4].0,
                members: before.members.to_vec(),
            }),
        };
        let verity = self.slot.current_mut()?.measure_seed(
            session.target.scope,
            &session.activation,
            work,
            by,
        )?;
        let result = (|| {
            ensure!(
                verity != [0; 32]
                    && self.media_snapshot(session, committed, Media::Measure(boot), by)? == before,
                UNCONFIRMED
            );
            self.slot.current()?.check()?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            Ok(verity)
        })();
        if result.is_err() {
            self.slot.current_mut()?.fence();
        }
        result
    }

    fn media_snapshot(
        &self,
        session: &Session,
        committed: &CommittedClone,
        media: Media,
        by: Instant,
    ) -> Result<Snapshot> {
        let (scope, clock) = self.installed.ok_or(UNCONFIRMED)?;
        let now = clock.sample()?.vm().utc_ms;
        let binding = session.binding;
        let target = session.target;
        let allocation = Allocation {
            operation: committed.operation,
            generation: committed.slots.disk.generation,
            activity: committed.activity,
            key: committed.slots.disk.key,
            vars: committed.slots.vars.key,
        };
        ensure!(
            Instant::now() < by
                && self.published.get()? == binding
                && target.allocation == Some(allocation)
                && target.scope.id == committed.scope
                && committed.template == scope.template_id
                && committed.golden == scope.golden_generation,
            UNCONFIRMED
        );
        let journal = SupervisorJournal(self.store);
        self.store.read_only(|db| {
            if matches!(media, Media::Restart) {
                no_open_attempt(db)?;
            }
            let vm = load_scoped_vm(db, scope, committed.vm)?.ok_or(UNCONFIRMED)?;
            let grant = active_grant(&journal, db, session)?;
            let held = load_claim(db, allocation, binding.journal)?;
            // A same-boot bootstrap can have advanced beyond the epoch
            // which originally prepared this allocation.
            ensure!(
                vm.generation == allocation.generation
                    && vm.claim_scope == committed.scope
                    && vm.create_operation == allocation.operation
                    && vm.create_activity_id == allocation.activity
                    && vm.expires_ms > now
                    && held_target(db, binding.journal)? == Some(target)
                    && held.scope == target.scope
                    && held.state == "prepared"
                    && !held.recovering
                    && !held.intent
                    && held.identity.is_none()
                    && (1..=binding.epoch.number).contains(&held.epoch)
                    && grant
                        .bound_writer_epoch
                        .is_none_or(|bound| bound == held.epoch)
                    && grant.pin.assignment.enrollment.owner == self.owner
                    && journal.next_generation(StorageTx::within(db), binding.journal)?
                        == grant.pin.generation.checked_add(1).ok_or(UNCONFIRMED)?,
                UNCONFIRMED
            );
            let owner = if let Media::Birth(run) | Media::Measure(run) = media {
                use crate::store::vm::linux_test::current_boot_with_release;
                ensure!(
                    current_boot_with_release(db, committed.scope)? == Some((run, None))
                        && CommittedClone::read(
                            db,
                            &scope.principal,
                            committed.vm,
                            allocation.generation,
                            allocation.operation,
                            now
                        )?
                        .as_ref()
                            == Some(committed)
                        // A pre-reserve measurement has no attempt row yet.
                        && (matches!(media, Media::Measure(_))
                            || db.query_row(
                            "SELECT count(*) FROM linux_test_guest_attempt_v1
                        WHERE active_slot=1 AND vm_id=?1 AND generation=?2 AND principal=?3
                        AND operation_id=?4 AND boot_id=?5 AND phase=0 AND revision=1
                        AND sticky_charge=0 AND foreign_present=0",
                            rusqlite::params![
                                committed.vm,
                                allocation.generation,
                                scope.principal,
                                run.request.operation,
                                run.request.boot
                            ],
                            |r| r.get::<_, i64>(0)
                        )? == 1),
                    UNCONFIRMED
                );
                None
            } else {
                // released() decodes the guest ledger and requires the exact
                // preparation, epoch, worker, transport and closure evidence.
                let release = journal.released(StorageTx::within(db), session.activation.lease)?;
                let owner = release.owner.ok_or(UNCONFIRMED)?;
                ensure!(
                    matches!(owner.route, ReleaseRoute::Stop | ReleaseRoute::Recovery),
                    UNCONFIRMED
                );
                let prior = owner.boot.ok_or(UNCONFIRMED)?;
                committed.restart_charge(db, prior, now)?;
                ensure!(
                    db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM linux_test_guest_attempt_v1 g
                 JOIN activity a ON a.id=?1 AND a.vm=g.vm_id
                 WHERE g.vm_id=?2 AND g.generation=?3 AND g.principal=?4
                   AND g.operation_id=?5 AND g.boot_id=?6 AND g.active_slot IS NULL
                   AND g.phase=?7)",
                        rusqlite::params![
                            owner.activity,
                            committed.vm,
                            allocation.generation,
                            scope.principal,
                            prior.request.operation,
                            prior.request.boot,
                            crate::vm::linux_test_admission::native::AttemptPhase::SettledReleased
                                as u8
                        ],
                        |row| row.get::<_, bool>(0),
                    )?,
                    UNCONFIRMED
                );
                Some(owner)
            };
            let (golden, evidence) = committed.golden_pair(db)?;
            ensure!(
                evidence.map(|e| e.pin) == self.enrollment.golden_pins,
                UNCONFIRMED
            );
            Ok(Snapshot {
                grant,
                owner,
                members: restart_members(db, target.scope)?,
                backing: self.enrollment.golden_disk_path(golden.disk.key),
            })
        })
    }
}

impl Snapshot {
    pub(super) fn check_files(&self, committed: &CommittedClone, files: &[File; 2]) -> Result<()> {
        let assignment = self.grant.pin.assignment;
        for ((file, role), index) in files
            .iter()
            .zip([PreparationLeaf::Disk, PreparationLeaf::Vars])
            .zip([4, 3])
        {
            let stat = fs::fstat(file)?;
            let flags = fs::fcntl_getfl(file)?;
            let mount = crate::unix_ffi::storage::statx(file.as_fd(), libc::STATX_MNT_ID_UNIQUE)?;
            ensure!(
                mount.stx_mask & libc::STATX_MNT_ID_UNIQUE != 0
                    && mount.stx_mnt_id == assignment.enrollment.workspace.mount
                    && flags & OFlags::ACCMODE == OFlags::RDWR
                    && !flags.intersects(OFlags::PATH | OFlags::APPEND)
                    && fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::RegularFile
                    && stat.st_nlink == 1
                    && stat.st_mode & 0o7777 == 0o600
                    && (stat.st_uid, stat.st_gid)
                        == (assignment.enrollment.owner, assignment.scope.gid)
                    && self.members[index].0 == Checkpoint::Leaf(role, identity(file)?),
                UNCONFIRMED
            );
        }
        // Both images are writable. The origin digests authenticate the
        // committed tuple, not the bytes left behind by the prior boot.
        let [disk, vars] = files;
        let size = vars.metadata()?.len();
        let budget = committed.disk.images;
        ensure!(
            size > 0
                && size == committed.pair[1].pin.size
                && disk
                    .metadata()?
                    .len()
                    .checked_add(size)
                    .is_some_and(|sum| sum <= budget),
            UNCONFIRMED
        );
        let mut header = vec![0; CLUSTER];
        disk.read_exact_at(&mut header, 0)?;
        let bytes = inspect_header_name(&header, Some(self.backing.to_str().ok_or(UNCONFIRMED)?))
            .map_err(|_| UNCONFIRMED)?;
        ensure!(
            bytes.is_multiple_of(512) && linked_media_fits(bytes, size, budget),
            UNCONFIRMED
        );
        Ok(())
    }
}
