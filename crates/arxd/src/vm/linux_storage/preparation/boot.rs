use super::{PreparationPhase, PreparedStorage, ROLES, RecordedPreparation};
use crate::store::vm::linux_committed::proof::CommittedClone;
use crate::vm::{
    ArtifactEvidence, Clock, Refusal, VmController,
    linux_preparation::{Checkpoint, DisposalProgress},
    linux_storage::DirectoryIdentity,
    linux_storage::clone::writer::{
        Allocation, ClaimScope, Denied, REFUSED, StorageWriter, load_claim,
    },
    paths::FileIdentity,
    template::linux_prepare::recovery::identity,
};
use anyhow::{Result, ensure};
use rusqlite::Connection;
use std::{fs::File, path::Path};

#[path = "boot/restart.rs"]
mod restart;

pub(in crate::vm) struct BootFiles {
    pub(in crate::vm) root: File,
    pub(in crate::vm) slot: File,
    pub(in crate::vm) seed: File,
    pub(in crate::vm) vars: File,
    pub(in crate::vm) disk: File,
}

pub(in crate::vm::linux_storage) trait BootStorage:
    PreparedStorage
{
    /// Open the enrolled scope anchor and its generation's slot and leaves
    /// under the same exclusion fence used for the preparation checkpoints.
    fn open_boot_files(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        root: &Path,
    ) -> Result<BootFiles>;

    /// Open a regular backing descriptor under the approved read-only mount.
    /// The caller has verified that the sealed pair matches enrollment.
    fn open_restart_backing(
        &self,
        path: &Path,
        root: DirectoryIdentity,
        expected: ArtifactEvidence,
    ) -> Result<File>;
}

impl<G: BootStorage> StorageWriter<'_, G> {
    /// Reopen the original preparation under live writer custody. The
    /// workspace's capacity permit covers the check and the bounded reader.
    pub(in crate::vm::linux_storage) fn with_first_boot<T>(
        &self,
        controller: &VmController<impl Clock>,
        committed: &CommittedClone,
        root: &Path,
        inspect: impl FnOnce(&BootFiles, ArtifactEvidence, &Path) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            std::ptr::eq(self.store, controller.compose_store()),
            REFUSED
        );
        let (policy, clock) = controller.linux_test_context();
        self.store.read_only(|db| {
            let charged = committed.boot_charge(db, clock.now().utc_ms)?;
            self.check_in(db, self.epoch())?;
            let sampled = clock.now().monotonic;
            let (capacity, metadata) = self
                .enrollment
                .capacity(self.held, policy, 0, || clock.now().monotonic)
                .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            policy.disk(capacity, charged, 0).map_err(Denied)?;
            let files = self.reopen_preparation(db, committed, root, true)?;
            let (golden, pins) = self.verify_boot_golden(db, committed)?;
            let plan = inspect(&files, pins[0], &golden)?;
            self.check_in(db, self.epoch())?;
            metadata
                .check()
                .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            crate::vm::runtime::fresh_observation(
                sampled,
                clock.now().monotonic,
                crate::vm::runtime::NativeRefusal::DiskCeilingUnverified,
            )
            .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            committed.boot_charge(db, clock.now().utc_ms)?;
            Ok(plan)
        })
    }

    fn verify_boot_golden(
        &self,
        db: &Connection,
        committed: &CommittedClone,
    ) -> Result<(std::path::PathBuf, [ArtifactEvidence; 2])> {
        let (slots, pins) = committed.golden_pair(db)?;
        ensure!(
            pins.map(|proof| proof.pin) == self.enrollment.golden_pins,
            REFUSED
        );
        self.held
            .verify_golden_pair(slots, pins)
            .map_err(|_| REFUSED)?;
        Ok((self.enrollment.golden_disk_path(slots.disk.key), pins))
    }

    fn reopen_preparation(
        &self,
        db: &Connection,
        committed: &CommittedClone,
        root: &Path,
        verify_initial_contents: bool,
    ) -> Result<BootFiles> {
        let allocation = Allocation {
            operation: committed.operation,
            activity: committed.activity,
            generation: committed.slots.disk.generation,
            key: committed.slots.disk.key,
            vars: committed.slots.vars.key,
        };
        let claim = load_claim(db, allocation, self.enrollment.journal_binding())?;
        let scope = claim.scope;
        ensure!(
            scope.id == committed.scope && claim.state == "prepared" && !claim.recovering,
            REFUSED
        );
        self.guard.check_released(allocation, scope)?;
        let record = RecordedPreparation::load(db, scope)?;
        ensure!(record.progress == DisposalProgress::NotStarted, REFUSED);
        let files = self.guard.open_boot_files(allocation, scope, root)?;
        let anchor = record.root.ok_or(REFUSED)?;
        let directory = record.slot.ok_or(REFUSED)?;
        for (checkpoint, file, member) in [
            (Checkpoint::Root(anchor.identity), &files.root, anchor),
            (Checkpoint::Slot(directory.identity), &files.slot, directory),
        ] {
            ensure!(identity(file)? == member.identity, REFUSED);
            let found = self.guard.inspect_prepared(
                allocation,
                scope,
                checkpoint,
                PreparationPhase::Complete,
            )?;
            ensure!(found == member.incarnation, REFUSED);
        }
        let slot = directory.identity;
        let [disk, vars] = committed.pair;
        let sources = [
            (&files.seed, committed.seed, None),
            (&files.vars, vars.pin, Some(vars)),
            (&files.disk, disk.pin, Some(disk)),
        ];
        let mut identities = vec![slot];
        for ((role, member), (file, pin, published)) in
            ROLES.into_iter().zip(record.leaves).zip(sources)
        {
            let member = member.ok_or(REFUSED)?;
            let actual = identity(file)?;
            ensure!(
                actual == member.identity && !identities.contains(&actual),
                REFUSED
            );
            let found = self.guard.inspect_prepared(
                allocation,
                scope,
                Checkpoint::Leaf(role, actual),
                PreparationPhase::Complete,
            )?;
            ensure!(found == member.incarnation, REFUSED);
            let proof = ArtifactEvidence {
                identity: FileIdentity {
                    volume: actual.volume,
                    file: actual.file,
                },
                directory: slot.file,
                pin,
            };
            ensure!(
                published.is_none_or(|published| published == proof),
                REFUSED
            );
            if verify_initial_contents || published.is_none() {
                self.guard
                    .verify_prepared_artifact(allocation, scope, role, proof)?;
            }
            identities.push(actual);
        }
        record.check_usage(&self.guard, allocation, scope, PreparationPhase::Complete)?;
        let accounting = self.guard.observe_allocation(allocation, scope)?;
        ensure!(
            usize::try_from(accounting.live_objects)? == identities.len()
                && accounting.charged_bytes <= committed.disk.total().ok_or(REFUSED)?,
            REFUSED
        );
        Ok(files)
    }
}
