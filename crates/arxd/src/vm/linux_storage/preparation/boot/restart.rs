use super::{
    ArtifactEvidence, BootFiles, BootStorage, Clock, CommittedClone, Denied, File, Path, REFUSED,
    Refusal, Result, StorageWriter, VmController, ensure,
};
use crate::{
    store::vm::linux_test::{BootEpoch, BootRequest, record_restart},
    vm::{
        VmPolicy,
        qemu_img::{CLUSTER, inspect_header_name},
        runtime::{NativeRefusal, fresh_observation},
        template::linux_prepare::linked_media_fits,
    },
};
use std::io::{Read, Seek};

impl<G: BootStorage> StorageWriter<'_, G> {
    /// Re-observe the stopped clone and commit the next run identity while
    /// the writer and topology fences still cover the same held descriptors.
    /// The returned recipe requires independent launch authority.
    pub(in crate::vm::linux_storage) fn checkpoint_restart<T>(
        &self,
        controller: &VmController<impl Clock>,
        committed: &CommittedClone,
        root: &Path,
        prior: BootEpoch,
        next: BootRequest,
        inspect: impl FnOnce(&BootFiles, ArtifactEvidence, &Path) -> Result<T>,
    ) -> Result<(BootEpoch, T)> {
        ensure!(
            std::ptr::eq(self.store, controller.compose_store()),
            REFUSED
        );
        let (policy, clock) = controller.linux_test_context();
        // The transaction result owns the final descriptors and the topology
        // permit until SQLite has committed the epoch.
        let (boot, recipe, _metadata, _media, _backing) = self.store.transact(|db| {
            let charged = committed.restart_charge(db, prior, clock.now().utc_ms)?;
            self.check_in(db, self.epoch())?;
            let sampled = clock.now().monotonic;
            let (capacity, metadata) = self
                .enrollment
                .capacity(self.held, policy, 0, || clock.now().monotonic)
                .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            policy.disk(capacity, charged, 0).map_err(Denied)?;
            let files = self.reopen_preparation(db, committed, root, false)?;
            let (golden, pins) = self.verify_boot_golden(db, committed)?;
            let backing =
                self.guard
                    .open_restart_backing(&golden, self.enrollment.golden, pins[0])?;
            check_media(&files, &backing, &golden, committed, policy)?;
            let recipe = inspect(&files, pins[0], &golden)?;
            self.check_in(db, self.epoch())?;
            let current = self.reopen_preparation(db, committed, root, false)?;
            let backing =
                self.guard
                    .open_restart_backing(&golden, self.enrollment.golden, pins[0])?;
            check_media(&current, &backing, &golden, committed, policy)?;
            metadata
                .check()
                .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            fresh_observation(
                sampled,
                clock.now().monotonic,
                NativeRefusal::DiskCeilingUnverified,
            )
            .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            committed.restart_charge(db, prior, clock.now().utc_ms)?;
            let boot = record_restart(db, committed.operation, committed.scope, prior, next)?;
            Ok((boot, recipe, metadata, current, backing))
        })?;
        Ok((boot, recipe))
    }
}

fn check_media(
    files: &BootFiles,
    backing: &File,
    golden: &Path,
    committed: &CommittedClone,
    policy: VmPolicy,
) -> Result<()> {
    let disk = files.disk.metadata()?;
    let vars = files.vars.metadata()?;
    let image_budget = committed.disk.images;
    ensure!(
        disk.is_file()
            && vars.is_file()
            && !disk.permissions().readonly()
            && !vars.permissions().readonly()
            && vars.len() == committed.pair[1].pin.size
            && vars.len() > 0
            && disk
                .len()
                .checked_add(vars.len())
                .is_some_and(|bytes| bytes <= image_budget),
        REFUSED
    );
    let bytes = image_size(&files.disk, Some(golden.to_str().ok_or(REFUSED)?))?;
    ensure!(
        bytes <= policy.disk_cap
            && bytes.is_multiple_of(512)
            && linked_media_fits(bytes, vars.len(), image_budget)
            && image_size(backing, None)? == bytes,
        REFUSED
    );
    Ok(())
}

fn image_size(mut file: &File, backing: Option<&str>) -> Result<u64> {
    let mut header = vec![0; CLUSTER];
    file.rewind()?;
    let read = file.read_exact(&mut header);
    file.rewind()?;
    read?;
    inspect_header_name(&header, backing).map_err(|_| REFUSED.into())
}
