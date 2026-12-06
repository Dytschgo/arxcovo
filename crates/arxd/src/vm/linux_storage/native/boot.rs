use super::{NativeWriter, OPEN_LEAF, UNCONFIRMED, open_prepared_slot};
use crate::store::vm::{
    linux_committed::proof::CommittedClone,
    linux_test::{BootEpoch, BootRequest},
};
use crate::vm::{
    ArtifactEvidence, Clock, VmController,
    linux_kvm_launch::native::{BootInputs, PreparedTest, RecipeMedia},
    linux_preparation::PreparationLeaf,
    linux_storage::{
        DirectoryIdentity,
        clone::writer::{Allocation, ClaimScope, StorageEffects, StorageWriter},
        native::{directory_identity, filesystem_counters, resolve_directory},
        preparation::boot::{BootFiles, BootStorage},
    },
};
use anyhow::{Result, ensure};
use std::{
    ffi::CString,
    fs::File,
    os::fd::{AsFd, AsRawFd},
    os::unix::ffi::OsStrExt,
    path::Path,
};

impl BootStorage for NativeWriter<'_> {
    fn open_boot_files(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        path: &Path,
    ) -> Result<BootFiles> {
        self.check_released(allocation, scope)?;
        let anchor = self.checked_anchor(scope)?;
        let root = File::from(resolve_directory(path, false).map_err(|_| UNCONFIRMED)?);
        let parent = crate::unix_ffi::fstat(anchor)?;
        let named = crate::unix_ffi::fstat(root.as_fd())?;
        ensure!(
            parent.st_dev == named.st_dev
                && parent.st_ino == named.st_ino
                && super::file_identity(root.as_fd(), self.workspace.mount)
                    .map_err(|_| UNCONFIRMED)?
                    .0
                    == scope.anchor,
            UNCONFIRMED
        );
        let slot = open_prepared_slot(anchor, allocation)?;
        let seed = self.open_boot_leaf(&slot, scope, PreparationLeaf::Seed)?;
        let vars = self.open_boot_leaf(&slot, scope, PreparationLeaf::Vars)?;
        let disk = self.open_boot_leaf(&slot, scope, PreparationLeaf::Disk)?;
        Ok(BootFiles {
            root,
            slot,
            seed,
            vars,
            disk,
        })
    }

    fn open_restart_backing(
        &self,
        path: &Path,
        root: DirectoryIdentity,
        expected: ArtifactEvidence,
    ) -> Result<File> {
        use crate::unix_ffi::{fstat, openat};

        let parent = path.parent().ok_or(UNCONFIRMED)?;
        let directory = resolve_directory(parent, true).map_err(|_| UNCONFIRMED)?;
        ensure!(
            directory_identity(directory.as_fd()).map_err(|_| UNCONFIRMED)? == root
                && filesystem_counters(directory.as_fd())
                    .map_err(|_| UNCONFIRMED)?
                    .read_only,
            UNCONFIRMED
        );
        let leaf = CString::new(path.file_name().ok_or(UNCONFIRMED)?.as_bytes())?;
        let file = openat(directory.as_fd(), &leaf, OPEN_LEAF | libc::O_RDONLY)?;
        let stat = fstat(file.as_fd())?;
        let mount = crate::unix_ffi::storage::statx(file.as_fd(), libc::STATX_MNT_ID_UNIQUE)?;
        ensure!(
            mount.stx_mask & libc::STATX_MNT_ID_UNIQUE != 0
                && mount.stx_mnt_id == root.mount
                && stat.st_mode & libc::S_IFMT == libc::S_IFREG
                && stat.st_uid == 0
                && stat.st_nlink == 1
                && stat.st_dev == expected.identity.volume
                && u128::from(stat.st_ino).to_le_bytes() == expected.identity.file
                && u64::try_from(stat.st_size).ok() == Some(expected.pin.size),
            UNCONFIRMED
        );
        Ok(file.into())
    }
}

impl NativeWriter<'_> {
    fn open_boot_leaf(
        &self,
        slot: &File,
        scope: ClaimScope,
        role: PreparationLeaf,
    ) -> Result<File> {
        use crate::unix_ffi::{fstat, openat};

        let leaf = CString::new(role.name())?;
        let pin = openat(slot.as_fd(), &leaf, OPEN_LEAF | libc::O_PATH)?;
        let named = fstat(pin.as_fd())?;
        ensure!(
            named.st_mode & libc::S_IFMT == libc::S_IFREG
                && named.st_mode & 0o7777 == 0o600
                && named.st_uid == self.owner
                && named.st_gid == scope.gid
                && named.st_nlink == 1,
            UNCONFIRMED
        );
        let name = CString::new(pin.as_raw_fd().to_string())?;
        let file = openat(
            self.proc_fds.as_fd(),
            &name,
            libc::O_RDONLY | libc::O_CLOEXEC,
        )?;
        let reopened = fstat(file.as_fd())?;
        ensure!(
            reopened.st_dev == named.st_dev
                && reopened.st_ino == named.st_ino
                && super::file_identity(file.as_fd(), self.workspace.mount).is_ok(),
            UNCONFIRMED
        );
        Ok(file.into())
    }
}

impl StorageWriter<'_, NativeWriter<'_>> {
    /// Re-attest mutable media and register its next epoch under the writer
    /// fence. The recipe needs current containment authority before dispatch.
    pub(in crate::vm::linux_storage) fn plan_restart(
        &self,
        controller: &VmController<impl Clock>,
        committed: &CommittedClone,
        inputs: &BootInputs<'_>,
        prior: BootEpoch,
        next: BootRequest,
    ) -> Result<(BootEpoch, PreparedTest)> {
        ensure!(inputs.owner.uid == self.guard.owner, UNCONFIRMED);
        let (policy, _) = controller.linux_test_context();
        let slot = crate::vm::template::linux_prepare::slot_path(
            inputs.anchor,
            committed.slots.disk.generation,
        )
        .map_err(|_| UNCONFIRMED)?;
        self.checkpoint_restart(
            controller,
            committed,
            inputs.anchor,
            prior,
            next,
            |files, golden, golden_path| {
                inputs.prepare(
                    policy,
                    RecipeMedia {
                        slot: &slot,
                        files,
                        golden_path,
                        golden,
                        image_budget: committed.disk.images,
                    },
                )
            },
        )
    }

    /// Build the paused QEMU recipe under live storage custody. Slice F must
    /// acquire launch authority separately and register the dispatched boot.
    pub(in crate::vm::linux_storage) fn plan_first_boot(
        &self,
        controller: &VmController<impl Clock>,
        committed: &CommittedClone,
        inputs: &BootInputs<'_>,
    ) -> Result<PreparedTest> {
        ensure!(inputs.owner.uid == self.guard.owner, UNCONFIRMED);
        let (policy, _) = controller.linux_test_context();
        let slot = crate::vm::template::linux_prepare::slot_path(
            inputs.anchor,
            committed.slots.disk.generation,
        )
        .map_err(|_| UNCONFIRMED)?;
        self.with_first_boot(
            controller,
            committed,
            inputs.anchor,
            |files, golden, golden_path| {
                inputs.prepare(
                    policy,
                    RecipeMedia {
                        slot: &slot,
                        files,
                        golden_path,
                        golden,
                        image_budget: committed.disk.images,
                    },
                )
            },
        )
    }
}
