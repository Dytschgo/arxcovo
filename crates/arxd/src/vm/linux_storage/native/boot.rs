use super::{NativeWriter, OPEN_LEAF, UNCONFIRMED, open_prepared_slot};
use crate::store::vm::linux_committed::proof::CommittedClone;
use crate::vm::{
    Clock, VmController,
    linux_kvm_launch::native::{BootInputs, PreparedTest, RecipeMedia},
    linux_preparation::PreparationLeaf,
    linux_storage::{
        clone::writer::{Allocation, ClaimScope, StorageEffects, StorageWriter},
        native::resolve_directory,
        preparation::boot::{BootFiles, BootStorage},
    },
};
use anyhow::{Result, ensure};
use std::{
    ffi::CString,
    fs::File,
    os::fd::{AsFd, AsRawFd},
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
            reopened.st_dev == named.st_dev && reopened.st_ino == named.st_ino,
            UNCONFIRMED
        );
        Ok(file.into())
    }
}

impl StorageWriter<'_, NativeWriter<'_>> {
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
