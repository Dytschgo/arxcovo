//! Create only the closed preparation layout under the current native fence.
#![forbid(unsafe_code)]

use super::{
    Allocation, Checkpoint, ClaimScope, NativeWriter, PreparationLeaf, PreparationPhase,
    PreparedStorage, UNCONFIRMED, open_prepared_slot, prepared_leaf_name, prepared_slot_name,
};
use crate::vm::{
    Id, linux_storage::clone::writer::StorageEffects, template::linux_prepare::recovery::identity,
};
use anyhow::{Result, ensure};
use rustix::fs::{self, Mode, OFlags};
use std::{fs::File, os::fd::AsFd, os::unix::fs::FileExt, time::Instant};

pub(in crate::vm::linux_storage) struct Preparation<'a, 'b> {
    pub(in crate::vm::linux_storage) writer: &'a NativeWriter<'b>,
    pub(in crate::vm::linux_storage) allocation: Allocation,
    pub(in crate::vm::linux_storage) scope: ClaimScope,
}

impl Preparation<'_, '_> {
    pub(in crate::vm::linux_storage) fn root(&self) -> Result<(Checkpoint, Id)> {
        self.writer.check_scope(self.allocation, self.scope)?;
        let anchor = self.writer.checked_anchor(self.scope)?;
        let file = File::from(anchor.try_clone_to_owned()?);
        self.require_absent(&file)?;
        let root = self.checkpoint(&file, Checkpoint::Root)?;
        self.check(&[root], PreparationPhase::InProgress)?;
        Ok(root)
    }

    pub(in crate::vm::linux_storage) fn create_slot(
        &self,
        root: (Checkpoint, Id),
    ) -> Result<(Checkpoint, Id)> {
        ensure!(matches!(root.0, Checkpoint::Root(_)), UNCONFIRMED);
        self.check(&[root], PreparationPhase::InProgress)?;
        let anchor = self.writer.checked_anchor(self.scope)?;
        let name = prepared_slot_name(self.allocation.generation);
        fs::mkdirat(anchor, &name, Mode::from_raw_mode(0o2700))?;
        let slot = open_prepared_slot(anchor, self.allocation)?;
        let created = self.checkpoint(&slot, Checkpoint::Slot)?;
        self.writer.require_prepared_file(
            &slot,
            self.scope,
            created,
            PreparationPhase::InProgress,
        )?;
        super::require_named(anchor, &name, &slot)?;
        self.check(&[root, created], PreparationPhase::InProgress)?;
        check_names(&slot, 0)?;
        slot.sync_all()?;
        fs::fsync(anchor)?;
        Ok(created)
    }

    pub(in crate::vm::linux_storage) fn create_leaf(
        &self,
        members: &[(Checkpoint, Id)],
        role: PreparationLeaf,
        source: &File,
        length: u64,
        by: Instant,
    ) -> Result<(Checkpoint, Id)> {
        ensure!(members.len() == 2 + role_index(role), UNCONFIRMED);
        let slot = self.slot(members, PreparationPhase::InProgress)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        let fd = fs::openat(
            &slot,
            prepared_leaf_name(role),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let file = File::from(fd);
        transfer(source, &file, length, by)?;
        let mode = if role == PreparationLeaf::Seed {
            Mode::RUSR
        } else {
            Mode::RUSR | Mode::WUSR
        };
        fs::fchmod(&file, mode)?;
        file.sync_all()?;
        slot.sync_all()?;
        let created = self.checkpoint(&file, |id| Checkpoint::Leaf(role, id))?;
        let mut expected = members.to_vec();
        expected.push(created);
        self.slot(&expected, PreparationPhase::InProgress)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok(created)
    }

    pub(in crate::vm::linux_storage) fn finish(&self, members: &[(Checkpoint, Id)]) -> Result<()> {
        ensure!(members.len() == 5, UNCONFIRMED);
        self.slot(members, PreparationPhase::Complete)?;
        Ok(())
    }

    fn require_absent(&self, parent: &File) -> Result<()> {
        let result = fs::statat(
            parent,
            prepared_slot_name(self.allocation.generation).as_c_str(),
            fs::AtFlags::SYMLINK_NOFOLLOW,
        );
        ensure!(
            result.is_err_and(|err| err == rustix::io::Errno::NOENT),
            UNCONFIRMED
        );
        Ok(())
    }

    fn checkpoint(
        &self,
        file: &File,
        kind: impl FnOnce(crate::vm::linux_preparation::ObjectIdentity) -> Checkpoint,
    ) -> Result<(Checkpoint, Id)> {
        let checkpoint = kind(identity(file)?);
        let id = self.writer.incarnation(file.as_fd())?.0;
        ensure!(id != [0; 16], UNCONFIRMED);
        Ok((checkpoint, id))
    }

    fn check(&self, members: &[(Checkpoint, Id)], phase: PreparationPhase) -> Result<()> {
        self.writer
            .check_preparation_usage(self.allocation, self.scope, members, phase)?;
        Ok(())
    }

    fn slot(&self, members: &[(Checkpoint, Id)], phase: PreparationPhase) -> Result<File> {
        let [root, slot, leaves @ ..] = members else {
            return Err(UNCONFIRMED.into());
        };
        ensure!(
            matches!(root.0, Checkpoint::Root(_))
                && matches!(slot.0, Checkpoint::Slot(_))
                && leaves.len() <= 3
                && leaves.iter().enumerate().all(|(index, (member, _))| {
                    matches!(member, Checkpoint::Leaf(role, _) if role_index(*role) == index)
                }),
            UNCONFIRMED
        );
        self.check(members, phase)?;
        let anchor = self.writer.checked_anchor(self.scope)?;
        let file = open_prepared_slot(anchor, self.allocation)?;
        ensure!(
            self.checkpoint(&file, Checkpoint::Slot)? == *slot,
            UNCONFIRMED
        );
        check_names(&file, leaves.len())?;
        Ok(file)
    }
}

fn role_index(role: PreparationLeaf) -> usize {
    match role {
        PreparationLeaf::Seed => 0,
        PreparationLeaf::Vars => 1,
        PreparationLeaf::Disk => 2,
    }
}

fn check_names(slot: &File, count: usize) -> Result<()> {
    let mut seen = [false; 3];
    for entry in fs::Dir::read_from(slot)?.take(6) {
        let entry = entry?;
        let index = match entry.file_name() {
            name if name == c"." || name == c".." => continue,
            name if name == c"cidata.iso" => 0,
            name if name == c"vars.fd" => 1,
            name if name == c"disk.qcow2" => 2,
            _ => return Err(UNCONFIRMED.into()),
        };
        ensure!(
            index < count && !std::mem::replace(&mut seen[index], true),
            UNCONFIRMED
        );
    }
    ensure!(
        seen.iter().filter(|&&present| present).count() == count,
        UNCONFIRMED
    );
    Ok(())
}

fn transfer(source: &File, file: &File, length: u64, by: Instant) -> Result<()> {
    let mut buffer = vec![0; 65_536];
    let mut offset = 0;
    while offset < length {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let count = usize::try_from((length - offset).min(65_536))?;
        let chunk = &mut buffer[..count];
        source.read_exact_at(chunk, offset)?;
        if chunk.iter().any(|&byte| byte != 0) {
            file.write_all_at(chunk, offset)?;
        }
        offset += u64::try_from(count)?;
    }
    file.set_len(length)?;
    Ok(())
}
