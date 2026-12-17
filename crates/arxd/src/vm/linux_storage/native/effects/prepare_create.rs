//! Create only the closed preparation layout under the current native fence.
#![forbid(unsafe_code)]

use super::{
    Allocation, Checkpoint, ClaimScope, NativeWriter, PreparationLeaf, PreparationPhase,
    PreparedStorage, UNCONFIRMED, open_prepared_slot, prepared_leaf_name, prepared_slot_name,
};
use crate::vm::paths::ArtifactPin;
use crate::vm::{
    Id, linux_storage::clone::writer::StorageEffects, template::linux_prepare::recovery::identity,
};
use anyhow::{Result, ensure};
mod seed;
use rustix::fs::{self, Mode, OFlags};
#[cfg(test)]
pub(in crate::vm::linux_storage) use seed::SeedIo;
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
        input: ArtifactPin,
        by: Instant,
        #[cfg(test)] io: Option<SeedIo>,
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
        if role == PreparationLeaf::Seed {
            let name = prepared_leaf_name(role);
            let pin = pin_leaf(&slot, name, 0o600)?;
            ensure!(identity(&pin)? == identity(&file)?, UNCONFIRMED);
            let result = (|| {
                let expected = seed::expected(source, input.size, by)?;
                transfer(source, &file, input.size, by)?;
                file.sync_all()?;
                // The O_PATH pin prevents reuse across the last writable close.
                drop(file);
                let reader = reopen(&pin, &self.writer.proc_fds, OFlags::RDONLY)?;
                ensure!(identity(&reader)? == identity(&pin)?, UNCONFIRMED);
                super::require_named(slot.as_fd(), name, &reader)?;
                seed::seal(
                    &reader,
                    &slot,
                    input,
                    expected,
                    by,
                    #[cfg(test)]
                    io,
                )?;
                ensure!(identity(&reader)? == identity(&pin)?, UNCONFIRMED);
                super::require_named(slot.as_fd(), name, &reader)?;
                self.confirm_leaf(&reader, role, members, by)
            })();
            if result.is_err() {
                // Only roll back our uncheckpointed inode under the same fence.
                self.writer.check_scope(self.allocation, self.scope)?;
                let anchor = self.writer.checked_anchor(self.scope)?;
                super::require_named(
                    anchor,
                    &prepared_slot_name(self.allocation.generation),
                    &slot,
                )?;
                super::require_named(slot.as_fd(), name, &pin)?;
                ensure!(fs::fstat(&pin)?.st_nlink == 1, UNCONFIRMED);
                fs::unlinkat(&slot, name, fs::AtFlags::empty())?;
                slot.sync_all()?;
            }
            return result;
        }
        transfer(source, &file, input.size, by)?;
        fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
        file.sync_all()?;
        slot.sync_all()?;
        self.confirm_leaf(&file, role, members, by)
    }

    fn confirm_leaf(
        &self,
        file: &File,
        role: PreparationLeaf,
        members: &[(Checkpoint, Id)],
        by: Instant,
    ) -> Result<(Checkpoint, Id)> {
        let created = self.checkpoint(file, |id| Checkpoint::Leaf(role, id))?;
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

    /// The sole writable pair and the read-only seed of the same complete slot.
    /// The supervisor checks the active boot on both sides of the transfer.
    pub(in crate::vm::linux_storage) fn birth_media(
        &self,
        members: &[(Checkpoint, Id)],
        seed: crate::vm::paths::ArtifactPin,
    ) -> Result<[File; 3]> {
        let [disk, vars] = self.restart_media(members, seed)?;
        let phase = PreparationPhase::Complete;
        let slot = self.slot(members, phase)?;
        let name = prepared_leaf_name(PreparationLeaf::Seed);
        let pin = pin_leaf(&slot, name, 0o400)?;
        let file = File::from(fs::openat(
            &slot,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        ensure!(
            identity(&file)? == identity(&pin)?
                && members[2].0 == Checkpoint::Leaf(PreparationLeaf::Seed, identity(&file)?),
            UNCONFIRMED
        );
        self.writer
            .require_prepared_file(&file, self.scope, members[2], phase)?;
        super::require_named(slot.as_fd(), name, &file)?;
        self.finish(members)?;
        Ok([disk, vars, file])
    }

    /// ADR 0101 B08-B: the fs-verity measurement of the recorded seed of this
    /// allocation's complete slot. The supervisor sends identifiers only. The
    /// name comes from the writer's own pinned allocation. Nothing is created,
    /// changed or passed back except the 32-byte digest.
    pub(in crate::vm::linux_storage) fn measure_seed(
        &self,
        members: &[(Checkpoint, Id)],
        generation: Id,
        seed: crate::vm::paths::FileIdentity,
        size: u64,
        #[cfg(test)] io: Option<SeedIo>,
    ) -> Result<[u8; 32]> {
        use rustix::fs::ResolveFlags;
        let [_, _, recorded, _, _] = members else {
            return Err(UNCONFIRMED.into());
        };
        let Checkpoint::Leaf(PreparationLeaf::Seed, id) = recorded.0 else {
            return Err(UNCONFIRMED.into());
        };
        ensure!(
            generation == self.allocation.generation
                && (id.volume, id.file) == (seed.volume, seed.file)
                && (1..=64 * 1024 * 1024).contains(&size),
            UNCONFIRMED
        );
        let phase = PreparationPhase::Complete;
        let slot = self.slot(members, phase)?;
        let name = prepared_leaf_name(PreparationLeaf::Seed);
        let mut path = prepared_slot_name(generation).into_bytes();
        path.push(b'/');
        path.extend_from_slice(name.to_bytes());
        let path = std::ffi::CString::new(path)?;
        let file = File::from(fs::openat2(
            self.writer.checked_anchor(self.scope)?,
            path.as_c_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?);
        let stat = fs::fstat(&file)?;
        ensure!(
            fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::RegularFile
                && stat.st_dev == seed.volume
                && u128::from(stat.st_ino).to_le_bytes() == seed.file
                && stat.st_nlink == 1
                && stat.st_mode & 0o7777 == 0o400
                && u64::try_from(stat.st_size)? == size
                && recorded.0 == Checkpoint::Leaf(PreparationLeaf::Seed, identity(&file)?),
            UNCONFIRMED
        );
        self.writer
            .require_prepared_file(&file, self.scope, *recorded, phase)?;
        super::require_named(slot.as_fd(), name, &file)?;
        // FS_IOC_MEASURE_VERITY through the shared helper. Tests substitute the
        // digest because their scratch file systems lack fs-verity.
        #[cfg(test)]
        let measured = match io {
            Some(SeedIo::Measurement(value)) => value,
            Some(SeedIo::EnableFailure) => None,
            None => crate::vm::measure_verity(&file),
        };
        #[cfg(not(test))]
        let measured = crate::vm::measure_verity(&file);
        // The slot, its recorded members and the held name are unchanged.
        self.slot(members, phase)?;
        super::require_named(slot.as_fd(), name, &file)?;
        measured
            .filter(|digest| *digest != [0; 32])
            .ok_or_else(|| UNCONFIRMED.into())
    }

    pub(in crate::vm::linux_storage) fn restart_media(
        &self,
        members: &[(Checkpoint, Id)],
        seed: crate::vm::paths::ArtifactPin,
    ) -> Result<[File; 2]> {
        use crate::vm::{ArtifactEvidence, paths::FileIdentity};
        let [_, slot, seed_member, vars, disk] = members else {
            return Err(UNCONFIRMED.into());
        };
        let (Checkpoint::Slot(parent), Checkpoint::Leaf(PreparationLeaf::Seed, id)) =
            (slot.0, seed_member.0)
        else {
            return Err(UNCONFIRMED.into());
        };
        let phase = PreparationPhase::Complete;
        let directory = self.slot(members, phase)?;
        self.writer.verify_prepared_artifact(
            self.allocation,
            self.scope,
            PreparationLeaf::Seed,
            ArtifactEvidence {
                identity: FileIdentity {
                    volume: id.volume,
                    file: id.file,
                },
                directory: parent.file,
                pin: seed,
            },
        )?;
        let open = |role, member: (Checkpoint, Id)| -> Result<File> {
            let name = prepared_leaf_name(role);
            let pin = pin_leaf(&directory, name, 0o600)?;
            let stat = fs::fstat(&pin)?;
            ensure!(
                self.writer
                    .has_owner(stat.st_uid, stat.st_gid, self.scope.gid, false)
                    && member.0 == Checkpoint::Leaf(role, identity(&pin)?),
                UNCONFIRMED
            );
            let file = reopen(&pin, &self.writer.proc_fds, OFlags::RDWR)?;
            self.writer
                .require_prepared_file(&file, self.scope, member, phase)?;
            super::require_named(directory.as_fd(), name, &file)?;
            Ok(file)
        };
        let files = [
            open(PreparationLeaf::Disk, *disk)?,
            open(PreparationLeaf::Vars, *vars)?,
        ];
        self.finish(members)?;
        Ok(files)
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

/// Pin before requesting write access so a substituted special file is never
/// opened for I/O. Only the numeric FD under the writer's held proc directory
/// is followed, never a link in the workspace.
fn pin_leaf(parent: &File, name: &std::ffi::CStr, mode: u32) -> Result<File> {
    use rustix::fs::ResolveFlags;
    let pin = fs::openat2(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
    )?;
    let stat = fs::fstat(&pin)?;
    ensure!(
        fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::RegularFile
            && stat.st_nlink == 1
            && stat.st_mode & 0o7777 == mode,
        UNCONFIRMED
    );
    Ok(File::from(pin))
}

fn reopen(pin: &File, proc_fds: &impl AsFd, access: OFlags) -> Result<File> {
    use std::os::fd::AsRawFd;
    Ok(File::from(fs::openat(
        proc_fds,
        pin.as_raw_fd().to_string(),
        access | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?))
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
