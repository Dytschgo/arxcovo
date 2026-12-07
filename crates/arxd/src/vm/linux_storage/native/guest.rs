//! Scoped Linux guest storage boundary over the installed writer authority.
//!
//! Keeps raw `StorageWriter`, `NativeWriter`, `PinnedEnrollment`, and
//! `InstalledOwnerAuthority` handles strictly inside `linux_storage`, exposing
//! only checked guest operations to `crate::vm` siblings.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), allow(dead_code))]

use std::{fs::File, path::Path};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};
use sha2::{Digest, Sha256};

use super::effects::NativeWriter;
use crate::{
    mcp::vm::linux_test_run::{OfflineTestVm, OwnedTestVm, StorageRelease},
    store::vm::{
        VmStore,
        linux_committed::proof::CommittedClone,
        linux_test::{BootEpoch, BootRequest, ReleaseOwner},
    },
    vm::{
        ArtifactEvidence, Clock, Id, VmController,
        linux_kvm_launch::native::{BootInputs, PreparedTest, RecipeMedia},
        linux_preparation::PreparationLeaf,
        linux_storage::{
            clone::writer::{Allocation, StorageWriter, WriterEpoch},
            preparation::{PreparationSession, boot::BootFiles},
        },
        paths::FileIdentity,
        template::linux_prepare::{
            recovery::{InterruptedSlot, recover_interrupted},
            slot_path,
        },
    },
};

#[cfg(test)]
mod tests;

const SEED_MODE: u32 = 0o400;
const MUTABLE_LEAF_MODE: u32 = 0o600;
const EPOCH_DOMAIN: &[u8] = b"arxcovo.linux.guest.writer_epoch.v1";

type Result<T> = std::result::Result<T, GuestStorageError>;

/// Typed refusal returned by the scoped guest storage boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum GuestStorageError {
    Unavailable,
    CloneRejected,
    CustodyRefused,
    Quarantined,
}

use GuestStorageError as E;

/// Authenticated disposable Linux TEST clone bound to an exact [`OwnedTestVm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ResolvedClone {
    owner: OwnedTestVm,
    committed: CommittedClone,
}

impl ResolvedClone {
    pub(in crate::vm) const fn vm(&self) -> OwnedTestVm {
        self.owner
    }

    pub(in crate::vm) const fn disposal_claim(&self) -> GuestDisposalClaim {
        GuestDisposalClaim {
            vm: self.owner,
            activity: self.committed.activity,
            disk_key: self.committed.slots.disk.key,
            vars_key: self.committed.slots.vars.key,
        }
    }

    const fn allocation(&self) -> Allocation {
        self.disposal_claim().allocation()
    }
}

/// Exact clone-scoped storage identifiers carried across expiry for disposal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct GuestDisposalClaim {
    pub(in crate::vm) vm: OwnedTestVm,
    pub(in crate::vm) activity: i64,
    pub(in crate::vm) disk_key: Id,
    pub(in crate::vm) vars_key: Id,
}

impl GuestDisposalClaim {
    const fn allocation(self) -> Allocation {
        Allocation {
            operation: self.vm.claim,
            activity: self.activity,
            generation: self.vm.generation,
            key: self.disk_key,
            vars: self.vars_key,
        }
    }
}

/// Verified per-boot media descriptors opened under live writer custody.
pub(in crate::vm) struct GuestMediaFiles {
    slot: File,
    slot_id: FileIdentity,
    seed: File,
    seed_id: FileIdentity,
    vars: File,
    vars_id: FileIdentity,
    disk: File,
    disk_id: FileIdentity,
}

impl GuestMediaFiles {
    pub(in crate::vm) const fn files(&self) -> (&File, &File, &File) {
        (&self.seed, &self.vars, &self.disk)
    }

    pub(in crate::vm) const fn identities(&self) -> [FileIdentity; 4] {
        [self.slot_id, self.seed_id, self.vars_id, self.disk_id]
    }

    pub(in crate::vm) fn revalidate(&self) -> Result<()> {
        let slot_st = rfs::fstat(&self.slot).map_err(|_| E::CustodyRefused)?;
        if (slot_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || file_identity(&slot_st) != self.slot_id
        {
            return Err(E::CustodyRefused);
        }
        for (role, held, id, mode) in [
            (PreparationLeaf::Seed, &self.seed, self.seed_id, SEED_MODE),
            (
                PreparationLeaf::Vars,
                &self.vars,
                self.vars_id,
                MUTABLE_LEAF_MODE,
            ),
            (
                PreparationLeaf::Disk,
                &self.disk,
                self.disk_id,
                MUTABLE_LEAF_MODE,
            ),
        ] {
            let h = rfs::fstat(held).map_err(|_| E::CustodyRefused)?;
            let n = rfs::statat(&self.slot, role.name(), AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| E::CustodyRefused)?;
            if !matches_regular(&h, mode)
                || !matches_regular(&n, mode)
                || file_identity(&h) != id
                || file_identity(&n) != id
                || (n.st_uid, n.st_gid) != (h.st_uid, h.st_gid)
            {
                return Err(E::CustodyRefused);
            }
        }
        Ok(())
    }
}

/// First-boot or restart plan paired with its committed boot epoch and media.
pub(in crate::vm) struct PreparedGuestBoot {
    pub(in crate::vm) boot: BootEpoch,
    pub(in crate::vm) recipe: PreparedTest,
    pub(in crate::vm) media: GuestMediaFiles,
}

/// Runtime directory custody target for guest boot recipe construction.
#[derive(Clone, Copy)]
pub(in crate::vm) struct RuntimeTarget<'a> {
    pub(in crate::vm) uid: u32,
    pub(in crate::vm) gid: u32,
    pub(in crate::vm) dir: &'a Path,
}

/// Authenticate a disposable Linux TEST clone from the durable VM store.
pub(in crate::vm) fn resolve_committed_clone(
    store: &VmStore,
    principal: &str,
    vm: OwnedTestVm,
    now_utc_ms: i64,
) -> Result<ResolvedClone> {
    if principal.is_empty() || [vm.owner, vm.vm_id, vm.generation, vm.claim].contains(&[0; 16]) {
        return Err(E::CloneRejected);
    }
    let committed = store
        .read_only(|db| {
            CommittedClone::read(db, principal, vm.vm_id, vm.generation, vm.claim, now_utc_ms)
        })
        .map_err(|_| E::CloneRejected)?
        .ok_or(E::CloneRejected)?;
    Ok(ResolvedClone {
        owner: vm,
        committed,
    })
}

/// Record that no host profile currently installs a live storage producer.
pub(in crate::vm) const fn installed_producer_unavailable() -> GuestStorageError {
    E::Unavailable
}

/// Scoped guest storage facade wrapping an acquired genuine `StorageWriter`.
pub(in crate::vm) struct GuestStorage<'a, 'w> {
    writer: &'w StorageWriter<'a, NativeWriter<'a>>,
    anchor_root: &'a Path,
}

impl<'a, 'w> GuestStorage<'a, 'w> {
    pub(in crate::vm::linux_storage) const fn from_writer(
        writer: &'w StorageWriter<'a, NativeWriter<'a>>,
        anchor_root: &'a Path,
    ) -> Self {
        Self {
            writer,
            anchor_root,
        }
    }

    /// Return an opaque digest bound to the active storage writer epoch.
    pub(in crate::vm) fn writer_epoch_digest(&self) -> [u8; 32] {
        epoch_digest(self.writer.epoch())
    }

    /// Plan first boot or restart, open verified writable media, and commit the
    /// boot epoch under live writer and runtime custody.
    pub(in crate::vm) fn plan_boot(
        &self,
        controller: &VmController<impl Clock>,
        clone: &ResolvedClone,
        inputs: &BootInputs<'_>,
        prior: Option<BootEpoch>,
        request: BootRequest,
    ) -> Result<PreparedGuestBoot> {
        if inputs.anchor != self.anchor_root {
            return Err(E::CustodyRefused);
        }
        let (policy, _) = controller.linux_test_context();
        let slot = slot_path(self.anchor_root, clone.committed.slots.disk.generation)
            .map_err(|_| E::CustodyRefused)?;
        let rt = RuntimeTarget {
            uid: inputs.owner.uid,
            gid: inputs.owner.gid,
            dir: Path::new(inputs.boot.runtime_dir),
        };
        let build = |files: &BootFiles, golden: ArtifactEvidence, golden_path: &Path| {
            let media = RecipeMedia {
                slot: &slot,
                files,
                golden_path,
                golden,
                image_budget: clone.committed.disk.images,
            };
            inputs.prepare(policy, media)
        };
        let (boot, media, recipe) = match prior {
            None => self.first_boot_with(controller, clone, rt, request, build)?,
            Some(prev) => self.restart_with(controller, clone, rt, (prev, request), build)?,
        };
        Ok(PreparedGuestBoot {
            boot,
            recipe,
            media,
        })
    }

    /// Run a scoped first-boot closure under `with_first_boot` and register it.
    pub(in crate::vm) fn first_boot_with<T>(
        &self,
        controller: &VmController<impl Clock>,
        clone: &ResolvedClone,
        runtime: RuntimeTarget<'_>,
        request: BootRequest,
        build: impl FnOnce(&BootFiles, ArtifactEvidence, &Path) -> anyhow::Result<T>,
    ) -> Result<(BootEpoch, GuestMediaFiles, T)> {
        let (_, clock) = controller.linux_test_context();
        let (media, out) = self
            .writer
            .with_first_boot(controller, &clone.committed, self.anchor_root, |f, g, p| {
                self.checked_media_build(f, (g, p), runtime, build)
            })
            .map_err(|_| E::CustodyRefused)?;
        let boot = PreparationSession::new(self.writer, clone.allocation(), clock.now().utc_ms)
            .register_boot(request)
            .map_err(|_| E::CustodyRefused)?;
        media.revalidate()?;
        Ok((boot, media, out))
    }

    /// Settle a stopped boot's release while retaining prepared media charges.
    pub(in crate::vm) fn settle_boot_release(
        &self,
        clone: &ResolvedClone,
        owner: ReleaseOwner,
        now_utc_ms: i64,
    ) -> Result<()> {
        if owner.boot.is_none() {
            return Err(E::CustodyRefused);
        }
        PreparationSession::new(self.writer, clone.allocation(), now_utc_ms)
            .settle_boot_release(owner)
            .map_err(|_| E::CustodyRefused)
    }

    /// Checkpoint a restart over mutable media and reopen verified handles.
    pub(in crate::vm) fn restart_with<T>(
        &self,
        controller: &VmController<impl Clock>,
        clone: &ResolvedClone,
        runtime: RuntimeTarget<'_>,
        step: (BootEpoch, BootRequest),
        build: impl FnOnce(&BootFiles, ArtifactEvidence, &Path) -> anyhow::Result<T>,
    ) -> Result<(BootEpoch, GuestMediaFiles, T)> {
        let (boot, (media, out)) = self
            .writer
            .checkpoint_restart(
                controller,
                &clone.committed,
                self.anchor_root,
                step.0,
                step.1,
                |f, g, p| self.checked_media_build(f, (g, p), runtime, build),
            )
            .map_err(|_| E::CustodyRefused)?;
        media.revalidate()?;
        Ok((boot, media, out))
    }

    /// Dispose an expired offline TEST generation through production
    /// `PreparationCleanup::claim_released` (`designate_disposal`) and
    /// `recover_interrupted` (`dispose_checkpointed`).
    pub(in crate::vm) fn dispose_offline(
        &self,
        offline: OfflineTestVm,
        claim: GuestDisposalClaim,
        now_utc_ms: i64,
        never_acquired: bool,
    ) -> Result<StorageRelease> {
        let vm = validate_disposal_claim(offline, claim, never_acquired)?;
        let session = PreparationSession::new(self.writer, claim.allocation(), now_utc_ms);
        match recover_interrupted(self.anchor_root, session.key(), &session) {
            InterruptedSlot::Cleared => {
                StorageRelease::verified(vm, true, true).ok_or(E::Quarantined)
            }
            InterruptedSlot::Unattributed | InterruptedSlot::ChargedQuarantine => {
                Err(E::Quarantined)
            }
        }
    }

    fn checked_media_build<T>(
        &self,
        files: &BootFiles,
        golden: (ArtifactEvidence, &Path),
        rt: RuntimeTarget<'_>,
        build: impl FnOnce(&BootFiles, ArtifactEvidence, &Path) -> anyhow::Result<T>,
    ) -> anyhow::Result<(GuestMediaFiles, T)> {
        let media = reopen_guest_media(files).map_err(|_| anyhow::anyhow!("media custody"))?;
        let out = self
            .writer
            .guard
            .with_runtime_recipe(rt.uid, rt.gid, rt.dir, || build(files, golden.0, golden.1))?;
        media
            .revalidate()
            .map_err(|_| anyhow::anyhow!("media drift"))?;
        Ok((media, out))
    }
}

fn reopen_guest_media(files: &BootFiles) -> Result<GuestMediaFiles> {
    let slot_st = rfs::fstat(&files.slot).map_err(|_| E::CustodyRefused)?;
    let seed_st = rfs::fstat(&files.seed).map_err(|_| E::CustodyRefused)?;
    if (slot_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || !matches_regular(&seed_st, SEED_MODE) {
        return Err(E::CustodyRefused);
    }
    let slot = files.slot.try_clone().map_err(|_| E::CustodyRefused)?;
    let seed = files.seed.try_clone().map_err(|_| E::CustodyRefused)?;
    let (vars, vars_id) = reopen_mutable_leaf(&slot, &files.vars, PreparationLeaf::Vars)?;
    let (disk, disk_id) = reopen_mutable_leaf(&slot, &files.disk, PreparationLeaf::Disk)?;
    Ok(GuestMediaFiles {
        slot,
        slot_id: file_identity(&slot_st),
        seed,
        seed_id: file_identity(&seed_st),
        vars,
        vars_id,
        disk,
        disk_id,
    })
}

fn reopen_mutable_leaf(
    slot: &File,
    ro: &File,
    role: PreparationLeaf,
) -> Result<(File, FileIdentity)> {
    let exp = rfs::fstat(ro).map_err(|_| E::CustodyRefused)?;
    if !matches_regular(&exp, MUTABLE_LEAF_MODE) {
        return Err(E::CustodyRefused);
    }
    let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let opened = File::from(
        rfs::openat(slot, role.name(), flags, Mode::empty()).map_err(|_| E::CustodyRefused)?,
    );
    let act = rfs::fstat(&opened).map_err(|_| E::CustodyRefused)?;
    if !matches_regular(&act, MUTABLE_LEAF_MODE)
        || (act.st_dev, act.st_ino, act.st_uid, act.st_gid)
            != (exp.st_dev, exp.st_ino, exp.st_uid, exp.st_gid)
    {
        return Err(E::CustodyRefused);
    }
    Ok((opened, file_identity(&act)))
}

fn epoch_digest(ep: WriterEpoch) -> [u8; 32] {
    Sha256::new()
        .chain_update(EPOCH_DOMAIN)
        .chain_update(ep.binding)
        .chain_update(ep.number.to_le_bytes())
        .finalize()
        .into()
}

fn validate_disposal_claim(
    offline: OfflineTestVm,
    claim: GuestDisposalClaim,
    never_acquired: bool,
) -> Result<OwnedTestVm> {
    let vm = offline.vm();
    if claim.vm != vm {
        return Err(E::CloneRejected);
    }
    match offline.release() {
        Some(r) if r.evidence.boot().vm == vm => Ok(vm),
        Some(_) => Err(E::CloneRejected),
        None if never_acquired => Ok(vm),
        None => Err(E::CustodyRefused),
    }
}

fn file_identity(s: &rfs::Stat) -> FileIdentity {
    FileIdentity {
        volume: s.st_dev,
        file: u128::from(s.st_ino).to_le_bytes(),
    }
}

const fn matches_regular(s: &rfs::Stat, mode: u32) -> bool {
    (s.st_mode & libc::S_IFMT) == libc::S_IFREG && s.st_nlink == 1 && (s.st_mode & 0o7777) == mode
}
