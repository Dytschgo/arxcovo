//! Descriptor-bound custody for the qualified dedicated TEST workspace.

use super::{DirectoryIdentity, NativeRefusal, UNKNOWN, directory_identity};
use crate::{
    store::vm::linux_test::ReleaseOwner,
    unix_ffi::{self, storage},
    vm::{
        ArtifactEvidence, Id, Refusal,
        linux_preparation::{Checkpoint, ObjectIdentity as PreparationIdentity, PreparationLeaf},
        linux_storage::{
            clone::writer::{
                Allocation, ClaimAllocation, ClaimScope, Denied, ObjectIdentity, Presence,
                StorageEffects, WriterCustody, WriterEpoch,
            },
            preparation::{PreparationPhase, PreparedStorage},
        },
    },
};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Write,
    os::fd::{AsFd, AsRawFd, BorrowedFd},
    path::Path,
    time::{Duration, Instant, UNIX_EPOCH},
};

use super::provisioning::{PinnedEnrollment, owner_credentials};

#[path = "boot.rs"]
mod boot;

#[path = "owner_authority.rs"]
pub(in crate::vm::linux_storage) mod owner_authority;

const OPEN_LEAF: i32 = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
const UNCONFIRMED: Denied = Denied(Refusal::CleanupUnconfirmed);

/// A protected installer must supply the kernel-enforced domain and independent
/// quota observer together. No host profile currently issues this authority.
pub(in crate::vm::linux_storage) trait NativeAuthority {
    fn lock(&self) -> Result<Box<dyn NativeFence + '_>, Denied>;
}

pub(in crate::vm::linux_storage) trait NativeFence {
    fn workspace_lock(&self) -> BorrowedFd<'_>;

    /// Verify the current thread, enrollment, namespace policy, launcher and
    /// backing/loop custody inside the installed enforcing domain.
    fn check(&self, binding: [u8; 32]) -> Result<(), Denied>;

    fn bind_reservation(&self, epoch: WriterEpoch, allocation: Allocation) -> Result<(), Denied>;
    fn require_usage(&self, scope: ClaimScope, objects: u64, bytes: u64) -> Result<(), Denied>;
    fn check_admission(&self) -> Result<(), Denied>;
    fn check_headroom(&self, bytes: u64, objects: u64) -> Result<(), Denied>;
    fn check_boot_runtime(&self, uid: u32, gid: u32, path: &Path) -> Result<(), Denied>;

    fn select_scope(&self, allocation: Allocation) -> Result<ClaimScope, Denied>;

    fn check_assignment(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied>;

    /// Return the protected setgid accounting anchor and verify immutable
    /// scope assignment, GID mapping and baseline against provisioning.
    fn anchor(&self, scope: ClaimScope) -> Result<BorrowedFd<'_>, Denied>;

    /// Secure worker handover must exclude the exact worker/helper tree,
    /// outstanding writable references and transport state.
    fn verify_released(&self, allocation: Allocation) -> Result<(), Denied>;

    /// Match the exact durable run and cleanup activity. This proves the
    /// named worker family is drained and the named transport is closed.
    fn verify_prepared_release(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied>;

    fn verify_disposal(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        expected: ObjectIdentity,
        owner: ReleaseOwner,
    ) -> Result<(), Denied>;

    fn verify_prior_boot(&self, predecessor: Id) -> Result<(), Denied>;

    /// Return both inode and allocated plus reserved byte counters from one
    /// dquot observation on the enrolled ext4 instance.
    fn quota(&self, scope: ClaimScope) -> Result<QuotaObservation, Denied>;
}

pub(in crate::vm::linux_storage) struct QuotaObservation {
    pub(in crate::vm::linux_storage) scope: ClaimScope,
    pub(in crate::vm::linux_storage) ext4_uuid: Id,
    pub(in crate::vm::linux_storage) accounting: ClaimAllocation,
    pub(in crate::vm::linux_storage) captured: Instant,
}

pub(in crate::vm::linux_storage) struct NativeWriter<'a> {
    proc_fds: File,
    workspace: DirectoryIdentity,
    binding: [u8; 32],
    owner: libc::uid_t,
    ext4_uuid: Id,
    fence: Box<dyn NativeFence + 'a>,
    #[cfg(test)]
    fixture: bool,
}

impl<'a> WriterCustody for PinnedEnrollment<'a> {
    type Guard = NativeWriter<'a>;

    fn acquire(
        &self,
        workspace: DirectoryIdentity,
        binding: [u8; 32],
    ) -> Result<Self::Guard, Denied> {
        let fence = self.authority.ok_or(UNCONFIRMED)?.lock()?;
        fence.check(binding)?;
        self.enrollment
            .check_binding(self)
            .map_err(|_| UNCONFIRMED)?;
        if self.enrollment.binding() != binding || self.enrollment.bound.workspace != workspace {
            return Err(UNCONFIRMED);
        }
        NativeWriter::from_fence(
            fence,
            workspace,
            binding,
            self.enrollment.bound.workspace_uuid,
        )
    }
}

impl<'a> NativeWriter<'a> {
    pub(in crate::vm::linux_storage) fn from_fence(
        fence: Box<dyn NativeFence + 'a>,
        workspace: DirectoryIdentity,
        binding: [u8; 32],
        ext4_uuid: Id,
    ) -> Result<Self, Denied> {
        let owner = owner_credentials().map_err(|_| UNCONFIRMED)?;
        let proc_fds = File::open("/proc/thread-self/fd").map_err(|_| UNCONFIRMED)?;
        if storage::filesystem_type(proc_fds.as_fd()).map_err(|_| UNCONFIRMED)?
            != libc::PROC_SUPER_MAGIC
        {
            return Err(UNCONFIRMED);
        }
        let guard = NativeWriter {
            proc_fds,
            workspace,
            binding,
            owner,
            ext4_uuid,
            fence,
            #[cfg(test)]
            fixture: false,
        };
        guard.check(binding)?;
        Ok(guard)
    }
}

impl NativeWriter<'_> {
    pub(super) fn acquire_workspace(orig: BorrowedFd<'_>) -> Result<File, Denied> {
        // Reopen, since duplicating orig would share its locked description.
        let directory = File::from(
            unix_ffi::openat(orig, c".", OPEN_LEAF | libc::O_DIRECTORY | libc::O_RDONLY)
                .map_err(|_| UNCONFIRMED)?,
        );
        unix_ffi::flock(directory.as_fd(), libc::LOCK_EX | libc::LOCK_NB).map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                Denied(Refusal::Busy)
            } else {
                UNCONFIRMED
            }
        })?;
        Ok(directory)
    }

    fn current_owner(&self) -> Result<u32, Denied> {
        #[cfg(test)]
        if self.fixture {
            return Ok(unix_ffi::effective_uid());
        }
        let owner = owner_credentials().map_err(|_| UNCONFIRMED)?;
        if owner != self.owner {
            return Err(UNCONFIRMED);
        }
        Ok(owner)
    }

    fn has_owner(&self, uid: u32, gid: u32, group: u32, claim_root: bool) -> bool {
        #[cfg(test)]
        if self.fixture {
            return (uid, gid) == (unix_ffi::effective_uid(), unix_ffi::effective_gid());
        }
        let owner = if claim_root { 0 } else { self.owner };
        (uid, gid) == (owner, group)
    }

    fn incarnation(&self, fd: BorrowedFd<'_>) -> Result<Incarnation, Denied> {
        #[cfg(test)]
        if self.fixture {
            return fixture_incarnation(fd, self.workspace.mount).map_err(|_| UNCONFIRMED);
        }
        file_identity(fd, self.workspace.mount).map_err(|_| UNCONFIRMED)
    }

    fn open_leaf(
        &self,
        scope: ClaimScope,
        name: &CStr,
        access: i32,
    ) -> Result<Option<File>, Denied> {
        match unix_ffi::openat(self.checked_anchor(scope)?, name, OPEN_LEAF | access) {
            Ok(leaf) => Ok(Some(File::from(leaf))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(UNCONFIRMED),
        }
    }

    fn checked_anchor(&self, scope: ClaimScope) -> Result<BorrowedFd<'_>, Denied> {
        self.check(self.binding)?;
        let fd = self.fence.anchor(scope)?;
        let stat = unix_ffi::fstat(fd).map_err(|_| UNCONFIRMED)?;
        let identity = directory_identity(fd).map_err(|_| UNCONFIRMED)?;
        if !self.has_owner(stat.st_uid, stat.st_gid, scope.gid, true)
            || stat.st_mode & 0o7777 != 0o2770
            || identity.mount != self.workspace.mount
            || identity.device != self.workspace.device
            || self.incarnation(fd)?.0 != scope.anchor
        {
            return Err(UNCONFIRMED);
        }
        Ok(fd)
    }

    /// Usage of an assigned claim that nobody released, for the qualification probe only:
    /// the exact assignment, the held anchor and a fresh quota sample. It proves nothing
    /// about the claim's writers, so disposal keeps using [`StorageEffects::observe_allocation`].
    pub(in crate::vm::linux_storage) fn observe_live_allocation(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<ClaimAllocation, Denied> {
        self.check_scope(allocation, scope)?;
        self.sample_allocation(scope)
    }

    /// One fresh quota sample of `scope` on the enrolled volume, above its baseline.
    fn sample_allocation(&self, scope: ClaimScope) -> Result<ClaimAllocation, Denied> {
        let sample = self.fence.quota(scope)?;
        crate::vm::runtime::fresh_observation(sample.captured, Instant::now(), UNKNOWN)
            .map_err(|_| UNCONFIRMED)?;
        if sample.scope != scope || sample.ext4_uuid != self.ext4_uuid {
            return Err(UNCONFIRMED);
        }
        sample.accounting.excluding(scope).ok_or(UNCONFIRMED)
    }

    fn inspect(
        &self,
        file: &File,
        scope: ClaimScope,
        links: u64,
    ) -> Result<(ObjectIdentity, i64), Denied> {
        let fd = file.as_fd();
        let stat = unix_ffi::fstat(fd).map_err(|_| UNCONFIRMED)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_mode & 0o7777 != 0o600
            || stat.st_nlink != links
            || !self.has_owner(stat.st_uid, stat.st_gid, scope.gid, false)
        {
            return Err(UNCONFIRMED);
        }
        let id = self.incarnation(fd)?;
        Ok((ObjectIdentity(id.0), stat.st_size))
    }
}

#[cfg(test)]
impl<'a> NativeWriter<'a> {
    pub(in crate::vm::linux_storage) fn from_fixture(
        fence: Box<dyn NativeFence + 'a>,
        enrollment: owner_authority::contract::EnrollmentPin,
    ) -> Result<Self, Denied> {
        Ok(Self {
            proc_fds: File::open("/proc/thread-self/fd").map_err(|_| UNCONFIRMED)?,
            workspace: enrollment.workspace,
            binding: enrollment.binding,
            owner: enrollment.owner,
            ext4_uuid: enrollment.ext4_uuid,
            fence,
            fixture: true,
        })
    }
}

impl StorageEffects for NativeWriter<'_> {
    type Staged = File;

    fn check(&self, binding: [u8; 32]) -> Result<(), Denied> {
        self.fence.check(binding)?;
        let fd = self.fence.workspace_lock();
        let stat = unix_ffi::fstat(fd).map_err(|_| UNCONFIRMED)?;
        if binding != self.binding
            || directory_identity(fd).map_err(|_| UNCONFIRMED)? != self.workspace
            || stat.st_uid != self.current_owner()?
            || stat.st_mode & 0o7777 != 0o700
        {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }

    fn stage_empty(&mut self, scope: ClaimScope) -> Result<(Self::Staged, ObjectIdentity), Denied> {
        self.check(self.binding)?;
        let anchor = self.checked_anchor(scope)?;
        self.fence.require_usage(scope, 0, 0)?;
        let file = File::from(
            unix_ffi::openat_create(
                anchor,
                c".",
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
            .map_err(|_| UNCONFIRMED)?,
        );
        let (identity, size) = self.inspect(&file, scope, 0)?;
        if size != 0 {
            return Err(UNCONFIRMED);
        }
        Ok((file, identity))
    }

    fn publish(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        staged: Self::Staged,
        identity: ObjectIdentity,
    ) -> Result<(), Denied> {
        self.check(self.binding)?;
        if self.inspect(&staged, scope, 0)? != (identity, 0) {
            return Err(UNCONFIRMED);
        }
        let source = CString::new(staged.as_raw_fd().to_string()).map_err(|_| UNCONFIRMED)?;
        let leaf = leaf_name(allocation.key, "disk");
        let anchor = self.checked_anchor(scope)?;
        self.fence
            .require_usage(scope, 1, charged_bytes(&staged)?)?;
        storage::link_proc_descriptor(self.proc_fds.as_fd(), &source, anchor, &leaf)
            .map_err(|_| UNCONFIRMED)?;
        staged.sync_all().map_err(|_| UNCONFIRMED)?;
        self.sync_parent(allocation, scope)
    }

    fn write(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        identity: ObjectIdentity,
        data: &[u8],
    ) -> Result<(), Denied> {
        self.check(self.binding)?;
        let leaf = leaf_name(allocation.key, "disk");
        let mut file = self
            .open_leaf(scope, &leaf, libc::O_RDWR)?
            .ok_or(UNCONFIRMED)?;
        if self.inspect(&file, scope, 1)? != (identity, 0) {
            return Err(UNCONFIRMED);
        }
        self.fence.require_usage(scope, 1, charged_bytes(&file)?)?;
        file.write_all(data).map_err(|_| Denied(Refusal::Disk))?;
        file.sync_all().map_err(|_| UNCONFIRMED)?;
        self.sync_parent(allocation, scope)
    }

    fn verify_previous_boot_recovery(&self, predecessor: Id) -> Result<(), Denied> {
        self.check(self.binding)?;
        self.fence.verify_prior_boot(predecessor)
    }

    fn bind_reservation(&self, epoch: WriterEpoch, allocation: Allocation) -> Result<(), Denied> {
        self.fence.bind_reservation(epoch, allocation)
    }

    fn check_admission(&self) -> Result<(), Denied> {
        self.fence.check_admission()
    }

    fn check_headroom(&self, bytes: u64, objects: u64) -> Result<(), Denied> {
        self.fence.check_headroom(bytes, objects)
    }

    fn check_empty_plan(&self, scope: ClaimScope) -> Result<(), Denied> {
        self.fence.require_usage(scope, 0, 0)
    }

    fn select_scope(&self, allocation: Allocation) -> Result<ClaimScope, Denied> {
        self.check(self.binding)?;
        let scope = self.fence.select_scope(allocation)?;
        self.check_scope(allocation, scope)?;
        Ok(scope)
    }

    fn check_scope(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.fence.check_assignment(allocation, scope)?;
        self.checked_anchor(scope).map(|_| ())
    }

    fn check_released(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.check_scope(allocation, scope)?;
        self.fence.verify_released(allocation)
    }

    fn presence(&self, allocation: Allocation, scope: ClaimScope) -> Result<Presence, Denied> {
        let Some(file) =
            self.open_leaf(scope, &leaf_name(allocation.key, "disk"), libc::O_RDONLY)?
        else {
            return Ok(Presence::Absent);
        };
        Ok(match self.inspect(&file, scope, 1) {
            Ok((identity, _)) => Presence::Owned(identity, charged_bytes(&file)?),
            Err(_) => Presence::Foreign,
        })
    }

    fn observe_allocation(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<ClaimAllocation, Denied> {
        self.check_released(allocation, scope)?;
        self.sample_allocation(scope)
    }

    fn remove(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        expected: ObjectIdentity,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_released(allocation, scope)?;
        let name = leaf_name(allocation.key, "disk");
        let file = self
            .open_leaf(scope, &name, libc::O_RDONLY)?
            .ok_or(UNCONFIRMED)?;
        if self.inspect(&file, scope, 1)?.0 != expected {
            return Err(UNCONFIRMED);
        }
        let anchor = self.checked_anchor(scope)?;
        self.fence
            .verify_disposal(allocation, scope, expected, owner)?;
        self.fence.require_usage(scope, 1, charged_bytes(&file)?)?;
        unix_ffi::unlinkat(anchor, &name, 0).map_err(|_| UNCONFIRMED)?;
        drop(file);
        Ok(())
    }

    fn verify_disposal_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.verify_release_owner(allocation, scope, owner)
    }

    fn sync_parent(&self, _: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        unix_ffi::fsync(self.checked_anchor(scope)?).map_err(|_| UNCONFIRMED)
    }
}

pub(in crate::vm::linux_storage) mod prepare_create;

impl PreparedStorage for NativeWriter<'_> {
    fn inspect_prepared(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        checkpoint: Checkpoint,
        phase: PreparationPhase,
    ) -> Result<Id, Denied> {
        self.prepared_member(allocation, scope, checkpoint, phase)
            .map(|(id, _)| id)
    }

    fn check_preparation_usage(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        members: &[(Checkpoint, Id)],
        phase: PreparationPhase,
    ) -> Result<(), Denied> {
        let mut objects: u64 = 0;
        let mut bytes: u64 = 0;
        for &(checkpoint, expected) in members {
            let (actual, charged) = self.prepared_member(allocation, scope, checkpoint, phase)?;
            if actual != expected {
                return Err(UNCONFIRMED);
            }
            if !matches!(checkpoint, Checkpoint::Root(_)) {
                objects += 1;
                bytes = bytes.checked_add(charged).ok_or(UNCONFIRMED)?;
            }
        }
        self.fence.require_usage(scope, objects, bytes)
    }

    fn verify_prepared_artifact(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        role: PreparationLeaf,
        evidence: ArtifactEvidence,
    ) -> Result<(), Denied> {
        self.check_scope(allocation, scope)?;
        let anchor = self.checked_anchor(scope)?;
        let file = open_prepared_leaf(anchor, allocation, role)?;
        let stat = unix_ffi::fstat(file.as_fd()).map_err(|_| UNCONFIRMED)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || !valid_leaf_mode(role, PreparationPhase::Complete, stat.st_mode)
            || !self.has_owner(stat.st_uid, stat.st_gid, scope.gid, false)
            || stat.st_nlink != 1
            || self.incarnation(file.as_fd()).is_err()
            || evidence.pin.size == 0
            || u64::try_from(stat.st_size).ok() != Some(evidence.pin.size)
            || stat.st_dev != evidence.identity.volume
            || u128::from(stat.st_ino).to_le_bytes() != evidence.identity.file
            || super::provisioning::digest(file, evidence.pin.size, Instant::now())
                .map_err(|_| UNCONFIRMED)?
                != evidence.pin.sha256
        {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }

    fn verify_release_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_scope(allocation, scope)?;
        self.fence.verify_prepared_release(allocation, scope, owner)
    }

    fn sync_preparation_absence(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<(), Denied> {
        self.check_released(allocation, scope)?;
        let anchor = self.checked_anchor(scope)?;
        let name = prepared_slot_name(allocation.generation);
        match unix_ffi::openat(
            anchor,
            &name,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                unix_ffi::fsync(anchor).map_err(|_| UNCONFIRMED)
            }
            _ => Err(UNCONFIRMED),
        }
    }
}

impl NativeWriter<'_> {
    /// Consume a durable disposal checkpoint supplied by custody. The caller
    /// holds the release and writer fence throughout this effect.
    pub(in crate::vm::linux_storage) fn remove_checkpoint(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        target: Checkpoint,
        members: &[(Checkpoint, Id)],
        phase: PreparationPhase,
    ) -> Result<(), Denied> {
        if !(2..=5).contains(&members.len())
            || !members.iter().any(|(checkpoint, _)| *checkpoint == target)
            || !matches!(members[0].0, Checkpoint::Root(_))
            || !matches!(members[1].0, Checkpoint::Slot(_))
        {
            return Err(UNCONFIRMED);
        }
        self.check_scope(allocation, scope)?;
        let anchor = self.checked_anchor(scope)?;
        let slot_name = prepared_slot_name(allocation.generation);
        let root = File::from(anchor.try_clone_to_owned().map_err(|_| UNCONFIRMED)?);
        self.require_prepared_file(&root, scope, members[0], phase)?;
        let Some(slot) = open_checkpointed(anchor, &slot_name, true)? else {
            if target != members[1].0 || members.len() != 2 {
                return Err(UNCONFIRMED);
            }
            self.fence.require_usage(scope, 0, 0)?;
            return self.sync_preparation_absence(allocation, scope);
        };
        let slot_bytes = self.require_prepared_file(&slot, scope, members[1], phase)?;
        let mut bytes = slot_bytes;
        let mut live = 1;
        let mut declared = [false; 3];
        let mut leaves = [false; 3];
        let mut removal = None;
        for &member in &members[2..] {
            let Checkpoint::Leaf(role, _) = member.0 else {
                return Err(UNCONFIRMED);
            };
            let index = role as usize;
            if std::mem::replace(&mut declared[index], true) {
                return Err(UNCONFIRMED);
            }
            let Some(file) = open_checkpointed(slot.as_fd(), prepared_leaf_name(role), false)?
            else {
                if member.0 != target {
                    return Err(UNCONFIRMED);
                }
                continue;
            };
            leaves[index] = true;
            let charged = self.require_prepared_file(&file, scope, member, phase)?;
            bytes = bytes.checked_add(charged).ok_or(UNCONFIRMED)?;
            live += 1;
            if member.0 == target {
                removal = Some((file, charged));
            }
        }
        require_checkpoint_names(&slot, leaves)?;
        self.fence.require_usage(scope, live, bytes)?;
        // The live writer fence owns workspace exclusion and the scope's
        // only writer. Revalidate names against the descriptors held across
        // accounting before making any directory-entry change.
        self.check_scope(allocation, scope)?;
        require_named(anchor, &slot_name, &slot)?;
        match target {
            Checkpoint::Leaf(role, _) => {
                let name = prepared_leaf_name(role);
                if let Some((file, charged)) = removal {
                    require_named(slot.as_fd(), name, &file)?;
                    unix_ffi::unlinkat(slot.as_fd(), name, 0).map_err(|_| UNCONFIRMED)?;
                    drop(file);
                    live -= 1;
                    bytes = bytes.checked_sub(charged).ok_or(UNCONFIRMED)?;
                }
                slot.sync_all().map_err(|_| UNCONFIRMED)?;
                if open_checkpointed(slot.as_fd(), name, false)?.is_some() {
                    return Err(UNCONFIRMED);
                }
                let current_slot_bytes =
                    self.require_prepared_file(&slot, scope, members[1], phase)?;
                let bytes = bytes
                    .checked_sub(slot_bytes)
                    .and_then(|value| value.checked_add(current_slot_bytes))
                    .ok_or(UNCONFIRMED)?;
                self.fence.require_usage(scope, live, bytes)
            }
            Checkpoint::Slot(_) if live == 1 => {
                slot.sync_all().map_err(|_| UNCONFIRMED)?;
                require_named(anchor, &slot_name, &slot)?;
                unix_ffi::unlinkat(anchor, &slot_name, libc::AT_REMOVEDIR)
                    .map_err(|_| UNCONFIRMED)?;
                drop(slot);
                self.sync_preparation_absence(allocation, scope)?;
                self.fence.require_usage(scope, 0, 0)
            }
            _ => Err(UNCONFIRMED),
        }
    }

    fn require_prepared_file(
        &self,
        file: &File,
        scope: ClaimScope,
        (checkpoint, identity): (Checkpoint, Id),
        phase: PreparationPhase,
    ) -> Result<u64, Denied> {
        let (actual, charged) = self.prepared_file(file, scope, checkpoint, phase)?;
        if actual != identity {
            return Err(UNCONFIRMED);
        }
        Ok(charged)
    }

    fn prepared_member(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        checkpoint: Checkpoint,
        phase: PreparationPhase,
    ) -> Result<(Id, u64), Denied> {
        self.check_scope(allocation, scope)?;
        let anchor = self.checked_anchor(scope)?;
        let file = match checkpoint {
            Checkpoint::Root(_) => {
                File::from(anchor.try_clone_to_owned().map_err(|_| UNCONFIRMED)?)
            }
            Checkpoint::Slot(_) => open_prepared_slot(anchor, allocation)?,
            Checkpoint::Leaf(role, _) => open_prepared_leaf(anchor, allocation, role)?,
        };
        self.prepared_file(&file, scope, checkpoint, phase)
    }

    fn prepared_file(
        &self,
        file: &File,
        scope: ClaimScope,
        checkpoint: Checkpoint,
        phase: PreparationPhase,
    ) -> Result<(Id, u64), Denied> {
        let (directory, expected) = match checkpoint {
            Checkpoint::Root(id) | Checkpoint::Slot(id) => (true, id),
            Checkpoint::Leaf(_, id) => (false, id),
        };
        let fd = file.as_fd();
        let stat = unix_ffi::fstat(fd).map_err(|_| UNCONFIRMED)?;
        let root = matches!(checkpoint, Checkpoint::Root(_));
        let kind = if directory {
            libc::S_IFDIR
        } else {
            libc::S_IFREG
        };
        if stat.st_mode & libc::S_IFMT != kind
            || !self.has_owner(stat.st_uid, stat.st_gid, scope.gid, root)
            || stat.st_dev != expected.volume
            || u128::from(stat.st_ino).to_le_bytes() != expected.file
            || stat.st_nlink == 0
            || matches!(checkpoint, Checkpoint::Leaf(role, _) if stat.st_nlink != 1
                || !valid_leaf_mode(role, phase, stat.st_mode))
            || (directory && stat.st_mode & 0o7777 != if root { 0o2770 } else { 0o2700 })
        {
            return Err(UNCONFIRMED);
        }
        check_birth(fd, expected)?;
        Ok((self.incarnation(fd)?.0, charged_bytes(file)?))
    }
}

fn open_checkpointed(
    parent: BorrowedFd<'_>,
    name: &CStr,
    directory: bool,
) -> Result<Option<File>, Denied> {
    let flags = OPEN_LEAF | libc::O_RDONLY | if directory { libc::O_DIRECTORY } else { 0 };
    match unix_ffi::openat(parent, name, flags) {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(UNCONFIRMED),
    }
}

fn require_named(parent: BorrowedFd<'_>, name: &CStr, file: &File) -> Result<(), Denied> {
    let named = rustix::fs::statat(parent, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| UNCONFIRMED)?;
    let held = rustix::fs::fstat(file).map_err(|_| UNCONFIRMED)?;
    if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino) || held.st_nlink == 0 {
        return Err(UNCONFIRMED);
    }
    Ok(())
}

fn require_checkpoint_names(slot: &File, expected: [bool; 3]) -> Result<(), Denied> {
    let mut seen = [false; 3];
    for item in rustix::fs::Dir::read_from(slot)
        .map_err(|_| UNCONFIRMED)?
        .take(6)
    {
        let item = item.map_err(|_| UNCONFIRMED)?;
        let index = match item.file_name() {
            name if name == c"." || name == c".." => continue,
            name if name == c"cidata.iso" => 0,
            name if name == c"vars.fd" => 1,
            name if name == c"disk.qcow2" => 2,
            _ => return Err(UNCONFIRMED),
        };
        if std::mem::replace(&mut seen[index], true) {
            return Err(UNCONFIRMED);
        }
    }
    if seen != expected {
        return Err(UNCONFIRMED);
    }
    Ok(())
}

fn charged_bytes(file: &File) -> Result<u64, Denied> {
    let blocks = unix_ffi::fstat(file.as_fd())
        .map_err(|_| UNCONFIRMED)?
        .st_blocks;
    u64::try_from(blocks)
        .ok()
        .and_then(|blocks| blocks.checked_mul(512))
        .ok_or(UNCONFIRMED)
}

fn valid_leaf_mode(role: PreparationLeaf, phase: PreparationPhase, mode: u32) -> bool {
    let mode = mode & 0o7777;
    match (role, phase) {
        (PreparationLeaf::Seed, PreparationPhase::Complete) => mode == 0o400,
        (PreparationLeaf::Seed, PreparationPhase::InProgress) => matches!(mode, 0o400 | 0o600),
        _ => mode == 0o600,
    }
}

fn check_birth(fd: BorrowedFd<'_>, expected: PreparationIdentity) -> Result<(), Denied> {
    let stat = storage::statx(fd, libc::STATX_BTIME).map_err(|_| UNCONFIRMED)?;
    let secs = u64::try_from(stat.stx_btime.tv_sec).map_err(|_| UNCONFIRMED)?;
    if stat.stx_mask & libc::STATX_BTIME == 0
        || stat.stx_btime.tv_nsec >= 1_000_000_000
        || UNIX_EPOCH.checked_add(Duration::new(secs, stat.stx_btime.tv_nsec))
            != Some(expected.created)
    {
        return Err(UNCONFIRMED);
    }
    Ok(())
}

fn prepared_slot_name(generation: Id) -> CString {
    CString::new(format!("prepare-{}", hex::encode(generation))).expect("generated slot name")
}

fn open_prepared_slot(parent: BorrowedFd<'_>, allocation: Allocation) -> Result<File, Denied> {
    unix_ffi::openat(
        parent,
        &prepared_slot_name(allocation.generation),
        OPEN_LEAF | libc::O_DIRECTORY | libc::O_RDONLY,
    )
    .map(File::from)
    .map_err(|_| UNCONFIRMED)
}

fn open_prepared_leaf(
    anchor: BorrowedFd<'_>,
    allocation: Allocation,
    role: PreparationLeaf,
) -> Result<File, Denied> {
    let slot = open_prepared_slot(anchor, allocation)?;
    unix_ffi::openat(
        slot.as_fd(),
        prepared_leaf_name(role),
        OPEN_LEAF | libc::O_RDONLY,
    )
    .map(File::from)
    .map_err(|_| UNCONFIRMED)
}

fn prepared_leaf_name(role: PreparationLeaf) -> &'static CStr {
    match role {
        PreparationLeaf::Seed => c"cidata.iso",
        PreparationLeaf::Vars => c"vars.fd",
        PreparationLeaf::Disk => c"disk.qcow2",
    }
}

pub(in crate::vm::linux_storage) fn leaf_name(key: Id, role: &str) -> CString {
    CString::new(format!("{}.{}", hex::encode(key), role)).expect("generated artifact leaf")
}

#[derive(Clone, Copy)]
pub(in crate::vm::linux_storage) struct Incarnation(pub(in crate::vm::linux_storage) Id);

pub(super) fn file_identity(fd: BorrowedFd<'_>, mount: u64) -> Result<Incarnation, NativeRefusal> {
    incarnation_using(fd, mount, storage::inode_generation)
}

#[cfg(test)]
pub(in crate::vm::linux_storage) fn fixture_incarnation(
    fd: BorrowedFd<'_>,
    mount: u64,
) -> Result<Incarnation, NativeRefusal> {
    incarnation_using(fd, mount, |_| Ok([0; 4]))
}

fn incarnation_using(
    fd: BorrowedFd<'_>,
    mount: u64,
    generation: impl FnOnce(BorrowedFd<'_>) -> std::io::Result<[u8; 4]>,
) -> Result<Incarnation, NativeRefusal> {
    const FIELDS: u32 = libc::STATX_INO | libc::STATX_BTIME | libc::STATX_MNT_ID_UNIQUE;
    let stat = storage::statx(fd, FIELDS).map_err(|_| UNKNOWN)?;
    if stat.stx_mask & FIELDS != FIELDS || stat.stx_mnt_id != mount || stat.stx_ino == 0 {
        return Err(UNKNOWN);
    }
    let generation = generation(fd).map_err(|_| UNKNOWN)?;
    let hash = Sha256::new()
        .chain_update(b"arxcovo.linux-test-inode.v1\0")
        .chain_update(stat.stx_ino.to_be_bytes())
        .chain_update(stat.stx_btime.tv_sec.to_be_bytes())
        .chain_update(stat.stx_btime.tv_nsec.to_be_bytes())
        .chain_update(generation)
        .finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    Ok(Incarnation(id))
}
