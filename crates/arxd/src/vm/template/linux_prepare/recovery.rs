//! Recovery checkpoints belong to the durable TEST operation. The native
//! adapter must use the reservation ledger and its designated cleanup owner.

use super::{
    DISK, PrepareError, SEED, VARS, check_directory, check_regular, is_link, open_regular,
    slot_path, sync_dir,
};
use crate::vm::{Id, OperationRef, paths::FileIdentity};
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::Path,
    time::SystemTime,
};

/// The operation receipt and its reserved generation. The activity identifies
/// the worker that the cleanup owner must fence and independently release.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) struct PreparationKey {
    pub operation: Id,
    pub activity: i64,
    pub generation: Id,
}

impl PreparationKey {
    pub(in crate::vm) fn from_reservation(operation: OperationRef, generation: Id) -> Self {
        Self {
            operation: operation.id,
            activity: operation.receipt.activity_id,
            generation,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) struct ObjectIdentity {
    pub volume: u64,
    pub file: Id,
    /// Require a birth time for durable custody. Device and inode alone
    /// can be reused after the original object is unlinked.
    pub created: SystemTime,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) enum PreparationLeaf {
    Seed,
    Vars,
    Disk,
}

impl PreparationLeaf {
    const ALL: [Self; 3] = [Self::Seed, Self::Vars, Self::Disk];

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Seed => SEED,
            Self::Vars => VARS,
            Self::Disk => DISK,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum Checkpoint {
    Root(ObjectIdentity),
    Slot(ObjectIdentity),
    Leaf(PreparationLeaf, ObjectIdentity),
}

/// Only the current reservation writer may commit these checkpoints. Each
/// call must match the exact operation, worker and generation and persist
/// the new identity before returning success. A failed update leaves the
/// charge in place. An unidentified create is never adopted by recovery.
/// Before the first create, the adapter must bind both disk and VARS
/// reservations and their enrolled storage to a unique accounting scope
/// for this key. Scope membership follows allocations across renames and
/// restarts, including partial creates and open-but-unlinked objects.
pub(in crate::vm) trait PreparationJournal {
    fn checkpoint(&self, key: PreparationKey, change: Checkpoint) -> io::Result<()>;
}

#[derive(Debug, Eq, PartialEq)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) struct RecoveryRecord {
    pub key: PreparationKey,
    pub root: ObjectIdentity,
    pub slot: Option<ObjectIdentity>,
    /// In seed, VARS, disk order. Only objects identified by the creator.
    pub leaves: [Option<ObjectIdentity>; 3],
}

/// One coherent observation of the exact claim, excluding fixed accounting
/// infrastructure. Empty and sparse objects still count as live objects.
pub(in crate::vm) struct ClaimAllocation {
    pub live_objects: usize,
    pub charged_bytes: u64,
}

/// Write-ahead disposal progress for the exact released claim. Leaves are
/// processed in seed, VARS, disk order. The slot intent follows a synced
/// empty directory. A checkpoint permits absence at that step or earlier.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) enum DisposalProgress {
    #[default]
    NotStarted,
    Leaf(PreparationLeaf),
    Slot,
}

/// A checked-out reservation claim with independent worker and helper
/// release proof. Its implementation holds exclusive namespace and mount
/// custody and fences preparation for the lifetime of this guard.
pub(in crate::vm) trait ReleasedPreparation {
    fn record(&self) -> &RecoveryRecord;
    fn progress(&self) -> DisposalProgress;

    /// Prove every survivor belongs to the exclusive accounting scope and
    /// observe its full live object count and charged bytes under this fence.
    /// Include allocations outside the named slot and outstanding references.
    /// Lost enrollment, incomplete accounting, or stale evidence is an error.
    fn observe_allocation(&self, survivors: &[ObjectIdentity]) -> io::Result<ClaimAllocation>;

    /// Durably advance the exact fenced claim before the next unlink.
    /// A successful return also updates the progress observed by this guard.
    fn begin_disposal(&mut self, next: DisposalProgress) -> io::Result<()>;

    /// Keep the scope fenced through one durable transition that releases
    /// this exact claim and records its terminal receipt.
    fn settle(self) -> io::Result<()>;
}

pub(in crate::vm) enum CleanupClaim<F> {
    Refused,
    Released(F),
    Settled(PreparationKey),
}

/// The native LH-03 adapter must supply the fence from the durable ledger
/// and designated cleanup owner before native recovery is enabled. It must
/// revalidate both storage enrollments, verify worker and helper release and
/// exclude other writers and scope reassignment. Saved intent alone confers
/// no authority. The adapter must reject legacy or unknown identity encodings.
pub(in crate::vm) trait PreparationCleanup {
    type Fence<'a>: ReleasedPreparation
    where
        Self: 'a;

    /// Return the exact terminal receipt on replay, even after a lost reply.
    fn claim_released(&self, key: PreparationKey) -> io::Result<CleanupClaim<Self::Fence<'_>>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum InterruptedSlot {
    Cleared,
    /// A conflicting object was observed. Keep the full charge.
    Unattributed,
    ChargedQuarantine,
}

/// Any missing release, identity mismatch, unknown entry, or failed
/// removal or settlement keeps the reservation charged.
pub(in crate::vm) fn recover_interrupted(
    root: &Path,
    key: PreparationKey,
    owner: &impl PreparationCleanup,
) -> InterruptedSlot {
    match recover_released(root, key, owner) {
        Ok(()) => InterruptedSlot::Cleared,
        Err(PrepareError::Occupied) => InterruptedSlot::Unattributed,
        Err(_) => InterruptedSlot::ChargedQuarantine,
    }
}

fn recover_released(
    root: &Path,
    key: PreparationKey,
    owner: &impl PreparationCleanup,
) -> Result<(), PrepareError> {
    let mut fence = match owner.claim_released(key)? {
        CleanupClaim::Settled(receipt) if receipt == key => return Ok(()),
        CleanupClaim::Released(fence) => fence,
        _ => return Err(PrepareError::Path),
    };
    let record = fence.record();
    if record.key != key {
        return Err(PrepareError::Path);
    }
    let path = slot_path(root, key.generation)?;
    let parent = open_directory(root)?;
    if identity(&parent)? != record.root {
        return Err(PrepareError::Path);
    }

    let present = super::entry_exists(&path)?;
    let expected = match record.slot {
        Some(identity) => identity,
        None if present => return Err(PrepareError::Occupied),
        None => return Err(PrepareError::Path),
    };
    if expected.volume != record.root.volume {
        return Err(PrepareError::Occupied);
    }
    let leaves = record.leaves;
    if present {
        discard_slot(&parent, &path, expected, leaves, &mut fence)?;
    } else {
        if fence.progress() != DisposalProgress::Slot {
            return Err(PrepareError::Path);
        }
        verify_allocation(&fence, &[])?;
    }

    // Also synchronize absence on retry, in case the previous worker died
    // after removing the directory but before syncing its parent.
    sync_dir(&parent)?;
    if super::entry_exists(&path)? {
        return Err(PrepareError::Occupied);
    }
    verify_allocation(&fence, &[])?;
    if let Err(error) = fence.settle()
        && !matches!(owner.claim_released(key)?, CleanupClaim::Settled(receipt) if receipt == key)
    {
        return Err(error.into());
    }
    Ok(())
}

fn verify_allocation(
    fence: &impl ReleasedPreparation,
    survivors: &[ObjectIdentity],
) -> Result<(), PrepareError> {
    for (index, identity) in survivors.iter().enumerate() {
        if survivors[..index].contains(identity) {
            return Err(PrepareError::Occupied);
        }
    }
    let allocation = fence.observe_allocation(survivors)?;
    if allocation.live_objects != survivors.len()
        || (survivors.is_empty() && allocation.charged_bytes != 0)
    {
        return Err(PrepareError::Path);
    }
    Ok(())
}

fn discard_slot(
    parent: &File,
    path: &Path,
    expected: ObjectIdentity,
    identified: [Option<ObjectIdentity>; 3],
    fence: &mut impl ReleasedPreparation,
) -> Result<(), PrepareError> {
    let slot = open_directory(path)?;
    if identity(&slot)? != expected {
        return Err(PrepareError::Occupied);
    }
    let present = check_contents(path, identified, fence.progress())?;
    let survivors: Vec<_> = std::iter::once(expected)
        .chain(present.iter().map(|leaf| leaf.identity))
        .collect();
    verify_allocation(fence, &survivors)?;
    for leaf in present {
        advance_disposal(fence, leaf.step)?;
        remove_leaf(&slot, &leaf.path, leaf.identity)?;
        drop(leaf.file);
    }
    if identity(&open_directory(path)?)? != expected
        || fs::read_dir(path)?.next().transpose()?.is_some()
    {
        return Err(PrepareError::Occupied);
    }
    sync_dir(&slot)?;
    advance_disposal(fence, DisposalProgress::Slot)?;
    remove_directory(parent, path)?;
    drop(slot);
    Ok(())
}

fn advance_disposal(
    fence: &mut impl ReleasedPreparation,
    next: DisposalProgress,
) -> io::Result<()> {
    if fence.progress() < next {
        fence.begin_disposal(next)?;
    }
    Ok(())
}

struct HeldLeaf {
    step: DisposalProgress,
    path: std::path::PathBuf,
    file: File,
    identity: ObjectIdentity,
}

fn check_contents(
    path: &Path,
    identified: [Option<ObjectIdentity>; 3],
    progress: DisposalProgress,
) -> Result<Vec<HeldLeaf>, PrepareError> {
    // Validate the entire directory before the first unlink. An intent
    // only excuses absence. Present entries still need their exact pin.
    let mut present = Vec::new();
    for (role, expected) in PreparationLeaf::ALL.into_iter().zip(identified) {
        let leaf = path.join(role.name());
        let step = DisposalProgress::Leaf(role);
        match (expected, super::entry_exists(&leaf)?) {
            (Some(expected), true) => {
                let file = open_regular(&leaf)?;
                if identity(&file)? != expected {
                    return Err(PrepareError::Occupied);
                }
                present.push(HeldLeaf {
                    step,
                    path: leaf,
                    file,
                    identity: expected,
                });
            }
            (Some(_), false) if progress < step => return Err(PrepareError::Path),
            (None, true) => return Err(PrepareError::Occupied),
            (_, false) => {}
        }
    }
    let count = fs::read_dir(path)?
        .take(4)
        .try_fold(0, |count, entry| entry.map(|_| count + 1))?;
    if count != present.len() {
        return Err(PrepareError::Occupied);
    }
    Ok(present)
}

pub(super) fn open_directory(path: &Path) -> Result<File, PrepareError> {
    check_directory(path)?;
    let mut options = OpenOptions::new();
    directory_options(&mut options);
    let file = options.read(true).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || is_link(&metadata) {
        return Err(PrepareError::Path);
    }
    Ok(file)
}

#[cfg(unix)]
fn directory_options(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
}

#[cfg(windows)]
fn directory_options(options: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
}

pub(super) fn identity(file: &File) -> io::Result<ObjectIdentity> {
    let id = file_identity(file)?;
    Ok(ObjectIdentity {
        volume: id.volume,
        file: id.file,
        created: file.metadata()?.created()?,
    })
}

#[cfg(unix)]
pub(super) fn file_identity(file: &File) -> io::Result<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    Ok(FileIdentity {
        volume: metadata.dev(),
        file: inode_bytes(metadata.ino()),
    })
}

#[cfg(unix)]
pub(super) fn inode_bytes(inode: u64) -> Id {
    u128::from(inode).to_le_bytes()
}

#[cfg(windows)]
pub(super) fn file_identity(file: &File) -> io::Result<FileIdentity> {
    use std::os::windows::io::AsHandle;
    let metadata = file.metadata()?;
    let standard = crate::win32::file_standard(file.as_handle())?;
    if is_link(&metadata)
        || standard.DeletePending
        || (metadata.is_file() && standard.NumberOfLinks != 1)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let info = crate::win32::file_id(file.as_handle())?;
    Ok(FileIdentity {
        volume: info.VolumeSerialNumber,
        file: info.FileId.Identifier,
    })
}

#[cfg(unix)]
fn relative_name(path: &Path) -> Result<std::ffi::CString, PrepareError> {
    use std::os::unix::ffi::OsStrExt;
    let leaf = path.file_name().ok_or(PrepareError::Path)?;
    std::ffi::CString::new(leaf.as_bytes()).map_err(|_| PrepareError::Path)
}

#[cfg(unix)]
fn remove_leaf(dir: &File, path: &Path, expected: ObjectIdentity) -> Result<(), PrepareError> {
    use std::os::fd::AsFd;
    let leaf = relative_name(path)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let file = File::from(crate::unix_ffi::openat(dir.as_fd(), &leaf, flags)?);
    check_regular(&file.metadata()?)?;
    if identity(&file)? != expected {
        return Err(PrepareError::Path);
    }
    crate::unix_ffi::unlinkat(dir.as_fd(), &leaf, 0)?;
    Ok(())
}

#[cfg(windows)]
fn remove_leaf(_dir: &File, path: &Path, expected: ObjectIdentity) -> Result<(), PrepareError> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    };
    let file = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    check_regular(&file.metadata()?)?;
    if identity(&file)? != expected {
        return Err(PrepareError::Path);
    }
    crate::win32::mark_delete_ex(
        file.as_handle(),
        FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    )?;
    Ok(())
}

#[cfg(unix)]
fn remove_directory(parent: &File, path: &Path) -> Result<(), PrepareError> {
    use std::os::fd::AsFd;
    crate::unix_ffi::unlinkat(parent.as_fd(), &relative_name(path)?, libc::AT_REMOVEDIR)?;
    Ok(())
}

#[cfg(windows)]
fn remove_directory(_parent: &File, path: &Path) -> Result<(), PrepareError> {
    fs::remove_dir(path)?;
    Ok(())
}
