//! Recovery checkpoints belong to the durable TEST operation. The native
//! adapter must use the reservation ledger and its designated cleanup owner.

use super::{
    DISK, PrepareError, SEED, VARS, check_directory, check_regular, is_link, open_regular,
    slot_path, sync_dir,
};
use crate::vm::{
    linux_preparation::{
        CleanupClaim, DisposalProgress, ObjectIdentity, PreparationCleanup, PreparationKey,
        PreparationLeaf, ReleasedPreparation, dispose_checkpointed,
    },
    paths::FileIdentity,
};
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::Path,
    time::SystemTime,
};

impl PreparationLeaf {
    const ALL: [Self; 3] = [Self::Seed, Self::Vars, Self::Disk];

    pub(in crate::vm) const fn name(self) -> &'static str {
        match self {
            Self::Seed => SEED,
            Self::Vars => VARS,
            Self::Disk => DISK,
        }
    }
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
        fence.verify_allocation(&[])?;
    }

    // Also synchronize absence on retry, in case the previous worker died
    // after removing the directory but before syncing its parent.
    sync_dir(&parent)?;
    if super::entry_exists(&path)? {
        return Err(PrepareError::Occupied);
    }
    fence.verify_allocation(&[])?;
    if let Err(error) = fence.settle()
        && !matches!(owner.claim_released(key)?, CleanupClaim::Settled(receipt) if receipt == key)
    {
        return Err(error.into());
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
    let survivors: Vec<_> = present
        .iter()
        .map(|leaf| leaf.identity)
        .chain(std::iter::once(expected))
        .collect();
    for (index, leaf) in present.into_iter().enumerate() {
        dispose_checkpointed(fence, leaf.step, &survivors[index..], || {
            remove_leaf(&slot, &leaf.path, leaf.identity)?;
            drop(leaf.file);
            sync_dir(&slot)?;
            Ok::<(), PrepareError>(())
        })?;
    }
    if identity(&open_directory(path)?)? != expected
        || fs::read_dir(path)?.next().transpose()?.is_some()
    {
        return Err(PrepareError::Occupied);
    }
    sync_dir(&slot)?;
    dispose_checkpointed(fence, DisposalProgress::Slot, &[expected], || {
        if identity(&open_directory(path)?)? != expected
            || fs::read_dir(path)?.next().transpose()?.is_some()
        {
            return Err(PrepareError::Occupied);
        }
        remove_directory(parent, path)
    })?;
    drop(slot);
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

pub(in crate::vm) fn open_directory(path: &Path) -> Result<File, PrepareError> {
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

pub(in crate::vm) fn identity(file: &File) -> io::Result<ObjectIdentity> {
    let id = file_identity(file)?;
    Ok(ObjectIdentity {
        volume: id.volume,
        file: id.file,
        created: file_created(file)?,
    })
}

#[cfg(target_os = "linux")]
fn file_created(file: &File) -> io::Result<SystemTime> {
    use rustix::fs::{AtFlags, StatxFlags, statx};

    // Metadata::created is unsupported on musl. Read the held descriptor's
    // birth time with the same flags as the native storage verifier.
    let stat = statx(
        file,
        c"",
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::BTIME,
    )?;
    btime_from_statx(stat.stx_mask, stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec)
}

#[cfg(target_os = "linux")]
fn btime_from_statx(mask: u32, seconds: i64, nanos: u32) -> io::Result<SystemTime> {
    use std::time::{Duration, UNIX_EPOCH};

    if mask & libc::STATX_BTIME == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "file creation time unavailable",
        ));
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid file creation timestamp",
        )
    };
    let seconds = u64::try_from(seconds).map_err(|_| invalid())?;
    if nanos >= 1_000_000_000 {
        return Err(invalid());
    }
    UNIX_EPOCH
        .checked_add(Duration::new(seconds, nanos))
        .ok_or_else(invalid)
}

#[cfg(not(target_os = "linux"))]
fn file_created(file: &File) -> io::Result<SystemTime> {
    file.metadata()?.created()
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
pub(super) fn inode_bytes(inode: u64) -> crate::vm::Id {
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::btime_from_statx;
    use std::{
        io::ErrorKind,
        time::{Duration, UNIX_EPOCH},
    };

    #[test]
    fn birth_time_preserves_nanoseconds_with_other_mask_bits() {
        let mask = libc::STATX_BTIME | libc::STATX_INO;
        assert_eq!(
            btime_from_statx(mask, 42, 999_999_999).unwrap(),
            UNIX_EPOCH + Duration::new(42, 999_999_999)
        );
    }

    #[test]
    fn birth_time_requires_the_returned_mask_bit() {
        assert_eq!(
            btime_from_statx(libc::STATX_INO, 42, 1).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }

    #[test]
    fn birth_time_rejects_invalid_nanoseconds_without_normalizing() {
        for nanos in [1_000_000_000, u32::MAX] {
            let error = btime_from_statx(libc::STATX_BTIME, 42, nanos).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn birth_time_rejects_negative_seconds_like_native_storage() {
        for seconds in [-1, i64::MIN] {
            let error = btime_from_statx(libc::STATX_BTIME, seconds, 0).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    #[test]
    fn identity_matches_native_storage_birth_time() {
        use std::os::fd::AsFd;

        let file = tempfile::tempfile().unwrap();
        let stat = crate::unix_ffi::storage::statx(file.as_fd(), libc::STATX_BTIME).unwrap();
        assert_ne!(stat.stx_mask & libc::STATX_BTIME, 0);
        let created = super::identity(&file).unwrap().created;
        let since_epoch = created.duration_since(UNIX_EPOCH).unwrap();
        assert_eq!(
            since_epoch.as_secs(),
            u64::try_from(stat.stx_btime.tv_sec).unwrap()
        );
        assert_eq!(since_epoch.subsec_nanos(), stat.stx_btime.tv_nsec);
    }
}
