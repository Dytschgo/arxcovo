//! Offline preparation for Linux Ubuntu TEST. The caller supplies the durable
//! reservation, exclusive directory custody, hard quota and pinned helper.
//! This module does not issue native leases or launch a process.

use super::{RecipeError, UbuntuAssets, UbuntuRecipe};
use crate::vm::{
    Id,
    linux_preparation::{
        Checkpoint, PreparationEffects, PreparationKey, PreparationLeaf, create_checkpointed,
        preparation_effect,
    },
    paths::ArtifactPin,
    qemu_img::{CLUSTER, inspect_header_name},
};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Seek, Write},
    path::{Component, Path, PathBuf},
};

pub(in crate::vm) mod recovery;

const SEED: &str = "cidata.iso";
const VARS: &str = "vars.fd";
const DISK: &str = "disk.qcow2";
const MAX_SEED: u64 = 64 * 1024 * 1024;
const MAX_VARS: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub(in crate::vm) enum PrepareError {
    Path,
    Occupied,
    MissingPin,
    PinMismatch,
    Bounds,
    Image,
    Seed(RecipeError),
    Io(io::ErrorKind),
}

impl From<io::Error> for PrepareError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// A path relative to a custodied asset directory. Pins come from the
/// recipe (firmware) or the sealed golden record (disk).
#[derive(Clone, Copy)]
pub(in crate::vm) struct PinnedAsset<'a> {
    pub root: &'a Path,
    pub relative: &'a Path,
    pub pin: Option<ArtifactPin>,
}

#[derive(Clone, Copy)]
pub(in crate::vm) struct CloneLimits {
    pub virtual_bytes: u64,
    pub golden_bytes: u64,
    /// Combined at-rest byte budget for the new overlay and private VARS.
    /// The caller enforces its filesystem or quota budget during writes and boot.
    pub clone_budget: u64,
}

/// Only validated preparation can mint this fixed operation. A native
/// runner supplies its separately pinned qemu-img, timeout and child custody.
pub(in crate::vm) struct QemuImgCreate {
    args: Vec<String>,
}

impl QemuImgCreate {
    pub(in crate::vm) fn args(&self) -> &[String] {
        &self.args
    }
}

pub(in crate::vm) struct PreparedArtifact {
    pub path: PathBuf,
    pub pin: ArtifactPin,
}

/// Produced only after the runner verifies the backing and both output files.
pub(in crate::vm) struct PreparedClone {
    key: PreparationKey,
    backing: PreparedArtifact,
    disk: PreparedArtifact,
    vars: PreparedArtifact,
    virtual_bytes: u64,
}

impl PreparedClone {
    pub(in crate::vm) fn pair(&self) -> [&PreparedArtifact; 2] {
        [&self.disk, &self.vars]
    }

    pub(in crate::vm) fn matches_first_boot(
        &self,
        key: PreparationKey,
        enrolled_backing: &Path,
        pins: [ArtifactPin; 3],
    ) -> bool {
        self.key == key
            && self.backing.path.as_os_str() == enrolled_backing.as_os_str()
            && [
                enrolled_backing,
                &self.disk.path,
                &self.vars.path,
                &self.disk.path.with_file_name(SEED),
            ]
            .into_iter()
            .all(valid_first_boot_path)
            && [self.backing.pin, self.disk.pin, self.vars.pin] == pins
    }

    pub(in crate::vm) fn fits_first_boot(&self, disk_cap: u64, image_budget: u64) -> bool {
        self.virtual_bytes <= disk_cap
            && linked_media_fits(self.virtual_bytes, self.vars.pin.size, image_budget)
    }
}

pub(in crate::vm) fn linked_media_fits(virtual_bytes: u64, vars_bytes: u64, images: u64) -> bool {
    virtual_bytes
        .checked_add(vars_bytes)
        .is_some_and(|bytes| bytes <= images)
}

/// Shared path syntax for the Linux TEST recipe and the prepared media it consumes.
pub(in crate::vm) fn valid_qemu_path(path: &str) -> bool {
    path.len() <= 4095
        && !path.contains([',', ':', '\\'])
        && !path.chars().any(char::is_control)
        && path.strip_prefix('/').is_some_and(|parts| {
            parts
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
        })
}

fn valid_first_boot_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    // The Windows fixture runs the Linux producer on a disposable drive path.
    #[cfg(all(test, windows))]
    if matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_))
    ) {
        return text
            .get(2..)
            .is_some_and(|tail| valid_qemu_path(&tail.replace('\\', "/")));
    }
    valid_qemu_path(text)
}

/// A fresh generation named by the durable TEST operation ID. The parent
/// directory must be dedicated to TEST reservations and held exclusively by
/// the caller, including across helper execution and recovery. Asset names
/// and their ancestors must also be stable under the caller's custody.
/// Path checks alone do not provide mount or concurrent-writer exclusion.
pub(in crate::vm) struct TestSlot<'a> {
    path: PathBuf,
    directory: File,
    key: PreparationKey,
    journal: &'a dyn PreparationEffects,
}

impl<'a> TestSlot<'a> {
    pub(in crate::vm) fn create(
        root: &Path,
        key: PreparationKey,
        journal: &'a dyn PreparationEffects,
    ) -> Result<Self, PrepareError> {
        let path = slot_path(root, key.generation)?;
        let parent = recovery::open_directory(root)?;
        let root_id = recovery::identity(&parent)?;
        journal.checkpoint(key, Checkpoint::Root(root_id))?;

        let directory = create_checkpointed(journal, key, || {
            if recovery::identity(&recovery::open_directory(root)?)? != root_id {
                return Err(PrepareError::Path);
            }
            create_slot_directory(&parent, &path)?;
            let directory = recovery::open_directory(&path)?;
            let slot_id = recovery::identity(&directory)?;
            if slot_id.volume != root_id.volume {
                return Err(PrepareError::Path);
            }
            sync_dir(&parent)?;
            Ok((directory, Checkpoint::Slot(slot_id)))
        })?;
        Ok(Self {
            path,
            directory,
            key,
            journal,
        })
    }

    fn claim_file(&self, role: PreparationLeaf) -> Result<File, PrepareError> {
        create_checkpointed(self.journal, self.key, || {
            let slot_id = recovery::identity(&self.directory)?;
            if recovery::identity(&recovery::open_directory(&self.path)?)? != slot_id {
                return Err(PrepareError::Path);
            }
            let file = create_new(&self.directory, &self.path, role)?;
            let identity = recovery::identity(&file)?;
            if identity.volume != slot_id.volume {
                return Err(PrepareError::Path);
            }
            sync_dir(&self.directory)?;
            Ok((file, Checkpoint::Leaf(role, identity)))
        })
    }

    /// Stage the verified Ubuntu TEST recipe as the pinned CIDATA image.
    /// Host-side recipe inputs are verified before any artifact is written.
    pub(in crate::vm) fn stage_seed(
        &self,
        recipe: &UbuntuRecipe,
        assets: UbuntuAssets<'_>,
        guest: &[u8],
        expected: ArtifactPin,
    ) -> Result<PreparedArtifact, PrepareError> {
        let mut bytes = Vec::new();
        recipe
            .write_test_seed(assets, self.key.generation, guest, &mut bytes)
            .map_err(PrepareError::Seed)?;
        self.stage_seed_bytes(&bytes, expected)
    }

    fn stage_seed_bytes(
        &self,
        bytes: &[u8],
        expected: ArtifactPin,
    ) -> Result<PreparedArtifact, PrepareError> {
        verify_pin(expected, bytes, MAX_SEED)?;
        let path = self.path.join(SEED);
        let seed = self.claim_file(PreparationLeaf::Seed)?;
        preparation_effect(self.journal, self.key, || {
            write_claimed(seed, bytes, expected, true)?;
            sync_dir(&self.directory)?;
            Ok::<(), PrepareError>(())
        })?;
        Ok(PreparedArtifact {
            path,
            pin: expected,
        })
    }

    /// Prepare a linked clone without attaching installer media. The runner
    /// must wait for the pinned helper to exit and release the workspace
    /// before returning success. A failure leaves the reservation for
    /// recovery, including any partially written artifacts.
    pub(in crate::vm) fn prepare_clone(
        &self,
        golden: PinnedAsset<'_>,
        vars: PinnedAsset<'_>,
        limits: CloneLimits,
        run: impl FnOnce(&QemuImgCreate) -> io::Result<()>,
    ) -> Result<PreparedClone, PrepareError> {
        let mut golden = self.open_asset(golden, limits.golden_bytes)?;
        let virtual_bytes = image_size(&mut golden.file, None)?;
        if virtual_bytes > limits.virtual_bytes || !virtual_bytes.is_multiple_of(512) {
            return Err(PrepareError::Bounds);
        }
        let disk_path = self.path.join(DISK);
        let plan = QemuImgCreate::new(&golden.path, &disk_path, virtual_bytes)?;

        let mut vars = self.open_asset(vars, MAX_VARS.min(limits.clone_budget))?;
        let disk_budget = limits.clone_budget - vars.pin.size;
        if disk_budget < CLUSTER as u64 {
            return Err(PrepareError::Bounds);
        }
        let mut vars_bytes = Vec::new();
        (&mut vars.file)
            .take(vars.pin.size + 1)
            .read_to_end(&mut vars_bytes)?;
        verify_pin(vars.pin, vars_bytes.as_slice(), MAX_VARS)?;
        let vars_path = self.path.join(VARS);
        if entry_exists(&disk_path)? || entry_exists(&vars_path)? {
            return Err(PrepareError::Occupied);
        }
        let claimed_vars = self.claim_file(PreparationLeaf::Vars)?;
        let claimed_vars = preparation_effect(self.journal, self.key, || {
            write_claimed(claimed_vars, &vars_bytes, vars.pin, false)
        })?;

        // Claim the leaf exclusively before letting qemu-img populate it.
        let claimed_disk = self.claim_file(PreparationLeaf::Disk)?;
        preparation_effect(self.journal, self.key, || run(&plan))?;
        let mut disk = open_regular(&disk_path)?;
        if !same_file(&claimed_disk, &disk)? {
            return Err(PrepareError::Path);
        }
        let metadata = disk.metadata()?;
        if metadata.permissions().readonly()
            || !(CLUSTER as u64..=disk_budget).contains(&metadata.len())
        {
            return Err(PrepareError::Bounds);
        }
        let backing = path_text(&golden.path)?;
        if image_size(&mut disk, Some(backing))? != virtual_bytes {
            return Err(PrepareError::Image);
        }
        golden.verify_again(limits.golden_bytes)?;
        let copied_vars = open_regular(&vars_path)?;
        if !same_file(&claimed_vars, &copied_vars)?
            || copied_vars.metadata()?.permissions().readonly()
        {
            return Err(PrepareError::Path);
        }
        verify_pin(vars.pin, copied_vars, MAX_VARS)?;
        let disk_pin = pin_file(&mut disk, metadata.len())?;
        preparation_effect(self.journal, self.key, || {
            claimed_disk.sync_all()?;
            sync_dir(&self.directory)
        })?;
        Ok(PreparedClone {
            key: self.key,
            backing: PreparedArtifact {
                path: golden.path,
                pin: golden.pin,
            },
            disk: PreparedArtifact {
                path: disk_path,
                pin: disk_pin,
            },
            vars: PreparedArtifact {
                path: vars_path,
                pin: vars.pin,
            },
            virtual_bytes,
        })
    }

    fn open_asset(
        &self,
        asset: PinnedAsset<'_>,
        limit: u64,
    ) -> Result<VerifiedAsset, PrepareError> {
        let pin = asset.pin.ok_or(PrepareError::MissingPin)?;
        let path = asset_path(asset.root, asset.relative)?;
        if path.starts_with(&self.path) {
            return Err(PrepareError::Path);
        }
        let mut file = open_readonly(&path)?;
        verify_pin(pin, &mut file, limit)?;
        file.rewind()?;
        Ok(VerifiedAsset { path, file, pin })
    }
}

impl QemuImgCreate {
    fn new(backing: &Path, disk: &Path, virtual_bytes: u64) -> Result<Self, PrepareError> {
        let args = [
            "create",
            "-f",
            "qcow2",
            "-o",
            "compat=1.1,cluster_size=65536,lazy_refcounts=off",
            "-F",
            "qcow2",
            "-b",
            path_text(backing)?,
            path_text(disk)?,
        ];
        let mut args = args.map(str::to_owned).to_vec();
        args.push(virtual_bytes.to_string());
        Ok(Self { args })
    }
}

struct VerifiedAsset {
    path: PathBuf,
    file: File,
    pin: ArtifactPin,
}

impl VerifiedAsset {
    fn verify_again(&self, limit: u64) -> Result<(), PrepareError> {
        let file = open_readonly(&self.path)?;
        if !same_file(&self.file, &file)? {
            return Err(PrepareError::Path);
        }
        verify_pin(self.pin, file, limit)
    }
}

pub(in crate::vm) fn slot_path(root: &Path, id: Id) -> Result<PathBuf, PrepareError> {
    check_directory(root)?;
    let path = root.join(format!("prepare-{}", hex::encode(id)));
    path_text(&path)?;
    Ok(path)
}

fn asset_path(root: &Path, relative: &Path) -> Result<PathBuf, PrepareError> {
    if !matches!(relative.components().next(), Some(Component::Normal(_)))
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(PrepareError::Path);
    }
    safe_components(relative.to_str().ok_or(PrepareError::Path)?)?;
    check_directory(root)?;
    let path = root.join(relative);
    path_text(&path)?;
    Ok(path)
}

fn path_text(path: &Path) -> Result<&str, PrepareError> {
    let text = path.to_str().ok_or(PrepareError::Path)?;
    if !path.is_absolute() || text.len() > 1023 {
        return Err(PrepareError::Path);
    }
    #[cfg(windows)]
    let text_components = {
        use std::path::Prefix;
        if !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_)))
        {
            return Err(PrepareError::Path);
        }
        &text[2..]
    };
    #[cfg(not(windows))]
    let text_components = {
        if text.contains('\\') || text.starts_with("//") {
            return Err(PrepareError::Path);
        }
        text
    };
    safe_components(text_components)?;
    Ok(text)
}

fn safe_components(text: &str) -> Result<(), PrepareError> {
    if text.contains([':', '\0'])
        || text.chars().any(char::is_control)
        || text
            .split(['/', '\\'])
            .any(|part| part.ends_with(['.', ' ']))
    {
        return Err(PrepareError::Path);
    }
    Ok(())
}

fn check_directory(path: &Path) -> Result<(), PrepareError> {
    path_text(path)?;
    let mut ancestors: Vec<_> = path.ancestors().collect();
    while let Some(ancestor) = ancestors.pop() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || is_link(&metadata) {
            return Err(PrepareError::Path);
        }
    }
    Ok(())
}

fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    metadata.file_type().is_symlink()
}

fn open_regular(path: &Path) -> Result<File, PrepareError> {
    check_directory(path.parent().ok_or(PrepareError::Path)?)?;
    check_regular(&fs::symlink_metadata(path)?)?;
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.read(true).open(path)?;
    check_regular(&file.metadata()?)?;
    Ok(file)
}

fn check_regular(metadata: &Metadata) -> Result<(), PrepareError> {
    if !metadata.is_file() || is_link(metadata) {
        return Err(PrepareError::Path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(PrepareError::Path);
        }
    }
    Ok(())
}

fn open_readonly(path: &Path) -> Result<File, PrepareError> {
    let file = open_regular(path)?;
    #[cfg(windows)]
    recovery::file_identity(&file).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            PrepareError::Path
        } else {
            error.into()
        }
    })?;
    if !file.metadata()?.permissions().readonly() {
        return Err(PrepareError::Path);
    }
    Ok(file)
}

fn same_file(first: &File, second: &File) -> io::Result<bool> {
    Ok(recovery::file_identity(first)? == recovery::file_identity(second)?)
}

fn entry_exists(path: &Path) -> Result<bool, PrepareError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn exclusive_create_error(error: io::Error) -> PrepareError {
    if error.kind() == io::ErrorKind::AlreadyExists {
        PrepareError::Occupied
    } else {
        error.into()
    }
}

#[cfg(unix)]
fn create_slot_directory(parent: &File, path: &Path) -> Result<(), PrepareError> {
    use std::os::{fd::AsFd, unix::ffi::OsStrExt};
    let leaf = path.file_name().ok_or(PrepareError::Path)?;
    let leaf = std::ffi::CString::new(leaf.as_bytes()).map_err(|_| PrepareError::Path)?;
    crate::unix_ffi::mkdirat(parent.as_fd(), &leaf, 0o700).map_err(exclusive_create_error)
}

#[cfg(windows)]
fn create_slot_directory(_parent: &File, path: &Path) -> Result<(), PrepareError> {
    fs::create_dir(path).map_err(exclusive_create_error)
}

#[cfg(unix)]
fn create_new(dir: &File, path: &Path, role: PreparationLeaf) -> Result<File, PrepareError> {
    use std::os::fd::AsFd;
    path_text(&path.join(role.name()))?;
    let name = std::ffi::CString::new(role.name()).map_err(|_| PrepareError::Path)?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    crate::unix_ffi::openat_create(dir.as_fd(), &name, flags, 0o600)
        .map(File::from)
        .map_err(exclusive_create_error)
}

#[cfg(windows)]
fn create_new(_dir: &File, path: &Path, role: PreparationLeaf) -> Result<File, PrepareError> {
    let path = path.join(role.name());
    path_text(&path)?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(exclusive_create_error)
}

fn write_claimed(
    mut file: File,
    bytes: &[u8],
    pin: ArtifactPin,
    read_only: bool,
) -> Result<File, PrepareError> {
    file.write_all(bytes)?;
    if read_only {
        let mut permissions = file.metadata()?.permissions();
        permissions.set_readonly(true);
        file.set_permissions(permissions)?;
    }
    file.sync_all()?;
    file.rewind()?;
    verify_pin(pin, &mut file, pin.size)?;
    Ok(file)
}

#[cfg(unix)]
fn sync_dir(directory: &File) -> io::Result<()> {
    directory.sync_all()
}

#[cfg(windows)]
fn sync_dir(directory: &File) -> io::Result<()> {
    // Windows exercises portable fixtures only.
    directory.metadata().map(|_| ())
}

fn image_size(file: &mut (impl Read + Seek), backing: Option<&str>) -> Result<u64, PrepareError> {
    let mut header = vec![0; CLUSTER];
    file.rewind()?;
    file.read_exact(&mut header)?;
    inspect_header_name(&header, backing).map_err(|_| PrepareError::Image)
}

fn verify_pin(pin: ArtifactPin, reader: impl Read, limit: u64) -> Result<(), PrepareError> {
    if pin.size == 0 || pin.size > limit {
        return Err(PrepareError::Bounds);
    }
    if !pin.verify(reader, limit)? {
        return Err(PrepareError::PinMismatch);
    }
    Ok(())
}

fn pin_file(file: &mut File, limit: u64) -> Result<ArtifactPin, PrepareError> {
    use sha2::{Digest, Sha256};
    file.rewind()?;
    let mut digest = Sha256::new();
    let size = io::copy(&mut file.take(limit.saturating_add(1)), &mut digest)?;
    if size != limit {
        return Err(PrepareError::Bounds);
    }
    Ok(ArtifactPin {
        size,
        sha256: digest.finalize().into(),
    })
}

#[cfg(test)]
pub(in crate::vm) mod tests;
