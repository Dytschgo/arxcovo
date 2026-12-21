//! Read-only trim policy evidence from the pinned mount unit and running host.
#![forbid(unsafe_code)]

pub(in crate::vm::linux_storage::native) mod subjects;
mod systemd;

pub(in crate::vm::linux_storage::native) use systemd::TrimCache;

use crate::service::{
    launch::eligibility::EligibilitySource, linux_test_installed::launch::observer::Reader,
};
use std::sync::Arc;

use self::{
    subjects::{TrimSubject, TrimSubjects},
    systemd::Manager,
};
use crate::vm::{
    Id,
    linux_storage::{
        NativeRefusal, UNKNOWN,
        native::{
            directory_identity,
            provisioning::{
                mounts::{MountSource, QuotaMount, QuotaViewPin, ext4_mount, legacy_mount},
                trim::{TrimAccess, TrimEvidence, TrimPolicy},
            },
            resolve_directory,
        },
    },
    runtime::fresh_observation,
};
use rustix::fs::{self, FileType, Mode, OFlags, ResolveFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    time::Instant,
};

const MOUNT_UNIT_LIMIT: u64 = 64 * 1024;
const TRIM_UNITS: [&str; 2] = ["fstrim.timer", "fstrim.service"];

pub(in crate::vm::linux_storage::native) struct StockTrimPolicy {
    workspace: (
        crate::vm::linux_storage::DirectoryIdentity,
        std::path::PathBuf,
    ),
    mount_unit: String,
    unit_sha256: [u8; 32],
    revision: Id,
    mounts: MountSource,
    quota_view: OwnedFd,
    quota_pin: QuotaViewPin,
    subjects: TrimSubjects,
    remote: Option<Arc<Reader>>,
    cache: TrimCache,
}

impl StockTrimPolicy {
    /// Keep the verified snapshot in the caller, which outlives this policy.
    pub(in crate::vm::linux_storage::native) fn with_cache(mut self, cache: TrimCache) -> Self {
        self.cache = cache;
        self
    }

    /// P0 samples on behalf of the authenticated supervisor. Keep the
    /// same read-only eligibility cell across the entire observation.
    pub(in crate::vm::linux_storage::native) fn for_supervisor(
        mut self,
        reader: Arc<Reader>,
    ) -> Self {
        self.subjects.supervisor = Some(reader.main());
        self.remote = Some(reader);
        self
    }

    /// The custody inventory supplies the held proc directories for the live
    /// actor, storage workers and every workload. At P0 it supplies only the
    /// roles started so far. The service checks its own threads independently.
    pub(in crate::vm::linux_storage::native) fn new(
        workspace: (
            crate::vm::linux_storage::DirectoryIdentity,
            std::path::PathBuf,
        ),
        mount_unit: String,
        unit_sha256: [u8; 32],
        revision: Id,
        mounts: MountSource,
        (quota_view, quota_pin): (OwnedFd, QuotaViewPin),
        subjects: impl Fn() -> Result<Vec<TrimSubject>, NativeRefusal> + Send + Sync + 'static,
    ) -> Result<Self, NativeRefusal> {
        if !systemd::unit_name(&mount_unit, ".mount")
            || unit_sha256 == [0; 32]
            || revision == [0; 16]
            || !quota_pin.path.is_absolute()
            || directory_identity(quota_view.as_fd())? != quota_pin.identity
        {
            return Err(UNKNOWN);
        }
        Ok(Self {
            workspace,
            mount_unit,
            unit_sha256,
            revision,
            mounts,
            quota_view,
            quota_pin,
            subjects: TrimSubjects::new(subjects),
            remote: None,
            cache: TrimCache::default(),
        })
    }
}

impl TrimPolicy for StockTrimPolicy {
    fn mountinfo(&self) -> Result<Vec<u8>, NativeRefusal> {
        self.mounts.read()
    }

    fn observe(&self, workspace: BorrowedFd<'_>) -> Result<TrimEvidence, NativeRefusal> {
        let started = Instant::now();
        let identity = directory_identity(workspace)?;
        let legacy = legacy_mount(workspace)?;
        let quota = self.quota_mount(workspace)?;
        let live = ext4_mount(&self.mountinfo()?, legacy, identity.device, Some(quota))?;
        if live.read_only || live.path != self.workspace.1.as_os_str().as_encoded_bytes() {
            return Err(UNKNOWN);
        }
        let manager = Manager::new(started)?;
        let verify_unit = || {
            manager.mount_unit(&self.mount_unit, &live.path, |path| {
                validate_unit(
                    &read_unit_file(path, &self.mount_unit, MOUNT_UNIT_LIMIT)?,
                    self.unit_sha256,
                )
            })
        };
        verify_unit()?;
        manager.require_disabled(&TRIM_UNITS)?;
        let inspect = |state, main| {
            let subjects = self.subjects.require_confined(state, main)?;
            // One snapshot, read now or proved still current, between two
            // equal configuration brackets. See systemd::stability.
            manager.stable_trim_snapshot_cached(&live.path, &self.cache)?;
            if subjects != self.subjects.require_confined(state, main)? {
                return Err(UNKNOWN);
            }
            Ok(())
        };
        if let Some(reader) = &self.remote {
            crate::service::launch::eligibility::bracket(Some(reader.as_ref()), |state| {
                Ok(inspect(state, reader.main()))
            })
            .map_err(|_| UNKNOWN)??;
        } else {
            subjects::bracket(
                crate::service::linux_test_installed::launch::eligibility_source(),
                inspect,
            )?;
        }
        manager.require_disabled(&TRIM_UNITS)?;
        verify_unit()?;
        let again = ext4_mount(
            &self.mountinfo()?,
            legacy,
            identity.device,
            Some(self.quota_mount(workspace)?),
        )?;
        if identity != directory_identity(workspace)? || again.path != live.path || again.read_only
        {
            return Err(UNKNOWN);
        }
        fresh_observation(started, Instant::now(), UNKNOWN)?;
        Ok(TrimEvidence {
            workspace: identity,
            revision: self.revision,
            configured_nodiscard: true,
            scheduled: TrimAccess::Excluded,
            explicit: TrimAccess::Excluded,
        })
    }

    fn quota_mount(&self, workspace: BorrowedFd<'_>) -> Result<QuotaMount<'_>, NativeRefusal> {
        if directory_identity(workspace)? != self.workspace.0 {
            return Err(UNKNOWN);
        }
        self.quota_pin
            .observe(self.quota_view.as_fd(), self.workspace.0)
    }
}

fn read_unit_file(path: &Path, name: &str, limit: u64) -> Result<Vec<u8>, NativeRefusal> {
    let parent = path.parent().ok_or(UNKNOWN)?;
    if path.file_name().and_then(|leaf| leaf.to_str()) != Some(name) {
        return Err(UNKNOWN);
    }
    let dir = resolve_directory(parent, true)?;
    let stat = fs::fstat(&dir).map_err(|_| UNKNOWN)?;
    if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
        return Err(UNKNOWN);
    }
    let file = fs::openat2(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    )
    .map_err(|_| UNKNOWN)?;
    let stat = fs::fstat(&file).map_err(|_| UNKNOWN)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err(UNKNOWN);
    }
    let mut bytes = Vec::new();
    let read = File::from(file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UNKNOWN)?;
    if u64::try_from(read).map_err(|_| UNKNOWN)? > limit {
        return Err(UNKNOWN);
    }
    Ok(bytes)
}

fn validate_unit(bytes: &[u8], expected: [u8; 32]) -> Result<(), NativeRefusal> {
    if <[u8; 32]>::from(Sha256::digest(bytes)) != expected {
        return Err(UNKNOWN);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| UNKNOWN)?;
    let mut mount = false;
    let mut seen = false;
    for line in text.lines().map(str::trim_ascii) {
        if line.starts_with(['#', ';']) {
            continue;
        }
        if line.ends_with('\\') || line.contains('\0') {
            return Err(UNKNOWN);
        }
        if line.starts_with('[') {
            mount = line == "[Mount]";
        } else if mount
            && let Some((key, value)) = line.split_once('=')
            && key.trim_ascii() == "Options"
        {
            let options = value.trim_ascii();
            if seen || !options.split(',').any(|s| s == "nodiscard") || !no_discard(options) {
                return Err(UNKNOWN);
            }
            seen = true;
        }
    }
    seen.then_some(()).ok_or(UNKNOWN)
}

// Live ext4 options may omit the default. The pinned file above must spell it out.
fn no_discard(options: &str) -> bool {
    options.split(',').all(|option| {
        let (key, value) = option.split_once('=').unzip();
        let name = key.unwrap_or(option);
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            && name != "discard"
            && value.is_none_or(|v| {
                name != "nodiscard"
                    && !v.is_empty()
                    && v.bytes().all(|b| b.is_ascii_graphic())
                    && !v.contains(['\\', '\'', '"', '='])
            })
    })
}

#[cfg(test)]
mod tests;
