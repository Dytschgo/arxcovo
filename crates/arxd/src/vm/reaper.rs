use super::{
    ExpiryClaim, Id, RecoveryClaim,
    paths::FileIdentity,
    runtime::{Quiesced, ReaperRuntime, StopDisposition},
};
use std::{
    collections::HashMap,
    future::Future,
    time::{Duration, Instant},
};

/// The production sweep cadence; MCP retry hints derive from it.
pub(crate) const PERIOD: Duration = Duration::from_secs(5);
const WORKER_BUDGET: Duration = Duration::from_secs(1);
const STOP_BUDGET: Duration = Duration::from_secs(2);
const ITEM_BUDGET: Duration = Duration::from_secs(4);

/// A false tick ends the runner. The foreground owns startup and cancellation.
pub trait ReaperTick: Send {
    fn next_tick(&mut self) -> impl Future<Output = bool> + Send;
}

pub struct MonotonicReaperTicks(tokio::time::Interval);

impl Default for MonotonicReaperTicks {
    fn default() -> Self {
        use tokio::time::{Instant, MissedTickBehavior, interval_at};
        let mut interval = interval_at(Instant::now() + PERIOD, PERIOD);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self(interval)
    }
}

impl ReaperTick for MonotonicReaperTicks {
    async fn next_tick(&mut self) -> bool {
        self.0.tick().await;
        true
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn monotonic_tick_starts_after_five_seconds_and_skips_missed_turns() {
    let mut ticks = MonotonicReaperTicks::default();
    assert!(
        tokio::time::timeout(Duration::from_secs(4), ticks.next_tick())
            .await
            .is_err()
    );
    tokio::time::advance(Duration::from_secs(12)).await;
    assert!(ticks.next_tick().await);
    assert!(
        tokio::time::timeout(Duration::from_millis(1), ticks.next_tick())
            .await
            .is_err()
    );
    assert!(ticks.next_tick().await);
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum CleanupKind {
    Build(Id),
    Staging { vm: Id, activity_id: i64 },
    Expiry { vm: Id, activity_id: i64 },
    Recovery { vm: Id, activity_id: i64 },
    Snapshot { vm: Id, generation: Id },
}

impl From<ExpiryClaim> for CleanupKind {
    fn from(claim: ExpiryClaim) -> Self {
        Self::Expiry {
            vm: claim.vm,
            activity_id: claim.activity_id,
        }
    }
}

impl From<RecoveryClaim> for CleanupKind {
    fn from(claim: RecoveryClaim) -> Self {
        Self::Recovery {
            vm: claim.vm,
            activity_id: claim.activity_id,
        }
    }
}

impl CleanupKind {
    pub(crate) fn subject(self) -> Id {
        match self {
            Self::Build(id)
            | Self::Staging { vm: id, .. }
            | Self::Expiry { vm: id, .. }
            | Self::Recovery { vm: id, .. }
            | Self::Snapshot { vm: id, .. } => id,
        }
    }

    pub(crate) fn vm(self) -> Option<Id> {
        (!matches!(self, Self::Build(_))).then(|| self.subject())
    }
}

/// One selected leaf. The claim and settlement re-reads compare every field,
/// including the durable leaf `state`. A leaf whose state changed after
/// selection, such as a staged copy leaf moving from `created` to
/// `identified`, aborts the claim with no effect and is reselected later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CleanupArtifact {
    pub generation: Id,
    pub role: String,
    pub key: Id,
    pub state: String,
    pub directory: Option<Id>,
    pub identity: Option<FileIdentity>,
    pub retain: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CleanupWork {
    pub kind: CleanupKind,
    pub pending_worker: Option<i64>,
    pub snapshot_phase: Option<String>,
    pub artifacts: Vec<CleanupArtifact>,
    pub accounted: bool,
    pub release_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReconcileOutcome {
    pub released: bool,
    pub disposed: bool,
}

/// Requires the exact generated slots, including each recorded directory and
/// file identity. A receipt from a fixture is never native custody authority.
pub(crate) trait ArtifactCustody {
    /// A read-only takeover following an exact, fenced no-owner observation.
    fn release_orphan(
        &self,
        _work: &CleanupWork,
        _deadline: Instant,
        _clock: &dyn Fn() -> super::ClockReading,
    ) -> bool {
        false
    }

    fn reconcile(&self, work: &CleanupWork, deadline: Instant) -> bool;
}

pub(super) struct ClosedCustody;

impl ArtifactCustody for ClosedCustody {
    fn reconcile(&self, _: &CleanupWork, _: Instant) -> bool {
        false
    }
}

#[derive(Default)]
pub(super) struct Sweeps {
    retries: HashMap<CleanupKind, (u32, Instant)>,
    workers: HashMap<Id, i64>,
}

impl Sweeps {
    pub fn prepare(
        &mut self,
        db: &rusqlite::Connection,
        items: &mut [CleanupWork],
    ) -> anyhow::Result<()> {
        use crate::store::vm as store;

        // Selection is capped. Remove only retired claims, including routes
        // superseded since the last attempt.
        for kind in self.retries.keys().copied().collect::<Vec<_>>() {
            if !items.iter().any(|work| work.kind == kind)
                && store::cleanup_work(db, kind)?.is_none()
            {
                self.clear_retry(kind);
            }
        }
        for vm in self.workers.keys().copied().collect::<Vec<_>>() {
            if !items.iter().any(|work| work.kind.vm() == Some(vm))
                && store::count(db, "SELECT count(*) FROM vm_instances WHERE id=?1", [vm])? == 0
            {
                self.workers.remove(&vm);
            }
        }
        for work in items {
            self.observe_worker(work);
        }
        Ok(())
    }

    pub fn observe_worker(&mut self, work: &mut CleanupWork) {
        if let Some(vm) = work.kind.vm() {
            if let Some(worker) = work.pending_worker {
                self.workers.insert(vm, worker);
            } else {
                // Caller settlement does not establish worker release.
                work.pending_worker = self.workers.get(&vm).copied();
            }
        }
    }

    pub fn due(&self, kind: CleanupKind, now: Instant) -> bool {
        self.retry_at(kind).is_none_or(|next| now >= next)
    }

    pub fn retry_at(&self, kind: CleanupKind) -> Option<Instant> {
        self.retries.get(&kind).map(|(_, next)| *next)
    }

    pub fn clear_retry(&mut self, kind: CleanupKind) {
        self.retries.remove(&kind);
    }

    pub fn settle(&mut self, work: &CleanupWork, now: Instant, confirmed: bool) {
        let kind = work.kind;
        if confirmed {
            self.retries.remove(&kind);
            if let Some(vm) = kind.vm() {
                self.workers.remove(&vm);
            }
        } else {
            let attempts = self.retries.get(&kind).map_or(0, |(n, _)| (*n + 1).min(4));
            let delay = Duration::from_secs((5 * (1 << attempts)).min(60));
            if let Some(next) = now.checked_add(delay) {
                self.retries.insert(kind, (attempts, next));
            }
        }
    }
}

pub(super) fn release(
    work: &CleanupWork,
    runtime: &impl ReaperRuntime,
    cutoff: Option<Instant>,
    pending_release: bool,
    mut orphan: impl FnMut(Instant) -> bool,
    now: impl Fn() -> Instant,
) -> (bool, Instant) {
    let start = now();
    let (Some(join_by), Some(stop_by), Some(finish_by)) = (
        start.checked_add(WORKER_BUDGET),
        start.checked_add(STOP_BUDGET),
        start.checked_add(ITEM_BUDGET),
    ) else {
        return (false, start);
    };
    let finish_by = cutoff.map_or(finish_by, |limit| limit.min(finish_by));
    let join_by = join_by.min(finish_by);
    let stop_by = stop_by.min(finish_by);
    if start >= finish_by {
        return (false, finish_by);
    }
    let released = match runtime.quiesce(work, join_by) {
        Quiesced::Offline => !pending_release,
        Quiesced::Orphaned => {
            pending_release
                && runtime.with_orphan_fence(work, &mut || now() < finish_by && orphan(finish_by))
        }
        Quiesced::OwnedTestJob
            if matches!(
                work.kind,
                CleanupKind::Expiry { .. } | CleanupKind::Recovery { .. }
            ) && now() < stop_by =>
        {
            let stopped =
                runtime.graceful_stop(work, stop_by) != StopDisposition::ChargedQuarantine;
            stopped
                || ((work.accounted || work.release_only)
                    && matches!(work.kind, CleanupKind::Expiry { .. })
                    && now() < finish_by
                    && runtime.force_reap(work, finish_by) != StopDisposition::ChargedQuarantine)
        }
        Quiesced::Unconfirmed | Quiesced::OwnedTestJob => false,
    };
    (released && now() < finish_by, finish_by)
}

pub(super) fn dispose(
    work: &CleanupWork,
    custody: &impl ArtifactCustody,
    released: bool,
    finish_by: Instant,
    now: impl Fn() -> Instant,
) -> ReconcileOutcome {
    let disposed = released
        && !work.release_only
        && work.accounted
        && now() < finish_by
        && custody.reconcile(work, finish_by);
    ReconcileOutcome { released, disposed }
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use crate::vm::{ArtifactEvidence, ArtifactSlot, paths::ArtifactPin};
    use anyhow::{Result, ensure};
    use sha2::{Digest, Sha256};
    use std::{
        fs, io,
        path::{Path, PathBuf},
    };

    /// A private fixture directory whose writers are controlled and joined by
    /// the test. Pathname deletion here does not qualify native handle custody.
    pub(crate) struct FixtureCustody {
        root: PathBuf,
        handle: fs::File,
        directory: FileIdentity,
    }

    impl FixtureCustody {
        pub(crate) fn open(root: &Path) -> Result<Self> {
            crate::config::checked_path(root)?;
            let handle = open(root, true, false)?;
            let directory = identity(&handle, true)?;
            Ok(Self {
                root: root.to_path_buf(),
                handle,
                directory,
            })
        }

        pub(crate) fn path(&self, role: &str, key: Id) -> PathBuf {
            self.root.join(format!("{role}-{}", hex::encode(key)))
        }

        pub(crate) fn stage(&self, slot: ArtifactSlot, bytes: &[u8]) -> Result<ArtifactEvidence> {
            use std::io::Write;
            let path = self.path(slot.role, slot.key);
            fs::File::create_new(&path)?.write_all(bytes)?;
            let file = open(&path, false, true)?;
            Ok(ArtifactEvidence {
                identity: identity(&file, false)?,
                directory: self.directory.file,
                pin: ArtifactPin {
                    size: bytes.len() as u64,
                    sha256: Sha256::digest(bytes).into(),
                },
            })
        }

        /// Read fixture bytes and their identity from the same read-only handle.
        pub(crate) fn read(
            &self,
            slot: ArtifactSlot,
            limit: u64,
        ) -> Result<(ArtifactEvidence, Vec<u8>)> {
            use std::io::Read;

            self.check_directory()?;
            let path = self.path(slot.role, slot.key);
            crate::config::checked_path(&path)?;
            let file = open(&path, false, true)?;
            let identity = identity(&file, false)?;
            ensure!(
                identity.volume == self.directory.volume,
                "fixture volume changed"
            );
            let read_limit = limit
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("invalid fixture read limit"))?;
            let mut bytes = Vec::new();
            file.take(read_limit).read_to_end(&mut bytes)?;
            let size = bytes.len() as u64;
            ensure!(size <= limit, "fixture contents exceed read limit");
            let evidence = ArtifactEvidence {
                identity,
                directory: self.directory.file,
                pin: ArtifactPin {
                    size,
                    sha256: Sha256::digest(&bytes).into(),
                },
            };
            Ok((evidence, bytes))
        }

        fn check_directory(&self) -> Result<()> {
            crate::config::checked_path(&self.root)?;
            ensure!(
                identity(&self.handle, true)? == self.directory
                    && identity(&open(&self.root, true, false)?, true)? == self.directory,
                "fixture directory changed"
            );
            Ok(())
        }

        fn check(&self, slot: &CleanupArtifact) -> Result<(FileIdentity, bool)> {
            ensure!(
                matches!(
                    slot.role.as_str(),
                    "disk"
                        | "vars"
                        | "seed"
                        | "verification_overlay"
                        | "static_disk"
                        | "static_vars"
                ),
                "unknown fixture role"
            );
            let recorded = slot
                .identity
                .ok_or_else(|| anyhow::anyhow!("unidentified fixture slot"))?;
            self.check_directory()?;
            ensure!(
                slot.directory == Some(self.directory.file)
                    && recorded.volume == self.directory.volume,
                "unexpected fixture directory evidence"
            );
            let path = self.path(&slot.role, slot.key);
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    crate::config::checked_path(&path)?;
                    ensure!(
                        identity(&open(&path, false, true)?, false)? == recorded,
                        "fixture file changed"
                    );
                    Ok((recorded, true))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound && !slot.retain => {
                    Ok((recorded, false))
                }
                Err(error) => Err(error.into()),
            }
        }

        fn prove_absent(&self, identities: &[FileIdentity], deadline: Instant) -> Result<()> {
            if identities.is_empty() {
                return Ok(());
            }
            // This walk is evidence only. Deletion uses the exact role paths.
            // Refuse on an incomplete scan, including links or volume changes.
            let mut directories = vec![self.root.clone()];
            let mut remaining = 256usize;
            while let Some(directory) = directories.pop() {
                ensure!(
                    Instant::now() < deadline,
                    "fixture absence deadline exceeded"
                );
                crate::config::checked_path(&directory)?;
                let handle = open(&directory, true, false)?;
                let directory_id = identity(&handle, true)?;
                ensure!(
                    directory_id.volume == self.directory.volume
                        && (directory != self.root || directory_id == self.directory),
                    "fixture directory changed"
                );
                for entry in fs::read_dir(&directory)? {
                    ensure!(
                        remaining > 0 && Instant::now() < deadline,
                        "fixture absence scan exceeded its budget"
                    );
                    remaining -= 1;
                    let entry = entry?;
                    let path = entry.path();
                    let kind = entry.file_type()?;
                    crate::config::checked_path(&path)?;
                    if kind.is_dir() {
                        directories.push(path);
                    } else if kind.is_file() {
                        let actual = identity(&open(&path, false, false)?, false)?;
                        ensure!(
                            !identities.contains(&actual),
                            "fixture artifact identity remains reachable"
                        );
                    }
                }
            }
            Ok(())
        }

        fn remove(&self, work: &CleanupWork, deadline: Instant) -> Result<()> {
            let mut missing = Vec::new();
            let mut disposed = Vec::new();
            for slot in &work.artifacts {
                ensure!(Instant::now() < deadline, "fixture proof deadline exceeded");
                let (recorded, present) = self.check(slot)?;
                if !slot.retain {
                    disposed.push(recorded);
                    if !present {
                        missing.push(recorded);
                    }
                }
            }
            self.prove_absent(&missing, deadline)?;
            for slot in work.artifacts.iter().filter(|slot| !slot.retain) {
                ensure!(
                    Instant::now() < deadline,
                    "fixture removal deadline exceeded"
                );
                if self.check(slot)?.1 {
                    fs::remove_file(self.path(&slot.role, slot.key))?;
                }
                ensure!(!self.check(slot)?.1, "fixture file still present");
            }
            self.prove_absent(&disposed, deadline)?;
            #[cfg(unix)]
            self.handle.sync_all()?;
            Ok(())
        }
    }

    impl ArtifactCustody for FixtureCustody {
        fn reconcile(&self, work: &CleanupWork, deadline: Instant) -> bool {
            self.remove(work, deadline).is_ok()
        }
    }

    fn open(path: &Path, directory: bool, exclusive: bool) -> io::Result<fs::File> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = exclusive;
            let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
            options.custom_flags(if directory {
                flags | libc::O_DIRECTORY
            } else {
                flags
            });
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::*;
            let directory_flag = if directory {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            };
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | directory_flag);
            options.share_mode(if exclusive {
                0
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            });
        }
        options.open(path)
    }

    fn id(value: u64) -> Id {
        let mut id = [0; 16];
        id[8..].copy_from_slice(&value.to_be_bytes());
        id
    }

    #[cfg(unix)]
    fn identity(file: &fs::File, directory: bool) -> Result<FileIdentity> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        ensure!(
            if directory {
                metadata.is_dir()
            } else {
                metadata.is_file() && metadata.nlink() == 1
            },
            "invalid fixture object"
        );
        Ok(FileIdentity {
            volume: metadata.dev(),
            file: id(metadata.ino()),
        })
    }

    #[cfg(windows)]
    fn identity(file: &fs::File, directory: bool) -> Result<FileIdentity> {
        use std::os::windows::io::AsHandle;
        use windows_sys::Win32::Storage::FileSystem::*;
        let handle = file.as_handle();
        // The borrowed handle remains open for the synchronous query.
        let info = if crate::win32::file_type(handle) == FILE_TYPE_DISK {
            crate::win32::file_information(handle)
        } else {
            None
        };
        ensure!(info.is_some(), "invalid fixture handle");
        let info = info.expect("disk file information");
        ensure!(
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory
                && (directory || info.nNumberOfLinks == 1),
            "invalid fixture object"
        );
        let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok(FileIdentity {
            volume: u64::from(info.dwVolumeSerialNumber),
            file: id(index),
        })
    }
}

#[cfg(test)]
mod reaper_tests;
