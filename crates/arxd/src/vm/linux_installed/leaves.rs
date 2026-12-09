//! The service's registry of held attempt leaves and duplicate child pidfds (alignment §2: the
//! service seals a remote closure only with "its own held leaf directory descriptor … with
//! identity equal to `rec.host_actor_leaf.{2,3}`" and "a service-held duplicate of the original
//! pidfd, passed by `SCM_RIGHTS` at birth registration").
//!
//! The actor passes the leaf directory with its `Reserve` and the child pidfd with its
//! `BirthRecorded` journal call. The service registers neither on the actor's word: the leaf
//! must be a cgroup2 directory with exactly the reserved identity, and the pidfd must name a
//! child of the kernel-observed original actor whose `birth_id(pid, start)` is the recorded
//! child and which is a member of the registered leaf right now (read through the service's own
//! leaf descriptor). The registry is bounded; overflow refuses, which keeps the charge.
#![forbid(unsafe_code)]

use super::kernel::{birth_id, leaf_members, read_at, stat_fields, status_field};
use crate::vm::{Id, linux_test_admission::native::AttemptRecord, paths::FileIdentity};
use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use std::{
    collections::HashMap,
    fs::File,
    os::fd::{AsRawFd, OwnedFd},
    sync::{Mutex, MutexGuard, PoisonError},
};

/// Most attempts with held descriptors at once.
const HELD_MAX: usize = 64;

/// `(installation, operation)` of one guest attempt record.
pub(super) type LeafKey = (Id, Id);

struct Held {
    leaf: OwnedFd,
    pidfd: Option<OwnedFd>,
}

/// Service-held leaf and pidfd duplicates for one actor session.
pub(crate) struct LeafRegistry {
    actor_pid: u32,
    filesystem: i64,
    held: Mutex<HashMap<LeafKey, Held>>,
}

impl LeafRegistry {
    /// `actor_pid` is the original actor's pid as the service observed it at enrollment.
    pub(crate) fn new(actor_pid: u32) -> Self {
        Self::with_filesystem(actor_pid, libc::CGROUP2_SUPER_MAGIC)
    }

    /// `filesystem` is the `f_type` every registered leaf must live on (cgroup2 in production).
    pub(super) fn with_filesystem(actor_pid: u32, filesystem: i64) -> Self {
        Self {
            actor_pid,
            filesystem,
            held: Mutex::default(),
        }
    }

    fn held(&self) -> MutexGuard<'_, HashMap<LeafKey, Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The descriptor is a directory on the leaf filesystem with exactly `identity`.
    pub(super) fn leaf_matches(&self, fd: &OwnedFd, identity: FileIdentity) -> bool {
        let same = rfs::fstat(fd).is_ok_and(|st| {
            FileType::from_raw_mode(st.st_mode) == FileType::Directory
                && (st.st_dev, u128::from(st.st_ino).to_le_bytes())
                    == (identity.volume, identity.file)
        });
        same && rfs::fstatfs(fd).is_ok_and(|fs| fs.f_type == self.filesystem)
    }

    /// Registers the reserved leaf of a new record; refuses a second leaf or overflow.
    pub(super) fn register_leaf(&self, key: LeafKey, identity: FileIdentity, fd: OwnedFd) -> bool {
        let mut held = self.held();
        if !self.leaf_matches(&fd, identity) || held.contains_key(&key) || held.len() >= HELD_MAX {
            return false;
        }
        held.insert(
            key,
            Held {
                leaf: fd,
                pidfd: None,
            },
        );
        true
    }

    /// Before `BirthRecorded(child)`: the pidfd names the original actor's child born as
    /// `child`, alive and a member of the leaf registered for `key`.
    pub(super) fn pidfd_matches(&self, key: LeafKey, child: Id, fd: &OwnedFd) -> bool {
        let held = self.held();
        let Some(entry) = held.get(&key).filter(|h| h.pidfd.is_none()) else {
            return false;
        };
        let Ok(leaf) = entry.leaf.try_clone().map(File::from) else {
            return false;
        };
        let Some(pid) = pidfd_pid(fd) else {
            return false;
        };
        let born = proc_stat(pid).is_some_and(|(parent, start)| {
            parent == self.actor_pid && birth_id(pid, start) == child
        });
        born && leaf_members(&leaf).is_ok_and(|m| m == [pid]) && pidfd_pid(fd) == Some(pid)
    }

    /// Registers the checked pidfd duplicate with its record's leaf.
    pub(super) fn register_pidfd(&self, key: LeafKey, fd: OwnedFd) -> bool {
        match self.held().get_mut(&key) {
            Some(entry) if entry.pidfd.is_none() => {
                entry.pidfd = Some(fd);
                true
            }
            _ => false,
        }
    }

    /// The service's own descriptors for `rec`, re-checked against its recorded leaf identity.
    pub(super) fn witness(&self, rec: &AttemptRecord) -> Option<(OwnedFd, Option<OwnedFd>)> {
        let held = self.held();
        let entry = held.get(&(rec.installation, rec.operation_id()))?;
        let (_, _, volume, file) = rec.host_actor_leaf;
        self.leaf_matches(&entry.leaf, FileIdentity { volume, file })
            .then_some(())?;
        let pidfd = match &entry.pidfd {
            Some(p) => Some(p.try_clone().ok()?),
            None => None,
        };
        Some((entry.leaf.try_clone().ok()?, pidfd))
    }

    /// Releases a sealed attempt's descriptors.
    pub(super) fn forget(&self, key: LeafKey) {
        self.held().remove(&key);
    }
}

/// `(parent, start ticks)` of a live process.
fn proc_stat(pid: u32) -> Option<(u32, u64)> {
    let dir = File::from(
        rfs::open(
            format!("/proc/{pid}"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?,
    );
    stat_fields(&read_at(&dir, "stat").ok()?)
}

/// The pid a pidfd names (`Pid:` in its fdinfo; `-1` once the process has exited).
fn pidfd_pid(fd: &OwnedFd) -> Option<u32> {
    let fdinfo = File::from(
        rfs::open(
            "/proc/self/fdinfo",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?,
    );
    let text = read_at(&fdinfo, &fd.as_raw_fd().to_string()).ok()?;
    status_field(&text, "Pid:")?.parse().ok()
}

#[cfg(test)]
#[path = "tests/leaves.rs"]
mod tests;
