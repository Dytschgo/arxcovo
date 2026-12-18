//! Contract 6 (ADR 0100 X06 addendum): the qualifier watchdog's attribution slot and its
//! deadline sequence. The slot is keyed by the attempt. Right after `clone3` returns, and before
//! `Go`, the native host publishes a duplicate of the original pidfd and the child's
//! `ProcessKey` into it. Its reap exclusion is shared with the host's sole waiter, so the
//! original cannot be reaped, and its PID cannot be reused, while the watchdog samples. The
//! leaf's `cgroup.kill` is written only when the leaf provably holds exactly the original; any
//! other result latches the sticky foreign flag and signals only the original pidfd. Every path
//! here is **unverified on real hardware**.
#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::{self, Write},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::OFlags,
    process::{Pid, Signal, pidfd_send_signal},
};

use super::{
    leaf::{Members, members_fd},
    process::{pid_directory, read_stat},
};
use crate::vm::{
    linux_cgroup_controls::open_component,
    linux_kvm_worker::{AttemptId, ProcessKey},
};

/// The original child's duplicate pidfd and identity.
struct Original {
    pidfd: OwnedFd,
    key: ProcessKey,
}

/// One attempt's attribution slot, shared by the native host and its watchdog thread.
pub(in crate::vm) struct WatchSlot {
    attempt: AttemptId,
    procfs: File,
    original: Mutex<Option<Original>>,
    exclusion: Mutex<()>,
    foreign: Arc<AtomicBool>,
    retired: AtomicBool,
}

/// What the deadline sequence did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum Fired {
    /// The attempt settled first; nothing was sampled or signalled.
    Retired,
    /// No birth was attributable; the leaf was only sampled.
    Unattributed,
    /// The leaf provably held exactly the original; its `cgroup.kill` was written.
    Killed,
    /// Exclusivity was uncertain: the leaf is quarantined and only the original was signalled.
    Contained,
    /// The leaf was empty and the original had already exited.
    Gone,
}

impl WatchSlot {
    pub(super) fn new(attempt: AttemptId, procfs: File, foreign: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            attempt,
            procfs,
            original: Mutex::new(None),
            exclusion: Mutex::new(()),
            foreign,
            retired: AtomicBool::new(false),
        })
    }

    pub(in crate::vm) fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// Publish the original child once. A key for another attempt, or a second different
    /// birth, refuses and leaves the first publication in place.
    pub(super) fn publish(&self, pidfd: BorrowedFd<'_>, key: ProcessKey) -> bool {
        if key.attempt != self.attempt {
            return false;
        }
        let mut original = self.original.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(previous) = original.as_ref() {
            return previous.key == key;
        }
        let Ok(pidfd) = pidfd.try_clone_to_owned() else {
            return false;
        };
        *original = Some(Original { pidfd, key });
        true
    }

    /// The host's waiter takes the reap exclusion without waiting. `None` means the watchdog
    /// holds it, and the waiter answers `Pending` for this tick.
    pub(super) fn try_exclude(&self) -> Option<MutexGuard<'_, ()>> {
        match self.exclusion.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// The attempt settled: a later deadline neither samples nor signals.
    pub(super) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    /// The deadline sequence against the held leaf.
    pub(in crate::vm) fn fire(&self, leaf: &File) -> Fired {
        let _exclusion = self
            .exclusion
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.retired.load(Ordering::Acquire) {
            return Fired::Retired;
        }
        let original = self.original.lock().unwrap_or_else(PoisonError::into_inner);
        let facts = Kernel {
            leaf,
            procfs: &self.procfs,
            foreign: &self.foreign,
            pidfd: original.as_ref().map(|original| original.pidfd.as_fd()),
        };
        sequence(
            &facts,
            &self.foreign,
            original.as_ref().map(|original| original.key),
        )
    }
}

/// The facts the deadline sequence samples, behind a trait so the ordering is testable.
pub(super) trait Facts {
    fn members(&self, pid: Option<u32>) -> io::Result<Members>;
    /// The held pidfd is live and the PID's procfs start time equals the key's.
    fn identity(&self, key: &ProcessKey) -> bool;
    /// The original has not exited. An unreadable pidfd counts as live.
    fn live(&self) -> bool;
    fn kill_leaf(&self) -> io::Result<()>;
    /// `pidfd_send_signal(original, SIGKILL)`, ignoring `ESRCH`.
    fn signal_original(&self);
}

/// ADR 0100 X06 contract 6, deadline steps 1-4. The caller holds the reap exclusion.
pub(super) fn sequence(facts: &impl Facts, foreign: &AtomicBool, key: Option<ProcessKey>) -> Fired {
    let latch = || foreign.store(true, Ordering::Release);
    let Some(key) = key else {
        if facts.members(None).ok() != Some(Members::Empty) {
            latch();
        }
        return Fired::Unattributed;
    };
    let first = facts.members(Some(key.pid));
    if matches!(first, Ok(Members::Empty)) && !facts.live() {
        return Fired::Gone;
    }
    let proven = matches!(first, Ok(Members::Exact))
        && facts.identity(&key)
        && facts.members(Some(key.pid)).ok() == Some(Members::Exact)
        && !foreign.load(Ordering::Acquire)
        && facts.identity(&key);
    if proven && facts.kill_leaf().is_ok() {
        return Fired::Killed;
    }
    latch();
    facts.signal_original();
    Fired::Contained
}

fn pidfd_live(pidfd: BorrowedFd<'_>) -> io::Result<bool> {
    let mut watch = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    Ok(poll(&mut watch, Some(&Timespec::default()))? == 0)
}

struct Kernel<'a> {
    leaf: &'a File,
    procfs: &'a File,
    foreign: &'a AtomicBool,
    pidfd: Option<BorrowedFd<'a>>,
}

impl Facts for Kernel<'_> {
    fn members(&self, pid: Option<u32>) -> io::Result<Members> {
        members_fd(self.leaf, self.foreign, pid)
    }

    fn identity(&self, key: &ProcessKey) -> bool {
        let Some(pidfd) = self.pidfd else {
            return false;
        };
        let Some(pid) = i32::try_from(key.pid).ok().and_then(Pid::from_raw) else {
            return false;
        };
        pidfd_live(pidfd).ok() == Some(true)
            && pid_directory(self.procfs, pid)
                .and_then(|dir| read_stat(&dir))
                .is_ok_and(|stat| stat.start == key.start_ticks)
            && pidfd_live(pidfd).ok() == Some(true)
    }

    fn live(&self) -> bool {
        self.pidfd
            .is_none_or(|pidfd| pidfd_live(pidfd).unwrap_or(true))
    }

    fn kill_leaf(&self) -> io::Result<()> {
        if self.foreign.load(Ordering::Acquire) {
            return Err(io::Error::other("foreign leaf"));
        }
        let mut kill = open_component(self.leaf, "cgroup.kill", OFlags::WRONLY)?;
        if kill.write(b"1")? != 1 {
            return Err(io::Error::other("short cgroup.kill write"));
        }
        Ok(())
    }

    fn signal_original(&self) {
        if let Some(pidfd) = self.pidfd {
            let _ = pidfd_send_signal(pidfd, Signal::KILL);
        }
    }
}

#[cfg(test)]
#[path = "tests/watch.rs"]
mod tests;
