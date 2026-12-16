//! Per-thread capability readback of the live custody inventory.
#![forbid(unsafe_code)]

use crate::service::{
    launch::eligibility::{self, EligibilitySource, State},
    unix::bootstrap,
};

use crate::{
    unix_ffi::storage,
    vm::linux_storage::{NativeRefusal, UNKNOWN, native::provisioning::kernel_text},
};
use rustix::fs::{self, Dir, Mode, OFlags, ResolveFlags};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

const MAX_PROCESSES: usize = 64;
const MAX_THREADS: usize = 256;
const MAX_STATUS: u64 = 16 * 1024;
const DIR: OFlags = OFlags::DIRECTORY;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::vm::linux_storage::native) enum TrimRole {
    Actor,
    Guest,
    WriterHelper,
    QuotaObserver,
}

/// A process identified by the authenticated custody roster. The roster
/// provider joins enrolled units and workload cgroups to these held proc
/// directories and refuses unrecognized, missing or unauthenticated roles.
pub(in crate::vm::linux_storage::native) struct TrimSubject {
    pub(in crate::vm::linux_storage::native) binding: UnitBinding,
    pub(in crate::vm::linux_storage::native) role: TrimRole,
    pub(in crate::vm::linux_storage::native) process: OwnedFd,
    pub(in crate::vm::linux_storage::native) uid: u32,
    pub(in crate::vm::linux_storage::native) gid: u32,
    pub(in crate::vm::linux_storage::native) claim_group: Option<u32>,
}

impl TrimSubject {
    fn accepts(&self, status: &str) -> bool {
        let group_matches = match self.role {
            TrimRole::Actor | TrimRole::Guest => self.claim_group.is_none(),
            TrimRole::WriterHelper | TrimRole::QuotaObserver => self
                .claim_group
                .is_some_and(|gid| gid != 0 && gid != self.gid),
        };
        group_matches
            && self.uid != 0
            && self.gid != 0
            && thread_ids(status, "Uid:", self.uid)
            && thread_ids(status, "Gid:", self.gid)
            && super::super::status_field(status, "Groups:").is_some_and(|groups| {
                let mut fields = groups.split_ascii_whitespace();
                match self.claim_group {
                    Some(gid) => {
                        fields.next().and_then(|field| field.parse().ok()) == Some(gid)
                            && fields.next().is_none()
                    }
                    None => fields.next().is_none(),
                }
            })
            && super::super::confined_status(status)
    }
}

type UnitBinding = (String, [u8; 16], u64, (u64, u64));
type Threads = BTreeMap<CString, u64>;
type ThreadProfiles = (Threads, Vec<(u64, u64)>);
type ProcessKey = (u64, u64, TrimRole, u32, u32, Option<u32>, UnitBinding);

#[derive(PartialEq, Eq)]
pub(super) struct SubjectSnapshot {
    service: ((u64, u64), String, ThreadProfiles),
    others: BTreeMap<ProcessKey, ThreadProfiles>,
}

pub(super) struct TrimSubjects {
    pub(super) supervisor: Option<u32>,
    others: Box<dyn Fn() -> Result<Vec<TrimSubject>, NativeRefusal> + Send + Sync>,
}

impl TrimSubjects {
    pub(super) fn new(
        others: impl Fn() -> Result<Vec<TrimSubject>, NativeRefusal> + Send + Sync + 'static,
    ) -> Self {
        Self {
            supervisor: None,
            others: Box::new(others),
        }
    }

    pub(super) fn require_confined(
        &self,
        state: State,
        main: u32,
    ) -> Result<SubjectSnapshot, NativeRefusal> {
        let pid = self.supervisor.unwrap_or_else(std::process::id);
        let source = self.supervisor.map_or_else(
            || "/proc/thread-self/cgroup".into(),
            |p| format!("/proc/{p}/cgroup"),
        );
        let cgroup = kernel_text(&source, libc::PROC_SUPER_MAGIC, 4096)?;
        if !cgroup.ends_with("/arxd.service/supervisor\n") {
            return Err(UNKNOWN);
        }
        let service = fs::open(
            format!("/proc/{pid}"),
            DIR | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| UNKNOWN)?;
        self.require_processes(|others| {
            require_proc(service.as_fd())?;
            let stat = fs::fstat(&service).map_err(|_| UNKNOWN)?;
            let threads = require_threads(service.as_fd(), Some(&cgroup), |tid, status| {
                supervisor_status(state, main, tid, status)
            })?;
            let main_name = CString::new(pid.to_string()).map_err(|_| UNKNOWN)?;
            if !threads.0.contains_key(&main_name) {
                return Err(UNKNOWN);
            }
            let service = ((stat.st_dev, stat.st_ino), cgroup.clone(), threads);
            let mut snapshot = BTreeMap::new();
            for process in others {
                let fd = process.process.as_fd();
                require_proc(fd)?;
                let threads = require_threads(
                    fd,
                    Some(&format!("0::{}\n", process.binding.0)),
                    |_, status| process.accepts(status),
                )?;
                snapshot.insert(process_key(process)?, threads);
            }
            Ok(SubjectSnapshot {
                service,
                others: snapshot,
            })
        })
    }

    fn require_processes<T>(
        &self,
        inspect: impl FnOnce(&[TrimSubject]) -> Result<T, NativeRefusal>,
    ) -> Result<T, NativeRefusal> {
        let others = (self.others)()?;
        let before = roster(&others)?;
        let evidence = inspect(&others)?;
        if before != roster(&(self.others)()?)? {
            return Err(UNKNOWN);
        }
        Ok(evidence)
    }
}

fn supervisor_status(state: State, main: u32, tid: u32, status: &str) -> bool {
    bootstrap::supervisor_status(status)
        || (eligibility::may_hold_setpcap(state, tid, main)
            && bootstrap::eligible_main_status(status))
}

/// An eligible activation supplies its authenticated slot for the whole bracket.
pub(super) fn bracket<T>(
    source: Option<&dyn EligibilitySource>,
    read: impl FnOnce(State, u32) -> Result<T, NativeRefusal>,
) -> Result<T, NativeRefusal> {
    let main = source.map_or(0, EligibilitySource::main);
    eligibility::bracket(source, |state| {
        let result = read(state, main);
        anyhow::ensure!(
            source.is_none_or(|slot| slot.main() == main && main == std::process::id()),
            "activation changed"
        );
        Ok(result)
    })
    .map_err(|_| UNKNOWN)?
}

fn thread_ids(status: &str, label: &str, expected: u32) -> bool {
    super::super::status_field(status, label).is_some_and(|value| {
        let mut ids = value.split_ascii_whitespace();
        (0..4).all(|_| ids.next().and_then(|id| id.parse().ok()) == Some(expected))
            && ids.next().is_none()
    })
}

fn process_key(subject: &TrimSubject) -> Result<ProcessKey, NativeRefusal> {
    let stat = fs::fstat(&subject.process).map_err(|_| UNKNOWN)?;
    Ok((
        stat.st_dev,
        stat.st_ino,
        subject.role,
        subject.uid,
        subject.gid,
        subject.claim_group,
        subject.binding.clone(),
    ))
}

fn roster(processes: &[TrimSubject]) -> Result<Vec<ProcessKey>, NativeRefusal> {
    if processes.len() > MAX_PROCESSES {
        return Err(UNKNOWN);
    }
    let mut identities: Vec<_> = processes
        .iter()
        .map(process_key)
        .collect::<Result<_, _>>()?;
    identities.sort_unstable();
    if identities
        .windows(2)
        .any(|pair| (pair[0].0, pair[0].1) == (pair[1].0, pair[1].1))
    {
        return Err(UNKNOWN);
    }
    Ok(identities)
}

fn require_threads(
    process: BorrowedFd<'_>,
    group: Option<&str>,
    accepts: impl Fn(u32, &str) -> bool,
) -> Result<ThreadProfiles, NativeRefusal> {
    let tasks = descendant(process, c"task", DIR)?;
    let mut profiles = Vec::new();
    let roster = require_thread_roster(tasks.as_fd(), |tid, task| {
        let read = |name: &CStr| {
            let file = descendant(task, name, OFlags::NONBLOCK)?;
            let mut text = String::new();
            let size = File::from(file)
                .take(MAX_STATUS + 1)
                .read_to_string(&mut text)
                .map_err(|_| UNKNOWN)?;
            if u64::try_from(size).map_err(|_| UNKNOWN)? > MAX_STATUS {
                return Err(UNKNOWN);
            }
            Ok(text)
        };
        let status = read(c"status")?;
        if !accepts(tid, &status) || (group.is_some() && Some(read(c"cgroup")?.as_str()) != group) {
            return Err(UNKNOWN);
        }
        profiles.push((
            super::super::capability(&status, "CapEff:").ok_or(UNKNOWN)?,
            super::super::capability(&status, "CapPrm:").ok_or(UNKNOWN)?,
        ));
        Ok(())
    })?;
    Ok((roster, profiles))
}

fn require_thread_roster(
    tasks: BorrowedFd<'_>,
    mut inspect: impl FnMut(u32, BorrowedFd<'_>) -> Result<(), NativeRefusal>,
) -> Result<Threads, NativeRefusal> {
    let before = threads(tasks)?;
    for (name, inode) in &before {
        let task = descendant(tasks, name, DIR)?;
        if fs::fstat(&task).map_err(|_| UNKNOWN)?.st_ino != *inode {
            return Err(UNKNOWN);
        }
        let tid = name
            .to_str()
            .ok()
            .and_then(|n| n.parse().ok())
            .filter(|n| *n != 0)
            .ok_or(UNKNOWN)?;
        inspect(tid, task.as_fd())?;
    }
    (before == threads(tasks)?).then_some(before).ok_or(UNKNOWN)
}

#[cfg(test)]
mod tests;

fn threads(tasks: BorrowedFd<'_>) -> Result<Threads, NativeRefusal> {
    let mut ids = BTreeMap::new();
    for item in Dir::read_from(tasks).map_err(|_| UNKNOWN)? {
        let item = item.map_err(|_| UNKNOWN)?;
        let name = item.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        if ids.len() >= MAX_THREADS
            || name.to_bytes().is_empty()
            || !name.to_bytes().iter().all(u8::is_ascii_digit)
            || ids.insert(name.to_owned(), item.ino()).is_some()
        {
            return Err(UNKNOWN);
        }
    }
    (!ids.is_empty()).then_some(ids).ok_or(UNKNOWN)
}

fn require_proc(fd: BorrowedFd<'_>) -> Result<(), NativeRefusal> {
    (storage::filesystem_type(fd).ok() == Some(libc::PROC_SUPER_MAGIC))
        .then_some(())
        .ok_or(UNKNOWN)
}

fn descendant(
    parent: BorrowedFd<'_>,
    name: &CStr,
    flags: OFlags,
) -> Result<OwnedFd, NativeRefusal> {
    fs::openat2(
        parent,
        name,
        flags | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| UNKNOWN)
}
