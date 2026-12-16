//! Join a fresh, authenticated process manifest to every live PID below the
//! enrolled cgroup v2 roots. Membership alone cannot assign a process a role.
#![forbid(unsafe_code)]

use super::super::peer;
mod producer;
use super::{Activation, Id, Role, TIMEOUT, UNCONFIRMED, sealed_bytes};
use crate::vm::linux_storage::native::stock::trim::subjects::{TrimRole, TrimSubject};
use anyhow::{Result, ensure};
pub(in super::super) use producer::Roster;
use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd},
    time::Instant,
};

const MAX: usize = 64;
const DIRECTORY: OFlags = OFlags::DIRECTORY
    .union(OFlags::PATH)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);
const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_SYMLINKS);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Census {
    groups: Vec<String>,
    processes: Vec<Process>,
}

/// The protected manager attests the executable and unit invocation at
/// each challenge. A DAC-restricted supervisor cannot open other users'
/// /proc/PID/exe or environ. Locally join to start time and kernel membership.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Process {
    pid: u32,
    start_ticks: u64,
    cgroup: String,
    invocation: Id,
    executable: (u64, u64),
    role: Option<TrimRole>,
    owner: (u32, u32),
    claim_group: Option<u32>,
}

pub(super) fn observe(
    activation: &Activation,
    roots: &[String],
    owner: (u32, u32),
) -> Result<Vec<TrimSubject>> {
    use crate::service::{launch::eligibility, linux_test_installed::launch};
    let source = launch::eligibility_source();
    eligibility::bracket(source, |_| {
        if let Some(source) = source {
            ensure!(
                source.main() == std::process::id()
                    && source
                        .binding()
                        .is_some_and(|b| b.invocation == activation.invocation),
                UNCONFIRMED
            );
        }
        observe_bound(activation, roots, owner)
    })
}

fn observe_bound(
    activation: &Activation,
    roots: &[String],
    owner: (u32, u32),
) -> Result<Vec<TrimSubject>> {
    let by = Instant::now() + TIMEOUT;
    let [manifest] = activation.request(Role::Census, by)?;
    let Census {
        groups,
        processes: enrolled,
    }: Census = serde_json::from_slice(&sealed_bytes(&manifest, 64 * 1024)?)?;
    ensure!(
        !roots.is_empty() && roots.len() <= MAX && (1..=MAX).contains(&enrolled.len()),
        UNCONFIRMED
    );
    let base = fs::openat2(
        fs::CWD,
        c"/sys/fs/cgroup",
        DIRECTORY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    ensure!(
        fs::fstatfs(&base)?.f_type == libc::CGROUP2_SUPER_MAGIC,
        UNCONFIRMED
    );
    let mut inventory = Inventory::default();
    // After M1 handover the workload directory is owner:0711. The
    // supervisor can search it but may not list its children. Join the
    // authenticated paths (including empty groups) to cgroup.stat instead.
    let paths = complete_paths(roots, &groups)?;
    for path in &paths {
        let group = fs::openat2(&base, &path[1..], DIRECTORY, Mode::empty(), BENEATH)?;
        inventory.visit(group.as_fd(), path)?;
    }
    for root in roots {
        let prefix = format!("{root}/");
        let expected = paths.iter().filter(|p| p.starts_with(&prefix)).count();
        let group = fs::openat2(&base, &root[1..], DIRECTORY, Mode::empty(), BENEATH)?;
        ensure!(
            descendants(&read(group.as_fd(), c"cgroup.stat")?)? == expected,
            UNCONFIRMED
        );
    }
    let subjects = join(enrolled, inventory.pids, activation.invocation, owner)?;
    activation.peer.check()?;
    ensure!(Instant::now() < by, UNCONFIRMED);
    Ok(subjects)
}

fn join(
    enrolled: Vec<Process>,
    pids: BTreeMap<u32, String>,
    invocation: Id,
    owner: (u32, u32),
) -> Result<Vec<TrimSubject>> {
    join_for(enrolled, pids, invocation, owner, std::process::id())
}

fn join_for(
    enrolled: Vec<Process>,
    mut pids: BTreeMap<u32, String>,
    invocation: Id,
    owner: (u32, u32),
    main: u32,
) -> Result<Vec<TrimSubject>> {
    ensure!(enrolled.len() == pids.len(), UNCONFIRMED);
    let mut others = Vec::new();
    let mut supervisor = false;
    for pin in enrolled {
        ensure!(
            pids.remove(&pin.pid).as_ref() == Some(&pin.cgroup)
                && pin.start_ticks != 0
                && pin.invocation != [0; 16]
                && pin.executable.1 != 0,
            UNCONFIRMED
        );
        let path = format!("/proc/{}", pin.pid);
        let process = fs::openat2(
            fs::CWD,
            path.as_str(),
            DIRECTORY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        ensure!(
            fs::fstatfs(&process)?.f_type == libc::PROC_SUPER_MAGIC
                && peer::start_ticks(&path)? == pin.start_ticks,
            UNCONFIRMED
        );
        let Some(role) = pin.role else {
            ensure!(
                !supervisor
                    && pin.pid == main
                    && pin.invocation == invocation
                    && pin.owner == (0, 0)
                    && pin.claim_group.is_none()
                    && pin.cgroup.ends_with("/arxd.service/supervisor"),
                UNCONFIRMED
            );
            let exe = fs::stat(format!("/proc/{main}/exe"))?;
            ensure!(pin.executable == (exe.st_dev, exe.st_ino), UNCONFIRMED);
            supervisor = true;
            continue;
        };
        ensure!(pin.pid != main && pin.invocation != invocation, UNCONFIRMED);
        if role == TrimRole::Actor {
            ensure!(
                pin.owner == owner && pin.cgroup.ends_with("/arxd.service/actor/process"),
                UNCONFIRMED
            );
        } else if role == TrimRole::Guest {
            ensure!(
                pin.cgroup.contains("/arxd.service/actor/workloads/"),
                UNCONFIRMED
            );
        }
        if matches!(role, TrimRole::WriterHelper | TrimRole::QuotaObserver) {
            ensure!(
                pin.owner == owner && peer::valid_unit(&pin.cgroup),
                UNCONFIRMED
            );
        }
        others.push(TrimSubject {
            role,
            process,
            uid: pin.owner.0,
            gid: pin.owner.1,
            claim_group: pin.claim_group,
            binding: (pin.cgroup, pin.invocation, pin.start_ticks, pin.executable),
        });
    }
    ensure!(supervisor && pids.is_empty(), UNCONFIRMED);
    Ok(others)
}

fn complete_paths<'a>(roots: &[String], groups: &'a [String]) -> Result<BTreeSet<&'a str>> {
    ensure!(
        groups.len() <= MAX * 4 && roots.iter().any(|root| root.ends_with("/arxd.service")),
        UNCONFIRMED
    );
    let mut paths = BTreeSet::new();
    for path in groups {
        let relative = path.strip_prefix('/').ok_or(UNCONFIRMED)?;
        ensure!(
            path.len() <= 1024
                && relative
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | ".."))
                && roots
                    .iter()
                    .filter(|root| path == *root
                        || path
                            .strip_prefix(root.as_str())
                            .is_some_and(|suffix| suffix.starts_with('/')))
                    .count()
                    == 1
                && paths.insert(path.as_str()),
            UNCONFIRMED
        );
    }
    ensure!(
        roots.iter().all(|root| paths.contains(root.as_str())),
        UNCONFIRMED
    );
    Ok(paths)
}

fn read(fd: BorrowedFd<'_>, name: &std::ffi::CStr) -> Result<String> {
    let file = fs::openat2(
        fd,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        BENEATH,
    )?;
    let mut text = String::new();
    ensure!(
        File::from(file).take(4097).read_to_string(&mut text)? <= 4096,
        UNCONFIRMED
    );
    Ok(text)
}

fn descendants(stat: &str) -> Result<usize> {
    let mut entries = stat
        .lines()
        .filter_map(|line| line.strip_prefix("nr_descendants "));
    let count = entries.next().ok_or(UNCONFIRMED)?.parse()?;
    ensure!(entries.next().is_none(), UNCONFIRMED);
    Ok(count)
}

#[derive(Default)]
struct Inventory {
    groups: BTreeSet<u64>,
    pids: BTreeMap<u32, String>,
}

impl Inventory {
    fn visit(&mut self, fd: BorrowedFd<'_>, path: &str) -> Result<()> {
        ensure!(
            self.groups.len() < MAX * 4
                && path.len() <= 1024
                && self.groups.insert(fs::fstat(fd)?.st_ino),
            UNCONFIRMED
        );
        self.include(path, &read(fd, c"cgroup.procs")?)
    }

    fn include(&mut self, path: &str, text: &str) -> Result<()> {
        for line in text.lines() {
            let pid = line.parse::<u32>()?;
            ensure!(
                pid != 0 && self.pids.len() < MAX && self.pids.insert(pid, path.into()).is_none(),
                UNCONFIRMED
            );
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn fixture(pid: u32, invocation: Id) -> Result<std::os::fd::OwnedFd> {
    let path = "/system.slice/arxd.service/supervisor";
    let exe = fs::stat(format!("/proc/{pid}/exe"))?;
    Census {
        groups: vec!["/system.slice/arxd.service".into(), path.into()],
        processes: vec![Process {
            pid,
            start_ticks: peer::start_ticks(&format!("/proc/{pid}"))?,
            cgroup: path.into(),
            invocation,
            executable: (exe.st_dev, exe.st_ino),
            role: None,
            owner: (0, 0),
            claim_group: None,
        }],
    }
    .seal()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_extra_and_unreadable_processes_refuse() {
        let mut inventory = Inventory::default();
        inventory.include("/role", "101\n202\n").unwrap();
        assert!(inventory.include("/other", "101\n").is_err());
        assert!(inventory.include("/other", "0\n").is_err());
        assert!(inventory.include("/other", "unknown\n").is_err());
        assert!(join(vec![], inventory.pids, [1; 16], (11, 12)).is_err());
    }

    #[test]
    fn census_joins_the_original_supervisor_process_and_unit() {
        let pid = std::process::id();
        let exe = fs::stat("/proc/self/exe").unwrap();
        let ticks = peer::start_ticks("/proc/self").unwrap();
        let path = "/system.slice/arxd.service/supervisor";
        let invocation = [5; 16];
        let observe = |start_ticks, unit, executable, seen| {
            let pin = Process {
                pid,
                start_ticks,
                cgroup: path.into(),
                invocation: seen,
                executable,
                role: None,
                owner: (0, 0),
                claim_group: None,
            };
            join(
                vec![pin],
                BTreeMap::from([(pid, String::from(unit))]),
                invocation,
                (1000, 1000),
            )
        };
        let image = (exe.st_dev, exe.st_ino);
        assert!(observe(ticks, path, image, invocation).is_ok());
        assert!(observe(ticks + 1, path, image, invocation).is_err());
        assert!(observe(ticks, "/other.service/supervisor", image, invocation).is_err());
        assert!(observe(ticks, path, (image.0, image.1 + 1), invocation).is_err());
        assert!(observe(ticks, path, image, [6; 16]).is_err());
    }

    #[test]
    fn scoped_paths_reject_duplicate_or_escaping_groups_and_incomplete_kernel_counts() {
        let root = String::from("/system.slice/arxd.service");
        let roots = std::slice::from_ref(&root);
        let groups = [root.clone(), format!("{root}/actor/workloads")];
        assert_eq!(complete_paths(roots, &groups).unwrap().len(), 2);
        for bad in [
            root.clone(),
            format!("{root}/../actor"),
            format!("{root}2/actor"),
        ] {
            assert!(complete_paths(roots, &[root.clone(), bad]).is_err());
        }
        assert!(complete_paths(roots, &groups[1..]).is_err());
        assert_eq!(
            descendants("nr_descendants 1\nnr_dying_descendants 0\n").unwrap(),
            1
        );
        assert!(descendants("nr_descendants 0\nnr_descendants 1\n").is_err());
        assert!(descendants("nr_dying_descendants 0\n").is_err());
    }
}
