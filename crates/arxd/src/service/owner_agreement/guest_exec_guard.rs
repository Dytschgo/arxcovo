//! PID 1 guest test roles only. Call once, before starting role work or
//! publishing readiness. The harness must independently establish the launch,
//! executable, invocation and trusted proc mount. PPid alone cannot do that.
#![forbid(unsafe_code)]

use super::super::super::guest_exec_uapi;
use super::{Missing, Observation};
use rustix::{
    fs::{self, Dir, Mode, OFlags, ResolveFlags},
    process::{Pid, getegid, geteuid, getgid, getpid, getppid, getuid},
    thread::{gettid, no_new_privs},
};
use std::{fs::File, io::Read, os::fd::OwnedFd};

const MAX_THREADS: usize = 64;
const MAX_STATUS: usize = 32 * 1024;
const MASKS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];

#[derive(Clone, Copy)]
struct Profile {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn require(condition: bool) -> Observation<()> {
    condition.then_some(()).ok_or(Missing)
}

fn field<'a>(text: &'a str, key: &str) -> Observation<&'a str> {
    let mut matches = text.split_terminator('\n').filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then_some(value)
    });
    let value = matches.next().ok_or(Missing)?;
    require(matches.next().is_none())?;
    value.strip_prefix('\t').ok_or(Missing)
}

impl Profile {
    fn check(self, text: &str, tid: i32, threads: usize, filters: u32) -> Observation<()> {
        require(text.len() <= MAX_STATUS && text.ends_with('\n'))?;
        require(self.pid > 1 && self.uid != 0 && self.gid != 0)?;
        require(field(text, "Tgid")? == self.pid.to_string())?;
        require(field(text, "Pid")? == tid.to_string())?;
        require(field(text, "Threads")? == threads.to_string())?;
        require(field(text, "PPid")? == "1" && field(text, "TracerPid")? == "0")?;
        for (key, id) in [("Uid", self.uid), ("Gid", self.gid)] {
            require(field(text, key)? == format!("{id}\t{id}\t{id}\t{id}"))?;
        }
        let groups = field(text, "Groups")?.trim_end_matches(' ');
        require(groups.is_empty() || groups == self.gid.to_string())?;
        require(field(text, "NoNewPrivs")? == "1")?;
        for key in MASKS {
            require(field(text, key)? == "0000000000000000")?;
        }
        let mode = if filters == 0 { "0" } else { "2" };
        require(
            field(text, "Seccomp")? == mode
                && field(text, "Seccomp_filters")? == filters.to_string(),
        )
    }

    fn verify(self, tasks: &OwnedFd, tids: &[i32], filters: u32) -> Observation<()> {
        require(getppid() == Some(Pid::INIT) && no_new_privs()?)?;
        for &tid in tids {
            let text = status(tasks, tid)?;
            self.check(&text, tid, tids.len(), filters)?;
        }
        require(roster(tasks)? == tids)
    }
}

fn status(tasks: &OwnedFd, tid: i32) -> Observation<String> {
    let fd = beneath(tasks, format!("{tid}/status"), OFlags::RDONLY)?;
    let mut text = String::new();
    File::from(fd)
        .take(u64::try_from(MAX_STATUS + 1).map_err(|_| Missing)?)
        .read_to_string(&mut text)
        .map_err(|_| Missing)?;
    Ok(text)
}

// PID 1 applies RestrictNamespaces and RestrictSUIDSGID before exec.
// The sealed units fix these restrictions. Count the additional TSYNC
// filter relative to that same baseline on *every* thread.
fn inherited(text: &str) -> Observation<u32> {
    let count = field(text, "Seccomp_filters")?
        .parse()
        .map_err(|_| Missing)?;
    require(field(text, "Seccomp")? == "2" && (1..=64).contains(&count))?;
    Ok(count)
}

fn beneath(dir: &OwnedFd, path: String, flags: OFlags) -> Observation<OwnedFd> {
    Ok(fs::openat2(
        dir,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?)
}

fn roster(tasks: &OwnedFd) -> Observation<Vec<i32>> {
    let mut ids = Vec::new();
    for entry in Dir::read_from(tasks)? {
        let entry = entry?;
        let name = entry.file_name().to_str().map_err(|_| Missing)?;
        if matches!(name, "." | "..") {
            continue;
        }
        let tid = name.parse::<i32>().map_err(|_| Missing)?;
        require(tid > 1 && ids.len() < MAX_THREADS)?;
        ids.push(tid);
    }
    ids.sort_unstable();
    require(ids.windows(2).all(|pair| pair[0] != pair[1]))?;
    require(ids.contains(&getpid().as_raw_pid()) && ids.contains(&gettid().as_raw_pid()))?;
    Ok(ids)
}

/// Require the entire libtest process to enter with NNP already set and
/// with PID 1 restrictions, no tracer and no capabilities. Never repair entry
/// state. Failure (including after installation) must terminate the role.
pub fn lock() -> Observation<()> {
    require(getppid() == Some(Pid::INIT) && geteuid() == getuid() && getegid() == getgid())?;
    let profile = Profile {
        pid: getpid().as_raw_pid(),
        uid: getuid().as_raw(),
        gid: getgid().as_raw(),
    };
    let directory = OFlags::RDONLY | OFlags::DIRECTORY;
    let procfs = fs::open(
        "/proc",
        directory | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    require(fs::fstatfs(&procfs)?.f_type == fs::PROC_SUPER_MAGIC)?;
    let tasks = beneath(&procfs, format!("{}/task", profile.pid), directory)?;
    let tids = roster(&tasks)?;
    let filters = inherited(&status(&tasks, profile.pid)?)?;
    profile.verify(&tasks, &tids, filters)?;
    guest_exec_uapi::install()?;
    profile.verify(&tasks, &tids, filters + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: Profile = Profile {
        pid: 42,
        uid: 980,
        gid: 981,
    };
    const ENTRY: &str = "Tgid:\t42\nPid:\t43\nThreads:\t2\nPPid:\t1\nTracerPid:\t0\n\
        Uid:\t980\t980\t980\t980\nGid:\t981\t981\t981\t981\nGroups:\t981 \n\
        CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
        CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n\
        Seccomp:\t0\nSeccomp_filters:\t0\n";

    #[test]
    fn exactly_one_new_filter_on_each_original_thread() {
        PROFILE.check(ENTRY, 43, 2, 0).unwrap();
        let after = ENTRY
            .replace("Seccomp:\t0", "Seccomp:\t2")
            .replace("Seccomp_filters:\t0", "Seccomp_filters:\t1");
        PROFILE.check(&after, 43, 2, 1).unwrap();
        assert!(PROFILE.check(ENTRY, 43, 2, 1).is_err());
        assert!(PROFILE.check(&after, 43, 2, 0).is_err());
        for (key, value) in [
            ("Seccomp:\t2", "Seccomp:\t0"),
            ("Seccomp_filters:\t1", "Seccomp_filters:\t2"),
        ] {
            assert!(PROFILE.check(&after.replace(key, value), 43, 2, 1).is_err());
        }
        assert!(PROFILE.check(ENTRY, 42, 2, 0).is_err());
        assert!(PROFILE.check(ENTRY, 43, 3, 0).is_err());
    }

    #[test]
    fn pid_one_filters_cannot_substitute_for_the_new_guard() {
        let before = ENTRY
            .replace("Seccomp:\t0", "Seccomp:\t2")
            .replace("Seccomp_filters:\t0", "Seccomp_filters:\t3");
        let baseline = inherited(&before).unwrap();
        assert_eq!(baseline, 3);
        assert!(inherited(ENTRY).is_err());
        PROFILE.check(&before, 43, 2, baseline).unwrap();
        assert!(PROFILE.check(&before, 43, 2, baseline + 1).is_err());
        for count in [2, 4, 5] {
            let after = before.replace("filters:\t3", &format!("filters:\t{count}"));
            assert_eq!(
                PROFILE.check(&after, 43, 2, baseline + 1).is_ok(),
                count == 4
            );
        }
    }

    #[test]
    fn refuse_ambiguous_or_privileged_entry() {
        let refused = |text: &str| assert!(PROFILE.check(text, 43, 2, 0).is_err());
        for line in ENTRY.split_inclusive('\n') {
            refused(&ENTRY.replace(line, ""));
            refused(&format!("{ENTRY}{line}"));
        }
        for key in MASKS {
            refused(&ENTRY.replace(
                &format!("{key}:\t0000000000000000"),
                &format!("{key}:\t0000000000000100"),
            ));
        }
        for (from, to) in [
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("TracerPid:\t0", "TracerPid:\t5"),
            ("PPid:\t1", "PPid:\t2"),
            ("Tgid:\t42", "Tgid:\t41"),
            ("980\t980\t980\t980", "980\t980\t0\t980"),
            ("981\t981\t981\t981", "981\t981\t981\t0"),
            ("Groups:\t981", "Groups:\t981 0"),
            ("Seccomp:\t0", "Seccomp:\t2"),
            ("Seccomp_filters:\t0", "Seccomp_filters:\t1"),
        ] {
            refused(&ENTRY.replace(from, to));
        }
        refused(ENTRY.trim_end());
        refused(&format!("{}\n{ENTRY}", "X".repeat(MAX_STATUS)));
        for profile in [Profile { uid: 0, ..PROFILE }, Profile { gid: 0, ..PROFILE }] {
            let root = ENTRY
                .replace("980", &profile.uid.to_string())
                .replace("981", &profile.gid.to_string());
            assert!(profile.check(&root, 43, 2, 0).is_err());
        }
    }
}
