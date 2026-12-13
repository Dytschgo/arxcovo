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

    fn pinned_entry() -> String {
        ENTRY
            .replace("Seccomp:\t0", "Seccomp:\t2")
            .replace("Seccomp_filters:\t0", "Seccomp_filters:\t3")
    }

    #[test]
    fn pid_one_filters_cannot_substitute_for_the_new_guard() {
        let before = pinned_entry();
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

    // A nonroot host can retain an inheritable mask across exec. The
    // original leader is the baseline for every task on both passes.
    fn check_host_inheritable(leader: &str, task: &str) -> Result<(), &'static str> {
        fn mask(text: &str) -> Result<&str, &'static str> {
            let value = field(text, "CapInh").map_err(|_| "CapInh invalid")?;
            if value.len() != 16
                || !value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err("CapInh invalid");
            }
            Ok(value)
        }

        require(mask(leader)? == mask(task)?).map_err(|_| "CapInh mismatch")
    }

    #[test]
    fn host_inheritable_must_stay_fixed_but_guest_requires_zero() {
        let zero = pinned_entry();
        let nonzero = zero.replace("CapInh:\t0000000000000000", "CapInh:\t00000000000000af");
        let worker = nonzero.replace("\nPid:\t43", "\nPid:\t44");
        check_host_inheritable(&zero, &zero).unwrap();
        check_host_inheritable(&nonzero, &worker).unwrap();
        check_host_inheritable(&nonzero, &worker.replace("filters:\t3", "filters:\t4")).unwrap();
        for (leader, task) in [(&zero, &nonzero), (&nonzero, &zero)] {
            assert_eq!(check_host_inheritable(leader, task), Err("CapInh mismatch"));
        }
        PROFILE.check(&zero, 43, 2, 3).unwrap();
        assert!(PROFILE.check(&nonzero, 43, 2, 3).is_err());
    }

    #[test]
    fn host_inheritable_rejects_invalid_leader_or_task() {
        let valid = "CapInh:\t0000000000000000\n";
        for invalid in [
            "",
            "CapInh:\t0000000000000000\nCapInh:\t0000000000000000\n",
            "CapInh: 0000000000000000\n",
            "CapInh:\t000000000000000\n",
            "CapInh:\t00000000000000000\n",
            "CapInh:\t000000000000000A\n",
            "CapInh:\t000000000000000g\n",
        ] {
            for (leader, task) in [(invalid, valid), (valid, invalid), (invalid, invalid)] {
                assert_eq!(check_host_inheritable(leader, task), Err("CapInh invalid"));
            }
        }
    }

    // Keep ordinary host observations separate from the sealed fixture.
    // No host status is rewritten or passed off as PID 1 launch evidence.
    fn check_host_tasks(
        tasks: &OwnedFd,
        tids: &[i32],
        worker: i32,
        leader: &str,
        baseline: u32,
        installed: bool,
    ) -> Result<(), &'static str> {
        let parent = getppid().ok_or("parent")?;
        if parent == Pid::INIT {
            return Err("ordinary parent required");
        }
        let filters = baseline + u32::from(installed);
        for &tid in tids {
            let text = status(tasks, tid).map_err(|_| "status")?;
            if text.len() > MAX_STATUS || !text.ends_with('\n') {
                return Err("status framing");
            }
            let check = |key: &'static str, expected: &str| {
                require(field(&text, key).ok() == Some(expected)).map_err(|_| key)
            };
            check("Tgid", &getpid().as_raw_pid().to_string())?;
            check("Pid", &tid.to_string())?;
            check("PPid", &parent.as_raw_pid().to_string())?;
            check("Threads", &tids.len().to_string())?;
            check("TracerPid", "0")?;
            for (key, id) in [("Uid", getuid().as_raw()), ("Gid", getgid().as_raw())] {
                check(key, &format!("{id}\t{id}\t{id}\t{id}"))?;
            }
            // These are host-specific. Require agreement with the original
            // leader rather than the sealed unit's group and bounding set.
            for key in ["Groups", "CapBnd"] {
                check(key, field(leader, key).map_err(|_| key)?)?;
            }
            check_host_inheritable(leader, &text)?;
            for key in ["CapPrm", "CapEff", "CapAmb"] {
                check(key, "0000000000000000")?;
            }
            // The libtest supervisor may predate the installer's NNP.
            if installed || tid == worker || tid == gettid().as_raw_pid() {
                check("NoNewPrivs", "1")?;
            }
            check("Seccomp", if filters == 0 { "0" } else { "2" })?;
            check("Seccomp_filters", &filters.to_string())?;
        }
        require(roster(tasks).is_ok_and(|ids| ids == tids)).map_err(|_| "roster")
    }

    // Calibrate the exact lookup before adding the denial. A host that
    // already blocks openat2 cannot establish this regression.
    fn impose_openat2_denial(procfs: &OwnedFd, pid: i32, directory: OFlags) -> Result<(), String> {
        let probe = || {
            fs::openat2(
                procfs,
                format!("{pid}/task"),
                directory | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )
        };
        drop(probe().map_err(|_| "openat2 calibration")?);
        guest_exec_uapi::deny_openat2_for_test().map_err(|_| "openat2 filter")?;
        require(matches!(probe(), Err(rustix::io::Errno::NOSYS)))
            .map_err(|_| "openat2 errno".into())
    }

    #[derive(Clone, Copy)]
    enum ProcCase {
        TrackGuard,
        Openat2Denied,
    }

    fn exercise_proc_guard(case: ProcCase) -> Result<(), String> {
        use std::{sync::mpsc, thread};

        require(
            !getuid().is_root()
                && !getgid().is_root()
                && getuid() == geteuid()
                && getgid() == getegid(),
        )
        .map_err(|_| "ordinary login required")?;
        rustix::thread::set_no_new_privs(true).map_err(|_| "child NNP")?;
        let (ready, started) = mpsc::channel();
        let (release, hold) = mpsc::channel::<()>();
        let existing = thread::Builder::new()
            .spawn(move || {
                let _ = ready.send(gettid().as_raw_pid());
                let _ = hold.recv();
            })
            .map_err(|_| "worker spawn")?;
        let worker = started.recv().map_err(|_| "worker ready")?;

        let directory = OFlags::RDONLY | OFlags::DIRECTORY;
        let procfs = fs::open(
            "/proc",
            directory | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| "proc open")?;
        require(fs::fstatfs(&procfs).is_ok_and(|stat| stat.f_type == fs::PROC_SUPER_MAGIC))
            .map_err(|_| "proc mount")?;
        let pid = getpid().as_raw_pid();
        if matches!(case, ProcCase::Openat2Denied) {
            impose_openat2_denial(&procfs, pid, directory)?;
        }
        let tasks = beneath(&procfs, format!("{pid}/task"), directory).map_err(|_| "task open")?;
        if matches!(case, ProcCase::Openat2Denied) {
            return Err("unexpected task open success".into());
        }
        let tids = roster(&tasks).map_err(|_| "initial roster")?;
        require(tids.contains(&worker) && worker != gettid().as_raw_pid())
            .map_err(|_| "existing worker")?;
        let leader = status(&tasks, pid).map_err(|_| "leader status")?;
        let baseline = match field(&leader, "Seccomp_filters").map_err(|_| "host baseline")? {
            "0" => {
                require(inherited(&leader).is_err()).map_err(|_| "unfiltered host accepted")?;
                0
            }
            _ => inherited(&leader).map_err(|_| "host inherited filters")?,
        };

        let pinned = pinned_entry();
        let sealed = inherited(&pinned).map_err(|_| "pinned inherited filters")?;
        PROFILE
            .check(&pinned, 43, 2, sealed)
            .map_err(|_| "pinned before")?;
        require(
            PROFILE
                .check(&pinned.replace("PPid:\t1", "PPid:\t2"), 43, 2, sealed)
                .is_err(),
        )
        .map_err(|_| "pinned parent")?;
        check_host_tasks(&tasks, &tids, worker, &leader, baseline, false)
            .map_err(|key| format!("before {key}"))?;
        guest_exec_uapi::install().map_err(|_| "guard install")?;
        check_host_tasks(&tasks, &tids, worker, &leader, baseline, true)
            .map_err(|key| format!("after {key}"))?;
        let updated = pinned.replace("filters:\t3", "filters:\t4");
        PROFILE
            .check(&updated, 43, 2, sealed + 1)
            .map_err(|_| "pinned after")?;
        require(PROFILE.check(&pinned, 43, 2, sealed + 1).is_err())
            .map_err(|_| "unchanged pinned count")?;
        drop(release);
        existing.join().map_err(|_| "worker join")?;
        Ok(())
    }

    #[test]
    fn restrict_suid_sgid_openat2_enosys_refuses_task_open() {
        run_proc_child(ProcCase::Openat2Denied);
    }

    #[test]
    fn real_proc_tracks_guard_on_every_existing_task() {
        run_proc_child(ProcCase::TrackGuard);
    }

    fn run_proc_child(case: ProcCase) {
        use std::{
            process::{self, Command, Stdio},
            thread,
            time::{Duration, Instant},
        };

        const CHILD: &str = "ARX_GUARD_PROC_CHILD";
        let (test, complete) = match case {
            ProcCase::TrackGuard => ("real_proc_tracks_guard_on_every_existing_task", 86),
            ProcCase::Openat2Denied => ("restrict_suid_sgid_openat2_enosys_refuses_task_open", 87),
        };
        let (_, module) = module_path!().split_once("::").expect("test module");
        let name = format!("{module}::{test}");
        let args = ["--exact", name.as_str(), "--nocapture"];
        if std::env::var_os(CHILD).is_some() {
            assert!(std::env::args().skip(1).eq(args), "child invocation");
            // Keep the original lookup as a negative control even if unit
            // policy changes. A later status failure is not this refusal.
            match (case, exercise_proc_guard(case)) {
                (ProcCase::TrackGuard, Ok(())) => process::exit(complete),
                (ProcCase::Openat2Denied, Err(label)) if label == "task open" => {
                    process::exit(complete);
                }
                (_, Err(label)) => eprintln!("guard proc {label}"),
                (ProcCase::Openat2Denied, Ok(())) => {
                    eprintln!("guard proc expected task open refusal")
                }
            }
            process::exit(1);
        }

        let exe = std::env::current_exe().unwrap_or_else(|_| panic!("test executable"));
        let mut child = Command::new(exe)
            .args(args)
            .env_clear()
            .env(CHILD, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap_or_else(|_| panic!("child spawn"));
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    // A successful libtest run selecting zero tests is not completion.
                    assert!(
                        status.code() == Some(complete),
                        "guard proc child incomplete"
                    );
                    return;
                }
                Ok(None) if start.elapsed() < Duration::from_secs(10) => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) | Err(_) => break,
            }
        }
        let _ = child.kill();
        let cleanup = Instant::now();
        while cleanup.elapsed() < Duration::from_secs(2) {
            if let Ok(Some(_)) = child.try_wait() {
                panic!("guard proc child timeout or wait failure");
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("guard proc child cleanup failure");
    }
}
