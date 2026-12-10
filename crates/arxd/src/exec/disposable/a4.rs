//! Native operations have only one caller: the ignored A4 fixture below.
// The pinned helper uses x86-64 Linux, and libc exposes execveat on GNU.
#![cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    target_env = "gnu"
))]

use super::*;
use a4::ChildOps;
use hierarchy::{
    fake::{a4, a5},
    linux::{Dir, LinuxFs},
    setup::{CgroupFs, PROC_MAGIC},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{CWD, Mode, OFlags, PROC_SUPER_MAGIC, RawDir, fcntl_setfl, fstatfs, openat},
    io::{Errno, FdFlags, fcntl_setfd},
    process::{Pid, Signal, WaitOptions, WaitStatus, kill_process, waitpid},
    time::{ClockId, DynamicClockId, clock_gettime_dynamic},
};
use std::{
    ffi::{CStr, CString},
    io::Read,
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
};

// Pending driver delivery must stage this exact reviewed cross-image. No lookup,
// env override, build fallback or executable re-entry is permitted.
const HELPER: &CStr = c"a4-helper";
fn open(parent: impl AsFd, name: &CStr, directory: bool) -> Option<OwnedFd> {
    let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    openat(parent, name, flags, Mode::empty()).ok()
}
fn trusted(fd: &OwnedFd, kind: u32) -> bool {
    let Ok(s) = crate::unix_ffi::fstat(fd.as_fd()) else {
        return false;
    };
    s.st_uid == 0 && s.st_mode & 0o022 == 0 && s.st_mode & libc::S_IFMT == kind
}
fn helper() -> Option<OwnedFd> {
    let mut dir = open(CWD, c"/", true)?;
    for part in [c"usr", c"libexec", c"arxcovo"] {
        if !trusted(&dir, libc::S_IFDIR) {
            return None;
        }
        dir = open(&dir, part, true)?;
    }
    if !trusted(&dir, libc::S_IFDIR) {
        return None;
    }
    let fd = open(&dir, HELPER, false)?;
    if !trusted(&fd, libc::S_IFREG) {
        return None;
    }
    let mut file = fs::File::from(fd);
    let info = file.metadata().ok()?;
    if info.len() != a4::IMAGE_SIZE as u64 || info.mode() & 0o111 == 0 || info.nlink() != 1 {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((a4::IMAGE_SIZE + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if !a4::image(&bytes) {
        return None;
    }
    Some(file.into()) // execveat ignores the checked descriptor's read offset
}
fn now() -> Option<u64> {
    let ts = clock_gettime_dynamic(DynamicClockId::Known(ClockId::Monotonic)).ok()?;
    let seconds = u64::try_from(ts.tv_sec).ok()?;
    let nanos = u64::try_from(ts.tv_nsec).ok()?;
    if nanos >= 1_000_000_000 {
        return None;
    }
    seconds.checked_mul(1_000_000_000)?.checked_add(nanos)
}
fn pipe() -> Option<(OwnedFd, OwnedFd)> {
    // std creates both ends close-on-exec. Set nonblocking before handing them off.
    let (read, write) = std::io::pipe().ok()?;
    fcntl_setfl(&read, OFlags::NONBLOCK).ok()?;
    fcntl_setfl(&write, OFlags::NONBLOCK).ok()?;
    Some((read.into(), write.into()))
}
struct Child<'a> {
    pid: Pid,
    reaped: bool,
    deadline: u64,
    last: u64,
    release: OwnedFd,
    fs: &'a LinuxFs,
    leaf: &'a Dir,
}
impl Child<'_> {
    fn cleanup_failed_acceptance(&mut self) -> bool {
        if self.reaped || kill_process(self.pid, Signal::KILL).is_err() {
            return false;
        }
        self.killed() && self.reaped
    }

    fn remaining_ns(&mut self) -> Option<u64> {
        let n = now()?;
        let remaining = a4::remaining(self.deadline, self.last, n)?;
        self.last = n;
        Some(remaining)
    }
    fn wait(&mut self) -> Option<WaitStatus> {
        loop {
            self.remaining_ns()?;
            match waitpid(Some(self.pid), WaitOptions::NOHANG) {
                Ok(Some((_, status))) => {
                    self.reaped = true;
                    self.remaining_ns()?;
                    return Some(status);
                }
                Ok(None) | Err(Errno::INTR) => {}
                Err(Errno::CHILD) => {
                    self.reaped = true;
                    return None;
                }
                Err(_) => return None,
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    fn ready(&mut self, read: &OwnedFd) -> bool {
        loop {
            let Some(ns) = self.remaining_ns() else {
                return false;
            };
            let mut fds = [PollFd::new(read, PollFlags::IN)];
            let timeout_ms = i32::try_from(ns.div_ceil(1_000_000)).unwrap_or(i32::MAX);
            let timeout = Timespec {
                tv_sec: i64::from(timeout_ms / 1_000),
                tv_nsec: i64::from(timeout_ms % 1_000) * 1_000_000,
            };
            match poll(&mut fds, Some(&timeout)) {
                Err(Errno::INTR) => continue,
                Ok(1) => {}
                _ => return false,
            }
            let events = fds[0].revents();
            if !events.contains(PollFlags::IN)
                || !(events - (PollFlags::IN | PollFlags::HUP)).is_empty()
            {
                return false;
            }
            let mut byte = [0];
            match rustix::io::read(read, &mut byte) {
                Err(Errno::INTR) => {}
                Ok(1) => return byte == [b'R'] && self.remaining_ns().is_some(),
                _ => return false,
            }
        }
    }
}

fn has_single_task(tasks: &OwnedFd, pid: &CStr) -> bool {
    let mut buf = [MaybeUninit::uninit(); 4096];
    let mut entries = RawDir::new(tasks, &mut buf);
    single_task_in_first_batch(|| {
        let entry = match entries.next()? {
            Ok(entry) => match entry.file_name().to_bytes() {
                b"." | b".." => TaskEntry::Dot,
                name if name == pid.to_bytes() => TaskEntry::Expected,
                _ => TaskEntry::Invalid,
            },
            Err(_) => TaskEntry::Invalid,
        };
        Some((entry, entries.is_buffer_empty()))
    })
}

#[derive(Clone, Copy)]
enum TaskEntry {
    Dot,
    Expected,
    Invalid,
}

fn single_task_in_first_batch(mut next: impl FnMut() -> Option<(TaskEntry, bool)>) -> bool {
    let mut found = false;
    loop {
        let Some((entry, batch_end)) = next() else {
            return false;
        };
        match entry {
            TaskEntry::Dot => {}
            TaskEntry::Expected if !found => found = true,
            _ => return false,
        }
        // Require the task in the first batch and confirm EOF with one refill.
        if batch_end {
            return found && next().is_none();
        }
    }
}

#[test]
fn task_inventory_requires_one_expected_task_and_eof_after_first_batch() {
    use TaskEntry::{Dot, Expected, Invalid};

    let check = |entries: &[(TaskEntry, bool)]| {
        let mut entries = entries.iter().copied();
        single_task_in_first_batch(|| entries.next())
    };
    assert!(check(&[(Dot, false), (Dot, false), (Expected, true)]));
    assert!(!check(&[(Dot, true)]), "missing task");
    assert!(!check(&[(Expected, false), (Invalid, true)]), "extra task");
    assert!(
        !check(&[(Expected, false), (Expected, true)]),
        "duplicate task"
    );
    assert!(
        !check(&[(Dot, true), (Expected, true)]),
        "expected task first appears in the second batch"
    );
    assert!(
        !check(&[(Expected, true), (Dot, true)]),
        "even a dot entry in a second batch prevents acceptance"
    );
}

impl a4::ChildOps for Child<'_> {
    fn live(&mut self) -> bool {
        match waitpid(Some(self.pid), WaitOptions::NOHANG) {
            Ok(None) => {}
            Ok(Some(_)) | Err(Errno::CHILD) => {
                self.reaped = true; // never signal an identity we no longer own
                return false;
            }
            Err(_) => return false,
        }
        // Numeric, no-follow procfs descriptor: bounded task inventory and
        // actual kernel membership, never a task-count fixture assignment.
        let Some(proc) = open(CWD, c"/proc", true) else {
            return false;
        };
        if !fstatfs(&proc).is_ok_and(|stat| stat.f_type == PROC_SUPER_MAGIC) {
            return false;
        }
        let pid = CString::new(self.pid.as_raw_pid().to_string()).unwrap();
        let Some(own) = open(&proc, &pid, true) else {
            return false;
        };
        let Some(tasks) = open(&own, c"task", true) else {
            return false;
        };
        if !has_single_task(&tasks, &pid) {
            return false;
        }
        let pid = u32::try_from(self.pid.as_raw_pid()).expect("A4 child PID is positive");
        self.fs
            .read(self.leaf, "cgroup.procs", 4096)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| hierarchy::parse::pids(&s))
            == Some(vec![pid])
    }
    fn remaining(&mut self) -> Option<Duration> {
        self.remaining_ns().map(Duration::from_nanos)
    }
    fn release(&mut self) -> bool {
        loop {
            if self.remaining_ns().is_none() {
                return false;
            }
            match rustix::io::write(&self.release, b"G") {
                Err(Errno::INTR) => {}
                result => return result == Ok(1),
            }
        }
    }
    fn killed(&mut self) -> bool {
        self.wait()
            .is_some_and(|status| status.terminating_signal() == Some(Signal::KILL.as_raw()))
    }
}
impl Drop for Child<'_> {
    fn drop(&mut self) {
        // Failure-only owned-child cleanup. A successful killed() already reaped.
        if !self.reaped {
            let _ = kill_process(self.pid, Signal::KILL);
            while matches!(
                waitpid(Some(self.pid), WaitOptions::empty()),
                Err(Errno::INTR)
            ) {}
        }
    }
}

#[test]
#[ignore = "A4 fixed staged helper + Standard unit; fresh disposable Linux only; unselected"]
fn disposable_linux_a4() {
    fixture(Case::Positive);
}

#[test]
#[ignore = "A4 fixed omitted S7; fresh disposable Linux only; NOT granted"]
fn disposable_linux_a4_omitted_kill() {
    fixture(Case::Omitted);
}

enum Case {
    Positive,
    Omitted,
}

impl Case {
    fn check_acceptance(self, fs: &LinuxFs, runs: &Dir, leaf: &Dir, child: &mut Child<'_>) {
        match self {
            Case::Positive => a4::acceptance(a4::finish(
                fs,
                runs,
                leaf,
                &Monotonic(Instant::now()),
                child,
            )),
            Case::Omitted => {
                let omitted = a4::OmitS7::new(fs).unwrap();
                let (r, l) = omitted.held(runs, leaf);
                let observation =
                    a4::finish_observed(&omitted, &r, &l, &Monotonic(Instant::now()), child);
                let panicked = a4::assertion_rejected(observation.accepted);
                assert!(!child.reaped);
                assert!(a4::rejection(
                    &omitted,
                    &r,
                    &l,
                    &observation,
                    panicked,
                    child
                ));
                assert!(!child.reaped);
                fs.retained_a4(runs, leaf).unwrap();
                assert!(rejection_marker());
                // All attribution precedes the separately owned failure-only signal.
                assert!(child.cleanup_failed_acceptance());
                fs.cleanup_a4(runs, leaf).unwrap();
            }
        }
    }
}

fn rejection_marker() -> bool {
    let bytes = b"ARX_A4_OMITTED_S7_REJECTED\n";
    let stdout = std::io::stdout();
    let mut offset = 0;
    for _ in 0..64 {
        match rustix::io::write(&stdout, &bytes[offset..]) {
            Ok(0) => return false,
            Ok(written) => {
                offset += written;
                if offset == bytes.len() {
                    return true;
                }
            }
            Err(Errno::INTR) => {}
            Err(_) => return false,
        }
    }
    false
}

fn open_verified_null() -> OwnedFd {
    let null = rustix::fs::open(
        c"/dev/null",
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    assert!(null.as_raw_fd() > 2);
    let st = crate::unix_ffi::fstat(null.as_fd()).unwrap();
    assert_eq!(st.st_rdev, libc::makedev(1, 3));
    assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFCHR);
    assert_eq!(st.st_uid, 0);
    null
}

fn assert_parent_fds_cloexec() {
    // Parent-only bounded FD inventory. No child-side traversal or runtime audit.
    // Temporarily inheritable endpoints are restored immediately after fork.
    let entries: Vec<_> = fs::read_dir("/proc/self/fd").unwrap().take(513).collect();
    assert!(entries.len() <= 512);
    for entry in entries {
        let fd: i32 = entry
            .unwrap()
            .file_name()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        if fd > 2 {
            // A snapshot entry can already be closed, including the read_dir FD.
            // SAFETY: F_GETFD accepts raw descriptor numbers and rejects closed ones.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags < 0 || flags & libc::FD_CLOEXEC != 0);
        }
    }
}

// Both literal entries use this one fixed spawn/seed/placement body.
fn fixture(case: Case) {
    for (key, value) in [
        ("CI", "true"),
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("ARX_DISPOSABLE_EXEC_TEST", "1"),
    ] {
        assert_eq!(std::env::var(key).as_deref(), Ok(value));
    }
    assert_eq!(crate::unix_ffi::real_uid(), 0);
    assert_eq!(crate::unix_ffi::effective_uid(), 0);
    assert!(!Path::new("identity-ack").exists());
    // Query only: never change libtest's process-global signal disposition.
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGPIPE, std::ptr::null(), action.as_mut_ptr()) },
        0
    );
    assert_eq!(unsafe { action.assume_init() }.sa_sigaction, libc::SIG_IGN);
    let executable = helper().expect("fixed staged A4 helper missing or pin mismatch");
    let fs = LinuxFs::system();
    let proc = fs.proc_cgroup().unwrap();
    assert_eq!(proc.magic, PROC_MAGIC);
    let location = hierarchy::locate(&proc.bytes).unwrap();
    let (runs, leaf) = fs.seed_a4(&location).unwrap();
    let (read, ready) = pipe().unwrap();
    let (release, write) = pipe().unwrap();
    let null = open_verified_null();
    let start = now().unwrap();
    let deadline = start.checked_add(15_000_000_000).unwrap();
    let arguments = [
        CString::new("a4-helper").unwrap(),
        CString::new(ready.as_raw_fd().to_string()).unwrap(),
        CString::new(release.as_raw_fd().to_string()).unwrap(),
        CString::new(deadline.to_string()).unwrap(),
    ];
    let argv = [
        arguments[0].as_ptr(),
        arguments[1].as_ptr(),
        arguments[2].as_ptr(),
        arguments[3].as_ptr(),
        std::ptr::null(),
    ];
    let env = [std::ptr::null::<libc::c_char>()];
    assert_parent_fds_cloexec();
    for fd in [&ready, &release] {
        assert!(fd.as_raw_fd() > 2);
        assert!(fcntl_setfd(fd, FdFlags::empty()).is_ok());
    }
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // E4 spawn window: prepared pointers only; dup2/execveat/write/_exit.
        // There is no in-test waiting child or Rust cleanup on this branch.
        unsafe {
            let mut good = true;
            for target in 0..3 {
                if libc::dup2(null.as_raw_fd(), target) < 0 {
                    good = false;
                }
            }
            if good {
                libc::execveat(
                    executable.as_raw_fd(),
                    c"".as_ptr(),
                    argv.as_ptr().cast(),
                    env.as_ptr().cast(),
                    libc::AT_EMPTY_PATH,
                );
            }
            libc::write(ready.as_raw_fd(), b"E".as_ptr().cast(), 1);
            libc::_exit(127);
        }
    }
    // Construct the guard before any parent assertion that could unwind.
    let mut child = (pid > 0).then(|| Child {
        pid: Pid::from_raw(pid).expect("A4 child PID is positive"),
        reaped: false,
        deadline,
        last: start,
        release: write,
        fs: &fs,
        leaf: &leaf,
    });
    for fd in [&ready, &release] {
        assert!(fcntl_setfd(fd, FdFlags::CLOEXEC).is_ok());
    }
    drop((ready, release));
    let child = child.as_mut().expect("A4 fork failed");
    assert!(child.ready(&read));
    fs.place_a4(
        &runs,
        &leaf,
        u32::try_from(pid).expect("A4 child PID is positive"),
    )
    .unwrap();
    case.check_acceptance(&fs, &runs, &leaf, child);
    a5::empty(&fs, &runs).unwrap();
    let socket = std::env::var_os("NOTIFY_SOCKET").unwrap();
    crate::service::unix::Notify::send_to(&socket, b"READY=1").unwrap();
    hold_identity_ack();
}
