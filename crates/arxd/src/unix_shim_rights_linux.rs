//! Descriptor-bound Linux observation; fixed payload-free outcomes only.
use rustix::{
    fs::{self, AtFlags, Mode, OFlags, Stat},
    io::{self, Errno},
    process::{self, Pid, Signal, WaitOptions, WaitStatus},
};
#[cfg(test)]
use std::ffi::CString;
use std::{
    ffi::CStr,
    io::Read,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};
const ANCHOR: &CStr = c"/";
const OWNER: u32 = 0;
const CANDIDATES: &[&[&CStr]] = &[
    &[c"usr", c"bin", c"sudo"],
    &[c"usr", c"local", c"bin", c"sudo"],
    &[c"bin", c"sudo"],
];
const ALIASES: &[&[u8]] = &[b"usr/bin", b"/usr/bin"];
const ARGV: &[&CStr] = &[c"sudo", c"-n", c"true"];
const ENV: &[&CStr] = &[];
const DEADLINE: Duration = Duration::from_secs(5);
const NULL: &CStr = c"/dev/null";
const CWD: &CStr = c"/";

#[cfg_attr(not(test), derive(Default))]
struct Settings {
    #[cfg(test)]
    anchor: CString,
    #[cfg(test)]
    owner: u32,
    #[cfg(test)]
    deadline: Duration,
    #[cfg(test)]
    argv: Vec<CString>,
    #[cfg(test)]
    env: Vec<CString>,
}
impl Settings {
    fn anchor(&self) -> &CStr {
        #[cfg(test)]
        return &self.anchor;
        #[cfg(not(test))]
        ANCHOR
    }
    fn owner(&self) -> u32 {
        #[cfg(test)]
        return self.owner;
        #[cfg(not(test))]
        OWNER
    }
    fn deadline(&self) -> Duration {
        #[cfg(test)]
        return self.deadline;
        #[cfg(not(test))]
        DEADLINE
    }
    fn argv(&self) -> Vec<*const libc::c_char> {
        #[cfg(test)]
        let mut values: Vec<_> = self.argv.iter().map(|s| s.as_ptr()).collect();
        #[cfg(not(test))]
        let mut values: Vec<_> = ARGV.iter().map(|s| s.as_ptr()).collect();
        values.push(std::ptr::null());
        values
    }
    fn env(&self) -> Vec<*const libc::c_char> {
        #[cfg(test)]
        let mut values: Vec<_> = self.env.iter().map(|s| s.as_ptr()).collect();
        #[cfg(not(test))]
        let mut values: Vec<_> = ENV.iter().map(|s| s.as_ptr()).collect();
        values.push(std::ptr::null());
        values
    }
}
#[cfg(test)]
impl Default for Settings {
    fn default() -> Self {
        Self {
            #[cfg(test)]
            anchor: ANCHOR.into(),
            #[cfg(test)]
            owner: OWNER,
            #[cfg(test)]
            deadline: DEADLINE,
            #[cfg(test)]
            argv: ARGV.iter().map(|s| CString::from(*s)).collect(),
            #[cfg(test)]
            env: ENV.iter().map(|s| CString::from(*s)).collect(),
        }
    }
}

pub(super) fn probe() -> &'static str {
    run(
        &Settings::default(),
        #[cfg(test)]
        || {},
    )
}
// Fixed thread-local scalars only; never accessed in the fork child.
#[cfg(test)]
#[derive(Clone, Copy, Default)]
struct Observation {
    c1: bool,
    alias_skipped: bool,
    c3_opened: bool,
    path: bool,
    cloexec: bool,
    regular: bool,
    dev: u64,
    ino: u64,
    same_inode: bool,
    uid: u32,
    gid: u32,
    exec_eof: bool,
    nonzero: bool,
}
#[cfg(test)]
fn observation_accepts(o: Observation, uid: u32, gid: u32) -> bool {
    o.c1 && o.alias_skipped
        && !o.c3_opened
        && o.path
        && o.cloexec
        && o.regular
        && o.same_inode
        && o.uid == uid
        && uid != 0
        && o.gid == gid
        && gid != 0
        && o.exec_eof
        && o.nonzero
}
#[cfg(test)]
std::thread_local! {
    static OBSERVATION: std::cell::Cell<Observation> = const { std::cell::Cell::new(Observation {
        c1: false, alias_skipped: false, c3_opened: false, path: false,
        cloexec: false, regular: false, dev: 0, ino: 0, same_inode: false, uid: 0, gid: 0, exec_eof: false, nonzero: false,
    }) };
}
#[cfg(test)]
fn observe(update: impl FnOnce(&mut Observation)) {
    OBSERVATION.with(|slot| {
        let mut value = slot.get();
        update(&mut value);
        slot.set(value);
    });
}
// Test-only payload-free attribution, separate from identity-bearing Observation.
#[cfg(test)]
mod attribution {
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) enum Site {
        #[default]
        None,
        Anchor,
        Classify,
        Null,
        Cwd,
        Pipe,
        Fdwrap,
        Fork,
        Deadline,
        ReapedBad,
        WaitErr,
    }
    impl Site {
        pub(super) fn label(self) -> &'static str {
            match self {
                Self::None => "none",
                Self::Anchor => "anchor",
                Self::Classify => "classify",
                Self::Null => "null",
                Self::Cwd => "cwd",
                Self::Pipe => "pipe",
                Self::Fdwrap => "fdwrap",
                Self::Fork => "fork",
                Self::Deadline => "deadline",
                Self::ReapedBad => "reaped_bad",
                Self::WaitErr => "wait_err",
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) enum Read {
        #[default]
        Na,
        Byte,
        Eof,
        Eagain,
        Other,
    }
    impl Read {
        pub(super) fn label(self) -> &'static str {
            match self {
                Self::Na => "na",
                Self::Byte => "byte",
                Self::Eof => "eof",
                Self::Eagain => "eagain",
                Self::Other => "other",
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) enum Status {
        #[default]
        Na,
        Exited,
        SignaledKill,
        SignaledOther,
        Other,
    }
    impl Status {
        pub(super) fn label(self) -> &'static str {
            match self {
                Self::Na => "na",
                Self::Exited => "exited",
                Self::SignaledKill => "signaled_kill",
                Self::SignaledOther => "signaled_other",
                Self::Other => "other",
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) enum Wait {
        #[default]
        Na,
        Pending,
        Reaped,
        Interrupted,
        Echild,
        Other,
    }
    impl Wait {
        pub(super) fn label(self) -> &'static str {
            match self {
                Self::Na => "na",
                Self::Pending => "pending",
                Self::Reaped => "reaped",
                Self::Interrupted => "interrupted",
                Self::Echild => "echild",
                Self::Other => "other",
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(super) struct Attribution {
        pub site: Site,
        pub pre_ms: u32,
        pub wait_ms: u32,
        pub polls: u32,
        pub deadline_ms: u32,
        pub read: Read,
        pub status: Status,
        pub wait: Wait,
    }
    std::thread_local! {
        pub(super) static ATTRIBUTION: Cell<Attribution> = Cell::default();
    }
    pub(super) fn attribute(update: impl FnOnce(&mut Attribution)) {
        ATTRIBUTION.with(|slot| {
            let mut value = slot.get();
            update(&mut value);
            slot.set(value);
        });
    }
    pub(super) fn ms(duration: Duration) -> u32 {
        duration.as_millis().min(60_000) as u32
    }
    // Created before Child: final timing includes its unchanged parent cleanup.
    pub(super) struct Timing {
        start: Instant,
        forked: Option<Instant>,
    }
    impl Timing {
        pub(super) fn new() -> Self {
            Self {
                start: Instant::now(),
                forked: None,
            }
        }
        pub(super) fn parent_fork_returned(&mut self) {
            let now = Instant::now();
            attribute(|a| a.pre_ms = ms(now.duration_since(self.start)));
            self.forked = Some(now);
        }
    }
    impl Drop for Timing {
        fn drop(&mut self) {
            attribute(|a| match self.forked {
                Some(start) => a.wait_ms = ms(start.elapsed()),
                None => a.pre_ms = ms(self.start.elapsed()),
            });
        }
    }
}
#[cfg(test)]
use attribution::{ATTRIBUTION, Attribution, Site, Timing, attribute};

fn fd(result: io::Result<OwnedFd>) -> Result<OwnedFd, &'static str> {
    let value = result.map_err(fd_error)?;
    // Keep every prepared descriptor outside stdio even if the caller closed it.
    if value.as_raw_fd() < 3 {
        io::fcntl_dupfd_cloexec(value, 3).map_err(fd_error)
    } else {
        Ok(value)
    }
}
fn fd_error(error: Errno) -> &'static str {
    match error {
        Errno::NOENT => "absent",
        Errno::LOOP | Errno::NOTDIR => "untrusted",
        _ => "unknown",
    }
}
fn stat(fd: &OwnedFd) -> Result<Stat, &'static str> {
    fs::fstat(fd).map_err(|_| "unknown")
}
fn trusted(value: &Stat, kind: libc::mode_t, owner: u32) -> bool {
    value.st_mode & libc::S_IFMT == kind && value.st_uid == owner && value.st_mode & 0o022 == 0
}
fn open_directory(parent: impl AsFd, name: &CStr, owner: u32) -> Result<OwnedFd, &'static str> {
    let value = fd(fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ))?;
    if !trusted(&stat(&value)?, libc::S_IFDIR, owner) {
        return Err("untrusted");
    }
    Ok(value)
}
#[cfg(test)]
fn directory(parent: i32, name: &CStr, owner: u32) -> Result<OwnedFd, &'static str> {
    // The out-of-line fixtures pass the traditional cwd sentinel.
    if parent != libc::AT_FDCWD {
        return Err("unknown");
    }
    open_directory(fs::CWD, name, owner)
}
fn candidate(root: &OwnedFd, parts: &[&CStr], owner: u32) -> Result<OwnedFd, &'static str> {
    // Reopen relative to the validated anchor, never resolve its pathname again.
    let mut parent = open_directory(root, c".", owner)?;
    for part in &parts[..parts.len() - 1] {
        parent = open_directory(&parent, part, owner)?;
    }
    let value = fd(fs::openat(
        &parent,
        c"sudo",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ))?;
    if !trusted(&stat(&value)?, libc::S_IFREG, owner) {
        return Err("untrusted");
    }
    Ok(value)
}
fn alias(root: &OwnedFd, owner: u32) -> Result<bool, &'static str> {
    let value = match fs::statat(root, c"bin", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(value) => value,
        Err(Errno::NOENT) => return Ok(false),
        Err(_) => return Err("unknown"),
    };
    if value.st_mode & libc::S_IFMT != libc::S_IFLNK {
        return Ok(false);
    }
    if value.st_uid != owner {
        return Err("untrusted");
    }
    let mut bytes = [0u8; 16];
    let size = fs::readlinkat_raw(root, c"bin", &mut bytes[..]).map_err(|_| "unknown")?;
    if ALIASES.contains(&&bytes[..size]) {
        Ok(true)
    } else {
        Err("untrusted")
    }
}
fn run(settings: &Settings, #[cfg(test)] hook: impl FnOnce()) -> &'static str {
    #[cfg(test)]
    ATTRIBUTION.with(|slot| {
        slot.set(Attribution {
            deadline_ms: attribution::ms(settings.deadline()),
            ..Attribution::default()
        });
    });
    #[cfg(test)]
    attribute(|a| a.site = Site::Anchor);
    let root = match open_directory(fs::CWD, settings.anchor(), settings.owner()) {
        Ok(root) => root,
        Err("untrusted") => return "untrusted",
        Err(_) => return "unknown",
    };
    #[cfg(test)]
    attribute(|a| a.site = Site::None);
    // Anchor trust failure is distinct from open failure.
    classify_and_execute(
        &root,
        settings,
        #[cfg(test)]
        hook,
    )
}
fn classify_and_execute(
    root: &OwnedFd,
    settings: &Settings,
    #[cfg(test)] hook: impl FnOnce(),
) -> &'static str {
    #[cfg(test)]
    OBSERVATION.with(|slot| slot.set(Observation::default()));
    let mut chosen = None;
    let mut untrusted = false;
    let mut unknown = false;
    for (index, parts) in CANDIDATES.iter().enumerate() {
        let result = if index == 2 {
            match alias(root, settings.owner()) {
                Ok(true) => {
                    #[cfg(test)]
                    observe(|o| o.alias_skipped = true);
                    continue;
                }
                Ok(false) => {
                    #[cfg(test)]
                    observe(|o| o.c3_opened = true);
                    candidate(root, parts, settings.owner())
                }
                Err(reason) => Err(reason),
            }
        } else {
            candidate(root, parts, settings.owner())
        };
        match result {
            Ok(value) => {
                if chosen.is_none() {
                    #[cfg(test)]
                    observe(|o| {
                        o.c1 = index == 0;
                        if let Ok(s) = stat(&value) {
                            o.dev = s.st_dev;
                            o.ino = s.st_ino;
                        }
                    });
                    chosen = Some(value);
                }
            }
            Err("untrusted") => untrusted = true,
            Err("absent") => (),
            Err(_) => unknown = true,
        }
    }
    if untrusted {
        return "untrusted";
    }
    if unknown {
        #[cfg(test)]
        attribute(|a| a.site = Site::Classify);
        return "unknown";
    }
    let Some(chosen) = chosen else {
        return "absent";
    };
    #[cfg(test)]
    hook();
    execute(&chosen, settings)
}

// Own-child guard never signals a reaped/reusable PID.
struct Child {
    pid: Pid,
    reaped: bool,
}
impl Drop for Child {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = process::kill_process(self.pid, Signal::KILL);
            while matches!(
                process::waitpid(Some(self.pid), WaitOptions::empty()),
                Err(Errno::INTR)
            ) {}
        }
    }
}
fn execute(executable: &OwnedFd, settings: &Settings) -> &'static str {
    #[cfg(test)]
    let mut timing = Timing::new();
    let argv = settings.argv();
    let env = settings.env();
    let Ok(null) = fd(fs::open(
        NULL,
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )) else {
        #[cfg(test)]
        attribute(|a| a.site = Site::Null);
        return "unknown";
    };
    let Ok(cwd) = open_directory(fs::CWD, CWD, OWNER) else {
        #[cfg(test)]
        attribute(|a| a.site = Site::Cwd);
        return "unknown";
    };
    // The enabled Rustix features lack pipe support. Set both flags at creation.
    let mut pipe = [-1; 2];
    // SAFETY: pipe2 writes at most two descriptors to this two-element array.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        #[cfg(test)]
        attribute(|a| a.site = Site::Pipe);
        return "unknown";
    }
    // SAFETY: successful pipe2 returned a fresh, owned read descriptor.
    let read_result = fd(Ok(unsafe { OwnedFd::from_raw_fd(pipe[0]) }));
    // SAFETY: successful pipe2 returned a distinct, owned write descriptor.
    let write_result = fd(Ok(unsafe { OwnedFd::from_raw_fd(pipe[1]) }));
    let (Ok(read), Ok(write)) = (read_result, write_result) else {
        #[cfg(test)]
        attribute(|a| a.site = Site::Fdwrap);
        return "unknown";
    };
    #[cfg(test)]
    observe(|o| {
        o.path = fs::fcntl_getfl(executable).is_ok_and(|flags| flags.contains(OFlags::PATH));
        o.cloexec =
            io::fcntl_getfd(executable).is_ok_and(|flags| flags.contains(io::FdFlags::CLOEXEC));
        o.regular = stat(executable).is_ok_and(|s| trusted(&s, libc::S_IFREG, settings.owner()));
        o.same_inode = stat(executable).is_ok_and(|s| s.st_dev == o.dev && s.st_ino == o.ino);
        o.uid = process::getuid().as_raw();
        o.gid = process::getgid().as_raw();
    });
    let pid = unsafe { libc::fork() };
    #[cfg(test)]
    if pid != 0 {
        timing.parent_fork_returned();
    }
    if pid < 0 {
        #[cfg(test)]
        attribute(|a| a.site = Site::Fork);
        return "unknown";
    }
    if pid == 0 {
        // No allocation, destructors, formatting or Rust panic in the child.
        unsafe {
            let mut good = libc::fchdir(cwd.as_raw_fd()) == 0;
            for target in 0..3 {
                if libc::dup2(null.as_raw_fd(), target) < 0 {
                    good = false;
                }
            }
            if good {
                // Musl's syscall wrapper reads six words even though execveat uses five.
                libc::syscall(
                    libc::SYS_execveat,
                    executable.as_raw_fd() as libc::c_long,
                    c"".as_ptr() as libc::c_long,
                    argv.as_ptr() as libc::c_long,
                    env.as_ptr() as libc::c_long,
                    libc::AT_EMPTY_PATH as libc::c_long,
                    0 as libc::c_long,
                );
            }
            libc::write(write.as_raw_fd(), b"E".as_ptr().cast(), 1);
            libc::_exit(127);
        }
    }
    let Some(pid) = Pid::from_raw(pid) else {
        return "unknown";
    };
    let child = Child { pid, reaped: false };
    drop(write);
    wait_for_child(child, &read, settings.deadline())
}

fn wait_for_child(mut child: Child, read: &OwnedFd, timeout: Duration) -> &'static str {
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            #[cfg(test)]
            attribute(|a| a.site = Site::Deadline);
            return "unknown";
        }
        #[cfg(test)]
        attribute(|a| a.polls = a.polls.saturating_add(1));
        let result = process::waitpid(Some(child.pid), WaitOptions::NOHANG);
        #[cfg(test)]
        attribute(|a| {
            a.wait = match result {
                Ok(Some(_)) => attribution::Wait::Reaped,
                Ok(None) => attribution::Wait::Pending,
                Err(Errno::INTR) => attribution::Wait::Interrupted,
                Err(Errno::CHILD) => attribution::Wait::Echild,
                Err(_) => attribution::Wait::Other,
            };
        });
        match result {
            Ok(Some((_, status))) => {
                child.reaped = true;
                return child_outcome(read, status);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(Errno::INTR) => (),
            Err(error) => {
                #[cfg(test)]
                attribute(|a| a.site = Site::WaitErr);
                if error == Errno::CHILD {
                    child.reaped = true;
                }
                return "unknown";
            }
        }
    }
}

fn child_outcome(read: &OwnedFd, status: WaitStatus) -> &'static str {
    let exit_status = status.exit_status();
    #[cfg(test)]
    attribute(|a| {
        a.status = if exit_status.is_some() {
            attribution::Status::Exited
        } else {
            match status.terminating_signal() {
                Some(signal) if signal == Signal::KILL.as_raw() => {
                    attribution::Status::SignaledKill
                }
                Some(_) => attribution::Status::SignaledOther,
                None => attribution::Status::Other,
            }
        };
    });
    let mut error = [0u8; 1];
    let count = io::read(read, &mut error);
    #[cfg(test)]
    attribute(|a| {
        a.read = match count {
            Ok(0) => attribution::Read::Eof,
            Ok(1) => attribution::Read::Byte,
            Err(Errno::AGAIN) => attribution::Read::Eagain,
            _ => attribution::Read::Other,
        };
    });
    let (Ok(0), Some(exit_code)) = (count, exit_status) else {
        #[cfg(test)]
        attribute(|a| a.site = Site::ReapedBad);
        return "unknown";
    };
    #[cfg(test)]
    observe(|o| {
        o.exec_eof = true;
        o.nonzero = exit_code != 0;
    });
    if exit_code == 0 {
        "exit_zero"
    } else {
        "exit_nonzero"
    }
}

pub(super) fn nnp() -> Option<bool> {
    let value = fd(fs::open(
        c"/proc/self/status",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ))
    .ok()?;
    if fs::fstatfs(&value).ok()?.f_type != fs::PROC_SUPER_MAGIC {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::from(value)
        .take(8193)
        .read_to_end(&mut bytes)
        .ok()?;
    parse_nnp(&bytes)
}
fn parse_nnp(bytes: &[u8]) -> Option<bool> {
    if bytes.len() > 8192 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if text.contains(['\r', '\0']) {
        return None;
    }
    let mut found = None;
    for line in text.lines() {
        if line.starts_with("NoNewPrivs:") {
            if found.is_some() {
                return None;
            }
            found = Some(match line {
                "NoNewPrivs:\t1" => true,
                "NoNewPrivs:\t0" => false,
                _ => return None,
            });
        }
    }
    found
}

#[cfg(test)]
#[path = "unix_shim_rights_linux_tests.rs"]
mod tests;
