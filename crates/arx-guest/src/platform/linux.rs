use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, PipeReader, PipeWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitStatus;
use std::thread;
use std::time::{Duration, Instant};

use arx_guest::compose::{self, CommandRunner, ComposeService, Invocation, RunResult};
use arx_guest::{MAX_SCRIPT, ScriptExecution, ScriptExecutor, ScriptOutcome, serve_with_compose};

mod compose_runtime;
mod docker_trial;
mod static_origin;

use compose_runtime::{
    DockerRunner, OPERATION_DRAIN, ROOT_UID, compose_finalized, is_tmpfs, open_at, private_subdir,
    qualify_compose, replace_at, verify_engine, verify_private_dir, walk_owned_dirs,
};

const PORT: &str = "org.arxcovo.agent.0";
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";
const SERVICE: &str = "arx-guest.service";
const SUPERVISOR: &str = "arx-supervisor";
const COMMAND_SLOT: &str = "arx-command";
const PIDS_MAX: &[u8] = b"32";
const SCRIPT_UID: libc::uid_t = 65534;
const SCRIPT_GID: libc::gid_t = 65534;
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const CLEANUP_BUDGET: Duration = Duration::from_secs(1);

pub(crate) fn serve_virtio() -> Result<(), &'static str> {
    let port = open_port().map_err(|_| "virtio setup failed")?;
    if let Some(mode) = docker_trial::mode().map_err(|_| "Compose trial mode refused")? {
        if !compose_finalized().map_err(|_| "Compose guest marker refused")? {
            return Err("Compose trial marker required");
        }
        return arx_guest::docker_trial::serve(
            mode,
            &port,
            &port,
            &mut docker_trial::LinuxBootstrap::default(),
        )
        .map_err(|_| "Compose trial bootstrap failed");
    }
    let is_compose = compose_finalized().map_err(|_| "Compose guest marker refused")?;
    static_origin::prepare(&port, is_compose).map_err(|_| "static origin refused")?;
    let compose = if is_compose {
        Some(qualify_compose().ok_or("Compose guest qualification failed")?)
    } else {
        None
    };
    // Design §3: the script runner shares the guest network namespace and has
    // no ingress-isolation witness for UID/GID 65534, so legacy scripts stay
    // disabled on a Compose-qualified guest.
    let runner = if compose.is_some() {
        None
    } else {
        ReapOwner::establish().ok().and_then(|owner| {
            CgroupRoot::qualify()
                .ok()
                .map(|root| ScriptRunner::new(root, Some(port.as_fd()), owner))
        })
    };
    let result = serve_connection_with(&port, &port, runner, compose.as_ref());
    // Intent survives a disconnected host: let a running operation finish
    // before the service exits. A later session queries it by operation ID.
    if let Some(compose) = &compose {
        let _ = compose.wait_idle(OPERATION_DRAIN);
    }
    result
}

fn open_port() -> io::Result<File> {
    // udev supplies the symlink. Open its resolved /dev node only after checking
    // the kernel's identity, and check the opened descriptor against it again.
    let path = fs::canonicalize(Path::new("/dev/virtio-ports").join(PORT))?;
    let metadata = path.metadata()?;
    if path.parent() != Some(Path::new("/dev")) || !metadata.file_type().is_char_device() {
        return Err(invalid());
    }
    let device = metadata.rdev();
    verify_port_name(device)?;
    let port = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let opened = port.metadata()?;
    if !opened.file_type().is_char_device() || opened.rdev() != device {
        return Err(invalid());
    }
    verify_port_name(opened.rdev())?;
    set_blocking(port.as_fd())?;
    Ok(port)
}

#[derive(Clone, Copy)]
enum FcntlInt {
    GetStatusFlags,
    SetStatusFlags(libc::c_int),
    GetPipeCapacity,
}

fn fcntl_int(fd: BorrowedFd<'_>, request: FcntlInt) -> io::Result<libc::c_int> {
    let (command, argument) = match request {
        FcntlInt::GetStatusFlags => (libc::F_GETFL, None),
        FcntlInt::SetStatusFlags(flags) => (libc::F_SETFL, Some(flags)),
        FcntlInt::GetPipeCapacity => (libc::F_GETPIPE_SZ, None),
    };
    // SAFETY: the borrowed descriptor stays open. The enum selects the
    // command and its variadic ABI together: no argument for either getter,
    // and a promoted C int for F_SETFL.
    let result = unsafe {
        match argument {
            Some(value) => libc::fcntl(fd.as_raw_fd(), command, value),
            None => libc::fcntl(fd.as_raw_fd(), command),
        }
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn set_blocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    let flags = fcntl_int(fd, FcntlInt::GetStatusFlags)?;
    fcntl_int(fd, FcntlInt::SetStatusFlags(flags & !libc::O_NONBLOCK))?;
    Ok(())
}

fn verify_port_name(device: libc::dev_t) -> io::Result<()> {
    let sysfs =
        Path::new("/sys/dev/char").join(format!("{}:{}", libc::major(device), libc::minor(device)));
    if fs::canonicalize(sysfs.join("subsystem"))? != Path::new("/sys/class/virtio-ports")
        || bounded_read(File::open(sysfs.join("name"))?, 128)?.trim_end_matches('\n') != PORT
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
fn serve_connection(
    reader: impl Read,
    writer: impl Write,
    runner: Option<ScriptRunner<'_>>,
) -> Result<(), &'static str> {
    serve_connection_with(reader, writer, runner, None)
}

fn serve_connection_with(
    reader: impl Read,
    writer: impl Write,
    runner: Option<ScriptRunner<'_>>,
    compose: Option<&ComposeService>,
) -> Result<(), &'static str> {
    let retired = Cell::new(false);
    let mut executor = LinuxExecutor {
        // Defense in depth: never retain a script runner alongside Compose.
        runner: if compose.is_some() { None } else { runner },
        retired: &retired,
    };
    let result = serve_with_compose(
        reader,
        SessionWriter {
            writer,
            retired: &retired,
        },
        &mut executor,
        compose,
    );
    if retired.get() {
        return Err("script containment failed");
    }
    result.map_err(|_| "guest protocol failed")
}

struct SessionWriter<'a, W> {
    writer: W,
    retired: &'a Cell<bool>,
}

impl<W: Write> Write for SessionWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // The portable executor API requires an outcome. A retired session
        // rejects even the frame prefix so a placeholder never reaches the peer.
        if self.retired.get() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.writer.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

struct LinuxExecutor<'a> {
    runner: Option<ScriptRunner<'a>>,
    retired: &'a Cell<bool>,
}

impl ScriptExecutor for LinuxExecutor<'_> {
    fn script_execution(&self) -> ScriptExecution {
        if self.runner.is_some() {
            ScriptExecution::Available
        } else {
            ScriptExecution::Unavailable
        }
    }

    fn run_script(&mut self, script: &str, timeout_s: u32) -> ScriptOutcome {
        let Some(runner) = &self.runner else {
            return ScriptOutcome::Unavailable;
        };
        match runner.run(script, Duration::from_secs(timeout_s.into())) {
            Ok(outcome) => outcome,
            Err(_) => {
                self.retired.set(true);
                ScriptOutcome::LaunchFailed
            }
        }
    }
}

#[derive(Debug)]
enum Qualification {
    SupervisorIdentity,
    Delegation,
    CommandSlot,
}

struct CgroupRoot {
    path: PathBuf,
    owner: u32,
}

impl CgroupRoot {
    fn qualify() -> Result<Self, Qualification> {
        // The Ubuntu unit runs a root supervisor in a leaf via Delegate=pids
        // and DelegateSubgroup=arx-supervisor. The shell runs as nobody, with
        // no access to the supervisor's cgroup controls or serial descriptor.
        if effective_uid() != 0 {
            return Err(Qualification::SupervisorIdentity);
        }
        Self::discover(SERVICE, 0)
    }

    fn discover(service: &str, owner: u32) -> Result<Self, Qualification> {
        let supervisor = supervisor_path(service).map_err(|_| Qualification::Delegation)?;
        let parent = supervisor.parent().ok_or(Qualification::Delegation)?;
        verify_group(&supervisor, owner).map_err(|_| Qualification::Delegation)?;
        verify_group(parent, owner).map_err(|_| Qualification::Delegation)?;
        let procs =
            File::open(supervisor.join("cgroup.procs")).map_err(|_| Qualification::Delegation)?;
        let members = bounded_read(procs, 128).map_err(|_| Qualification::Delegation)?;
        if members.trim().parse::<u32>() != Ok(std::process::id()) {
            return Err(Qualification::Delegation);
        }
        let mut subtree = control(parent, "cgroup.subtree_control", owner)
            .map_err(|_| Qualification::Delegation)?;
        subtree
            .write_all(b"+pids")
            .map_err(|_| Qualification::Delegation)?;
        let root = Self {
            path: parent.to_owned(),
            owner,
        };
        // A stale slot is deliberately left in place and disables capability.
        // mkdir must establish that this slot was made by this invocation.
        root.new_command()
            .and_then(|mut group| {
                group.kill()?;
                group.wait_empty(Instant::now() + CLEANUP_BUDGET)?;
                root.remove_command(&group)
            })
            .map_err(|_| Qualification::CommandSlot)?;
        Ok(root)
    }
}

trait CommandCgroups {
    fn new_command(&self) -> io::Result<CommandGroup>;
    fn remove_command(&self, group: &CommandGroup) -> io::Result<()>;
}

impl CommandCgroups for CgroupRoot {
    fn new_command(&self) -> io::Result<CommandGroup> {
        let path = self.path.join(COMMAND_SLOT);
        fs::create_dir(&path)?;
        let group = CommandGroup::open(&path, self.owner);
        if group.is_err() {
            // No child has been started and no owned process could have joined.
            let _ = fs::remove_dir(&path);
        }
        group
    }

    fn remove_command(&self, group: &CommandGroup) -> io::Result<()> {
        fs::remove_dir(&group.path)
    }
}

struct ScriptRunner<'port> {
    cgroups: Box<dyn CommandCgroups>,
    port: Option<BorrowedFd<'port>>,
    reap_owner: ReapOwner,
    max_budget: Duration,
    cleanup_budget: Duration,
    drop_privileges: bool,
    #[cfg(test)]
    stall: Option<&'port StallWatchdog>,
}

impl<'port> ScriptRunner<'port> {
    fn new(root: CgroupRoot, port: Option<BorrowedFd<'port>>, reap_owner: ReapOwner) -> Self {
        Self {
            drop_privileges: root.owner == 0,
            cgroups: Box::new(root),
            port,
            reap_owner,
            max_budget: Duration::from_secs(arx_guest::MAX_TIMEOUT_S.into()),
            cleanup_budget: CLEANUP_BUDGET,
            #[cfg(test)]
            stall: None,
        }
    }

    fn run(&self, script: &str, budget: Duration) -> io::Result<ScriptOutcome> {
        let deadline = Instant::now() + budget.min(self.max_budget);
        #[cfg(test)]
        let deadline = if self.stall.is_some() {
            Instant::now() + TEST_HANG_GUARD
        } else {
            deadline
        };
        let mut group = self.cgroups.new_command()?;
        let prepared = PreparedScript::new(script);
        let launch_expired = Instant::now() >= deadline;
        let mut child = if launch_expired {
            None
        } else {
            prepared
                .and_then(|script| {
                    script.fork(
                        &self.reap_owner,
                        ChildSetup {
                            port: self.port.map(|port| port.as_raw_fd()),
                            procs: Some(group.procs.as_raw_fd()),
                            drop_privileges: self.drop_privileges,
                            #[cfg(test)]
                            stdout: None,
                            #[cfg(test)]
                            stall: self.stall.map(|stall| stall.child),
                            #[cfg(test)]
                            gate: None,
                        },
                    )
                })
                .ok()
        };
        let mut launch_uncertain = false;
        let result = match &mut child {
            Some(child) => match self.wait_exec(child, deadline) {
                Ok(true) => observe(child, deadline),
                Ok(false) => Ok(Observation::LaunchFailed),
                Err(error) => {
                    launch_uncertain = true;
                    Err(error)
                }
            },
            None if launch_expired => Err(io::ErrorKind::TimedOut.into()),
            None => Ok(Observation::LaunchFailed),
        };
        let cleanup_deadline = Instant::now() + self.cleanup_budget;
        // An uncertain launch may precede setpgid or the cgroup join. Stop
        // the owned child as well as its group before killing the cgroup.
        let group_kill = match &child {
            Some(child) if launch_uncertain || matches!(result, Ok(Observation::Deadline)) => {
                child.kill()
            }
            _ => Ok(()),
        };
        let cgroup_kill = group.kill();
        let reap = match child.as_mut() {
            Some(child) => reap(child, cleanup_deadline),
            None => Ok(()),
        };
        let empty = group.wait_empty(cleanup_deadline);
        group_kill?;
        cgroup_kill?;
        reap?;
        empty?;
        self.cgroups.remove_command(&group)?;
        Ok(result?.outcome())
    }

    fn wait_exec(&self, child: &mut ScriptChild, deadline: Instant) -> io::Result<bool> {
        #[cfg(test)]
        if let Some(stall) = self.stall {
            return stall.expire_after_ready(deadline);
        }
        child.wait_exec(deadline)
    }
}

// The dedicated service has one waiter and installs no other SIGCHLD handler.
// With default SIGCHLD and no SA_NOCLDWAIT, even an exited child retains its
// PID until that waiter reaps it.
struct ReapOwner;

struct SigchldAction {
    sa_sigaction: libc::sighandler_t,
    sa_flags: libc::c_int,
}

impl ReapOwner {
    fn establish() -> io::Result<Self> {
        Self::from_sigchld_action(&sigchld_action_with_reset(true)?)
    }

    #[cfg(test)]
    fn verify() -> io::Result<Self> {
        Self::from_sigchld_action(&sigchld_action()?)
    }

    fn from_sigchld_action(action: &SigchldAction) -> io::Result<Self> {
        if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
            return Err(invalid());
        }
        Ok(Self)
    }
}

#[cfg(test)]
fn sigchld_action() -> io::Result<SigchldAction> {
    sigchld_action_with_reset(false)
}

fn sigchld_action_with_reset(reset_to_default: bool) -> io::Result<SigchldAction> {
    // SAFETY: sigaction copies the initialized replacement and writes the
    // handler and flags to the output storage on success. The mask may be
    // partly uninitialized, so only those two fields are read via raw pointers.
    unsafe {
        if reset_to_default {
            let mut replacement: libc::sigaction = std::mem::zeroed();
            replacement.sa_sigaction = libc::SIG_DFL;
            if libc::sigemptyset(&raw mut replacement.sa_mask) != 0
                || libc::sigaction(libc::SIGCHLD, &raw const replacement, std::ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        let current = action.as_mut_ptr();
        if libc::sigaction(libc::SIGCHLD, std::ptr::null(), current) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(SigchldAction {
            sa_sigaction: (&raw const (*current).sa_sigaction).read(),
            sa_flags: (&raw const (*current).sa_flags).read(),
        })
    }
}

fn supervisor_path(service: &str) -> io::Result<PathBuf> {
    let cgroups = bounded_read(File::open("/proc/self/cgroup")?, 8192)?;
    let relative = cgroups
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(invalid)?;
    let path = Path::new(relative);
    if !path.components().all(|c| matches!(c, Component::Normal(_)))
        || !path.ends_with(Path::new(service).join(SUPERVISOR))
    {
        return Err(invalid());
    }
    Ok(Path::new(CGROUP_MOUNT).join(path))
}

fn verify_group(path: &Path, owner: u32) -> io::Result<()> {
    if fs::canonicalize(path)? != path {
        return Err(invalid());
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = dir.metadata()?;
    let kind = filesystem_stat(dir.as_fd())?.f_type;
    if kind != libc::CGROUP2_SUPER_MAGIC || metadata.uid() != owner || metadata.mode() & 0o022 != 0
    {
        return Err(invalid());
    }
    Ok(())
}

fn control(parent: &Path, name: &str, owner: u32) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(parent.join(name))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    Ok(file)
}

struct CommandGroup {
    path: PathBuf,
    procs: File,
    kill: File,
    events: File,
}

impl CommandGroup {
    fn open(path: &Path, owner: u32) -> io::Result<Self> {
        verify_group(path, owner)?;
        let pids = path.join("pids.max");
        control(path, "pids.max", owner)?.write_all(PIDS_MAX)?;
        if bounded_read(File::open(pids)?, 128)?.trim_end().as_bytes() != PIDS_MAX {
            return Err(invalid());
        }
        let mut group = Self::open_controls(path, owner)?;
        if group.populated()? {
            return Err(invalid());
        }
        Ok(group)
    }

    fn open_controls(path: &Path, owner: u32) -> io::Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            procs: control(path, "cgroup.procs", owner)?,
            kill: control(path, "cgroup.kill", owner)?,
            events: File::open(path.join("cgroup.events"))?,
        })
    }

    fn populated(&mut self) -> io::Result<bool> {
        self.events.seek(SeekFrom::Start(0))?;
        let events = bounded_read(&self.events, 1024)?;
        let mut values = events
            .lines()
            .filter_map(|line| line.strip_prefix("populated "));
        match (values.next(), values.next()) {
            (Some("0"), None) => Ok(false),
            (Some("1"), None) => Ok(true),
            _ => Err(invalid()),
        }
    }

    fn kill(&mut self) -> io::Result<()> {
        self.kill.write_all(b"1")
    }

    fn wait_empty(&mut self, deadline: Instant) -> io::Result<()> {
        while self.populated()? {
            pause_until(deadline)?;
        }
        Ok(())
    }
}

struct PreparedScript {
    input: PipeReader,
    null: File,
    exec_reader: PipeReader,
    exec_writer: PipeWriter,
}

#[derive(Default)]
struct ChildSetup {
    port: Option<RawFd>,
    procs: Option<RawFd>,
    drop_privileges: bool,
    #[cfg(test)]
    stdout: Option<RawFd>,
    #[cfg(test)]
    stall: Option<StallBeforeExec>,
    /// Inherited read end. Tests allocate it at fd 10 or above; the child
    /// maps it to fd 3 before exec because dash rejects higher redirections.
    #[cfg(test)]
    gate: Option<RawFd>,
}

#[cfg(test)]
#[derive(Clone, Copy)]
struct StallBeforeExec {
    ready: RawFd,
    gate: RawFd,
}

#[cfg(test)]
const TEST_HANG_GUARD: Duration = Duration::from_secs(5);
#[cfg(test)]
const HELD_GATE_FD: RawFd = 3;
#[cfg(test)]
const HELD_GATE_FLOOR: RawFd = 10;

#[cfg(test)]
struct StallWatchdog {
    child: StallBeforeExec,
    ready: PipeReader,
    receipt: Cell<Option<(libc::pid_t, u8)>>,
}

#[cfg(test)]
impl StallWatchdog {
    fn expire_after_ready(&self, deadline: Instant) -> io::Result<bool> {
        wait_readable(self.ready.as_raw_fd(), deadline)?;
        let mut receipt = [0; 5];
        (&self.ready).read_exact(&mut receipt)?;
        let [a, b, c, d, inherited] = receipt;
        self.receipt
            .set(Some((libc::pid_t::from_ne_bytes([a, b, c, d]), inherited)));
        // Inject the watchdog event only after the whole pre-exec record.
        Err(io::ErrorKind::TimedOut.into())
    }
}

impl PreparedScript {
    fn new(script: &str) -> io::Result<Self> {
        if script.len() > MAX_SCRIPT {
            return Err(invalid());
        }
        let (input, mut writer) = io::pipe()?;
        let capacity =
            fcntl_int(writer.as_fd(), FcntlInt::GetPipeCapacity).map_err(|_| invalid())?;
        if !usize::try_from(capacity).is_ok_and(|capacity| capacity >= script.len()) {
            return Err(invalid());
        }
        // The private pipe has room for the entire script before a reader runs.
        writer.write_all(script.as_bytes())?;
        drop(writer);
        let (exec_reader, exec_writer) = io::pipe()?;
        Ok(Self {
            input,
            null: File::options().write(true).open("/dev/null")?,
            exec_reader,
            exec_writer,
        })
    }

    fn fork(self, _owner: &ReapOwner, setup: ChildSetup) -> io::Result<ScriptChild> {
        let input = self.input.as_raw_fd();
        let null = self.null.as_raw_fd();
        let report = self.exec_writer.as_raw_fd();
        let zero: libc::c_ulong = 0;
        let flags = libc::SIGCHLD as libc::c_ulong;
        // s390 passes the child stack before the flags. All other arguments
        // are zero because this is a separate process with copied descriptors.
        let (first, second) = if cfg!(target_arch = "s390x") {
            (zero, flags)
        } else {
            (flags, zero)
        };
        // SAFETY: fork-style clone (no shared stack, memory, or FD table).
        // The child uses only async-signal-safe operations and never returns
        // through Rust or libc fork hooks. The first child syscall closes the
        // port. Before that close there is only local control flow, and the
        // supervisor's File keeps this close from being the final release.
        let pid = unsafe {
            let pid = libc::syscall(libc::SYS_clone, first, second, zero, zero, zero);
            if pid == 0 {
                if let Some(port) = setup.port
                    && libc::syscall(libc::SYS_close, libc::c_long::from(port)) != 0
                {
                    launch_failed(report);
                }
                exec_child(setup, input, null, report);
            }
            pid
        };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        drop(self.exec_writer);
        Ok(ScriptChild::new(pid as libc::pid_t, self.exec_reader))
    }
}

// SAFETY: fork child only. All descriptors are inherited and live, and all
// strings and buffers have fixed size. No allocation, lock or Rust unwind.
unsafe fn exec_child(setup: ChildSetup, input: RawFd, null: RawFd, report: RawFd) -> ! {
    unsafe {
        #[cfg(test)]
        let (setup, input, null, report) = pin_held_gate(setup, input, null, report);
        #[cfg(test)]
        if let Some(stall) = setup.stall {
            let [a, b, c, d] = libc::getpid().to_ne_bytes();
            let inherited = u8::from(
                setup
                    .port
                    .is_some_and(|port| libc::fcntl(port, libc::F_GETFD) != -1),
            );
            let ready = [a, b, c, d, inherited];
            libc::write(stall.ready, ready.as_ptr().cast(), ready.len());
            // Bound even a test whose supervisor regresses and never kills it.
            let mut gate = libc::pollfd {
                fd: stall.gate,
                events: libc::POLLIN,
                revents: 0,
            };
            if libc::poll(&mut gate, 1, 10_000) <= 0 {
                libc::_exit(124);
            }
            libc::read(stall.gate, [0u8].as_mut_ptr().cast(), 1);
        }

        #[cfg(not(test))]
        let stdout = null;
        #[cfg(test)]
        let stdout = setup.stdout.unwrap_or(null);
        let one: libc::c_ulong = 1;
        let zero: libc::c_ulong = 0;
        let gid = libc::c_ulong::from(SCRIPT_GID);
        let uid = libc::c_ulong::from(SCRIPT_UID);
        // Raw credential syscalls avoid libc's setxid locks and broadcasts.
        let failed = libc::setpgid(0, 0) != 0
            || setup
                .procs
                .is_some_and(|fd| libc::write(fd, b"0".as_ptr().cast(), 1) != 1)
            || libc::signal(libc::SIGPIPE, libc::SIG_DFL) == libc::SIG_ERR
            || libc::dup2(input, libc::STDIN_FILENO) < 0
            || libc::dup2(stdout, libc::STDOUT_FILENO) < 0
            || libc::dup2(null, libc::STDERR_FILENO) < 0
            || libc::chdir(c"/".as_ptr()) != 0
            || (setup.drop_privileges
                && (libc::syscall(libc::SYS_setgroups, zero, std::ptr::null::<libc::gid_t>())
                    != 0
                    || libc::syscall(libc::SYS_setresgid, gid, gid, gid) != 0
                    || libc::syscall(libc::SYS_setresuid, uid, uid, uid) != 0))
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) != 0;
        if !failed {
            let shell = c"/bin/sh".as_ptr();
            let args = [shell, c"-s".as_ptr(), std::ptr::null()];
            let env = [
                c"PATH=/usr/bin:/bin".as_ptr(),
                c"LANG=C".as_ptr(),
                std::ptr::null(),
            ];
            libc::execve(shell, args.as_ptr(), env.as_ptr());
        }
        launch_failed(report);
    }
}

/// Put the test gate on fd 3 without dropping a descriptor the child still
/// needs. Dash accepts redirections only for fds 0-9, so a fixture that
/// inherits fd 10 or above would lose the gate at the shell.
#[cfg(test)]
unsafe fn pin_held_gate(
    mut setup: ChildSetup,
    mut input: RawFd,
    mut null: RawFd,
    mut report: RawFd,
) -> (ChildSetup, RawFd, RawFd, RawFd) {
    unsafe {
        let Some(gate) = setup.gate else {
            return (setup, input, null, report);
        };
        if gate != HELD_GATE_FD {
            let flags = libc::fcntl(HELD_GATE_FD, libc::F_GETFD);
            if flags != -1 {
                let moved = libc::fcntl(HELD_GATE_FD, libc::F_DUPFD, HELD_GATE_FLOOR);
                if moved < HELD_GATE_FLOOR {
                    launch_failed(report);
                }
                if (flags & libc::FD_CLOEXEC) != 0
                    && libc::fcntl(moved, libc::F_SETFD, libc::FD_CLOEXEC) != 0
                {
                    launch_failed(report);
                }
                if input == HELD_GATE_FD {
                    input = moved;
                }
                if null == HELD_GATE_FD {
                    null = moved;
                }
                if report == HELD_GATE_FD {
                    report = moved;
                }
                if let Some(fd) = setup.stdout.as_mut()
                    && *fd == HELD_GATE_FD
                {
                    *fd = moved;
                }
                if let Some(fd) = setup.procs.as_mut()
                    && *fd == HELD_GATE_FD
                {
                    *fd = moved;
                }
                if let Some(stall) = setup.stall.as_mut() {
                    if stall.ready == HELD_GATE_FD {
                        stall.ready = moved;
                    }
                    if stall.gate == HELD_GATE_FD {
                        stall.gate = moved;
                    }
                }
                if libc::close(HELD_GATE_FD) != 0 {
                    launch_failed(report);
                }
            }
            if libc::dup2(gate, HELD_GATE_FD) < 0 || libc::close(gate) != 0 {
                launch_failed(report);
            }
        }
        (setup, input, null, report)
    }
}

// SAFETY: the reporting pipe is private, empty and has a live reader during
// launch (or returns EPIPE after retirement). The child must never unwind.
unsafe fn launch_failed(report: RawFd) -> ! {
    unsafe {
        libc::write(report, b"1".as_ptr().cast(), 1);
        libc::_exit(127);
    }
}

struct ScriptChild {
    pid: libc::pid_t,
    pidfd: Option<OwnedFd>,
    pidfd_error: Option<io::Error>,
    exec_reader: PipeReader,
    status: Option<ExitStatus>,
    // Tests sample this instant after the exec pipe is readable. Production
    // always uses the clock. None keeps that path.
    #[cfg(test)]
    exec_now: Option<Instant>,
    // Set only by the comparison below, after wait_readable has returned.
    #[cfg(test)]
    deadline_boundary_reached: bool,
}

impl ScriptChild {
    fn new(pid: libc::pid_t, exec_reader: PipeReader) -> Self {
        let (pidfd, pidfd_error) = match open_pidfd(pid) {
            Ok(fd) => (fd, None),
            Err(error) => (None, Some(error)),
        };
        Self {
            pid,
            pidfd,
            pidfd_error,
            exec_reader,
            status: None,
            #[cfg(test)]
            exec_now: None,
            #[cfg(test)]
            deadline_boundary_reached: false,
        }
    }

    fn wait_exec(&mut self, deadline: Instant) -> io::Result<bool> {
        if let Some(error) = self.pidfd_error.take() {
            return Err(error);
        }
        wait_readable(self.exec_reader.as_raw_fd(), deadline)?;
        // A pipe that becomes readable as the deadline expires is still a
        // timeout. Exec closes the writer; that close is not a successful wait
        // once the budget is spent.
        #[cfg(test)]
        let now = self.exec_now.unwrap_or_else(Instant::now);
        #[cfg(not(test))]
        let now = Instant::now();
        if now >= deadline {
            #[cfg(test)]
            {
                self.deadline_boundary_reached = true;
            }
            return Err(io::ErrorKind::TimedOut.into());
        }
        // The child writes one byte on failure. Exec closes the writer.
        Ok(self.exec_reader.read(&mut [0])? == 0)
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.status.is_none() {
            self.status = self.wait_status(0)?;
        }
        Ok(self.status)
    }

    fn wait_status(&self, flags: libc::c_int) -> io::Result<Option<ExitStatus>> {
        if let Some(pidfd) = &self.pidfd {
            match wait_child(libc::P_PIDFD, pidfd.as_raw_fd() as libc::id_t, flags) {
                // Linux 5.3 introduced pidfd_open before P_PIDFD wait.
                Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {}
                result => return result,
            }
        }
        // The sole waiter owns the numeric PID until it reaps the child.
        wait_child(libc::P_PID, self.pid as libc::id_t, flags)
    }

    fn kill(&self) -> io::Result<()> {
        // WNOWAIT proves child ownership before the numeric group signal,
        // without giving up the PID. This service has no competing waiter.
        if self.status.is_some() || self.wait_status(libc::WNOWAIT)?.is_some() {
            return Ok(());
        }
        let group = numeric_kill(-self.pid);
        let direct = match &self.pidfd {
            Some(pidfd) => send_sigkill(KillTarget::PidFd(pidfd.as_fd())),
            None => numeric_kill(self.pid),
        };
        group.and(direct)
    }
}

fn open_pidfd(pid: libc::pid_t) -> io::Result<Option<OwnedFd>> {
    // SAFETY: the caller has just forked this waitable child. A successful
    // pidfd_open fd is fresh, close-on-exec, and owned by the caller.
    unsafe {
        let fd = libc::syscall(
            libc::SYS_pidfd_open,
            libc::c_long::from(pid),
            0 as libc::c_ulong,
        );
        if fd >= 0 {
            return Ok(Some(OwnedFd::from_raw_fd(fd as RawFd)));
        }
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOSYS) {
        return Ok(None);
    }
    Err(error)
}

fn wait_child(
    kind: libc::idtype_t,
    id: libc::id_t,
    flags: libc::c_int,
) -> io::Result<Option<ExitStatus>> {
    loop {
        // SAFETY: siginfo is valid writable storage. waitid with WNOHANG
        // reports si_pid zero when there is no exit. A successful WEXITED
        // report with a nonzero PID contains SIGCHLD status information.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            if libc::waitid(
                kind,
                id,
                &raw mut info,
                libc::WEXITED | libc::WNOHANG | flags,
            ) == 0
            {
                if info.si_pid() == 0 {
                    return Ok(None);
                }
                let status = info.si_status();
                let raw = match info.si_code {
                    libc::CLD_EXITED => status << 8,
                    libc::CLD_KILLED => status,
                    libc::CLD_DUMPED => status | 0x80,
                    _ => return Err(invalid()),
                };
                return Ok(Some(ExitStatus::from_raw(raw)));
            }
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn wait_readable(fd: RawFd, deadline: Instant) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let ms = (remaining.as_millis() + 1).min(i32::MAX as u128) as i32;
        // SAFETY: poll is a single initialized descriptor record.
        match unsafe { libc::poll(&mut poll, 1, ms) } {
            -1 => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            0 => {}
            _ if poll.revents & (libc::POLLIN | libc::POLLHUP) != 0 => return Ok(()),
            _ => return Err(invalid()),
        }
    }
}

enum Observation {
    Exited(ExitStatus),
    Deadline,
    LaunchFailed,
}

impl Observation {
    fn outcome(self) -> ScriptOutcome {
        match self {
            Self::Exited(status) => {
                status
                    .code()
                    .map_or(ScriptOutcome::Terminated, |code| ScriptOutcome::Exited {
                        exit_code: code as u32,
                    })
            }
            Self::Deadline => ScriptOutcome::TimedOut,
            Self::LaunchFailed => ScriptOutcome::LaunchFailed,
        }
    }
}

fn observe(child: &mut ScriptChild, deadline: Instant) -> io::Result<Observation> {
    observe_until(|| child.try_wait(), || pause_until(deadline))
}

fn observe_until(
    mut try_wait: impl FnMut() -> io::Result<Option<ExitStatus>>,
    mut pause: impl FnMut() -> io::Result<()>,
) -> io::Result<Observation> {
    loop {
        if let Some(status) = try_wait()? {
            return Ok(Observation::Exited(status));
        }
        if pause().is_err() {
            // The child may have exited after the last poll. Prefer an
            // observed status before classifying the deadline as a timeout.
            return Ok(try_wait()?.map_or(Observation::Deadline, Observation::Exited));
        }
    }
}

fn reap(child: &mut ScriptChild, deadline: Instant) -> io::Result<()> {
    loop {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        pause_until(deadline)?;
    }
}

fn numeric_kill(pid: libc::pid_t) -> io::Result<()> {
    send_sigkill(KillTarget::Numeric(pid))
}

#[derive(Clone, Copy)]
enum KillTarget<'fd> {
    Numeric(libc::pid_t),
    PidFd(BorrowedFd<'fd>),
}

fn send_sigkill(target: KillTarget<'_>) -> io::Result<()> {
    // SAFETY: numeric targets are scalar PIDs or process groups whose
    // ownership the caller verified. The borrowed descriptor stays open
    // during the syscall, and null siginfo asks the kernel to supply it.
    let result = unsafe {
        match target {
            KillTarget::Numeric(pid) => libc::c_long::from(libc::kill(pid, libc::SIGKILL)),
            KillTarget::PidFd(pidfd) => libc::syscall(
                libc::SYS_pidfd_send_signal,
                libc::c_long::from(pidfd.as_raw_fd()),
                libc::c_long::from(libc::SIGKILL),
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_ulong,
            ),
        }
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(error)
}

fn pause_until(deadline: Instant) -> io::Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    thread::sleep(left.min(POLL_INTERVAL));
    Ok(())
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no failure mode.
    unsafe { libc::geteuid() }
}

fn filesystem_stat(fd: BorrowedFd<'_>) -> io::Result<libc::statfs> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fd stays open, and fstatfs initializes stat on success.
    unsafe {
        if libc::fstatfs(fd.as_raw_fd(), stat.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat.assume_init())
    }
}

fn bounded_read(reader: impl Read, limit: u64) -> io::Result<String> {
    let mut text = String::new();
    reader.take(limit + 1).read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(text)
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

#[cfg(test)]
mod ffi_tests {
    use super::*;

    #[test]
    fn set_blocking_clears_only_nonblocking_status() -> io::Result<()> {
        let file = OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/null")?;
        let flags = fcntl_int(file.as_fd(), FcntlInt::GetStatusFlags)?;
        let expected = libc::O_APPEND | libc::O_NONBLOCK;
        assert_eq!(flags & expected, expected);
        set_blocking(file.as_fd())?;
        assert_eq!(
            fcntl_int(file.as_fd(), FcntlInt::GetStatusFlags)?,
            flags & !libc::O_NONBLOCK
        );
        Ok(())
    }

    #[test]
    fn pipe_capacity_is_positive_and_reports_non_pipe_errors() -> io::Result<()> {
        let (_reader, writer) = io::pipe()?;
        assert!(fcntl_int(writer.as_fd(), FcntlInt::GetPipeCapacity)? > 0);
        let file = File::open("/dev/null")?;
        assert_eq!(
            fcntl_int(file.as_fd(), FcntlInt::GetPipeCapacity)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBADF)
        );
        Ok(())
    }

    #[test]
    fn reap_owner_requires_default_sigchld_and_waitable_children() {
        let mut action = SigchldAction {
            sa_sigaction: libc::SIG_DFL,
            sa_flags: libc::SA_RESTART,
        };
        assert!(ReapOwner::from_sigchld_action(&action).is_ok());

        action.sa_flags |= libc::SA_NOCLDWAIT;
        assert!(ReapOwner::from_sigchld_action(&action).is_err());

        action.sa_flags = 0;
        action.sa_sigaction = libc::SIG_IGN;
        assert!(ReapOwner::from_sigchld_action(&action).is_err());
    }

    #[test]
    fn pidfd_signal_rejects_a_non_pidfd() {
        let (reader, _writer) = io::pipe().unwrap();
        let error = send_sigkill(KillTarget::PidFd(reader.as_fd())).unwrap_err();
        assert!(
            matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOSYS)),
            "{error}"
        );
    }
}

// Keep the test module names and the child-process fixture entry points.
#[cfg(test)]
include!("linux/script_tests.rs");
#[cfg(test)]
include!("linux/compose_tests.rs");
