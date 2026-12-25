//! The script runner of simple VM mode (ADR 0105). The strict runner in the
//! parent module keeps its own limits and is not used here; the two share only
//! the port check and the command cgroup.
//!
//! The boundary is the VM. A script may run as root in it, and such a script
//! can leave its cgroup on purpose or stop this supervisor. The cgroup is
//! there to clean up after ordinary scripts.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arx_guest::ScriptOutcome;
use arx_guest::simple::{
    Get, Put, STDERR_PORT, STDOUT_PORT, SimpleScript, Supervisor, egress, files, ingress, serve,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::{
    CgroupRoot, CommandCgroups, CommandGroup, Observation, ReapOwner, bounded_read, control,
    effective_uid, invalid, open_pidfd, open_port, set_blocking, wait_readable,
};

const SERVICE: &str = "arx-guest-simple.service";
/// Real builds need far more processes than the strict path's 32.
const PIDS_MAX: &[u8] = b"1024";
/// Up to [`PIDS_MAX`] processes with gigabytes of memory have to go.
const CLEANUP_BUDGET: Duration = Duration::from_secs(10);

pub(crate) fn serve_simple_virtio() -> Result<(), &'static str> {
    if effective_uid() != 0 {
        return Err("the simple-mode supervisor must be root in its VM");
    }
    let port = open_port().map_err(|_| "virtio setup failed")?;
    let stdout = output_port(STDOUT_PORT).map_err(|_| "stdout port setup failed")?;
    let stderr = output_port(STDERR_PORT).map_err(|_| "stderr port setup failed")?;
    let _reaps = ReapOwner::establish().map_err(|_| "SIGCHLD setup failed")?;
    let cgroups = CgroupRoot::discover(SERVICE, 0).map_err(|_| "cgroup delegation missing")?;
    let internet = start_proxy().map_err(|_| "egress setup failed")?;
    start_ingress().map_err(|_| "ingress setup failed")?;
    watch_host(&port).map_err(|_| "virtio setup failed")?;
    let mut guest = Guest {
        cgroups,
        stdout,
        stderr,
        internet,
    };
    serve(&port, &port, &mut guest).map_err(|_| "simple-mode session failed")
}

struct Guest {
    cgroups: CgroupRoot,
    stdout: File,
    stderr: File,
    internet: bool,
}

/// The host ends a static VM by hanging up the agent's port, because a request
/// would have to wait for a script or a transfer. Then this process ends, and
/// its unit powers the VM off in good order. A throwaway VM's host never hangs
/// up before the VM itself is gone.
fn watch_host(port: &File) -> io::Result<()> {
    let port = port.try_clone()?;
    std::thread::Builder::new()
        .name("host-watch".into())
        .spawn(move || {
            if wait_hangup(&port).is_ok() {
                std::process::exit(0);
            }
        })?;
    Ok(())
}

/// Wait until the other end of `port` was there and has gone. The kernel
/// reports a port whose host has not connected yet in the same way as one
/// whose host has left, so the first of these is waited out.
fn wait_hangup(port: &impl AsFd) -> io::Result<()> {
    let hung_up = |limit: Option<&Timespec>| -> io::Result<bool> {
        // A hangup is reported without being asked for.
        let mut fds = [PollFd::new(port, PollFlags::empty())];
        match poll(&mut fds, limit) {
            Ok(_) => Ok(fds[0].revents().contains(PollFlags::HUP)),
            Err(rustix::io::Errno::INTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    };
    while hung_up(Some(&Timespec::default()))? {
        std::thread::sleep(Duration::from_millis(50));
    }
    while !hung_up(None)? {}
    Ok(())
}

/// One of the ports that only some VMs have.
fn optional_port(name: &str) -> io::Result<Option<File>> {
    match fs::canonicalize(Path::new("/dev/virtio-ports").join(name)) {
        Ok(path) => open_optional(&path, name).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Carry the host's inbound connections, if this VM has the ingress port.
fn start_ingress() -> io::Result<()> {
    if let Some(port) = optional_port(ingress::INGRESS_PORT)? {
        let reader = port.try_clone()?;
        std::thread::Builder::new()
            .name("ingress".into())
            .spawn(move || ingress::serve(reader, port))?;
    }
    Ok(())
}

/// True if this VM has the egress port, and so the proxy.
fn start_proxy() -> io::Result<bool> {
    let Some(port) = optional_port(egress::EGRESS_PORT)? else {
        return Ok(false);
    };
    let reader = port.try_clone()?;
    let listener = TcpListener::bind(egress::PROXY_ADDRESS)?;
    std::thread::Builder::new()
        .name("egress".into())
        .spawn(move || egress::forward(&listener, reader, port))?;
    Ok(true)
}

/// As for the agent's port: the opened descriptor must be the kernel's virtio
/// port of this name, whatever the link in `/dev` says.
fn open_optional(path: &Path, name: &str) -> io::Result<File> {
    if path.parent() != Some(Path::new("/dev")) || !path.metadata()?.file_type().is_char_device() {
        return Err(invalid());
    }
    let port = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(path)?;
    let opened = port.metadata()?;
    let device = opened.rdev();
    let sysfs =
        Path::new("/sys/dev/char").join(format!("{}:{}", libc::major(device), libc::minor(device)));
    if !opened.file_type().is_char_device()
        || fs::canonicalize(sysfs.join("subsystem"))? != Path::new("/sys/class/virtio-ports")
        || bounded_read(File::open(sysfs.join("name"))?, 128)?.trim_end_matches('\n') != name
    {
        return Err(invalid());
    }
    set_blocking(port.as_fd())?;
    Ok(port)
}

/// This program, even after a root script has replaced its file.
const SELF: &str = "/proc/self/exe";

impl Supervisor for Guest {
    fn run(&mut self, script: SimpleScript<'_>) -> io::Result<ScriptOutcome> {
        let Self {
            cgroups,
            stdout,
            stderr,
            internet,
        } = self;
        run(cgroups, stdout, stderr, *internet, script)
    }

    fn put(&mut self, put: &Put, content: &mut dyn Read) -> Result<(), String> {
        files::put(Path::new(SELF), put, content)
    }

    fn get(&mut self, get: &Get, content: &mut dyn Write) -> Result<(), String> {
        files::get(Path::new(SELF), get, content)
    }
}

/// Held open for the VM's whole life: a virtio port has room for one opener,
/// and scripts inherit this one instead of opening it themselves.
fn output_port(name: &str) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(Path::new("/dev/virtio-ports").join(name))
}

fn command(as_root: bool, internet: bool, stdout: &File, stderr: &File) -> io::Result<Command> {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-s")
        .env_clear()
        .env("LANG", "C")
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    if as_root {
        command.envs([
            (
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ),
            ("HOME", "/root"),
            ("USER", "root"),
        ]);
    } else {
        command.env("PATH", "/usr/bin:/bin");
    }
    if internet {
        command.envs(egress::PROXY_ENVIRONMENT);
    }
    Ok(command)
}

/// An error means the script's processes may still be there.
fn run(
    cgroups: &impl CommandCgroups,
    stdout: &File,
    stderr: &File,
    internet: bool,
    request: SimpleScript<'_>,
) -> io::Result<ScriptOutcome> {
    let deadline = Instant::now() + Duration::from_secs(request.timeout_s.into());
    let mut group = cgroups.new_command()?;
    control(&group.path, "pids.max", effective_uid())?.write_all(PIDS_MAX)?;
    let Ok(mut child) = command(request.as_root, internet, stdout, stderr)
        .and_then(|shell| files::spawn(shell, request.as_root))
    else {
        cgroups.remove_command(&group)?;
        return Ok(ScriptOutcome::LaunchFailed);
    };
    let observed = observe(&mut child, &mut group, request.script, deadline);
    // The child may not have joined the group yet.
    let killed = child.kill();
    let group_killed = group.kill();
    child.wait()?;
    killed?;
    group_killed?;
    group.wait_empty(Instant::now() + CLEANUP_BUDGET)?;
    cgroups.remove_command(&group)?;
    observed.map(Observation::outcome)
}

fn observe(
    child: &mut Child,
    group: &mut CommandGroup,
    script: &str,
    deadline: Instant,
) -> io::Result<Observation> {
    // The shell runs nothing before it reads its script, so it joins the
    // cgroup before anything it starts could exist outside.
    group.procs.write_all(child.id().to_string().as_bytes())?;
    let mut input = child.stdin.take().ok_or_else(invalid)?;
    match input.write_all(script.as_bytes()) {
        // The shell is already gone; its status says why.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
        written => written?,
    }
    drop(input);
    let pidfd = open_pidfd(child.id().cast_signed())?.ok_or_else(invalid)?;
    match wait_readable(&pidfd, deadline) {
        Ok(()) => Ok(Observation::Exited(child.wait()?)),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(Observation::Deadline),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// Plain files in place of the kernel's; nothing is contained here.
    struct FakeCgroups(PathBuf, bool);

    impl FakeCgroups {
        fn new(events: &str) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "arx-guest-simple-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            for (name, text) in [
                ("cgroup.procs", ""),
                ("cgroup.kill", ""),
                ("pids.max", ""),
                ("cgroup.events", events),
                ("stdout", ""),
                ("stderr", ""),
            ] {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path.join(name))
                    .unwrap()
                    .write_all(text.as_bytes())
                    .unwrap();
            }
            Self(path, false)
        }

        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.0.join(name)).unwrap()
        }

        fn run(&self, script: &str, timeout_s: u32, as_root: bool) -> io::Result<ScriptOutcome> {
            let output = |name| {
                OpenOptions::new()
                    .append(true)
                    .open(self.0.join(name))
                    .unwrap()
            };
            let request = SimpleScript {
                script,
                timeout_s,
                as_root,
            };
            run(self, &output("stdout"), &output("stderr"), self.1, request)
        }
    }

    impl CommandCgroups for FakeCgroups {
        fn new_command(&self) -> io::Result<CommandGroup> {
            CommandGroup::open_controls(&self.0, effective_uid())
        }

        fn remove_command(&self, _: &CommandGroup) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for FakeCgroups {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_root_script_joins_its_cgroup_and_writes_to_both_ports() {
        let cgroups = FakeCgroups::new("populated 0\n");
        let script = "echo $$ $HOME $USER $PATH $PWD; echo oops >&2; exit 7";
        assert_eq!(
            cgroups.run(script, 30, true).unwrap(),
            ScriptOutcome::Exited { exit_code: 7 }
        );
        assert_eq!(
            cgroups.read("stdout"),
            format!(
                "{} /root root /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /\n",
                cgroups.read("cgroup.procs")
            )
        );
        assert_eq!(cgroups.read("stderr"), "oops\n");
        assert_eq!(cgroups.read("pids.max"), "1024");
        assert_eq!(cgroups.read("cgroup.kill"), "1");
    }

    #[test]
    fn only_a_vm_with_internet_gives_scripts_a_proxy() {
        let mut cgroups = FakeCgroups::new("populated 0\n");
        let script = "env | grep -i proxy | LC_ALL=C sort";
        cgroups.run(script, 30, true).unwrap();
        assert_eq!(cgroups.read("stdout"), "");
        cgroups.1 = true;
        cgroups.run(script, 30, true).unwrap();
        assert_eq!(
            cgroups.read("stdout"),
            "HTTPS_PROXY=http://127.0.0.1:3128\nHTTP_PROXY=http://127.0.0.1:3128\n\
             http_proxy=http://127.0.0.1:3128\nhttps_proxy=http://127.0.0.1:3128\n\
             no_proxy=localhost,127.0.0.1\n"
        );
        // The same variables for an unprivileged script, which a test that is
        // not root cannot start.
        for as_root in [true, false] {
            let null = File::open("/dev/null").unwrap();
            let command = command(as_root, true, &null, &null).unwrap();
            for (name, value) in egress::PROXY_ENVIRONMENT {
                assert!(
                    command
                        .get_envs()
                        .any(|pair| pair == (name.as_ref(), Some(value.as_ref())))
                );
            }
        }
    }

    #[test]
    fn only_a_host_that_was_there_can_hang_up() {
        let (host, port) = std::os::unix::net::UnixStream::pair().unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(wait_hangup(&port).is_ok()).unwrap());
        // Neither time nor data ends the wait.
        (&host).write_all(b"data").unwrap();
        assert!(ended.recv_timeout(Duration::from_millis(300)).is_err());
        drop(host);
        assert!(ended.recv_timeout(Duration::from_secs(20)).unwrap());

        let (host, port) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(host);
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(wait_hangup(&port).is_ok()));
        assert!(ended.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn a_script_is_killed_and_reaped_at_its_deadline() {
        let cgroups = FakeCgroups::new("populated 0\n");
        let started = Instant::now();
        assert_eq!(
            cgroups.run("echo before; exec sleep 60", 1, true).unwrap(),
            ScriptOutcome::TimedOut
        );
        assert!((1..30).contains(&started.elapsed().as_secs()));
        assert_eq!(cgroups.read("stdout"), "before\n");
        assert_eq!(cgroups.read("cgroup.kill"), "1");
        let shell = cgroups.read("cgroup.procs");
        assert!(!Path::new("/proc").join(shell).exists());
        assert_eq!(
            cgroups.run("kill -TERM $$", 30, true).unwrap(),
            ScriptOutcome::Terminated
        );
    }

    #[test]
    fn an_unconfirmed_cleanup_is_never_a_result() {
        let cgroups = FakeCgroups::new("populated ?\n");
        assert!(cgroups.run("exit 0", 30, true).is_err());
        assert_eq!(cgroups.read("cgroup.kill"), "1");
    }

    #[test]
    fn an_unprivileged_script_is_nobody_or_does_not_start() {
        let marked = || {
            fs::read_to_string("/proc/thread-self/status")
                .unwrap()
                .lines()
                .find(|line| line.starts_with("NoNewPrivs:"))
                .map(str::to_owned)
        };
        let before = marked();
        let cgroups = FakeCgroups::new("populated 0\n");
        let script = "echo $(id -u):$(id -g):$(id -G) ${HOME-unset} $PATH; \
                      grep NoNewPrivs /proc/self/status";
        let outcome = cgroups.run(script, 30, false).unwrap();
        if effective_uid() == 0 {
            assert_eq!(outcome, ScriptOutcome::Exited { exit_code: 0 });
            assert_eq!(
                cgroups.read("stdout"),
                "65534:65534:65534 unset /usr/bin:/bin\nNoNewPrivs:\t1\n"
            );
        } else {
            assert_eq!(outcome, ScriptOutcome::LaunchFailed);
            assert_eq!(cgroups.read("stdout"), "");
        }
        // Only that script was marked, not the supervisor.
        assert_eq!(marked(), before);
    }
}
