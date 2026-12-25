//! The script runner of simple VM mode (ADR 0105). The strict runner in the
//! parent module keeps its own limits and is not used here; the two share only
//! the port check and the command cgroup.
//!
//! The boundary is the VM. A script may run as root in it, and such a script
//! can leave its cgroup on purpose or stop this supervisor. The cgroup is
//! there to clean up after ordinary scripts.
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arx_guest::ScriptOutcome;
use arx_guest::simple::{
    Get, Put, STDERR_PORT, STDOUT_PORT, SimpleScript, Supervisor, files, serve,
};

use super::{
    CgroupRoot, CommandCgroups, CommandGroup, Observation, ReapOwner, control, effective_uid,
    invalid, open_pidfd, open_port, wait_readable,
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
    let mut guest = Guest {
        cgroups,
        stdout,
        stderr,
    };
    serve(&port, &port, &mut guest).map_err(|_| "simple-mode session failed")
}

struct Guest {
    cgroups: CgroupRoot,
    stdout: File,
    stderr: File,
}

/// This program, even after a root script has replaced its file.
const SELF: &str = "/proc/self/exe";

impl Supervisor for Guest {
    fn run(&mut self, script: SimpleScript<'_>) -> io::Result<ScriptOutcome> {
        run(&self.cgroups, &self.stdout, &self.stderr, script)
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

fn command(as_root: bool, stdout: &File, stderr: &File) -> io::Result<Command> {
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
    Ok(command)
}

/// An error means the script's processes may still be there.
fn run(
    cgroups: &impl CommandCgroups,
    stdout: &File,
    stderr: &File,
    request: SimpleScript<'_>,
) -> io::Result<ScriptOutcome> {
    let deadline = Instant::now() + Duration::from_secs(request.timeout_s.into());
    let mut group = cgroups.new_command()?;
    control(&group.path, "pids.max", effective_uid())?.write_all(PIDS_MAX)?;
    let Ok(mut child) = command(request.as_root, stdout, stderr)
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
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// Plain files in place of the kernel's; nothing is contained here.
    struct FakeCgroups(PathBuf);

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
            Self(path)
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
            run(self, &output("stdout"), &output("stderr"), request)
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
