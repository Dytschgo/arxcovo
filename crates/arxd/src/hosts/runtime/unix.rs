//! A process group of its own for every program.
use super::{POLL_MILLIS, Recipe};
use anyhow::{Result, ensure};
use rustix::{
    io::{Errno, retry_on_intr},
    process::{
        Pid, Signal, WaitId, WaitIdOptions, kill_process_group, test_kill_process_group, waitid,
    },
};
use std::{
    fs, io,
    os::unix::{
        fs::MetadataExt,
        process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};

pub(super) fn check(recipe: &Recipe) -> Result<()> {
    let login = crate::unix_ffi::effective_uid();
    for part in recipe.program.ancestors().chain(recipe.cwd.ancestors()) {
        let facts = fs::symlink_metadata(part)?;
        ensure!(
            [0, login].contains(&facts.uid()),
            "paths must belong to this login or to root"
        );
        // Below a sticky directory such as /tmp, others cannot replace entries.
        ensure!(
            facts.mode() & 0o002 == 0 || facts.is_dir() && facts.mode() & 0o1000 != 0,
            "paths must not be writable for everyone"
        );
    }
    let mode = fs::symlink_metadata(&recipe.program)?.mode();
    ensure!(mode & 0o111 != 0, "program must be executable");
    ensure!(mode & 0o6000 == 0, "program must not be setuid or setgid");
    Ok(())
}

/// Runs in the new process, between fork and exec, and so only makes system
/// calls.
#[cfg(target_os = "linux")]
fn confine(parent: Pid) -> io::Result<()> {
    rustix::thread::set_no_new_privs(true)?;
    // Some logins carry such capabilities, which would outlast the exec.
    rustix::thread::clear_ambient_capability_set()?;
    // For a parent that is killed itself. This follows the thread that forked,
    // which is the supervisor and outlives the program.
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
    if rustix::process::getppid() != Some(parent) {
        return Err(Errno::SRCH.into());
    }
    Ok(())
}

pub(super) struct App {
    child: Child,
    /// Of the program, and of the group that it leads.
    id: Pid,
    /// Known once the program is reaped, which gives up its id.
    status: Option<ExitStatus>,
}

impl App {
    pub(super) fn launch(recipe: &Recipe) -> Result<Self> {
        let mut command = Command::new(&recipe.program);
        command
            .args(&recipe.args)
            .current_dir(&recipe.cwd)
            .env_clear()
            .envs(&recipe.env)
            // Also keeps Ctrl-C in the operator's terminal away from it.
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "linux")]
        {
            let parent = rustix::process::getpid();
            // SAFETY: `confine` neither allocates nor locks. It makes direct
            // system calls and builds an error from a plain number.
            unsafe { command.pre_exec(move || confine(parent)) };
        }
        let child = command.spawn()?;
        Ok(Self {
            id: Pid::from_child(&child),
            child,
            status: None,
        })
    }

    /// Leaves the program unreaped, so that its id still names only its group.
    fn exited(&self) -> io::Result<bool> {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        let status = retry_on_intr(|| waitid(WaitId::Pid(self.id), options))?;
        Ok(status.is_some())
    }

    /// Whether the program itself has ended, after a short wait if not.
    pub(super) fn ended(&mut self) -> io::Result<bool> {
        if self.exited()? {
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(POLL_MILLIS.into()));
        self.exited()
    }

    /// Kills what is left. True once that is confirmed to be nothing.
    pub(super) fn clean(&mut self) -> bool {
        if self.status.is_none() {
            // Without the unreaped program, the id could be another group's.
            let Ok(exited) = self.exited() else {
                return false;
            };
            let _ = kill_process_group(self.id, Signal::KILL);
            if !exited {
                return false;
            }
            self.status = self.child.try_wait().ok().flatten();
            if self.status.is_none() {
                return false;
            }
        }
        // From here on the group is only asked for, never signalled. An id that
        // is in use again would just look like something that is left.
        test_kill_process_group(self.id) == Err(Errno::SRCH)
    }

    /// The program's own exit code, once it is reaped.
    pub(super) fn code(&self) -> Option<i32> {
        let status = self.status?;
        status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
    }
}

/// Only for a supervisor that panicked: `clean` has succeeded otherwise.
impl Drop for App {
    fn drop(&mut self) {
        if self.status.is_none() {
            self.clean();
        }
    }
}
