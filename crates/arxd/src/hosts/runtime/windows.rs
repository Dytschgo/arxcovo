//! A Job of its own for every process, which Windows ends with the Job.
use super::{POLL_MILLIS, Recipe};
use crate::win32::{
    create_file, kill_on_close_job, process_exit_code, process_signaled, resume_thread,
    spawn::suspended_in_job, terminate_job,
};
use anyhow::{Result, ensure};
use std::{
    collections::BTreeSet,
    io,
    os::windows::io::{AsHandle, AsRawHandle, OwnedHandle},
    path::{Component, Prefix},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    System::{
        JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        },
        Threading::CREATE_NO_WINDOW,
    },
};

/// The most that `CreateProcessW` takes, with the terminator.
const MAX_COMMAND_UNITS: usize = 32_767;

/// Local, domain and Entra ID users. Service and virtual accounts have others.
pub(super) fn ordinary_account(sid: &str) -> bool {
    ["S-1-5-21-", "S-1-12-1-"]
        .iter()
        .any(|authority| sid.starts_with(authority))
}

pub(super) fn check(recipe: &Recipe) -> Result<()> {
    for path in [&recipe.program, &recipe.cwd] {
        // Windows drops trailing dots and spaces, and so opens another name.
        let plain = path.components().all(|part| match part {
            Component::Prefix(prefix) => matches!(prefix.kind(), Prefix::Disk(_)),
            Component::Normal(name) => !name.to_string_lossy().ends_with(['.', ' ']),
            _ => true,
        });
        ensure!(plain, "paths must be plain, such as C:\\dir\\app.exe");
    }
    // Windows runs a batch file through cmd.exe, which expands the arguments.
    ensure!(
        recipe
            .program
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe")),
        "program must be an .exe file"
    );
    let mut names = BTreeSet::new();
    ensure!(
        recipe
            .env
            .keys()
            .all(|name| names.insert(name.to_uppercase())),
        "variable names must differ in more than case"
    );
    command_line(recipe).map(drop)
}

fn command_line(recipe: &Recipe) -> Result<Vec<u16>> {
    let Some(program) = recipe.program.to_str() else {
        anyhow::bail!("program must be Unicode");
    };
    let line = std::iter::once(program)
        .chain(recipe.args.iter().map(String::as_str))
        .map(crate::development::quote)
        .collect::<Vec<_>>()
        .join(" ");
    let units: Vec<u16> = line.encode_utf16().chain([0]).collect();
    ensure!(units.len() <= MAX_COMMAND_UNITS, "command line too long");
    Ok(units)
}

/// Sorted by name without case, as `CreateProcessW` requires.
fn environment(recipe: &Recipe) -> Vec<u16> {
    let mut variables: Vec<_> = recipe.env.iter().collect();
    variables.sort_by_key(|(name, _)| name.to_uppercase());
    let mut block = Vec::new();
    for (name, value) in variables {
        block.extend(format!("{name}={value}\0").encode_utf16());
    }
    // An empty block has two terminators as well.
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

pub(super) struct App {
    process: OwnedHandle,
    /// Kills all of its processes when dropped.
    job: OwnedHandle,
}

impl App {
    pub(super) fn launch(recipe: &Recipe) -> Result<Self> {
        let job = kill_on_close_job()?;
        let name: Vec<u16> = "NUL\0".encode_utf16().collect();
        let nul = create_file(
            &name,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            true,
            OPEN_EXISTING,
            0,
        )?;
        let child = suspended_in_job(
            &job,
            &recipe.program,
            &mut command_line(recipe)?,
            &environment(recipe),
            &recipe.cwd,
            [&nul; 3],
            // Also keeps Ctrl-C in the operator's console away from it.
            CREATE_NO_WINDOW,
        )?;
        // On failure the Job closes, before the program ran at all.
        ensure!(resume_thread(&child.thread) == 1, "cannot start");
        Ok(Self {
            process: child.process,
            job,
        })
    }

    /// Whether the program itself has ended, after a short wait if not.
    pub(super) fn ended(&mut self) -> io::Result<bool> {
        process_signaled(&self.process, POLL_MILLIS)
    }

    /// Kills what is left. True once that is confirmed to be nothing.
    pub(super) fn clean(&mut self) -> bool {
        terminate_job(self.job.as_handle(), 1).is_ok() && self.empty()
    }

    fn empty(&self) -> bool {
        let mut facts = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let size = u32::try_from(size_of_val(&facts)).expect("size fits in u32");
        // SAFETY: `facts` is the live structure of `size` bytes that belongs to
        // this class, and the borrowed Job handle stays open through the call.
        let read = unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut facts).cast(),
                size,
                null_mut(),
            )
        };
        read != 0 && facts.ActiveProcesses == 0
    }

    /// The program's own exit code, once it has ended.
    pub(super) fn code(&self) -> Option<i32> {
        process_exit_code(self.process.as_handle())
            .ok()
            .map(u32::cast_signed)
    }
}
