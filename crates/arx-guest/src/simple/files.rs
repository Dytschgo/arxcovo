//! Copies one file into or out of the guest, in a process of its own.
//!
//! That process runs as root or as `nobody` with no new privileges, so the
//! guest's kernel decides what a transfer may read and write. The supervisor
//! only moves bytes between it and the host.

use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Instant;

use sha2::{Digest as _, Sha256};

use super::{Get, MAX_CHUNK, MAX_REASON, Put, SimpleRequest, TRANSFER_LIMIT};

/// The internal subcommand. Its one argument is the request as JSON.
pub const HELPER: &str = "simple-file-helper";
const NOBODY: u32 = 65534;

/// Start `command` as root, or as `nobody` with no new privileges.
///
/// # Errors
///
/// The process could not be started with exactly those rights.
pub fn spawn(mut command: Command, as_root: bool) -> io::Result<Child> {
    if as_root {
        return command.spawn();
    }
    // The standard library also drops every supplementary group here.
    command.uid(NOBODY).gid(NOBODY);
    // The attribute belongs to a thread and its children, and cannot be taken
    // back, so only this short-lived thread gets it.
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                rustix::thread::set_no_new_privs(true)?;
                command.spawn()
            })
            .join()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?
    })
}

fn helper(program: &Path, request: &SimpleRequest, as_root: bool) -> Result<Child, String> {
    let request = serde_json::to_string(request).map_err(failed("cannot start the transfer"))?;
    let mut command = Command::new(program);
    command
        .arg(HELPER)
        .arg(request)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    spawn(command, as_root).map_err(failed("cannot start the transfer"))
}

/// Success is only an exit status of 0; otherwise its stderr is the reason.
fn finish(mut child: Child) -> Result<(), String> {
    let mut reason = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(MAX_REASON as u64).read_to_end(&mut reason);
    }
    let status = child.wait().map_err(failed("the transfer was lost"))?;
    if status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&reason).trim().to_owned();
    Err(if reason.is_empty() {
        "the transfer process ended early".into()
    } else {
        reason
    })
}

/// [`super::Supervisor::put`] through a helper process of `program`.
///
/// # Errors
///
/// The reason for the host.
pub fn put(program: &Path, put: &Put, content: &mut dyn Read) -> Result<(), String> {
    let mut child = helper(
        program,
        &SimpleRequest::SimplePutStart(put.clone()),
        put.as_root,
    )?;
    if let Some(mut stdin) = child.stdin.take() {
        // Either side may end first. The helper knows whether it got it all.
        let _ = io::copy(content, &mut stdin);
    }
    finish(child)
}

/// [`super::Supervisor::get`] through a helper process of `program`.
///
/// # Errors
///
/// The reason for the host.
pub fn get(program: &Path, get: &Get, content: &mut dyn Write) -> Result<(), String> {
    let mut child = helper(program, &SimpleRequest::SimpleGet(get.clone()), get.as_root)?;
    drop(child.stdin.take());
    let moved = child
        .stdout
        .take()
        .map_or(Ok(0), |mut stdout| io::copy(&mut stdout, content));
    finish(child)?;
    moved.map_err(failed("cannot pass the file on"))?;
    Ok(())
}

/// The helper process itself.
#[must_use]
pub fn helper_main(request: &str) -> ExitCode {
    let result = match serde_json::from_str(request) {
        Ok(SimpleRequest::SimplePutStart(put)) => receive(&put, io::stdin().lock()),
        // The plain descriptor: standard output would look for line breaks.
        Ok(SimpleRequest::SimpleGet(get)) => io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(failed("cannot pass the file on"))
            .and_then(|stdout| send(&get, File::from(stdout))),
        _ => Err("not a transfer".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            let _ = writeln!(io::stderr().lock(), "{reason}");
            ExitCode::FAILURE
        }
    }
}

fn failed<E: Display>(what: &'static str) -> impl Fn(E) -> String {
    move |error| format!("{what}: {error}")
}

fn in_time(deadline: Instant) -> Result<(), String> {
    if Instant::now() >= deadline {
        return Err("the transfer took too long".into());
    }
    Ok(())
}

/// Removes an unfinished file.
struct Unfinished(Option<PathBuf>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Write `put.path` with this process's own rights. The file appears whole and
/// checked, or not at all.
///
/// # Errors
///
/// The reason for the host.
pub fn receive(put: &Put, mut content: impl Read) -> Result<(), String> {
    put.check()?;
    let deadline = Instant::now() + TRANSFER_LIMIT;
    let target = Path::new(&put.path);
    match fs::symlink_metadata(target) {
        // Replacing a device node or a link would surprise more than help.
        Ok(existing) if !existing.is_file() => {
            return Err("guest_path exists and is not a regular file".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(failed("guest_path refused")(error)),
    }
    let part = target.with_file_name(format!(".arxcovo-part-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&part)
        .map_err(failed("cannot create a file in guest_path's directory"))?;
    let mut unfinished = Unfinished(Some(part.clone()));

    let mut hash = Sha256::new();
    let mut buffer = vec![0; MAX_CHUNK];
    let mut left = put.size;
    while left > 0 {
        in_time(deadline)?;
        let want = buffer.len().min(usize::try_from(left).unwrap_or(MAX_CHUNK));
        let count = match content.read(&mut buffer[..want]) {
            Ok(0) => return Err("the file did not arrive whole".into()),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(failed("cannot receive the file")(error)),
        };
        file.write_all(&buffer[..count])
            .map_err(failed("cannot write the file"))?;
        hash.update(&buffer[..count]);
        left -= count as u64;
    }
    let mut expected = [0; 32];
    content
        .read_exact(&mut expected)
        .map_err(|_| "the file did not arrive whole")?;
    if hash.finalize()[..] != expected {
        return Err("the file arrived with a different SHA-256".into());
    }
    file.set_permissions(fs::Permissions::from_mode(put.mode))
        .map_err(failed("cannot set the file's mode"))?;
    fs::rename(&part, target).map_err(failed("cannot place the file at guest_path"))?;
    unfinished.0 = None;
    Ok(())
}

/// Write the regular file `get.path` to `content`, read with this process's
/// own rights.
///
/// # Errors
///
/// The reason for the host. Part of the file may have been written.
pub fn send(get: &Get, mut content: impl Write) -> Result<(), String> {
    const NOT_A_FILE: &str = "guest_path is not a regular file";
    get.check()?;
    let deadline = Instant::now() + TRANSFER_LIMIT;
    // Opening a device can already have an effect, so look first.
    let seen = fs::metadata(&get.path).map_err(failed("cannot read guest_path"))?;
    if !seen.is_file() {
        return Err(NOT_A_FILE.into());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(&get.path)
        .map_err(failed("cannot read guest_path"))?;
    let state = |file: &File| {
        file.metadata()
            .map(|now| (now.is_file(), now.len(), now.mtime(), now.mtime_nsec()))
            .map_err(failed("cannot read guest_path"))
    };
    let opened = state(&file)?;
    let too_large = || {
        format!(
            "guest_path is larger than the limit of {} bytes",
            get.max_bytes
        )
    };
    if !opened.0 {
        return Err(NOT_A_FILE.into());
    }
    if opened.1 > get.max_bytes {
        return Err(too_large());
    }

    let mut buffer = vec![0; MAX_CHUNK];
    let mut left = get.max_bytes;
    loop {
        in_time(deadline)?;
        let count = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(failed("cannot read guest_path")(error)),
        };
        // Its size said less: it grew, or it is a kernel file without one.
        left = left.checked_sub(count as u64).ok_or_else(too_large)?;
        content
            .write_all(&buffer[..count])
            .map_err(failed("cannot pass the file on"))?;
    }
    if state(&file)? != opened {
        return Err("guest_path changed while it was read".into());
    }
    Ok(())
}
