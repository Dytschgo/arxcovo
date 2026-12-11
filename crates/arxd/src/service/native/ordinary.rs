//! The only public name is arxd.sock. Bind inside an activation-private directory
//! first, so a kill cannot strand a public name without an inode witness.
//! Only the manager's post-stop process retires this witness.
#![forbid(unsafe_code)]

use super::{Layout, Policy, checked, endpoint_guard};
use crate::service::{ExitCode, owner_unix};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags},
    io::Errno,
    process::{Pid, getppid},
};
use std::{fs::File, os::fd::AsRawFd};
use tokio::net::UnixListener;

const PUBLIC: &str = "arxd.sock";
const PIN: &str = "pin";

fn directory(invocation: &str) -> Result<String> {
    ensure!(
        invocation.len() == 32
            && invocation
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && invocation != "00000000000000000000000000000000",
        "invalid manager activation"
    );
    Ok(format!(".arxd-{invocation}"))
}

// Both callers retain the protected, no-follow parent. The installer only
// verifies it. Neither operation changes shared ancestry or enters installed/.
fn activation(parent: &File, name: &str) -> Result<Option<File>> {
    let dir: File = match fs::openat(
        parent,
        name,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    ) {
        Ok(fd) => fd.into(),
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let base = fs::fstat(parent)?;
    let info = fs::fstat(&dir)?;
    ensure!(
        (info.st_dev, info.st_uid, info.st_gid) == (base.st_dev, base.st_uid, base.st_gid)
            && info.st_mode & 0o7777 == 0o700
            && fs::fgetxattr_query(&dir, c"system.posix_acl_access") == Err(Errno::NODATA)
            && fs::fgetxattr_query(&dir, c"system.posix_acl_default") == Err(Errno::NODATA),
        "ordinary activation directory"
    );
    fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)?;
    Ok(Some(dir))
}

pub(crate) fn publish() -> Result<(UnixListener, File)> {
    let layout = Layout::system()?;
    let parent = endpoint_guard(&layout)?;
    publish_in(&parent.file, &std::env::var("INVOCATION_ID")?)
}

pub(crate) fn publish_in(parent: &File, invocation: &str) -> Result<(UnixListener, File)> {
    let name = directory(invocation)?;
    fs::mkdirat(parent, name.as_str(), Mode::RWXU)?;
    let dir = activation(parent, &name)?.ok_or(Errno::NOENT)?;
    let socket = UnixListener::bind(format!("/proc/self/fd/{}/{PIN}", dir.as_raw_fd()))?;
    // Link while still root-owned. linkat never follows or replaces an
    // occupied destination, including a dangling symlink. No startup unlink.
    fs::linkat(&dir, PIN, parent, PUBLIC, AtFlags::empty())?;
    Ok((socket, dir))
}

pub(in crate::service) fn stop_cleanup() -> ExitCode {
    if owner_unix::require_owner().is_err() {
        return ExitCode::Permissions;
    }
    if getppid() != Some(Pid::INIT) || std::env::var_os("SERVICE_RESULT").is_none() {
        return ExitCode::NotServiceManager;
    }
    if manager_cleanup().is_err() {
        return ExitCode::Layout;
    }
    ExitCode::Clean
}

fn manager_cleanup() -> Result<()> {
    let layout = Layout::system()?;
    let image = checked(layout.binary(), false, Policy::BinaryIntegrity, false)?;
    let running = fs::stat("/proc/self/exe")?;
    let fixed = fs::fstat(&image.file)?;
    ensure!(
        (running.st_dev, running.st_ino) == (fixed.st_dev, fixed.st_ino),
        "installed manager image"
    );
    let parent = endpoint_guard(&layout)?;
    cleanup_in(&parent.file, &std::env::var("INVOCATION_ID")?)
}

pub(in crate::service) fn cleanup_in(parent: &File, invocation: &str) -> Result<()> {
    let name = directory(invocation)?;
    let Some(dir) = activation(parent, &name)? else {
        // Includes ABI, credential and occupied-name refusals before bind.
        return Ok(());
    };
    let pin = match fs::openat(
        &dir,
        PIN,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(pin) => pin,
        Err(Errno::NOENT) => {
            fs::unlinkat(parent, name.as_str(), AtFlags::REMOVEDIR)?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let held = fs::fstat(&pin)?;
    ensure!(
        FileType::from_raw_mode(held.st_mode) == FileType::Socket,
        "ordinary socket pin"
    );
    match fs::statat(parent, PUBLIC, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(current) if (current.st_dev, current.st_ino) == (held.st_dev, held.st_ino) => {
            fs::unlinkat(parent, PUBLIC, AtFlags::empty())?;
            parent.sync_all()?;
        }
        // Clean drop, a kill before publication or a disputed public name.
        Ok(_) | Err(Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    fs::unlinkat(&dir, PIN, AtFlags::empty())?;
    fs::unlinkat(parent, name.as_str(), AtFlags::REMOVEDIR)?;
    Ok(())
}
