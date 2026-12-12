//! The only public name is arxd.sock. Bind inside an activation-private directory
//! first, so a kill cannot strand a public name without an inode witness.
//! Only the manager's post-stop process retires this witness.
#![forbid(unsafe_code)]

use super::{Layout, Observed, Policy, checked, endpoint_guard};
use crate::service::{ExitCode, config::Rights, owner_unix, unix::bootstrap};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags},
    io::Errno,
    process::{Gid, Pid, Uid, getppid},
};
use std::{fs::File, os::fd::AsRawFd};
use tokio::net::UnixListener;

const PUBLIC: &str = "arxd.sock";
const PIN: &str = "pin";
const STAGED: &str = "staged";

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

pub(crate) fn publish(uid: u32) -> Result<(UnixListener, File)> {
    ensure!(uid != u32::MAX, "invalid socket owner");
    let layout = Layout::system()?;
    let parent = endpoint_guard(&layout)?;
    publish_in(
        &parent.file,
        &std::env::var("INVOCATION_ID")?,
        Uid::from_raw(uid),
        Gid::ROOT,
    )
}

pub(crate) fn publish_in(
    parent: &File,
    invocation: &str,
    owner: Uid,
    group: Gid,
) -> Result<(UnixListener, File)> {
    let name = directory(invocation)?;
    fs::mkdirat(parent, name.as_str(), Mode::RWXU)?;
    let dir = activation(parent, &name)?.ok_or(Errno::NOENT)?;
    let socket = UnixListener::bind(format!("/proc/self/fd/{}/{PIN}", dir.as_raw_fd()))?;
    // Make both private links before chown: protected_hardlinks can refuse
    // linking a client-owned socket, and the service has no CAP_FOWNER.
    fs::linkat(&dir, PIN, &dir, STAGED, AtFlags::empty())?;
    fs::chmodat(&dir, PIN, Mode::RUSR | Mode::WUSR, AtFlags::empty())?;
    fs::chownat(
        &dir,
        PIN,
        Some(owner),
        Some(group),
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    // The witness stays private across the first public lookup and SIGKILL.
    fs::renameat_with(&dir, STAGED, parent, PUBLIC, RenameFlags::NOREPLACE)?;
    Ok((socket, dir))
}

// Only OS observations are substituted in the packaged-command tests.
trait StopManager {
    fn context(&self) -> (bool, Option<Pid>, bool);
    fn image(&self, layout: &Layout) -> Result<Observed>;
    fn inventory(&self, layout: &Layout) -> Result<Rights>;
    fn profile(&self) -> Result<bootstrap::LiveProfile>;
    fn endpoint(&self, layout: &Layout) -> Result<(Observed, String)>;
}

struct System;

impl StopManager for System {
    fn context(&self) -> (bool, Option<Pid>, bool) {
        (
            owner_unix::require_owner().is_ok(),
            getppid(),
            std::env::var_os("SERVICE_RESULT").is_some(),
        )
    }

    fn image(&self, layout: &Layout) -> Result<Observed> {
        Ok(checked(
            layout.binary(),
            false,
            Policy::BinaryIntegrity,
            false,
        )?)
    }

    fn inventory(&self, layout: &Layout) -> Result<Rights> {
        Ok(super::read_service_rights(layout)?)
    }

    fn profile(&self) -> Result<bootstrap::LiveProfile> {
        bootstrap::read_profile()
    }

    fn endpoint(&self, layout: &Layout) -> Result<(Observed, String)> {
        Ok((endpoint_guard(layout)?, std::env::var("INVOCATION_ID")?))
    }
}

pub(in crate::service) fn stop_cleanup() -> ExitCode {
    fn with_manager(manager: impl StopManager) -> impl FnOnce() -> ExitCode {
        move || {
            let code = checked_stop(&manager);
            if code == ExitCode::Clean
                && manager.profile().is_ok_and(|profile| {
                    bootstrap::check_stop(Rights::Standard, profile) == ExitCode::Clean
                })
            {
                ExitCode::Permissions
            } else {
                code
            }
        }
    }

    #[cfg(test)]
    let stop: Box<dyn FnOnce() -> ExitCode> = match STOP.take() {
        Some(fixture) => Box::new(with_manager(fixture)),
        None => Box::new(with_manager(System)),
    };
    #[cfg(not(test))]
    let stop = with_manager(System);

    stop()
}

fn checked_stop(manager: &impl StopManager) -> ExitCode {
    let (owner, parent, result) = manager.context();
    if !owner {
        return ExitCode::Permissions;
    }
    if parent != Some(Pid::INIT) || !result {
        return ExitCode::NotServiceManager;
    }
    manager_cleanup(manager).unwrap_or(ExitCode::Layout)
}

fn manager_cleanup(manager: &impl StopManager) -> Result<ExitCode> {
    let layout = Layout::system()?;
    let image = manager.image(&layout)?;
    let running = fs::stat("/proc/self/exe")?;
    let fixed = fs::fstat(&image.file)?;
    ensure!(
        (running.st_dev, running.st_ino) == (fixed.st_dev, fixed.st_ino),
        "installed manager image"
    );
    let profile = bootstrap::check_stop(manager.inventory(&layout)?, manager.profile()?);
    if profile != ExitCode::Clean {
        return Ok(profile);
    }
    let (parent, invocation) = manager.endpoint(&layout)?;
    cleanup_in(&parent.file, &invocation)?;
    Ok(ExitCode::Clean)
}

#[cfg(test)]
thread_local! {
    static STOP: std::cell::Cell<Option<StopFixture>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(in crate::service) struct StopFixture {
    pub(in crate::service) parent: File,
    pub(in crate::service) invocation: String,
    pub(in crate::service) inventory: Vec<u8>,
    pub(in crate::service) profile: bootstrap::LiveProfile,
}

#[cfg(test)]
impl StopFixture {
    fn observed(file: File) -> Result<Observed> {
        Ok(Observed {
            protection: super::os::protection(&file)?,
            file,
            _ancestors: Vec::new(),
        })
    }

    pub(in crate::service) fn dispatch(self, args: &[std::ffi::OsString]) -> i32 {
        assert!(STOP.replace(Some(self)).is_none());
        let code = crate::service::owner_cli::service_entry(args);
        assert!(STOP.take().is_none(), "stop command was not dispatched");
        code
    }
}

#[cfg(test)]
impl StopManager for StopFixture {
    fn context(&self) -> (bool, Option<Pid>, bool) {
        (true, Some(Pid::INIT), true)
    }

    fn image(&self, _: &Layout) -> Result<Observed> {
        Self::observed(File::open("/proc/self/exe")?)
    }

    fn inventory(&self, _: &Layout) -> Result<Rights> {
        Ok(crate::service::config::ServiceConfig::read_service_rights(
            &self.inventory,
        )?)
    }

    fn profile(&self) -> Result<bootstrap::LiveProfile> {
        Ok(self.profile)
    }

    fn endpoint(&self, _: &Layout) -> Result<(Observed, String)> {
        Ok((
            Self::observed(self.parent.try_clone()?)?,
            self.invocation.clone(),
        ))
    }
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
    // A failed or interrupted publication can leave the second private link.
    match fs::statat(&dir, STAGED, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(staged) => {
            ensure!(
                (staged.st_dev, staged.st_ino) == (held.st_dev, held.st_ino),
                "ordinary staging link"
            );
            fs::unlinkat(&dir, STAGED, AtFlags::empty())?;
        }
        Err(Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    fs::unlinkat(&dir, PIN, AtFlags::empty())?;
    fs::unlinkat(parent, name.as_str(), AtFlags::REMOVEDIR)?;
    Ok(())
}
