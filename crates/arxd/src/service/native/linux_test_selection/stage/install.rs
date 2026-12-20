//! E5 private package entry. No caller-selected path, command or key material.
#![forbid(unsafe_code)]

#[path = "install/files.rs"]
mod files;
#[path = "install/records.rs"]
mod records;
#[path = "install/recovery.rs"]
mod recovery;
#[path = "install/systemd.rs"]
mod systemd;
#[cfg(test)]
#[path = "install/tests.rs"]
mod tests;
#[path = "install/units.rs"]
mod units;

use super::{
    Error, Expected, File, INVENTORY, Layout, Leaf, NAMES, Policy, Release, Resolver, SELECTION,
    checked, flock, named, parse_stage, strict, verify_parent,
};
use crate::service::{
    linux_test_installed::host_boot_id,
    native::{
        NativeResolver,
        linux_test_selection::{PrivateStage, same_object, stat},
    },
    owner_unix::require_owner,
    release_manifest::{Manifest, verify_running_arxd},
};
use files::{Dir, PRIVATE, UNIT};
use records::Records;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::{
    ffi::OsString,
    io::{self, ErrorKind},
    os::fd::AsFd,
    path::Path,
    time::{Duration, Instant},
};
use systemd::{Manager, Systemd};
use units::Units;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Error>;

const RESTART_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

pub(in crate::service) use recovery::recovery_entry;

pub(in crate::service) fn install_entry(args: &[OsString]) -> Option<i32> {
    if args.first()? != "linux-test-stage-install" {
        return None;
    }
    Some(if args.len() == 1 {
        i32::from(run().is_err())
    } else {
        2
    })
}

fn try_lock(file: &File) -> io::Result<()> {
    flock(file.as_fd(), libc::LOCK_EX | libc::LOCK_NB)
}

fn lock(file: &File) -> Result<()> {
    try_lock(file).map_err(|_| Error::Layout)
}

fn lock_after_restart(
    mut attempt: impl FnMut() -> io::Result<()>,
    timeout: Duration,
    sleep: impl Fn(Duration),
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let Err(err) = attempt() else {
            return Ok(());
        };
        if !matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
            return Err(Error::Layout);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        sleep(remaining.min(Duration::from_millis(25)));
    }
    Err(Error::Layout)
}

fn run() -> Result<()> {
    require_owner()?;
    let layout = Layout::system()?;
    let path = layout.config().parent().ok_or(Error::Layout)?;
    let source = path.join("linux-test-input");
    let system = Path::new("/etc/systemd/system");
    let parent = checked(path, true, Policy::PrivateDirectory, false)?;
    let input = checked(&source, true, Policy::PrivateDirectory, false)?;
    let units = checked(system, true, Policy::BinaryIntegrity, false)?;
    let release = verify_running_arxd().map_err(|_| Error::Config)?;
    let verify = || {
        verify_parent(path, &parent)?;
        verify_parent(&source, &input)?;
        let reopened = checked(system, true, Policy::BinaryIntegrity, false)?;
        if !same_object(&stat(&units.file)?, &stat(&reopened.file)?) {
            return Err(Error::Layout);
        }
        Ok(())
    };
    let dir = |file| Dir {
        file,
        #[cfg(test)]
        owner: (0, 0),
    };
    let install = Installer {
        config: dir(&parent.file),
        source: dir(&input.file),
        units: dir(&units.file),
        layout: &layout,
        resolver: &NativeResolver,
        boot: host_boot_id().map_err(|_| Error::Config)?,
        manifest: &release.manifest,
    };
    install.publish(&Systemd, verify, RESTART_LOCK_TIMEOUT, std::thread::sleep)
}

struct Installer<'a, R> {
    config: Dir<'a>,
    source: Dir<'a>,
    units: Dir<'a>,
    layout: &'a Layout,
    resolver: &'a R,
    boot: [u8; 16],
    manifest: &'a Manifest,
}

fn public_key(seed: &[u8; 32]) -> Result<[u8; 32]> {
    Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| Error::Config)?
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| Error::Config)
}

impl<R: Resolver> Installer<'_, R> {
    fn inputs(&self) -> Result<[Vec<u8>; 5]> {
        let mut files = Vec::new();
        for name in NAMES {
            files.push(self.source.input(name)?);
        }
        files.try_into().map_err(|_| Error::Config)
    }

    fn validate(&self, invocation: [u8; 16], files: [&[u8]; 5]) -> Result<PrivateStage> {
        let expected = Expected {
            layout: self.layout,
            resolver: self.resolver,
            invocation,
            boot: self.boot,
            // The installer generates the nonce. The live consumer still checks
            // the release DB and spends it by insert-unique.
            consumed: &|_| false,
        };
        let inventory = self.config.input(INVENTORY)?;
        let public = self.config.read(SELECTION, PRIVATE)?;
        let stage = PrivateStage(parse_stage(
            &expected,
            &inventory,
            public.as_deref(),
            files,
        )?);
        if !stage.launch().matches_release(self.manifest) || !stage.publisher_pins().valid() {
            return Err(Error::Config);
        }
        Ok(stage)
    }

    fn custody(&self) -> Result<(Zeroizing<[u8; 32]>, bool)> {
        let prior = self.config.read(NAMES[3], PRIVATE)?;
        if let Some(seed) = self.config.key()? {
            if let Some(bytes) = prior
                && strict::<Release>(&bytes)?.recovery_key.0 != public_key(&seed)?
            {
                return Err(Error::Config);
            }
            return Ok((seed, false));
        }
        if prior.is_some() {
            return Err(Error::Config);
        }
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| Error::Config)?;
        Ok((seed, true))
    }

    fn publish(
        &self,
        manager: &impl Manager,
        verify: impl Fn() -> Result<()>,
        restart_timeout: Duration,
        sleep: impl Fn(Duration),
    ) -> Result<()> {
        // Keep a separate installer lock across the startup window. The daemon
        // itself must be able to take the shared inventory lock before READY.
        lock(self.source.file)?;
        lock(self.config.file)?;
        verify()?;
        self.source.directory(0o700)?;
        self.config.directory(0o700)?;
        self.units.directory(0o755)?;
        for name in NAMES {
            self.config.read(name, PRIVATE)?;
        }
        let (seed, new) = self.custody()?;
        let key = public_key(&seed)?;
        let public = self.config.read(SELECTION, PRIVATE)?;
        let mut records = Records::build(
            self.inputs()?,
            public.as_deref(),
            self.manifest,
            key,
            self.boot,
        )?;
        // Validate the whole chain before changing anything. This in-memory
        // invocation is never written. Only the post-restart id can be published.
        let preview = records.bind(self.boot)?;
        let stage = self.validate(self.boot, records.files(&preview))?;
        let units = Units::render(&stage.0)?;
        units.preflight(self.units)?;
        manager.stopped()?;
        verify()?;
        self.config.withdraw()?;
        if new {
            self.config.create_key(&seed)?;
        }
        drop(seed);
        units.install(self.units)?;
        flock(self.config.file.as_fd(), libc::LOCK_UN).map_err(|_| Error::Layout)?;
        manager.restart()?;
        // Eager startup can still hold a shared inventory lock after READY.
        // The source lock continues to exclude other installers while we wait.
        lock_after_restart(|| try_lock(self.config.file), restart_timeout, sleep)?;
        verify()?;
        self.config.directory(0o700)?;
        self.units.directory(0o755)?;
        units.verify(self.units)?;
        if named(self.config.file, NAMES[4])?.is_some()
            || self.config.key()?.as_deref().map(public_key).transpose()? != Some(key)
        {
            return Err(Error::Config);
        }
        let invocation = manager.invocation()?;
        let prep = records.bind(invocation)?;
        let files = records.files(&prep);
        self.validate(invocation, files)?;
        for (name, bytes) in NAMES.into_iter().zip(files).take(4) {
            self.config.replace(name, PRIVATE, bytes)?;
        }
        for (name, bytes) in NAMES.into_iter().zip(files).take(4) {
            if self.config.input(name)? != bytes {
                return Err(Error::Layout);
            }
        }
        verify()?;
        if manager.invocation()? != invocation {
            return Err(Error::Manager);
        }
        self.config.replace(NAMES[4], PRIVATE, &prep)?;
        verify()
    }
}
