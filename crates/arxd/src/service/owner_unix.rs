//! Owner-local executor. No CLI selector, identity override, account creation or repair.
#[cfg(any(unix, test))]
#[path = "owner_launchd_capture.rs"]
mod launchd_capture;
#[cfg(unix)]
use super::owner_plan::OsManager;
use super::{layout::Error, owner_plan::Plan};
/// S3 owner gate; the existing native identity rule is unchanged.
#[cfg(unix)]
pub fn require_owner() -> Result<(), Error> {
    imp::identity()
}
/// S3 reads previous bytes for full configure validation.
#[cfg(unix)]
pub fn read_config() -> Result<Option<Vec<u8>>, Error> {
    imp::Manager::new()?.read_config()
}

#[cfg(any(unix, test))]
use super::{
    layout::{Layout, Platform, Policy},
    owner_plan::{
        ConstantGate, DROPIN, DROPIN_PATH, Gate, LOOKUP_SYSUSERS, LOOKUP_SYSUSERS_PATH,
        LOOKUP_UNIT, LOOKUP_UNIT_PATH, Operation, PLIST, UNIT,
    },
};
#[cfg(any(unix, test))]
use std::path::Path;

/// Execute an already validated plan, with fresh native authority checks. Installing
/// artifacts never starts the daemon. Partial failures are retained, not rolled back.
///
/// # Errors
///
/// Returns [`Error::NativeAdapterMissing`] off Unix, or the manager error while applying `plan`.
pub fn execute(plan: &Plan) -> Result<(), Error> {
    #[cfg(unix)]
    {
        let mut manager = imp::Manager::new()?;
        manager.execute(plan.operations())
    }
    #[cfg(not(unix))]
    {
        let _ = plan;
        Err(Error::NativeAdapterMissing)
    }
}

/// Fixed read-only status. Production requires the same root identity and
/// installed-binary integrity boundary as execute; no caller-selected paths.
///
/// # Errors
///
/// Returns [`Error::NativeAdapterMissing`] off Unix, or the manager error while reading status.
pub fn status() -> Result<super::owner_query::Status, Error> {
    #[cfg(unix)]
    {
        imp::Manager::new()?.status()
    }
    #[cfg(not(unix))]
    {
        Err(Error::NativeAdapterMissing)
    }
}

/// Prepare missing protected `SQLite` prerequisites. Existing files are never
/// overwritten; schema/host identity initialization remains Activity's transaction.
/// Install uses the same operation; it may be retried after a partial failure.
///
/// # Errors
///
/// Returns [`Error::NativeAdapterMissing`] off Unix, or the manager error while provisioning state.
pub fn provision_state() -> Result<(), Error> {
    #[cfg(unix)]
    {
        imp::Manager::new()?.provision()
    }
    #[cfg(not(unix))]
    {
        Err(Error::NativeAdapterMissing)
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) enum WriterManagerJob<'a> {
    Observe,
    Start(&'a std::fs::File),
    Stop,
}

/// Execute a bounded job on an enrolled TEST writer unit.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn writer_manager_systemctl(
    job: WriterManagerJob<'_>,
    unit: &str,
    by: std::time::Instant,
) -> Result<Vec<u8>, Error> {
    const FIELDS: &str = "--property=Id,LoadState,ActiveState,MainPID,ControlGroup,InvocationID,KillMode,Restart,DelegateSubgroup,Job";
    let writer = unit
        .strip_prefix("arxcovo-linux-test-writer-")
        .and_then(|name| name.strip_suffix(".service"))
        .is_some_and(|scope| {
            scope.len() == 32
                && scope
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    let observer = unit
        .strip_prefix("arxcovo-linux-test-quota-observer-")
        .and_then(|name| name.strip_suffix(".service"))
        .map(|name| name.strip_prefix("bound-").unwrap_or(name))
        .is_some_and(|scope| {
            scope.len() == 32
                && scope
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if !(writer || observer || (matches!(job, WriterManagerJob::Observe) && unit == "arxd.service"))
    {
        return Err(Error::Manager);
    }
    let (args, lock): (&[&str], _) = match job {
        WriterManagerJob::Observe => (&["--system", "show", "--all", FIELDS, "--", unit], None),
        WriterManagerJob::Start(lock) => (
            &["--system", "--no-ask-password", "start", "--", unit],
            Some(lock),
        ),
        WriterManagerJob::Stop => (&["--system", "stop", "--", unit], None),
    };
    imp::writer_manager_systemctl(args, lock, by)
}

/// Fixed E5 jobs share the bounded, environment-cleared systemctl runner.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) enum StageJob {
    Observe(&'static str),
    Reload,
    StartManagers,
    StartDaemon,
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl StageJob {
    pub(super) fn run(self) -> Result<Vec<u8>, Error> {
        const P0: &str = "arxcovo-p0-manager.service";
        const WRITER: &str = "arxcovo-writer-manager.service";
        const DAEMON: &str = "arxd.service";
        const FIELDS: &str = "--property=Id,LoadState,ActiveState,SubState,Result,MainPID,ControlPID,ControlGroup,Slice,Job,InvocationID";
        let args: &[&str] = match self {
            Self::Observe(name @ (DAEMON | P0 | WRITER)) => {
                &["--system", "show", "--all", FIELDS, "--", name]
            }
            Self::Observe(_) => return Err(Error::Manager),
            Self::Reload => &["--system", "--no-ask-password", "daemon-reload"],
            Self::StartManagers => &["--system", "--no-ask-password", "start", "--", P0, WRITER],
            Self::StartDaemon => &["--system", "--no-ask-password", "start", "--", DAEMON],
        };
        imp::writer_manager_systemctl(
            args,
            None,
            std::time::Instant::now() + std::time::Duration::from_secs(35),
        )
    }
}

#[cfg(any(unix, test))]
fn artifact(l: &Layout, path: &Path, bytes: &[u8]) -> bool {
    match l.platform() {
        Platform::Linux => {
            (path == l.artifact() && bytes == UNIT)
                || (path == Path::new(DROPIN_PATH) && bytes == DROPIN)
                || (path == Path::new(LOOKUP_UNIT_PATH) && bytes == LOOKUP_UNIT)
                || (path == Path::new(LOOKUP_SYSUSERS_PATH) && bytes == LOOKUP_SYSUSERS)
        }
        Platform::Macos => path == l.artifact() && bytes == PLIST,
        Platform::Windows => false,
    }
}
#[cfg(any(unix, test))]
fn command(platform: Platform, program: &str, args: &[&str], when: Gate) -> bool {
    match platform {
        Platform::Linux if program == "/usr/bin/systemd-sysusers" => {
            args == [LOOKUP_SYSUSERS_PATH] && when == Gate::Always
        }
        Platform::Linux => {
            program == "/usr/bin/systemctl"
                && (((args == ["daemon-reload"]
                    || args == ["enable", "arxd.service"]
                    || args == ["start", "arxd.service"])
                    && when == Gate::Always)
                    || (args == ["disable", "arxd.service"]
                        && matches!(when, Gate::Always | Gate::ArtifactPresent))
                    || (args == ["stop", "arxd.service"]
                        && matches!(when, Gate::Always | Gate::Loaded)))
        }
        Platform::Macos => {
            program == "/bin/launchctl"
                && ((args == ["bootstrap", "system", super::owner_query::PLIST_PATH]
                    && when == Gate::NotLoaded)
                    || (args == ["bootout", super::owner_query::LAUNCHD_TARGET]
                        && when == Gate::Loaded)
                    || (matches!(args, ["enable" | "disable", target] if *target == super::owner_query::LAUNCHD_TARGET)
                        && when == Gate::Always))
        }
        Platform::Windows => false,
    }
}
#[cfg(any(unix, test))]
fn allowed(l: &Layout, op: &Operation) -> Result<(), Error> {
    let valid = match op {
        Operation::Verify { path, policy, .. } => match policy {
            Policy::BinaryIntegrity => path == l.binary(),
            Policy::PrivateDirectory => l.private_dirs().contains(path) || path == l.state(),
            Policy::PrivateFile => path == l.config(),
            Policy::EndpointDirectory => Some(path.as_path()) == l.endpoint().parent(),
        },
        Operation::EnsureDirectory { path, policy } => {
            *policy == Policy::PrivateDirectory && l.private_dirs().contains(path)
        }
        Operation::Constant { path, bytes, when } => {
            artifact(l, path, bytes)
                && (*when == ConstantGate::Always
                    || (l.platform() == Platform::Linux && path == Path::new(DROPIN_PATH)))
        }
        Operation::Expect(_) | Operation::StartPreflight | Operation::ProvisionState => true,
        Operation::PostStopSettled
        | Operation::RetirePostStop
        | Operation::VerifyRelease
        | Operation::ExpectLookup
        | Operation::ExpectLookupInstalled
        | Operation::StopLookup => l.platform() == Platform::Linux,
        Operation::RemoveConstant { path, expected } => artifact(l, path, expected),
        Operation::AtomicConfig {
            path,
            bytes,
            expected,
        } => {
            path == l.config()
                && bytes.len() <= super::config::MAX_CONFIG_BYTES
                && expected
                    .as_ref()
                    .is_none_or(|v| v.len() <= super::config::MAX_CONFIG_BYTES)
        }
        Operation::Command {
            program,
            args,
            when,
        } => command(l.platform(), program, args, *when),
        _ => false,
    };
    if valid { Ok(()) } else { Err(Error::Layout) }
}

#[cfg(unix)]
mod imp {
    use super::*;
    use crate::service::{config::ServiceConfig, native, native::NativeResolver};
    use std::{
        ffi::CString,
        fs::File,
        io::{Read, Write},
        os::{
            fd::{AsFd, AsRawFd},
            unix::fs::MetadataExt,
        },
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    use super::super::owner_query::{self, Artifact, Query, Status, Unit};

    // Only tests can choose a different root or expected identity. Production
    // always starts at / and requires native root:root, including real IDs.
    struct Fs {
        root: File,
        uid: u32,
        gid: u32,
    }
    fn name(value: &str) -> Result<CString, Error> {
        CString::new(value).map_err(|_| Error::Layout)
    }
    fn parts(path: &Path) -> Result<Vec<&str>, Error> {
        let s = path.to_str().ok_or(Error::Layout)?;
        if !s.starts_with('/') || s.len() > 4096 || s.contains(['\0', '\\']) {
            return Err(Error::Layout);
        }
        let parts: Vec<_> = s[1..].split('/').collect();
        if parts.iter().any(|v| matches!(*v, "" | "." | "..")) {
            return Err(Error::Layout);
        }
        Ok(parts)
    }
    impl Fs {
        fn check(&self, f: &File, directory: bool, mode: Option<u32>) -> Result<(), Error> {
            self.check_role(f, directory, mode, false)
        }
        fn ancestor(&self, f: &File) -> Result<(), Error> {
            self.check_role(f, true, None, true)
        }
        fn check_role(
            &self,
            f: &File,
            directory: bool,
            mode: Option<u32>,
            ancestor: bool,
        ) -> Result<(), Error> {
            native::os::local(f)?;
            let m = f.metadata().map_err(|_| Error::Permissions)?;
            let p = native::os::protection(f)?; // Reject ACLs on the opened object.
            #[cfg(target_os = "linux")]
            if directory {
                // SAFETY: the file stays open, the name is NUL-terminated,
                // and a null buffer with size zero requests only the length.
                let n = unsafe {
                    libc::fgetxattr(
                        f.as_raw_fd(),
                        c"system.posix_acl_default".as_ptr(),
                        std::ptr::null_mut(),
                        0,
                    )
                };
                if n >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
                    return Err(Error::Permissions);
                }
            }
            let crate::service::layout::Protection::Unix {
                uid,
                gid,
                mode: bits,
            } = p
            else {
                return Err(Error::Permissions);
            };
            let ancestor_ok = if ancestor {
                #[cfg(not(test))]
                let facts = crate::service::layout::Protection::Unix {
                    uid,
                    gid,
                    mode: bits,
                };
                // Only unit tests normalize identities in their private owned root.
                #[cfg(test)]
                let facts = crate::service::layout::Protection::Unix {
                    uid: if uid == self.uid { 0 } else { 1 },
                    gid: if gid == self.gid { 0 } else { 1 },
                    mode: bits,
                };
                crate::service::layout::check_unix_ancestor(native::os::PLATFORM, &facts).is_ok()
            } else {
                uid == self.uid && gid == self.gid
            };
            if !ancestor_ok
                || if directory {
                    !m.is_dir()
                } else {
                    !m.is_file() || m.nlink() != 1
                }
                || mode.map_or(bits & 0o7022 != 0, |mode| bits != mode)
            {
                return Err(Error::Permissions);
            }
            Ok(())
        }
        fn open_at(&self, parent: &File, n: &CString, dir: bool) -> Result<Option<File>, Error> {
            let flags = libc::O_RDONLY
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | if dir { libc::O_DIRECTORY } else { 0 };
            match crate::unix_ffi::openat(parent.as_fd(), n, flags) {
                Ok(owned) => Ok(Some(File::from(owned))),
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                Err(_) => Err(Error::Permissions),
            }
        }
        fn parent(&self, path: &Path) -> Result<Option<(File, CString)>, Error> {
            let mut parts = parts(path)?;
            let leaf = name(parts.pop().ok_or(Error::Layout)?)?;
            let mut parent = self.root.try_clone().map_err(|_| Error::Permissions)?;
            self.ancestor(&parent)?;
            for part in parts {
                let Some(next) = self.open_at(&parent, &name(part)?, true)? else {
                    return Ok(None);
                };
                self.ancestor(&next)?;
                parent = next;
            }
            Ok(Some((parent, leaf)))
        }
        fn verify(&self, path: &Path, policy: Policy, required: bool) -> Result<(), Error> {
            let Some((p, n)) = self.parent(path)? else {
                return if required { Err(Error::Layout) } else { Ok(()) };
            };
            let dir = matches!(policy, Policy::PrivateDirectory | Policy::EndpointDirectory);
            let Some(f) = self.open_at(&p, &n, dir)? else {
                return if required { Err(Error::Layout) } else { Ok(()) };
            };
            self.check(
                &f,
                dir,
                match policy {
                    Policy::PrivateDirectory => Some(0o700),
                    Policy::PrivateFile => Some(0o600),
                    Policy::EndpointDirectory => Some(0o755),
                    Policy::BinaryIntegrity => None,
                },
            )
        }
        fn directory(&self, path: &Path, mode: u32) -> Result<(), Error> {
            let (p, n) = self.parent(path)?.ok_or(Error::Layout)?;
            match self.open_at(&p, &n, true)? {
                Some(f) => self.check(&f, true, Some(mode)),
                None => {
                    if crate::unix_ffi::mkdirat(p.as_fd(), &n, mode as libc::mode_t).is_err() {
                        return Err(Error::Permissions);
                    }
                    let f = self.open_at(&p, &n, true)?.ok_or(Error::Permissions)?;
                    native::os::protection(&f)?;
                    self.new_owner(&f)?;
                    if crate::unix_ffi::fchmod(f.as_fd(), mode as libc::mode_t).is_err() {
                        return Err(Error::Permissions);
                    }
                    self.check(&f, true, Some(mode))?;
                    f.sync_all().map_err(|_| Error::Permissions)?;
                    p.sync_all().map_err(|_| Error::Permissions)
                }
            }
        }
        fn new_owner(&self, f: &File) -> Result<(), Error> {
            // This is called only after exclusive creation, never on EEXIST.
            #[cfg(not(test))]
            let owner = (0, 0);
            #[cfg(test)]
            let owner = (self.uid, self.gid);
            if crate::unix_ffi::fchown(f.as_fd(), owner.0, owner.1).is_err() {
                return Err(Error::Permissions);
            }
            Ok(())
        }
        fn bytes(&self, f: &mut File, mode: u32, bound: usize) -> Result<Vec<u8>, Error> {
            self.check(f, false, Some(mode))?;
            let mut b = Vec::new();
            f.take((bound + 1) as u64)
                .read_to_end(&mut b)
                .map_err(|_| Error::Permissions)?;
            self.check(f, false, Some(mode))?;
            if b.len() > bound {
                Err(Error::Config)
            } else {
                Ok(b)
            }
        }
        fn create(&self, p: &File, n: &CString, bytes: &[u8], mode: u32) -> Result<File, Error> {
            let mut f = File::from(
                crate::unix_ffi::openat_create(
                    p.as_fd(),
                    n,
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode as libc::mode_t,
                )
                .map_err(|_| Error::Permissions)?,
            );
            // Change protection only on this exclusively created handle.
            native::os::protection(&f)?;
            self.new_owner(&f)?;
            if crate::unix_ffi::fchmod(f.as_fd(), mode as libc::mode_t).is_err() {
                return Err(Error::Permissions);
            }
            self.check(&f, false, Some(mode))?;
            f.write_all(bytes).map_err(|_| Error::Permissions)?;
            f.sync_all().map_err(|_| Error::Permissions)?;
            Ok(f)
        }
        fn constant(&self, path: &Path, bytes: &[u8], remove: bool) -> Result<(), Error> {
            let (p, n) = self.parent(path)?.ok_or(Error::Layout)?;
            if let Some(mut f) = self.open_at(&p, &n, false)? {
                if self.bytes(&mut f, 0o644, bytes.len())? != bytes {
                    return Err(Error::Config);
                }
                if remove {
                    self.same(&p, &n, &f)?;
                    if crate::unix_ffi::unlinkat(p.as_fd(), &n, 0).is_err() {
                        return Err(Error::Permissions);
                    }
                }
            } else if !remove {
                self.create(&p, &n, bytes, 0o644)?;
            }
            p.sync_all().map_err(|_| Error::Permissions)
        }
        fn same(&self, p: &File, n: &CString, f: &File) -> Result<(), Error> {
            let other = self.open_at(p, n, false)?.ok_or(Error::Permissions)?;
            self.check(&other, false, Some(0o600))
                .or_else(|_| self.check(&other, false, Some(0o644)))?;
            let a = f.metadata().map_err(|_| Error::Permissions)?;
            let b = other.metadata().map_err(|_| Error::Permissions)?;
            if a.dev() == b.dev() && a.ino() == b.ino() {
                Ok(())
            } else {
                Err(Error::Permissions)
            }
        }
        fn config(
            &self,
            path: &Path,
            bytes: &[u8],
            expected: &Option<Vec<u8>>,
        ) -> Result<(), Error> {
            let (p, n) = self.parent(path)?.ok_or(Error::Layout)?;
            self.check(&p, true, Some(0o700))?;
            // Serialize all cooperating owner publishers on the pinned private
            // parent. Root in-place writes/mount changes are outside this fence.
            if crate::unix_ffi::flock(p.as_fd(), libc::LOCK_EX | libc::LOCK_NB).is_err() {
                return Err(Error::Permissions);
            }
            let old = self.open_at(&p, &n, false)?;
            match (&old, expected) {
                (None, None) => {}
                (Some(f), Some(want)) => {
                    let mut read = f.try_clone().map_err(|_| Error::Permissions)?;
                    if self.bytes(&mut read, 0o600, super::super::config::MAX_CONFIG_BYTES)?
                        != *want
                    {
                        return Err(Error::Config);
                    }
                }
                _ => return Err(Error::Config),
            }
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(|_| Error::Permissions)?;
            let temp = name(&format!(".arxd-{}.tmp", hex::encode(random)))?;
            let staged = self.create(&p, &temp, bytes, 0o600)?;
            let result = (|| {
                if let Some(f) = &old {
                    self.same(&p, &n, f)?;
                }
                // Exclusive publication for a missing destination. For replacement,
                // the private parent lock + trusted ancestry protects the CAS.
                let rc = if old.is_none() {
                    // SAFETY: p owns the directory descriptor and both names are NUL-terminated.
                    unsafe {
                        libc::linkat(p.as_raw_fd(), temp.as_ptr(), p.as_raw_fd(), n.as_ptr(), 0)
                    }
                } else {
                    // SAFETY: p owns the directory descriptor and both names are NUL-terminated.
                    unsafe {
                        libc::renameat(p.as_raw_fd(), temp.as_ptr(), p.as_raw_fd(), n.as_ptr())
                    }
                };
                if rc != 0 {
                    return Err(Error::Permissions);
                }
                staged.sync_all().map_err(|_| Error::Permissions)
            })();
            // Only our unpredictable, exclusively created temp name is removed.
            if let Err(error) = crate::unix_ffi::unlinkat(p.as_fd(), &temp, 0)
                && error.raw_os_error() != Some(libc::ENOENT)
            {
                return Err(Error::Permissions);
            }
            p.sync_all().map_err(|_| Error::Permissions)?;
            result
        }
    }

    pub(super) struct Manager {
        pub(super) layout: Layout,
        fs: Fs,
        runner: Runner,
        skipped: usize,
        evidence: Evidence,
    }
    /// What one plan that ends in the Linux post-stop proof has observed.
    /// systemd forgets `Result` and `InvocationID` on unit garbage
    /// collection or `reset-failed`; the plan does not (ADR 0101 step 2).
    #[derive(Default)]
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    struct Evidence {
        /// The plan contains [`Operation::PostStopSettled`].
        tracking: bool,
        /// The one non-empty `InvocationID` any observation reported.
        invocation: Option<[u8; 16]>,
        /// What the passed proof of this plan established; `None` is no proof.
        proof: Option<Proof>,
    }
    /// The state root as one passed post-stop proof saw it. An existing root
    /// stays held, with its identity, until the retirement of the same plan.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    enum Proof {
        /// No state root existed.
        NoStateDir,
        /// The held state root `(dev, ino)` held no receipt.
        EmptyDir { dir: File, dev: u64, ino: u64 },
        /// The held state root `(dev, ino)` held exactly these receipt bytes
        /// in the file with inode `file` on the same device.
        Receipt {
            dir: File,
            dev: u64,
            ino: u64,
            receipt: Vec<u8>,
            file: u64,
        },
    }
    #[cfg(any(target_os = "linux", test))]
    impl Proof {
        fn receipt(&self) -> Option<&[u8]> {
            match self {
                Self::Receipt { receipt, .. } => Some(receipt),
                Self::NoStateDir | Self::EmptyDir { .. } => None,
            }
        }
    }
    impl Evidence {
        /// A failed or unsuccessful result is never cleared by a later reset,
        /// so it refuses at once, before any further vector. Two different
        /// invocations within one stop are ambiguous and refuse too.
        fn record(&mut self, unit: &Unit) -> Result<(), Error> {
            if !self.tracking {
                return Ok(());
            }
            if !unit.succeeded || unit.query == Query::Ours(owner_query::State::Failed) {
                return Err(Error::Manager);
            }
            match (self.invocation, unit.invocation) {
                (Some(seen), Some(now)) if seen != now => Err(Error::Manager),
                (None, Some(now)) => {
                    self.invocation = Some(now);
                    Ok(())
                }
                _ => Ok(()),
            }
        }
    }
    impl Manager {
        pub(super) fn new() -> Result<Self, Error> {
            identity()?;
            let layout = Layout::system()?;
            if std::env::current_exe().map_err(|_| Error::Layout)? != layout.binary() {
                return Err(Error::Layout);
            }
            let fs = Fs {
                root: native::os::open_root().map_err(|_| Error::Permissions)?,
                uid: 0,
                gid: 0,
            };
            fs.verify(layout.binary(), Policy::BinaryIntegrity, true)?;
            Ok(Self {
                layout,
                fs,
                runner: Runner::Native,
                skipped: 0,
                evidence: Evidence::default(),
            })
        }
        pub(super) fn read_config(&self) -> Result<Option<Vec<u8>>, Error> {
            let Some((parent, name)) = self.fs.parent(self.layout.config())? else {
                return Ok(None);
            };
            self.fs.check(&parent, true, Some(0o700))?;
            let Some(mut file) = self.fs.open_at(&parent, &name, false)? else {
                return Ok(None);
            };
            let bytes = self
                .fs
                .bytes(&mut file, 0o600, super::super::config::MAX_CONFIG_BYTES)?;
            self.fs.same(&parent, &name, &file)?;
            Ok(Some(bytes))
        }
        pub(super) fn execute(&mut self, operations: &[Operation]) -> Result<(), Error> {
            for op in operations {
                allowed(&self.layout, op)?;
            }
            self.evidence = Evidence {
                tracking: operations.contains(&Operation::PostStopSettled),
                ..Evidence::default()
            };
            let result = operations.iter().try_for_each(|op| self.apply(op));
            self.evidence.tracking = false;
            result
        }
        fn observe(&mut self) -> Result<(Query, Artifact), Error> {
            self.observe_unit()
                .map(|(unit, primary)| (unit.query, primary))
        }
        fn observe_unit(&mut self) -> Result<(Unit, Artifact), Error> {
            let primary = self.fs.artifact(
                self.layout.artifact(),
                if self.layout.platform() == Platform::Linux {
                    UNIT
                } else {
                    PLIST
                },
            )?;
            if self.layout.platform() == Platform::Linux {
                for (path, bytes) in [
                    (DROPIN_PATH, DROPIN),
                    (LOOKUP_UNIT_PATH, LOOKUP_UNIT),
                    (LOOKUP_SYSUSERS_PATH, LOOKUP_SYSUSERS),
                ] {
                    if self.fs.artifact(Path::new(path), bytes)? == Artifact::Foreign {
                        return Err(Error::Foreign);
                    }
                }
            }
            if primary == Artifact::Foreign {
                return Err(Error::Foreign);
            }
            let unit = self.runner.unit(&self.fs, self.layout.platform());
            unit.query.gate(Gate::Always, primary)?;
            self.evidence.record(&unit)?;
            Ok((unit, primary))
        }
        /// The `arx-lookup.service` PID 1 loaded, beside its unit file: ours
        /// (exact fragment, no drop-in) or absent. A foreign file or loaded
        /// definition refuses as [`Error::Foreign`], an unknown manager state
        /// as [`Error::Manager`], and so does a lookup PID 1 still runs
        /// after its pinned unit file is gone: nothing may then act on it by
        /// name (ADR 0014, ADR 0101 D2-2).
        fn observe_lookup(&mut self) -> Result<(Query, Artifact), Error> {
            let file = self.fs.artifact(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT)?;
            if file == Artifact::Foreign {
                return Err(Error::Foreign);
            }
            let query = self.runner.lookup_unit(&self.fs).query;
            match query {
                Query::Foreign => return Err(Error::Foreign),
                Query::Unknown => return Err(Error::Manager),
                Query::Absent | Query::Ours(_) => {}
            }
            if file == Artifact::Absent && !lookup_settled(query) {
                return Err(Error::Manager);
            }
            Ok((query, file))
        }
        /// [`Operation::ExpectLookupInstalled`]: what `start arxd.service`
        /// would pull in through `Wants=` is ours and installed, its pinned
        /// unit file present and loaded by PID 1 from exactly that file with
        /// no drop-in. Any running, failed or stopped state of ours may then
        /// be started.
        fn expect_lookup_installed(&mut self) -> Result<(), Error> {
            match self.observe_lookup()? {
                (Query::Ours(_), Artifact::Identical) => Ok(()),
                _ => Err(Error::NotInstalled),
            }
        }
        /// [`Operation::StopLookup`]: a lookup PID 1 still runs from its
        /// pinned unit is stopped by its fixed name, and the manager must
        /// then report it settled before any removal. A failed lookup is no
        /// proof of shutdown (systemd enters `failed` with `Result=timeout`
        /// even while processes remain after the final SIGKILL) and refuses
        /// without a stop; a stop it ends in refuses too.
        fn stop_lookup(&mut self) -> Result<(), Error> {
            let (query, file) = self.observe_lookup()?;
            if lookup_settled(query) {
                self.skipped += 1;
                return Ok(());
            }
            // `observe_lookup` refused an unsettled lookup without its file.
            if file != Artifact::Identical || query == Query::Ours(owner_query::State::Failed) {
                return Err(Error::Manager);
            }
            self.runner.command(
                &self.fs,
                "/usr/bin/systemctl",
                &["stop", "arx-lookup.service"],
            )?;
            let (after, _) = self.observe_lookup()?;
            if lookup_settled(after) {
                Ok(())
            } else {
                Err(Error::Manager)
            }
        }
        /// ADR 0101 upgrade step 2, by the outgoing binary after its stop.
        /// The manager, the receipt, the running generation and the runtime
        /// directory are read fresh; the invocation is every one the plan
        /// observed, so a later reset cannot make an observed activation
        /// look never activated or vouched for by an older receipt.
        #[cfg(any(target_os = "linux", test))]
        fn post_stop_settled(&mut self) -> Result<(), Error> {
            use crate::service::post_stop_receipt::{self as receipt, Observation};
            if self.layout.platform() != Platform::Linux {
                return Err(Error::Layout);
            }
            let (unit, _) = self.observe_unit()?;
            let (proof, committing) = self.fs.proof(self.layout.state())?;
            let runtime_clean = self
                .fs
                .runtime_clean(self.layout.endpoint().parent().ok_or(Error::Layout)?)?;
            let generation = self.runner.generation()?;
            receipt::verify(&Observation {
                settled: unit.settled(),
                manager_invocation: self.evidence.invocation.or(unit.invocation),
                receipt: proof.receipt(),
                generation,
                runtime_clean,
                committing,
            })
            .map_err(|_| Error::Manager)?;
            self.evidence.proof = Some(proof);
            Ok(())
        }
        /// The last step of a Linux uninstall: retire exactly the receipt the
        /// proof of this plan accepted, or flush the absence it proved, in the
        /// state root that proof held.
        #[cfg(any(target_os = "linux", test))]
        fn retire_post_stop(&mut self) -> Result<(), Error> {
            if self.layout.platform() != Platform::Linux {
                return Err(Error::Layout);
            }
            let Some(proof) = self.evidence.proof.take() else {
                return Err(Error::Manager);
            };
            self.fs
                .retire_receipt(self.layout.state(), proof, |dir| self.runner.flush(dir))
        }
        pub(super) fn status(&mut self) -> Result<Status, Error> {
            let (q, a) = self.observe()?;
            if self.layout.platform() == Platform::Linux {
                q.linux_status(a)
            } else {
                q.macos_status(a)
            }
        }
        pub(super) fn provision(&self) -> Result<(), Error> {
            identity()?;
            self.fs.provision(self.layout.state())
        }
    }
    #[cfg(any(target_os = "linux", test))]
    impl Fs {
        /// The held private state root, when it exists.
        fn receipt_root(&self, state: &Path) -> Result<Option<File>, Error> {
            let Some((p, n)) = self.parent(state)? else {
                return Ok(None);
            };
            let Some(dir) = self.open_at(&p, &n, true)? else {
                return Ok(None);
            };
            self.check(&dir, true, Some(0o700))?;
            Ok(Some(dir))
        }
        /// The receipt in `dir`: no-follow, a single-link regular `0600` file
        /// owned like the root on its device, without ACLs, at most
        /// `RECEIPT_MAX` bytes and unchanged after its read.
        fn receipt_in(&self, dir: &File) -> Result<Option<(File, Vec<u8>)>, Error> {
            use crate::service::post_stop_receipt::{RECEIPT, RECEIPT_MAX};
            let leaf = name(RECEIPT)?;
            let Some(mut file) = self.open_at(dir, &leaf, false)? else {
                return Ok(None);
            };
            let bytes = self.bytes(&mut file, 0o600, RECEIPT_MAX)?;
            self.same(dir, &leaf, &file)?;
            let (root, own) = (
                dir.metadata().map_err(|_| Error::Permissions)?,
                file.metadata().map_err(|_| Error::Permissions)?,
            );
            if root.dev() != own.dev() {
                return Err(Error::Permissions);
            }
            Ok(Some((file, bytes)))
        }
        /// The post-stop receipt bytes. An absent state root holds none.
        #[cfg(test)]
        fn receipt(&self, state: &Path) -> Result<Option<Vec<u8>>, Error> {
            let Some(dir) = self.receipt_root(state)? else {
                return Ok(None);
            };
            Ok(self.receipt_in(&dir)?.map(|(_, bytes)| bytes))
        }
        /// Whether any object, of any type, exists at the commit guard name
        /// in `dir`. Only `ENOENT` is absence; any other error refuses.
        fn committing(&self, dir: &File) -> Result<bool, Error> {
            use crate::service::post_stop_receipt::COMMITTING;
            match rustix::fs::statat(dir, COMMITTING, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => Ok(true),
                Err(rustix::io::Errno::NOENT) => Ok(false),
                Err(_) => Err(Error::Permissions),
            }
        }
        /// The state root and receipt the proof sees, and whether a commit
        /// guard is in that root. An existing root is held with its identity.
        fn proof(&self, state: &Path) -> Result<(Proof, bool), Error> {
            let Some(dir) = self.receipt_root(state)? else {
                return Ok((Proof::NoStateDir, false));
            };
            let root = dir.metadata().map_err(|_| Error::Permissions)?;
            let (dev, ino) = (root.dev(), root.ino());
            let current = self.receipt_in(&dir)?;
            let committing = self.committing(&dir)?;
            let proof = match current {
                None => Proof::EmptyDir { dir, dev, ino },
                Some((file, receipt)) => Proof::Receipt {
                    file: file.metadata().map_err(|_| Error::Permissions)?.ino(),
                    dir,
                    dev,
                    ino,
                    receipt,
                },
            };
            Ok((proof, committing))
        }
        /// Retire what `proof` established. The state root name must still
        /// identify the held root, without a commit guard. A proven receipt is
        /// unlinked only while it is still the same file with exactly the
        /// proven bytes, then the held root is flushed: a crash leaves either
        /// the proven receipt, which the same outgoing generation proves again
        /// on retry, or none. Proven receipt absence flushes the held root
        /// again, so an earlier retirement whose flush failed or never ran
        /// becomes durable before success. A root that never existed holds
        /// nothing to flush, but one that appeared since refuses. A vanished
        /// or replaced root, or a vanished, replaced or new receipt, refuses.
        fn retire_receipt(
            &self,
            state: &Path,
            proof: Proof,
            flush: impl FnOnce(&File) -> Result<(), Error>,
        ) -> Result<(), Error> {
            use crate::service::post_stop_receipt::RECEIPT;
            let (dir, dev, ino, proven) = match proof {
                Proof::NoStateDir => {
                    return match self.receipt_root(state) {
                        Ok(None) => Ok(()),
                        Ok(Some(_)) | Err(_) => Err(Error::Manager),
                    };
                }
                Proof::EmptyDir { dir, dev, ino } => (dir, dev, ino, None),
                Proof::Receipt {
                    dir,
                    dev,
                    ino,
                    receipt,
                    file,
                } => (dir, dev, ino, Some((receipt, file))),
            };
            let named = self.receipt_root(state)?.ok_or(Error::Manager)?;
            let now = named.metadata().map_err(|_| Error::Permissions)?;
            if (now.dev(), now.ino()) != (dev, ino) || self.committing(&dir)? {
                return Err(Error::Manager);
            }
            match (proven, self.receipt_in(&dir)?) {
                (None, None) => flush(&dir),
                (Some((receipt, inode)), Some((file, bytes))) => {
                    let own = file.metadata().map_err(|_| Error::Permissions)?;
                    if bytes != receipt || own.ino() != inode {
                        return Err(Error::Manager);
                    }
                    let leaf = name(RECEIPT)?;
                    self.same(&dir, &leaf, &file)?;
                    if crate::unix_ffi::unlinkat(dir.as_fd(), &leaf, 0).is_err() {
                        return Err(Error::Permissions);
                    }
                    flush(&dir)
                }
                _ => Err(Error::Manager),
            }
        }
        /// No `.arxd-*` activation residue and no `arxd.sock` in the runtime
        /// directory. An absent directory is clean; a huge one refuses.
        fn runtime_clean(&self, runtime: &Path) -> Result<bool, Error> {
            use crate::service::post_stop_receipt::residue;
            let Some((p, n)) = self.parent(runtime)? else {
                return Ok(true);
            };
            let Some(dir) = self.open_at(&p, &n, true)? else {
                return Ok(true);
            };
            self.check(&dir, true, Some(0o755))?;
            let entries = rustix::fs::Dir::read_from(&dir).map_err(|_| Error::Permissions)?;
            for (seen, entry) in entries.enumerate() {
                let entry = entry.map_err(|_| Error::Permissions)?;
                if seen >= 4096 {
                    return Err(Error::Permissions);
                }
                if residue(entry.file_name().to_bytes()) {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
    impl Fs {
        fn artifact(&self, path: &Path, expected: &[u8]) -> Result<Artifact, Error> {
            let Some((p, n)) = self.parent(path)? else {
                return Ok(Artifact::Absent);
            };
            let Some(mut f) = self.open_at(&p, &n, false)? else {
                return Ok(Artifact::Absent);
            };
            match self.bytes(&mut f, 0o644, expected.len()) {
                Ok(bytes) if bytes == expected => Ok(Artifact::Identical),
                _ => Ok(Artifact::Foreign),
            }
        }
        fn state_members(&self, p: &File, required: bool) -> Result<(), Error> {
            self.check(p, true, Some(0o700))?;
            for n in ["activity.sqlite3-wal", "activity.sqlite3-shm"] {
                if self.open_at(p, &name(n)?, false)?.is_some() {
                    return Err(Error::Permissions);
                }
            }
            for n in [
                "activity.lock",
                "activity.sqlite3",
                "activity.sqlite3-journal",
            ] {
                let Some(mut f) = self.open_at(p, &name(n)?, false)? else {
                    if required {
                        return Err(Error::Permissions);
                    }
                    continue;
                };
                self.check(&f, false, Some(0o600))?;
                if n == "activity.lock" && f.metadata().map_err(|_| Error::Permissions)?.len() != 0
                {
                    return Err(Error::Permissions);
                }
                if n == "activity.sqlite3" {
                    let mut header = Vec::new();
                    (&mut f)
                        .take(20)
                        .read_to_end(&mut header)
                        .map_err(|_| Error::Permissions)?;
                    native::rollback_database_header(&header)?;
                }
                self.check(&f, false, Some(0o600))?;
                self.same(p, &name(n)?, &f)?;
            }
            Ok(())
        }
        fn preflight(
            &self,
            layout: &Layout,
            resolver: &impl crate::service::config::Resolver,
        ) -> Result<(), Error> {
            self.verify(layout.binary(), Policy::BinaryIntegrity, true)?;
            for path in layout.private_dirs() {
                self.verify(path, Policy::PrivateDirectory, true)?;
            }
            self.verify(
                layout.endpoint().parent().ok_or(Error::Layout)?,
                Policy::EndpointDirectory,
                false,
            )?;
            let (p, n) = self.parent(layout.config())?.ok_or(Error::Layout)?;
            let mut f = self.open_at(&p, &n, false)?.ok_or(Error::Layout)?;
            let bytes = self.bytes(&mut f, 0o600, crate::service::config::MAX_CONFIG_BYTES)?;
            self.same(&p, &n, &f)?;
            ServiceConfig::parse_inventory(&bytes, layout, resolver)?;
            self.verify(layout.state(), Policy::PrivateDirectory, true)?;
            let (p, _) = self
                .parent(&layout.state().join("activity.lock"))?
                .ok_or(Error::Layout)?;
            self.state_members(&p, true)
        }
        fn provision(&self, state: &Path) -> Result<(), Error> {
            self.verify(state, Policy::PrivateDirectory, true)?;
            let (p, _) = self
                .parent(&state.join("activity.lock"))?
                .ok_or(Error::Layout)?;
            self.state_members(&p, false)?;
            let lock_name = name("activity.lock")?;
            let lock = match self.open_at(&p, &lock_name, false)? {
                Some(f) => f,
                None => self.create(&p, &lock_name, &[], 0o600)?,
            };
            if crate::unix_ffi::flock(lock.as_fd(), libc::LOCK_EX | libc::LOCK_NB).is_err() {
                return Err(Error::Permissions);
            }
            self.same(&p, &lock_name, &lock)?;
            self.state_members(&p, false)?;
            for n in ["activity.sqlite3", "activity.sqlite3-journal"] {
                let n = name(n)?;
                if self.open_at(&p, &n, false)?.is_none() {
                    self.create(&p, &n, &[], 0o600)?;
                }
            }
            self.state_members(&p, true)?;
            p.sync_all().map_err(|_| Error::Permissions)
        }
    }
    pub(super) fn identity() -> Result<(), Error> {
        owner_identity([
            crate::unix_ffi::real_uid(),
            crate::unix_ffi::effective_uid(),
            crate::unix_ffi::real_gid(),
            crate::unix_ffi::effective_gid(),
        ])
    }
    fn owner_identity(ids: [u32; 4]) -> Result<(), Error> {
        if ids == [0; 4] {
            Ok(())
        } else {
            Err(Error::OwnerRequired)
        }
    }

    impl OsManager for Manager {
        fn apply(&mut self, op: &Operation) -> Result<(), Error> {
            if matches!(self.runner, Runner::Native) {
                identity()?;
            }
            allowed(&self.layout, op)?;
            match op {
                Operation::StartPreflight => self.fs.preflight(&self.layout, &NativeResolver),
                Operation::ProvisionState => self.fs.provision(self.layout.state()),
                Operation::Expect(expect) => {
                    let (q, a) = self.observe()?;
                    q.expect(*expect, a, self.layout.platform())
                }
                #[cfg(any(target_os = "linux", test))]
                Operation::PostStopSettled => self.post_stop_settled(),
                #[cfg(any(target_os = "linux", test))]
                Operation::RetirePostStop => self.retire_post_stop(),
                Operation::VerifyRelease => self.runner.verify_release(),
                Operation::ExpectLookup => self.observe_lookup().map(|_| ()),
                Operation::ExpectLookupInstalled => self.expect_lookup_installed(),
                Operation::StopLookup => self.stop_lookup(),
                Operation::Verify {
                    path,
                    policy,
                    required,
                } => self.fs.verify(path, *policy, *required),
                Operation::EnsureDirectory { path, policy } => self.fs.directory(
                    path,
                    if *policy == Policy::PrivateDirectory {
                        0o700
                    } else {
                        0o755
                    },
                ),
                Operation::Constant { path, bytes, when } => {
                    if *when == ConstantGate::UnitAbsent {
                        let (q, a) = self.observe()?;
                        q.gate(Gate::Always, a)?;
                        if a != Artifact::Absent {
                            self.skipped += 1;
                            return Ok(());
                        }
                    }
                    if path == Path::new(DROPIN_PATH) || path == Path::new(LOOKUP_SYSUSERS_PATH) {
                        self.fs
                            .directory(path.parent().ok_or(Error::Layout)?, 0o755)?;
                    }
                    self.fs.constant(path, bytes, false)
                }
                Operation::RemoveConstant { path, expected } => {
                    if self.fs.parent(path)?.is_none() {
                        return Ok(());
                    }
                    self.fs.constant(path, expected, true)
                }
                Operation::AtomicConfig {
                    path,
                    bytes,
                    expected,
                } => {
                    ServiceConfig::parse(bytes, &self.layout, &NativeResolver)?;
                    self.fs.config(path, bytes, expected)
                }
                Operation::Command {
                    program,
                    args,
                    when,
                } => {
                    if *when != Gate::Always {
                        let (q, a) = self.observe()?;
                        if !q.gate(*when, a)? {
                            self.skipped += 1;
                            return Ok(());
                        }
                    }
                    self.runner.command(&self.fs, program, args)
                }
                _ => Err(Error::NativeAdapterMissing),
            }
        }
    }
    enum Runner {
        Native,
        #[cfg(test)]
        Script {
            queries: std::collections::VecDeque<Unit>,
            results: std::collections::VecDeque<Result<(), Error>>,
            calls: Vec<Vec<String>>,
            generation: [u8; 32],
            /// Every directory flush through [`Runner::flush`] fails.
            flush_fails: bool,
            /// What [`Runner::verify_release`] reports.
            release: Result<(), Error>,
            /// What each [`Runner::lookup_unit`] reports in turn; once
            /// empty, the lookup is not found (a host before its install).
            lookups: std::collections::VecDeque<Unit>,
        },
    }
    /// A lookup that shut down cleanly: not found, or loaded and inactive
    /// with `Result=success` ([`owner_query::State::Stopped`]). A failed
    /// unit is never settled: systemd can enter `failed` with processes
    /// left after the final SIGKILL timeout, and a failed unit removed and
    /// reloaded stays pinned in PID 1 as not found yet failed.
    fn lookup_settled(query: Query) -> bool {
        matches!(
            query,
            Query::Absent | Query::Ours(owner_query::State::Stopped)
        )
    }
    /// A manager observation that only knows the unit state: a settled
    /// `Result=success` and no invocation. macOS has neither field.
    #[cfg(test)]
    fn settled_unit(query: Query) -> Unit {
        Unit {
            query,
            succeeded: true,
            invocation: None,
        }
    }
    impl Runner {
        fn unit(&mut self, fs: &Fs, platform: Platform) -> Unit {
            #[cfg(test)]
            if let Self::Script { queries, calls, .. } = self {
                calls.push(vec!["query".into()]);
                return queries.pop_front().expect("unexpected query");
            }
            let unknown = Unit {
                query: Query::Unknown,
                succeeded: false,
                invocation: None,
            };
            let (program, args, cap) = match platform {
                Platform::Linux => ("/usr/bin/systemctl", owner_query::SYSTEMD_QUERY, 4096),
                Platform::Macos => ("/bin/launchctl", owner_query::LAUNCHD_QUERY, 65536),
                Platform::Windows => return unknown,
            };
            if fs
                .verify(Path::new(program), Policy::BinaryIntegrity, true)
                .is_err()
            {
                return unknown;
            }
            if platform == Platform::Macos {
                // launchd reports neither a result nor an invocation.
                return Unit {
                    query: super::launchd_capture::native_query(),
                    ..unknown
                };
            }
            match bounded(program, args, Some(cap), Duration::from_secs(10)) {
                Ok(bytes) => owner_query::systemd_unit(true, &bytes),
                Err(_) => unknown,
            }
        }
        /// One bounded [`owner_query::LOOKUP_QUERY`] observation of
        /// `arx-lookup.service`; any failure is [`Query::Unknown`].
        fn lookup_unit(&mut self, fs: &Fs) -> Unit {
            #[cfg(test)]
            if let Self::Script { lookups, calls, .. } = self {
                calls.push(vec!["lookup-query".into()]);
                return lookups.pop_front().unwrap_or(Unit {
                    query: Query::Absent,
                    succeeded: true,
                    invocation: None,
                });
            }
            let unknown = Unit {
                query: Query::Unknown,
                succeeded: false,
                invocation: None,
            };
            let program = "/usr/bin/systemctl";
            if fs
                .verify(Path::new(program), Policy::BinaryIntegrity, true)
                .is_err()
            {
                return unknown;
            }
            match bounded(
                program,
                owner_query::LOOKUP_QUERY,
                Some(4096),
                Duration::from_secs(10),
            ) {
                Ok(bytes) => owner_query::systemd_lookup_unit(true, &bytes),
                Err(_) => unknown,
            }
        }
        /// SHA-256 of the running owner binary, already pinned by
        /// [`Manager::new`] to the installed image.
        #[cfg(any(target_os = "linux", test))]
        fn generation(&self) -> Result<[u8; 32], Error> {
            match self {
                #[cfg(test)]
                Self::Script { generation, .. } => Ok(*generation),
                #[cfg(target_os = "linux")]
                Self::Native => crate::service::post_stop_receipt::linux::running_generation()
                    .map_err(|_| Error::Layout),
                #[cfg(not(target_os = "linux"))]
                Self::Native => Err(Error::Layout),
            }
        }
        /// Flush a held directory; a script can make it fail.
        #[cfg(any(target_os = "linux", test))]
        fn flush(&self, dir: &File) -> Result<(), Error> {
            #[cfg(test)]
            if let Self::Script {
                flush_fails: true, ..
            } = self
            {
                return Err(Error::Permissions);
            }
            dir.sync_all().map_err(|_| Error::Permissions)
        }
        /// The installed release against this binary's compiled pins
        /// ([`Operation::VerifyRelease`]); off Linux it always refuses.
        fn verify_release(&mut self) -> Result<(), Error> {
            match self {
                #[cfg(test)]
                Self::Script { release, calls, .. } => {
                    calls.push(vec!["verify-release".into()]);
                    *release
                }
                #[cfg(target_os = "linux")]
                Self::Native => crate::service::release_manifest::verify_running_arxd()
                    .map(|_| ())
                    .map_err(|_| Error::Layout),
                #[cfg(not(target_os = "linux"))]
                Self::Native => Err(Error::Layout),
            }
        }
        fn command(&mut self, fs: &Fs, program: &str, args: &[&str]) -> Result<(), Error> {
            #[cfg(test)]
            if let Self::Script { results, calls, .. } = self {
                calls.push(args.iter().map(|s| (*s).to_owned()).collect());
                return results.pop_front().expect("unexpected command");
            }
            fs.verify(Path::new(program), Policy::BinaryIntegrity, true)?;
            bounded(program, args, None, Duration::from_secs(35)).map(|_| ())
        }
    }
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(super) fn writer_manager_systemctl(
        args: &[&str],
        lock: Option<&std::fs::File>,
        by: Instant,
    ) -> Result<Vec<u8>, Error> {
        let binary = "/usr/bin/systemctl";
        Manager::new()?
            .fs
            .verify(Path::new(binary), Policy::BinaryIntegrity, true)?;
        let remaining = by.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Manager);
        }
        // Duplicate the locked open file description. The child holds it on
        // stdin across exec until it has exited, even if the responder dies.
        let stdin = match lock {
            Some(file) => Stdio::from(file.try_clone().map_err(|_| Error::Manager)?),
            None => Stdio::null(),
        };
        bounded_with_stdin(binary, args, Some(4096), remaining, stdin)
    }

    // Nonblocking pipe reads keep timeout/reaping independent of inherited pipe
    // handles. Retained output is capped, and no child output escapes this module.
    fn bounded(
        program: &str,
        args: &[&str],
        cap: Option<usize>,
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        bounded_with_stdin(program, args, cap, timeout, Stdio::null())
    }

    fn bounded_with_stdin(
        program: &str,
        args: &[&str],
        cap: Option<usize>,
        timeout: Duration,
        stdin: Stdio,
    ) -> Result<Vec<u8>, Error> {
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("SYSTEMD_PAGER", "cat")
            .env("SYSTEMD_COLORS", "0")
            .current_dir("/")
            .stdin(stdin)
            .stdout(if cap.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Manager)?;
        let result = (|| {
            if let Some(pipe) = &child.stdout
                && crate::unix_ffi::set_status_flags(pipe.as_fd(), libc::O_NONBLOCK).is_err()
            {
                return Err(Error::Manager);
            }
            let deadline = Instant::now() + timeout;
            let mut output = Vec::new();
            let mut exited = None;
            loop {
                let mut eof = cap.is_none();
                if let Some(pipe) = child.stdout.as_mut() {
                    let mut buf = [0; 1024];
                    // Bound each pass too: a noisy child cannot starve the deadline.
                    for _ in 0..65 {
                        match pipe.read(&mut buf) {
                            Ok(0) => {
                                eof = true;
                                break;
                            }
                            Ok(n) => {
                                if output.len() + n > cap.unwrap_or(0) {
                                    return Err(Error::Manager);
                                }
                                output.extend_from_slice(&buf[..n]);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => return Err(Error::Manager),
                        }
                    }
                }
                if exited.is_none() {
                    exited = child.try_wait().map_err(|_| Error::Manager)?;
                }
                if let Some(status) = exited {
                    if !status.success() {
                        return Err(Error::Manager);
                    }
                    if eof {
                        return Ok(output);
                    }
                }
                if Instant::now() >= deadline {
                    return Err(Error::Manager);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })();
        if result.is_err() {
            let _ = child.kill();
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        result
    }
    #[cfg(test)]
    mod fixtures;
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod launchd_lifecycle_pure_tests {
    use super::super::{
        owner_plan::{Action, OsManager, OwnerContext, owner_plan},
        owner_query::{Artifact, Query, State},
    };
    use super::*;
    use std::collections::VecDeque;
    struct Model {
        queries: VecDeque<Query>,
        artifact: Artifact,
        mutations: usize,
        vectors: Vec<&'static str>,
    }
    impl OsManager for Model {
        fn apply(&mut self, op: &Operation) -> Result<(), Error> {
            match op {
                Operation::Expect(e) => self.queries.pop_front().expect("query-underflow").expect(
                    *e,
                    self.artifact,
                    Platform::Macos,
                ),
                Operation::Command { args, when, .. } => {
                    if *when != Gate::Always
                        && !self
                            .queries
                            .pop_front()
                            .expect("gate-underflow")
                            .gate(*when, self.artifact)?
                    {
                        return Ok(());
                    }
                    self.mutations += 1;
                    self.vectors.push(args[0]);
                    Ok(())
                }
                Operation::EnsureDirectory { .. }
                | Operation::ProvisionState
                | Operation::Constant { .. }
                | Operation::RemoveConstant { .. } => {
                    self.mutations += 1;
                    if matches!(op, Operation::RemoveConstant { .. }) {
                        self.artifact = Artifact::Absent;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }
    }
    fn run(action: Action, queries: Vec<Query>) -> (Result<(), Error>, Model) {
        let l = Layout::for_test(Platform::Macos);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        let mut model = Model {
            queries: queries.into(),
            artifact: Artifact::Identical,
            mutations: 0,
            vectors: vec![],
        };
        let result = owner_plan(&l, &c, action).unwrap().execute(&mut model);
        (result, model)
    }
    #[test]
    fn pure_uncertain_and_loaded_install_never_mutates() {
        for q in [
            Query::Unknown,
            Query::Foreign,
            Query::Ours(State::Running),
            Query::Ours(State::Reloading),
            Query::Ours(State::Starting),
            Query::Ours(State::Stopping),
            Query::Ours(State::Stopped),
            Query::Ours(State::Failed),
            Query::Ours(State::Loaded),
        ] {
            let (result, m) = run(Action::Install, vec![q; 4]);
            assert!(
                result.is_err() && m.mutations == 0,
                "install-refuses-before-any-mutation"
            );
        }
        for action in [Action::Start, Action::Stop, Action::Uninstall] {
            for q in [Query::Unknown, Query::Foreign] {
                let (result, m) = run(action, vec![q]);
                assert!(
                    result.is_err() && m.mutations == 0,
                    "uncertain-lifecycle-no-mutation"
                );
            }
        }
    }
    #[test]
    fn pure_post_bootout_requires_fresh_absence_and_keeps_plist() {
        for after in [
            Query::Unknown,
            Query::Foreign,
            Query::Ours(State::Running),
            Query::Ours(State::Reloading),
            Query::Ours(State::Starting),
            Query::Ours(State::Stopping),
            Query::Ours(State::Stopped),
            Query::Ours(State::Failed),
            Query::Ours(State::Loaded),
            Query::Absent,
        ] {
            for action in [Action::Stop, Action::Uninstall] {
                let (result, m) = run(
                    action,
                    vec![
                        Query::Ours(State::Loaded),
                        Query::Ours(State::Loaded),
                        after,
                    ],
                );
                assert!(
                    m.vectors == ["disable", "bootout"],
                    "disable-before-bootout"
                );
                assert!(m.queries.is_empty(), "fresh-post-bootout-query-consumed");
                assert!(
                    result.is_ok() == (after == Query::Absent),
                    "only-absence-proves-unloaded"
                );
                assert!(
                    m.artifact
                        == if after == Query::Absent && action == Action::Uninstall {
                            Artifact::Absent
                        } else {
                            Artifact::Identical
                        },
                    "failed-postcondition-keeps-plist"
                );
            }
        }
    }
    #[test]
    fn pure_bootstrap_and_bootout_gates() {
        for q in [
            Query::Absent,
            Query::Ours(State::Running),
            Query::Ours(State::Loaded),
            Query::Ours(State::Stopped),
            Query::Ours(State::Failed),
        ] {
            let (result, m) = run(Action::Start, vec![q, q]);
            assert!(result.is_ok(), "script-start-success");
            assert!(
                m.vectors
                    == if q == Query::Absent {
                        vec!["enable", "bootstrap"]
                    } else {
                        vec!["enable"]
                    },
                "bootstrap-only-on-absence"
            );
            for action in [Action::Stop, Action::Uninstall] {
                let (result, m) = run(action, vec![q, q, Query::Absent]);
                assert!(result.is_ok(), "script-stop-success");
                assert!(
                    m.vectors
                        == if q == Query::Absent {
                            vec!["disable"]
                        } else {
                            vec!["disable", "bootout"]
                        },
                    "skip-bootout-only-on-absence"
                );
            }
        }
    }
}
