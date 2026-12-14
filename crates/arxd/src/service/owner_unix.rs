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
    owner_plan::{ConstantGate, DROPIN, DROPIN_PATH, Gate, Operation, PLIST, UNIT},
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
    if !(writer || (matches!(job, WriterManagerJob::Observe) && unit == "arxd.service")) {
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

#[cfg(any(unix, test))]
fn artifact(l: &Layout, path: &Path, bytes: &[u8]) -> bool {
    match l.platform() {
        Platform::Linux => {
            (path == l.artifact() && bytes == UNIT)
                || (path == Path::new(DROPIN_PATH) && bytes == DROPIN)
        }
        Platform::Macos => path == l.artifact() && bytes == PLIST,
        Platform::Windows => false,
    }
}
#[cfg(any(unix, test))]
fn command(platform: Platform, program: &str, args: &[&str], when: Gate) -> bool {
    match platform {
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
        Operation::PostStopSettled => l.platform() == Platform::Linux,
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
            for op in operations {
                self.apply(op)?;
            }
            Ok(())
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
            if self.layout.platform() == Platform::Linux
                && self.fs.artifact(Path::new(DROPIN_PATH), DROPIN)? == Artifact::Foreign
            {
                return Err(Error::Foreign);
            }
            if primary == Artifact::Foreign {
                return Err(Error::Foreign);
            }
            let unit = self.runner.unit(&self.fs, self.layout.platform());
            unit.query.gate(Gate::Always, primary)?;
            Ok((unit, primary))
        }
        /// ADR 0101 upgrade step 2, by the outgoing binary after its stop.
        /// Every input is read fresh: the manager, both receipts, the running
        /// generation and the runtime directory.
        #[cfg(any(target_os = "linux", test))]
        fn post_stop_settled(&mut self) -> Result<(), Error> {
            use crate::service::post_stop_receipt::{self as receipt, Observation};
            if self.layout.platform() != Platform::Linux {
                return Err(Error::Layout);
            }
            let (unit, _) = self.observe_unit()?;
            let (open, done) = self.fs.receipts(self.layout.state())?;
            let runtime_clean = self
                .fs
                .runtime_clean(self.layout.endpoint().parent().ok_or(Error::Layout)?)?;
            let generation = self.runner.generation()?;
            receipt::verify(&Observation {
                settled: unit.settled(),
                manager_invocation: unit.invocation,
                open: open.as_deref(),
                done: done.as_deref(),
                generation,
                runtime_clean,
            })
            .map(|_| ())
            .map_err(|_| Error::Manager)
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
    /// The `activation.open` and `activation.done` bytes, each when present.
    #[cfg(any(target_os = "linux", test))]
    type Receipts = (Option<Vec<u8>>, Option<Vec<u8>>);
    #[cfg(any(target_os = "linux", test))]
    impl Fs {
        /// Both post-stop receipts in the private state root, each no-follow,
        /// a single-link regular `0600` file owned like the root, without
        /// ACLs, at most `RECEIPT_MAX` bytes and unchanged after its read.
        /// An absent state root holds no receipt.
        fn receipts(&self, state: &Path) -> Result<Receipts, Error> {
            use crate::service::post_stop_receipt::{DONE, OPEN, RECEIPT_MAX};
            let Some((p, n)) = self.parent(state)? else {
                return Ok((None, None));
            };
            let Some(dir) = self.open_at(&p, &n, true)? else {
                return Ok((None, None));
            };
            self.check(&dir, true, Some(0o700))?;
            let read = |leaf: &str| -> Result<Option<Vec<u8>>, Error> {
                let leaf = name(leaf)?;
                let Some(mut file) = self.open_at(&dir, &leaf, false)? else {
                    return Ok(None);
                };
                let bytes = self.bytes(&mut file, 0o600, RECEIPT_MAX)?;
                self.same(&dir, &leaf, &file)?;
                Ok(Some(bytes))
            };
            Ok((read(OPEN)?, read(DONE)?))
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
                    if path == Path::new(DROPIN_PATH) {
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
        },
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
    mod fixtures {
        use super::*;
        use std::os::unix::fs::{PermissionsExt, symlink};
        fn fixture() -> (tempfile::TempDir, Fs) {
            assert_ne!(
                crate::unix_ffi::effective_uid(),
                0,
                "ordinary-user fixtures only"
            );
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let fs = Fs {
                root: File::open(dir.path()).unwrap(),
                uid: crate::unix_ffi::effective_uid(),
                gid: crate::unix_ffi::effective_gid(),
            };
            (dir, fs)
        }
        #[test]
        fn owner_gate_requires_all_real_and_effective_ids() {
            let _gate: fn() -> Result<(), Error> = require_owner;
            let _read: fn() -> Result<Option<Vec<u8>>, Error> = super::super::read_config;
            assert_eq!(owner_identity([0; 4]), Ok(()));
            for i in 0..4 {
                let mut ids = [0; 4];
                ids[i] = 1;
                assert_eq!(owner_identity(ids), Err(Error::OwnerRequired));
            }
        }
        #[test]
        fn previous_read_is_bounded_private_no_follow_and_optional() {
            for platform in [Platform::Linux, Platform::Macos] {
                let (dir, m) = manager(platform, vec![], vec![]);
                assert_eq!(m.read_config(), Ok(None));
                for path in m.layout.private_dirs() {
                    let mut current = std::path::PathBuf::from("/");
                    for part in parts(path).unwrap() {
                        current.push(part);
                        m.fs.directory(&current, if &current == path { 0o700 } else { 0o755 })
                            .unwrap();
                    }
                }
                assert_eq!(m.read_config(), Ok(None));
                let target = dir
                    .path()
                    .join(m.layout.config().strip_prefix("/").unwrap());
                std::fs::write(&target, b"previous bytes").unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
                assert_eq!(m.read_config(), Ok(Some(b"previous bytes".to_vec())));
                let config_directory = target.parent().unwrap();
                std::fs::set_permissions(config_directory, std::fs::Permissions::from_mode(0o750))
                    .unwrap();
                assert_eq!(m.read_config(), Err(Error::Permissions));
                std::fs::set_permissions(config_directory, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
                assert_eq!(m.read_config(), Err(Error::Permissions));
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
                std::fs::write(
                    &target,
                    vec![b'x'; super::super::super::config::MAX_CONFIG_BYTES + 1],
                )
                .unwrap();
                assert_eq!(m.read_config(), Err(Error::Config));
                std::fs::remove_file(&target).unwrap();
                symlink("missing", &target).unwrap();
                assert_eq!(m.read_config(), Err(Error::Permissions));
                assert!(calls(&m).is_empty());
            }
        }
        fn another_member_group() -> u32 {
            let mut groups = [0 as libc::gid_t; 1024];
            // SAFETY: groups is writable and the count is its capacity in elements.
            let n = unsafe { libc::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
            assert!(n >= 0, "fixture groups available");
            groups[..n as usize]
                .iter()
                .copied()
                .find(|g| *g != crate::unix_ffi::effective_gid())
                .expect("fixture requires another own member group")
        }
        #[test]
        fn ancestor_group_role_and_new_object_ownership() {
            let (dir, fs) = fixture();
            let other = another_member_group();
            let traversal = dir.path().join("traversal");
            std::fs::create_dir(&traversal).unwrap();
            std::fs::set_permissions(&traversal, std::fs::Permissions::from_mode(0o755)).unwrap();
            let parent = File::open(&traversal).unwrap();
            assert!(crate::unix_ffi::fchown(parent.as_fd(), fs.uid, other).is_ok());
            assert!(fs.check(&parent, true, None).is_err()); // binary leaf stays strict
            assert!(fs.check(&parent, true, Some(0o700)).is_err());
            assert!(fs.check(&parent, true, Some(0o755)).is_err());
            let accepted = fs.parent(Path::new("/traversal/child")).is_ok();
            assert_eq!(accepted, native::os::PLATFORM == Platform::Macos);
            for bits in [0o775, 0o757, 0o1755, 0o2755, 0o4755] {
                std::fs::set_permissions(&traversal, std::fs::Permissions::from_mode(bits))
                    .unwrap();
                assert!(fs.parent(Path::new("/traversal/child")).is_err());
            }
            std::fs::set_permissions(&traversal, std::fs::Permissions::from_mode(0o755)).unwrap();
            #[cfg(target_os = "macos")]
            {
                fs.directory(Path::new("/traversal/child"), 0o755).unwrap();
                let child = traversal.join("child");
                let before = std::fs::metadata(&child).unwrap();
                assert!(
                    before.uid() == fs.uid
                        && before.gid() == fs.gid
                        && before.mode() & 0o7777 == 0o755
                );
                fs.directory(Path::new("/traversal/child"), 0o755).unwrap();
                assert!(std::fs::metadata(&child).unwrap().ino() == before.ino());
                fs.create(&parent, &name("new-file").unwrap(), b"fixed", 0o600)
                    .unwrap();
                let m = std::fs::metadata(traversal.join("new-file")).unwrap();
                assert!(m.uid() == fs.uid && m.gid() == fs.gid && m.mode() & 0o7777 == 0o600);
                assert!(
                    Command::new("/bin/chmod")
                        .args(["+a", "everyone allow read"])
                        .arg(&traversal)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .unwrap()
                        .success()
                );
                assert!(fs.parent(Path::new("/traversal/child")).is_err());
                assert!(
                    Command::new("/bin/chmod")
                        .arg("-N")
                        .arg(&traversal)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .unwrap()
                        .success()
                );
            }
            // Existing mismatched child is refused without changing ownership or mode.
            fs.directory(Path::new("/existing"), 0o755).unwrap();
            let child = File::open(dir.path().join("existing")).unwrap();
            assert!(crate::unix_ffi::fchown(child.as_fd(), fs.uid, other).is_ok());
            let before = child.metadata().unwrap();
            assert!(fs.directory(Path::new("/existing"), 0o755).is_err());
            let after = child.metadata().unwrap();
            assert!(
                before.ino() == after.ino()
                    && before.gid() == after.gid()
                    && before.mode() == after.mode()
            );
            symlink("traversal", dir.path().join("alias")).unwrap();
            assert!(fs.parent(Path::new("/alias/child")).is_err());
            std::fs::write(dir.path().join("regular"), b"fixed").unwrap();
            assert!(fs.parent(Path::new("/regular/child")).is_err());
        }
        fn manager(
            platform: Platform,
            queries: Vec<Query>,
            results: Vec<Result<(), Error>>,
        ) -> (tempfile::TempDir, Manager) {
            manager_units(
                platform,
                queries.into_iter().map(settled_unit).collect(),
                results,
            )
        }
        /// The outgoing generation every scripted owner runs as.
        const OUTGOING: [u8; 32] = [0x3d; 32];
        fn manager_units(
            platform: Platform,
            queries: Vec<Unit>,
            results: Vec<Result<(), Error>>,
        ) -> (tempfile::TempDir, Manager) {
            let (dir, fs) = fixture();
            let layout = Layout::for_test(platform);
            let mut paths = vec![layout.artifact().parent().unwrap().to_path_buf()];
            if platform == Platform::Linux {
                paths.push(Path::new(DROPIN_PATH).parent().unwrap().to_path_buf());
            }
            for path in paths {
                let mut current = std::path::PathBuf::from("/");
                for part in parts(&path).unwrap() {
                    current.push(part);
                    fs.directory(&current, 0o755).unwrap();
                }
            }
            (
                dir,
                Manager {
                    layout,
                    fs,
                    skipped: 0,
                    runner: Runner::Script {
                        queries: queries.into(),
                        results: results.into(),
                        calls: vec![],
                        generation: OUTGOING,
                    },
                },
            )
        }
        fn cmd(platform: Platform, verb: &'static str, when: Gate) -> Operation {
            Operation::Command {
                program: if platform == Platform::Linux {
                    "/usr/bin/systemctl"
                } else {
                    "/bin/launchctl"
                },
                args: if verb == "bootstrap" {
                    vec![verb, "system", owner_query::PLIST_PATH]
                } else if platform == Platform::Linux {
                    vec![verb, "arxd.service"]
                } else {
                    vec![verb, owner_query::LAUNCHD_TARGET]
                },
                when,
            }
        }
        fn calls(m: &Manager) -> Vec<Vec<String>> {
            match &m.runner {
                Runner::Script { calls, .. } => calls.clone(),
                _ => panic!("script only"),
            }
        }
        #[test]
        fn scripted_whole_uninstall_orders_commands_and_removes_only_after_proof() {
            use super::super::super::owner_plan::{Action, OwnerContext, owner_plan};
            for platform in [Platform::Linux, Platform::Macos] {
                let q = Query::Ours(if platform == Platform::Linux {
                    owner_query::State::Stopped
                } else {
                    owner_query::State::Loaded
                });
                // Linux reads the manager once more for the post-stop proof.
                let queries = if platform == Platform::Linux {
                    vec![q, q, q, Query::Absent, Query::Absent]
                } else {
                    vec![q, q, Query::Absent]
                };
                let (_dir, mut m) = manager(platform, queries, vec![Ok(()), Ok(()), Ok(())]);
                let mut current = std::path::PathBuf::from("/");
                for part in parts(m.layout.binary().parent().unwrap()).unwrap() {
                    current.push(part);
                    m.fs.directory(&current, 0o755).unwrap();
                }
                m.fs.constant(m.layout.binary(), b"fixture binary", false)
                    .unwrap();
                for path in m.layout.private_dirs() {
                    let local = _dir.path().join(path.strip_prefix("/").unwrap());
                    if local.exists() {
                        std::fs::set_permissions(local, std::fs::Permissions::from_mode(0o700))
                            .unwrap();
                    }
                }

                let bytes = if platform == Platform::Linux {
                    UNIT
                } else {
                    PLIST
                };
                m.fs.constant(m.layout.artifact(), bytes, false).unwrap();
                let plan = owner_plan(
                    &m.layout,
                    &OwnerContext {
                        admin: true,
                        running_binary: m.layout.binary(),
                    },
                    Action::Uninstall,
                )
                .unwrap();
                m.execute(plan.operations()).unwrap();
                assert_eq!(
                    m.fs.artifact(m.layout.artifact(), bytes).unwrap(),
                    Artifact::Absent
                );
                let observed = calls(&m);
                let verbs: Vec<_> = observed.iter().map(|v| v[0].as_str()).collect();
                assert_eq!(
                    verbs,
                    if platform == Platform::Linux {
                        vec![
                            "query",
                            "query",
                            "disable",
                            "query",
                            "stop",
                            "query",
                            "query",
                            "daemon-reload",
                        ]
                    } else {
                        vec!["query", "disable", "query", "bootout", "query"]
                    }
                );
            }
        }
        fn post_stop_layout(m: &Manager) {
            for path in [m.layout.state(), m.layout.endpoint().parent().unwrap()] {
                let mut current = std::path::PathBuf::from("/");
                for part in parts(path).unwrap() {
                    current.push(part);
                    let mode = if current == m.layout.state() {
                        0o700
                    } else {
                        0o755
                    };
                    m.fs.directory(&current, mode).unwrap();
                }
            }
        }
        fn post_stop_receipt(m: &Manager, leaf: &str, bytes: &[u8]) {
            let (p, n) = m.fs.parent(&m.layout.state().join(leaf)).unwrap().unwrap();
            m.fs.create(&p, &n, bytes, 0o600).unwrap();
        }
        fn post_stop_residue(m: &Manager, leaf: &str) {
            let runtime = m.layout.endpoint().parent().unwrap().join(leaf);
            if leaf.starts_with(".arxd-") {
                m.fs.directory(&runtime, 0o700).unwrap();
            } else {
                let (p, n) = m.fs.parent(&runtime).unwrap().unwrap();
                m.fs.create(&p, &n, b"", 0o600).unwrap();
            }
        }
        fn post_stop_record(invocation: [u8; 16], generation: [u8; 32]) -> Vec<u8> {
            crate::service::post_stop_receipt::Activation {
                boot: [0x1b; 16],
                invocation,
                generation,
            }
            .encode()
        }
        const POST_STOP_INVOCATION: [u8; 16] = [0x2c; 16];
        fn stopped(succeeded: bool, invocation: Option<[u8; 16]>) -> Unit {
            Unit {
                query: Query::Ours(owner_query::State::Stopped),
                succeeded,
                invocation,
            }
        }
        /// One scripted `PostStopSettled` check over the given evidence; the
        /// proof always asks the manager exactly once.
        fn post_stop_case(
            label: &str,
            unit: Unit,
            open: Option<&[u8]>,
            done: Option<&[u8]>,
            leftover: Option<&str>,
        ) -> Result<(), Error> {
            use crate::service::post_stop_receipt::{DONE, OPEN};
            let (_dir, mut m) = manager_units(Platform::Linux, vec![unit], vec![]);
            post_stop_layout(&m);
            if let Some(bytes) = open {
                post_stop_receipt(&m, OPEN, bytes);
            }
            if let Some(bytes) = done {
                post_stop_receipt(&m, DONE, bytes);
            }
            if let Some(leaf) = leftover {
                post_stop_residue(&m, leaf);
            }
            let result = m.execute(&[Operation::PostStopSettled]);
            assert_eq!(calls(&m), vec![vec!["query"]], "{label}");
            result
        }
        #[test]
        fn scripted_post_stop_proof_accepts_completed_or_never_activated_units() {
            let current = post_stop_record(POST_STOP_INVOCATION, OUTGOING);
            let c = Some(current.as_slice());
            let clean = stopped(true, None);
            let loaded = stopped(true, Some(POST_STOP_INVOCATION));
            let absent = super::settled_unit(Query::Absent);
            for (label, unit, open, done) in [
                ("completed", clean, c, c),
                ("same invocation still loaded", loaded, c, c),
                ("never activated", clean, None, None),
                ("never loaded", absent, None, None),
            ] {
                assert_eq!(
                    post_stop_case(label, unit, open, done, None),
                    Ok(()),
                    "{label}"
                );
            }
            // An absent state root and runtime directory hold no evidence.
            let (_dir, mut m) = manager_units(Platform::Linux, vec![clean], vec![]);
            m.execute(&[Operation::PostStopSettled]).unwrap();
            // macOS never runs the Linux proof.
            let (_dir, mut m) = manager_units(Platform::Macos, vec![], vec![]);
            assert_eq!(m.execute(&[Operation::PostStopSettled]), Err(Error::Layout));
            assert!(calls(&m).is_empty());
        }
        #[test]
        fn scripted_post_stop_proof_requires_the_outgoing_activation_pair() {
            type Case<'a> = (
                &'a str,
                Unit,
                Option<&'a [u8]>,
                Option<&'a [u8]>,
                Option<&'a str>,
            );
            let current = post_stop_record(POST_STOP_INVOCATION, OUTGOING);
            let stale = post_stop_record([0x11; 16], OUTGOING);
            let incoming = post_stop_record(POST_STOP_INVOCATION, [0x4e; 32]);
            let failed = |succeeded, invocation| Unit {
                query: Query::Ours(owner_query::State::Failed),
                succeeded,
                invocation,
            };
            let crashed = failed(false, Some(POST_STOP_INVOCATION));
            let reset_failed = failed(true, None);
            let unsuccessful = stopped(false, None);
            let newer = stopped(true, Some([0x5f; 16]));
            let activated = stopped(true, Some(POST_STOP_INVOCATION));
            let unknown = super::settled_unit(Query::Unknown);
            let foreign = super::settled_unit(Query::Foreign);
            let clean = stopped(true, None);
            let c = Some(current.as_slice());
            let old = Some(stale.as_slice());
            let new = Some(incoming.as_slice());
            let bad: Option<&[u8]> = Some(b"v1\n");
            let residue = format!(".arxd-{}", hex::encode(POST_STOP_INVOCATION));
            let dir = Some(residue.as_str());
            let sock = Some("arxd.sock");
            let cases: [Case<'_>; 15] = [
                ("failed", crashed, c, c, None),
                ("failed after reset result", reset_failed, c, c, None),
                ("unsuccessful result", unsuccessful, c, c, None),
                ("newer manager invocation", newer, c, c, None),
                ("activated without receipts", activated, None, None, None),
                ("interrupted before done", clean, c, None, None),
                ("done without open", clean, None, c, None),
                ("stale done after reset-failed", clean, c, old, None),
                ("incoming generation", clean, new, new, None),
                ("malformed", clean, bad, bad, None),
                ("activation residue", clean, c, c, dir),
                ("public socket residue", clean, c, c, sock),
                ("never activated with residue", clean, None, None, sock),
                ("unknown manager", unknown, c, c, None),
                ("foreign manager", foreign, c, c, None),
            ];
            for (label, unit, open, done, leftover) in cases {
                assert!(
                    post_stop_case(label, unit, open, done, leftover).is_err(),
                    "{label}"
                );
            }
        }
        #[test]
        fn scripted_post_stop_proof_refuses_unsafe_receipt_objects() {
            use crate::service::post_stop_receipt::{DONE, OPEN, RECEIPT_MAX};
            let current = post_stop_record(POST_STOP_INVOCATION, OUTGOING);
            for label in [
                "symlink",
                "hardlink",
                "mode",
                "oversize",
                "directory",
                "owner",
            ] {
                let (dir, mut m) =
                    manager_units(Platform::Linux, vec![stopped(true, None)], vec![]);
                post_stop_layout(&m);
                post_stop_receipt(&m, DONE, &current);
                let state = dir.path().join(m.layout.state().strip_prefix("/").unwrap());
                let open = state.join(OPEN);
                match label {
                    "symlink" => {
                        post_stop_receipt(&m, "target", &current);
                        symlink("target", &open).unwrap();
                    }
                    "hardlink" => {
                        post_stop_receipt(&m, OPEN, &current);
                        std::fs::hard_link(&open, state.join("alias")).unwrap();
                    }
                    "mode" => {
                        post_stop_receipt(&m, OPEN, &current);
                        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o640))
                            .unwrap();
                    }
                    "oversize" => {
                        post_stop_receipt(&m, OPEN, &vec![b'x'; RECEIPT_MAX + 1]);
                    }
                    "directory" => std::fs::create_dir(&open).unwrap(),
                    _ => {
                        post_stop_receipt(&m, OPEN, &current);
                        let file = File::open(&open).unwrap();
                        let group = another_member_group();
                        assert!(crate::unix_ffi::fchown(file.as_fd(), m.fs.uid, group).is_ok());
                    }
                }
                assert!(m.execute(&[Operation::PostStopSettled]).is_err(), "{label}");
            }
            // A state root that is not private refuses.
            let (dir, mut m) = manager_units(Platform::Linux, vec![stopped(true, None)], vec![]);
            post_stop_layout(&m);
            post_stop_receipt(&m, OPEN, &current);
            post_stop_receipt(&m, DONE, &current);
            let state = dir.path().join(m.layout.state().strip_prefix("/").unwrap());
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o750)).unwrap();
            assert_eq!(
                m.execute(&[Operation::PostStopSettled]),
                Err(Error::Permissions)
            );
        }
        /// ADR 0101 required negative case on the whole outgoing-binary plans:
        /// a reset or reloaded unit reports `inactive`/`success` with no
        /// invocation, but the post-stop evidence is missing or stale. Stop
        /// and uninstall must refuse before any removal; a clean re-run of
        /// the same generation then completes the uninstall.
        #[test]
        fn scripted_reset_unit_without_completion_refuses_before_uninstall_removal() {
            use super::super::super::owner_plan::{Action, OwnerContext, owner_plan};
            use crate::service::post_stop_receipt::{DONE, OPEN};
            let current = post_stop_record(POST_STOP_INVOCATION, OUTGOING);
            let stale = post_stop_record([0x11; 16], OUTGOING);
            let reset = stopped(true, None);
            for (action, done) in [
                (Action::Stop, None),
                (Action::Stop, Some(&stale)),
                (Action::Uninstall, None),
                (Action::Uninstall, Some(&stale)),
            ] {
                let script = || -> (Vec<Unit>, Vec<Result<(), Error>>) {
                    (vec![reset; 5], vec![Ok(()), Ok(()), Ok(())])
                };
                let (queries, results) = script();
                let (dir, mut m) = manager_units(Platform::Linux, queries, results);
                let mut current_dir = std::path::PathBuf::from("/");
                for part in parts(m.layout.binary().parent().unwrap()).unwrap() {
                    current_dir.push(part);
                    m.fs.directory(&current_dir, 0o755).unwrap();
                }
                m.fs.constant(m.layout.binary(), b"fixture binary", false)
                    .unwrap();
                m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
                post_stop_layout(&m);
                post_stop_receipt(&m, OPEN, &current);
                if let Some(done) = done {
                    post_stop_receipt(&m, DONE, done);
                }
                let plan = owner_plan(
                    &m.layout,
                    &OwnerContext {
                        admin: true,
                        running_binary: m.layout.binary(),
                    },
                    action,
                )
                .unwrap();
                assert_eq!(m.execute(plan.operations()), Err(Error::Manager));
                assert_eq!(
                    m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
                    Artifact::Identical
                );
                let observed = calls(&m);
                assert_eq!(observed.last().unwrap(), &vec!["query".to_owned()]);
                assert!(!observed.iter().any(|v| v[0] == "daemon-reload"));
                // Recovery: the same generation's clean start and stop wrote
                // a matching done. Only now does the plan complete.
                let root = dir.path().join(m.layout.state().strip_prefix("/").unwrap());
                let _ = std::fs::remove_file(root.join(DONE));
                post_stop_receipt(&m, DONE, &current);
                let (queries, results) = script();
                m.runner = Runner::Script {
                    queries: queries.into(),
                    results: results.into(),
                    calls: vec![],
                    generation: OUTGOING,
                };
                m.execute(plan.operations()).unwrap();
                assert_eq!(
                    m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
                    if action == Action::Uninstall {
                        Artifact::Absent
                    } else {
                        Artifact::Identical
                    }
                );
            }
        }
        #[test]
        fn scripted_fresh_gates_skip_and_bootstrap_once() {
            let (_dir, mut m) = manager(
                Platform::Macos,
                vec![Query::Absent, Query::Ours(owner_query::State::Loaded)],
                vec![Ok(())],
            );
            let op = cmd(Platform::Macos, "bootstrap", Gate::NotLoaded);
            m.execute(&[op.clone(), op]).unwrap();
            assert_eq!(m.skipped, 1);
            assert_eq!(
                calls(&m),
                vec![
                    vec!["query"],
                    vec!["bootstrap", "system", owner_query::PLIST_PATH],
                    vec!["query"]
                ]
            );
        }
        #[test]
        fn scripted_halts_on_unknown_foreign_active_and_stop_proof() {
            for (q, error) in [
                (Query::Unknown, Error::Manager),
                (Query::Foreign, Error::Foreign),
                (Query::Ours(owner_query::State::Running), Error::Active),
            ] {
                let (_dir, mut m) = manager(Platform::Linux, vec![q], vec![]);
                assert_eq!(
                    m.execute(&[
                        Operation::Expect(owner_query::Expect::Installable),
                        cmd(Platform::Linux, "disable", Gate::Always)
                    ]),
                    Err(error)
                );
                assert_eq!(calls(&m), vec![vec!["query"]]);
            }
            for q in [Query::Unknown, Query::Ours(owner_query::State::Running)] {
                let (_dir, mut m) = manager(Platform::Linux, vec![q], vec![Ok(())]);
                m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
                let ops = [
                    cmd(Platform::Linux, "stop", Gate::Always),
                    Operation::Expect(owner_query::Expect::Unloaded),
                    Operation::RemoveConstant {
                        path: m.layout.artifact().into(),
                        expected: UNIT,
                    },
                ];
                assert_eq!(m.execute(&ops), Err(Error::Manager));
                assert_eq!(
                    m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
                    Artifact::Identical
                );
                assert_eq!(calls(&m), vec![vec!["stop", "arxd.service"], vec!["query"]]);
            }
        }
        #[test]
        fn scripted_command_failure_halts_suffix_and_allowlist_scanned_first() {
            let (_dir, mut m) = manager(Platform::Linux, vec![], vec![Err(Error::Manager)]);
            let stop = cmd(Platform::Linux, "stop", Gate::Always);
            assert_eq!(
                m.execute(&[stop.clone(), stop.clone()]),
                Err(Error::Manager)
            );
            assert_eq!(calls(&m).len(), 1);
            let (_dir, mut m) = manager(Platform::Linux, vec![], vec![]);
            let forbidden = Operation::EnsureDirectory {
                path: "/outside".into(),
                policy: Policy::PrivateDirectory,
            };
            assert_eq!(m.execute(&[stop, forbidden]), Err(Error::Layout));
            assert!(calls(&m).is_empty());
        }
        #[test]
        fn scripted_constants_check_all_artifacts_and_preserve_installed_choice() {
            let (_dir, mut m) = manager(
                Platform::Linux,
                vec![Query::Ours(owner_query::State::Stopped)],
                vec![],
            );
            m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
            m.execute(&[Operation::Constant {
                path: DROPIN_PATH.into(),
                bytes: DROPIN,
                when: ConstantGate::UnitAbsent,
            }])
            .unwrap();
            assert_eq!(
                m.fs.artifact(Path::new(DROPIN_PATH), DROPIN).unwrap(),
                Artifact::Absent
            );
            m.fs.constant(Path::new(DROPIN_PATH), b"foreign", false)
                .unwrap();
            assert_eq!(m.status(), Err(Error::Foreign));
        }
        #[test]
        fn ordinary_process_timeout_and_output_bounds() {
            assert_ne!(crate::unix_ffi::effective_uid(), 0);
            let start = Instant::now();
            assert_eq!(
                bounded("/bin/sleep", &["5"], None, Duration::from_millis(100)),
                Err(Error::Manager)
            );
            assert!(start.elapsed() < Duration::from_secs(2));
            assert_eq!(
                bounded("/bin/echo", &["1234"], Some(4), Duration::from_secs(1)),
                Err(Error::Manager)
            );
            assert_eq!(
                bounded("/bin/echo", &["1234"], Some(5), Duration::from_secs(1)).unwrap(),
                b"1234\n"
            );
            assert_eq!(
                bounded("/bin/false", &[], None, Duration::from_secs(1)),
                Err(Error::Manager)
            );
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn start_submitter_keeps_the_manifest_lock_across_exec() {
            use rustix::fs::{FlockOperation::NonBlockingLockExclusive, flock};
            let dir = tempfile::tempdir().unwrap();
            let manifest = dir.path().join("manifest");
            let ready = dir.path().join("ready");
            let finish = dir.path().join("finish");
            let holder = std::fs::File::create_new(&manifest).unwrap();
            flock(&holder, NonBlockingLockExclusive).unwrap();
            let stdin = Stdio::from(holder.try_clone().unwrap());
            let second = std::fs::File::open(&manifest).unwrap();
            std::thread::scope(|threads| {
                let child = threads.spawn(|| {
                    bounded_with_stdin(
                        "/bin/sh",
                        &[
                            "-c",
                            "touch \"$1\"; while ! test -e \"$2\"; do sleep 0.01; done",
                            "submitter",
                            ready.to_str().unwrap(),
                            finish.to_str().unwrap(),
                        ],
                        None,
                        Duration::from_secs(5),
                        stdin,
                    )
                });
                let deadline = Instant::now() + Duration::from_secs(2);
                while !ready.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(ready.exists());
                drop(holder);
                assert!(flock(&second, NonBlockingLockExclusive).is_err());
                std::fs::File::create_new(&finish).unwrap();
                child.join().unwrap().unwrap();
                flock(&second, NonBlockingLockExclusive).unwrap();
            });
        }
        #[test]
        fn cas_refuses_stale_missing_and_unsafe_existing_objects() {
            let (dir, fs) = fixture();
            fs.directory(Path::new("/config"), 0o700).unwrap();
            let path = Path::new("/config/arxd.json");
            fs.config(path, b"first", &None).unwrap();
            assert!(fs.config(path, b"takeover", &None).is_err());
            assert!(
                fs.config(path, b"takeover", &Some(b"stale".to_vec()))
                    .is_err()
            );
            assert_eq!(
                std::fs::read(dir.path().join("config/arxd.json")).unwrap(),
                b"first"
            );
            fs.config(path, b"second", &Some(b"first".to_vec()))
                .unwrap();
            assert_eq!(
                std::fs::read(dir.path().join("config/arxd.json")).unwrap(),
                b"second"
            );
            std::fs::hard_link(
                dir.path().join("config/arxd.json"),
                dir.path().join("alias"),
            )
            .unwrap();
            assert!(
                fs.config(path, b"third", &Some(b"second".to_vec()))
                    .is_err()
            );
            assert_eq!(std::fs::read(dir.path().join("alias")).unwrap(), b"second");
        }
        #[test]
        fn no_takeover_of_modes_symlinks_ancestors_or_wrong_identity() {
            let (dir, fs) = fixture();
            fs.directory(Path::new("/private"), 0o700).unwrap();
            fs.constant(Path::new("/unit"), b"fixed", false).unwrap();
            fs.constant(Path::new("/unit"), b"fixed", false).unwrap();
            assert!(fs.constant(Path::new("/unit"), b"other", false).is_err());
            assert!(fs.constant(Path::new("/unit"), b"other", true).is_err());
            std::fs::set_permissions(
                dir.path().join("unit"),
                std::fs::Permissions::from_mode(0o666),
            )
            .unwrap();
            assert!(fs.constant(Path::new("/unit"), b"fixed", false).is_err());
            assert_eq!(
                std::fs::metadata(dir.path().join("unit")).unwrap().mode() & 0o777,
                0o666
            );
            symlink("private", dir.path().join("link")).unwrap();
            assert!(fs.directory(Path::new("/link/new"), 0o700).is_err());
            std::fs::set_permissions(
                dir.path().join("private"),
                std::fs::Permissions::from_mode(0o777),
            )
            .unwrap();
            assert!(
                fs.config(Path::new("/private/config"), b"x", &None)
                    .is_err()
            );
            let wrong = Fs {
                root: fs.root.try_clone().unwrap(),
                uid: fs.uid + 1,
                gid: fs.gid,
            };
            assert!(
                wrong
                    .verify(Path::new("/unit"), Policy::BinaryIntegrity, true)
                    .is_err()
            );
            assert!(!dir.path().join("private/config").exists());
        }
        #[test]
        fn empty_store_prerequisites_are_private_and_never_replace_state() {
            let (dir, fs) = fixture();
            fs.directory(Path::new("/state"), 0o700).unwrap();
            fs.provision(Path::new("/state")).unwrap();
            fs.provision(Path::new("/state")).unwrap();
            for n in [
                "activity.lock",
                "activity.sqlite3",
                "activity.sqlite3-journal",
            ] {
                let m = std::fs::metadata(dir.path().join("state").join(n)).unwrap();
                assert_eq!(m.mode() & 0o777, 0o600);
                assert_eq!(m.len(), 0);
            }
            std::fs::write(dir.path().join("state/activity.sqlite3"), b"existing state").unwrap();
            assert!(fs.provision(Path::new("/state")).is_err());
            assert_eq!(
                std::fs::read(dir.path().join("state/activity.sqlite3")).unwrap(),
                b"existing state"
            );
        }
        fn header() -> Vec<u8> {
            let mut h = b"SQLite format 3\0".to_vec();
            h.extend_from_slice(&[0, 0, 1, 1]);
            h
        }
        #[test]
        fn retained_and_partial_state_preserve_existing_objects() {
            for retained in [false, true] {
                for missing in [
                    "activity.lock",
                    "activity.sqlite3",
                    "activity.sqlite3-journal",
                ] {
                    let (dir, fs) = fixture();
                    fs.directory(Path::new("/state"), 0o700).unwrap();
                    let mut before = Vec::new();
                    for n in [
                        "activity.lock",
                        "activity.sqlite3",
                        "activity.sqlite3-journal",
                    ] {
                        if n == missing {
                            continue;
                        }
                        let bytes = if retained && n == "activity.sqlite3" {
                            header()
                        } else if retained && n.ends_with("journal") {
                            b"retained recovery journal".to_vec()
                        } else {
                            vec![]
                        };
                        let (p, leaf) = fs.parent(&Path::new("/state").join(n)).unwrap().unwrap();
                        fs.create(&p, &leaf, &bytes, 0o600).unwrap();
                        let path = dir.path().join("state").join(n);
                        before.push((path.clone(), bytes, std::fs::metadata(path).unwrap()));
                    }
                    fs.provision(Path::new("/state")).unwrap();
                    for (path, bytes, old) in before {
                        assert_eq!(std::fs::read(&path).unwrap(), bytes);
                        let new = std::fs::metadata(path).unwrap();
                        assert_eq!(
                            (new.ino(), new.mode(), new.uid(), new.gid()),
                            (old.ino(), old.mode(), old.uid(), old.gid())
                        );
                    }
                    assert!(dir.path().join("state").join(missing).exists());
                }
            }
        }
        #[test]
        fn unsafe_state_refuses_before_creating_missing_members() {
            for bad in [
                "wal", "shm", "header", "mode", "symlink", "hardlink", "lock", "held",
            ] {
                let (dir, fs) = fixture();
                fs.directory(Path::new("/state"), 0o700).unwrap();
                let base = dir.path().join("state");
                let n = match bad {
                    "wal" => "activity.sqlite3-wal",
                    "shm" => "activity.sqlite3-shm",
                    "lock" | "held" => "activity.lock",
                    _ => "activity.sqlite3",
                };
                let (p, leaf) = fs.parent(&Path::new("/state").join(n)).unwrap().unwrap();
                let f = fs
                    .create(
                        &p,
                        &leaf,
                        if matches!(bad, "header" | "lock") {
                            b"bad"
                        } else {
                            b""
                        },
                        0o600,
                    )
                    .unwrap();
                if bad == "mode" {
                    std::fs::set_permissions(base.join(n), std::fs::Permissions::from_mode(0o644))
                        .unwrap();
                }
                if bad == "hardlink" {
                    std::fs::hard_link(base.join(n), base.join("alias")).unwrap();
                }
                if bad == "symlink" {
                    std::fs::remove_file(base.join(n)).unwrap();
                    symlink("absent", base.join(n)).unwrap();
                }
                if bad == "held" {
                    assert!(
                        crate::unix_ffi::flock(f.as_fd(), libc::LOCK_EX | libc::LOCK_NB).is_ok()
                    );
                }
                assert!(fs.provision(Path::new("/state")).is_err(), "{bad}");
                assert!(!base.join("activity.sqlite3-journal").exists());
                if n != "activity.lock" {
                    assert!(!base.join("activity.lock").exists());
                }
            }
        }
        struct FakeResolver;
        impl crate::service::config::Resolver for FakeResolver {
            fn account(&self, value: &str) -> Result<crate::service::config::Account, Error> {
                if value != "1001" {
                    return Err(Error::AccountMissing);
                }
                Ok(crate::service::config::Account {
                    identity: value.into(),
                    gid: Some(1001),
                    kind: crate::service::config::AccountKind::User,
                    administrative: false,
                })
            }
            fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
                panic!("preflight must not observe workspace")
            }
        }
        #[test]
        fn preflight_optional_endpoint_and_static_inventory() {
            let (dir, fs) = fixture();
            let layout = Layout::for_test(Platform::Linux);
            for path in [
                layout.binary().parent().unwrap(),
                layout.config().parent().unwrap(),
                layout.state(),
                layout.endpoint().parent().unwrap().parent().unwrap(),
            ] {
                let mut current = std::path::PathBuf::from("/");
                for part in parts(path).unwrap() {
                    current.push(part);
                    let mode = if layout.private_dirs().contains(&current) {
                        0o700
                    } else {
                        0o755
                    };
                    fs.directory(&current, mode).unwrap();
                }
            }
            let config = serde_json::json!({"schema":"arxd-service/1","client":{"identity":"1001"},"build_account":{"name":"missing-builder","identity":"1002","gid":1002},"rights":"standard","workspace":"/work","environment":{"PATH":"/usr/bin"},"limits":{"max_concurrent_runs":1,"memory_bytes":1024,"pids":32},"agents":[{"principal":"test","token_sha256":"a".repeat(64)}],"granted_batch_right":false});
            for (path, bytes, mode) in [
                (layout.config(), serde_json::to_vec(&config).unwrap(), 0o600),
                (layout.binary(), b"binary".to_vec(), 0o755),
            ] {
                let (p, n) = fs.parent(path).unwrap().unwrap();
                fs.create(&p, &n, &bytes, mode).unwrap();
            }
            fs.provision(layout.state()).unwrap();
            assert_eq!(fs.preflight(&layout, &FakeResolver), Ok(()));
            // Each protected prerequisite is required, independently of endpoint absence.
            for path in [
                layout.binary(),
                layout.config(),
                &layout.state().join("activity.lock"),
            ] {
                let actual = dir.path().join(path.strip_prefix("/").unwrap());
                let held = actual.with_extension("fixture-held");
                std::fs::rename(&actual, &held).unwrap();
                assert!(fs.preflight(&layout, &FakeResolver).is_err());
                std::fs::rename(held, actual).unwrap();
            }
            let endpoint = layout.endpoint().parent().unwrap();
            fs.directory(endpoint, 0o755).unwrap();
            assert_eq!(fs.preflight(&layout, &FakeResolver), Ok(()));
            let actual = dir.path().join(endpoint.strip_prefix("/").unwrap());
            std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(fs.preflight(&layout, &FakeResolver).is_err());
            assert_eq!(std::fs::metadata(&actual).unwrap().mode() & 0o777, 0o777);
            std::fs::remove_dir(&actual).unwrap();
            symlink("missing", &actual).unwrap();
            assert!(fs.preflight(&layout, &FakeResolver).is_err());
            std::fs::remove_file(&actual).unwrap();
            std::fs::write(&actual, b"file").unwrap();
            assert!(fs.preflight(&layout, &FakeResolver).is_err());
            std::fs::remove_file(&actual).unwrap();
            std::fs::write(
                dir.path()
                    .join(layout.state().strip_prefix("/").unwrap())
                    .join("activity.sqlite3"),
                b"invalid",
            )
            .unwrap();
            assert!(fs.preflight(&layout, &FakeResolver).is_err());
        }
        #[test]
        fn publisher_and_state_locks_refuse_concurrent_writers() {
            let (dir, fs) = fixture();
            fs.directory(Path::new("/config"), 0o700).unwrap();
            let parent = File::open(dir.path().join("config")).unwrap();
            assert!(crate::unix_ffi::flock(parent.as_fd(), libc::LOCK_EX | libc::LOCK_NB).is_ok());
            assert!(
                fs.config(Path::new("/config/arxd.json"), b"x", &None)
                    .is_err()
            );
            assert!(!dir.path().join("config/arxd.json").exists());
            fs.directory(Path::new("/state"), 0o700).unwrap();
            fs.provision(Path::new("/state")).unwrap();
            let lock = File::open(dir.path().join("state/activity.lock")).unwrap();
            lock.try_lock().unwrap();
            assert!(fs.provision(Path::new("/state")).is_err());
            assert_eq!(
                std::fs::metadata(dir.path().join("state/activity.sqlite3"))
                    .unwrap()
                    .len(),
                0
            );
        }
        #[test]
        fn caller_admin_claim_does_not_grant_native_authority() {
            assert_ne!(
                crate::unix_ffi::effective_uid(),
                0,
                "ordinary-user refusal only"
            );
            let l = Layout::system().unwrap();
            let p = super::super::super::owner_plan::owner_plan(
                &l,
                &super::super::super::owner_plan::OwnerContext {
                    admin: true,
                    running_binary: l.binary(),
                },
                super::super::super::owner_plan::Action::Start,
            )
            .unwrap();
            assert_eq!(super::super::execute(&p), Err(Error::OwnerRequired));
            assert_eq!(super::super::status(), Err(Error::OwnerRequired));
        }
        #[test]
        fn unsafe_lexical_paths_and_optional_symlinks_refuse() {
            let (dir, fs) = fixture();
            for p in ["relative", "//etc", "/a/../b", "/a/./b", "/a//b", "/a\\b"] {
                assert!(parts(Path::new(p)).is_err());
            }
            assert!(
                fs.verify(Path::new("/missing/child"), Policy::PrivateFile, false)
                    .is_ok()
            );
            symlink("missing", dir.path().join("link")).unwrap();
            assert!(
                fs.verify(Path::new("/link/child"), Policy::PrivateFile, false)
                    .is_err()
            );
        }
    }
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
