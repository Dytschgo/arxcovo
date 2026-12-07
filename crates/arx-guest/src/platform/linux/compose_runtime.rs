use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use arx_guest::compose::{
    self, Clock, CommandRunner, ComposeService, ComposeStore, Invocation, MAX_SECRET, RunResult,
    SecretFileWitness, SecretMatch, StoreError,
};
use arx_guest::compose_backup::{
    self, BackupHelperError, LINUX_HELPER_CONFIG_FD, LINUX_HELPER_DST_STAT_FD,
    LINUX_HELPER_RESULT_FD, LINUX_HELPER_VOL_FD, LinuxBackupHelperConfig, LinuxBackupHelperReply,
    MAX_BACKUP_BYTES, StagedBackupMeta, is_db_basename, verify_dir_file_no_follow_fstatat,
    verify_pinned_sqlite, verify_portable_sqlite_file,
};

use super::{POLL_INTERVAL, bounded_read, effective_uid, filesystem_stat, invalid, numeric_kill};

// ---------------------------------------------------------------------------
// Compose engine and storage. Everything below is **unverified on real
// hardware**: hosted CI exercises the runner's environment clearing, deadline
// kill and capture bound, and the store's fd-relative no-follow behavior in a
// temporary directory, but never Docker, the recipe's roots or a guest tmpfs.

/// Upper bound on finishing a running operation after the host disconnects.
pub(super) const OPERATION_DRAIN: Duration = Duration::from_secs(30 * 60);

pub(super) const ROOT_UID: u32 = 0;

pub(super) fn compose_finalized() -> io::Result<bool> {
    match walk_owned_dirs("/etc/arxcovo", ROOT_UID) {
        Ok(dir) => finalized_marker(dir.as_fd(), ROOT_UID),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn finalized_marker(dir: BorrowedFd<'_>, owner: u32) -> io::Result<bool> {
    const VALUE: &str = "ubuntu-noble-amd64-compose-v1\n";
    let file = match open_at(
        dir,
        "compose-finalized",
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    ) {
        Ok(file) => File::from(file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != owner
        || meta.gid() != 0 && owner == ROOT_UID
        || meta.mode() & 0o022 != 0
        || bounded_read(file, VALUE.len() as u64)? != VALUE
    {
        return Err(invalid());
    }
    Ok(true)
}

pub(super) fn qualify_compose() -> Option<ComposeService> {
    if effective_uid() != ROOT_UID || verify_engine(compose::DOCKER).is_err() {
        return None;
    }
    walk_owned_dirs(compose::ENGINE_CWD, ROOT_UID).ok()?;
    let store = LinuxComposeStore::open(
        compose::STATE_ROOT,
        compose::SECRET_ROOT,
        compose::DOCKER_VOLUME_ROOT,
        ROOT_UID,
        true,
    )
    .ok()?;
    ComposeService::new(
        Box::new(DockerRunner::new()),
        Box::new(store),
        Box::new(SystemClock),
    )
    .ok()
}

pub(super) fn verify_engine(path: &str) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.uid() != ROOT_UID || metadata.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    Ok(())
}

pub(super) struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }
}

/// Starts the fixed engine with an empty ambient environment plus exactly
/// `ENGINE_ENV`, in a fixed empty directory, stdin and stderr on the null
/// device and its own process group, so a deadline kill reaches the Compose
/// plugin as well.
pub(super) struct DockerRunner {
    pub(super) program: &'static str,
    pub(super) cwd: &'static str,
}

impl DockerRunner {
    fn new() -> Self {
        Self {
            program: compose::DOCKER,
            cwd: compose::ENGINE_CWD,
        }
    }
}

impl CommandRunner for DockerRunner {
    fn run(&mut self, invocation: &Invocation) -> RunResult {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let mut command = Command::new(self.program);
        command
            .args(&invocation.argv)
            .env_clear()
            .envs(compose::ENGINE_ENV)
            .current_dir(self.cwd)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(if invocation.capture {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .process_group(0);
        let Ok(mut child) = command.spawn() else {
            return RunResult::LaunchFailed;
        };
        let reader = child.stdout.take().map(|mut stdout| {
            thread::spawn(move || -> Result<(Vec<u8>, bool), ()> {
                let mut bytes = Vec::new();
                // Read up to MAX_CAPTURE + 1 bytes so exact-bound output is
                // distinguished from truncated output.
                (&mut stdout)
                    .take(compose::MAX_CAPTURE as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| ())?;
                let truncated = bytes.len() > compose::MAX_CAPTURE;
                if truncated {
                    bytes.clear();
                    // Drain the rest so the child never blocks on a full pipe.
                    let _ = io::copy(&mut stdout, &mut io::sink());
                }
                Ok((bytes, truncated))
            })
        });
        let deadline = Instant::now() + invocation.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                _ => break None,
            }
        };
        let Some(status) = status else {
            if let Ok(group) = libc::pid_t::try_from(child.id()) {
                // The unreaped child leads this process group.
                let _ = numeric_kill(-group);
            }
            let _ = child.kill();
            let _ = child.wait();
            // The reader is left to finish on its own; a descendant could
            // still hold the pipe.
            return RunResult::TimedOut;
        };
        let capture_result = match reader {
            Some(reader) => reader.join().ok().and_then(Result::ok),
            None => Some((Vec::new(), false)),
        };
        match (status.code(), capture_result) {
            (Some(code), Some((stdout, false))) => RunResult::Exited { code, stdout },
            (Some(code), _) => RunResult::OutputIncomplete { code },
            (None, _) => RunResult::Signaled,
        }
    }

    fn probe_http(&mut self, port: u16, path: &str) -> bool {
        use std::net::{SocketAddr, TcpStream};

        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_secs(2)) else {
            return false;
        };
        if stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(5))))
            .is_err()
        {
            return false;
        }
        let request =
            format!("GET {path} HTTP/1.0\r\nHost: arx-health\r\nConnection: close\r\n\r\n");
        let mut head = [0u8; 12];
        stream.write_all(request.as_bytes()).is_ok()
            && stream.read_exact(&mut head).is_ok()
            && head.starts_with(b"HTTP/1.")
            && head[8] == b' '
            && head[9] == b'2'
    }

    fn pause(&mut self, duration: Duration) {
        thread::sleep(duration);
    }
}

/// Root-owned storage reached only through directory descriptors. Every
/// component is opened with O_NOFOLLOW and checked for its owner and mode,
/// files are replaced through an O_EXCL temporary and renameat, and secret
/// files are chowned and chmodded on the descriptor before any byte lands.
pub(super) struct LinuxComposeStore {
    pub(super) state: OwnedFd,
    pub(super) state_path: PathBuf,
    pub(super) secrets: OwnedFd,
    pub(super) volume_root: String,
    #[cfg(test)]
    pub(super) volume_root_fd: Option<OwnedFd>,
    pub(super) owner: u32,
}

impl LinuxComposeStore {
    fn open(
        state: &str,
        secrets: &str,
        volume_root: &str,
        owner: u32,
        require_tmpfs: bool,
    ) -> io::Result<Self> {
        let state_fd = walk_owned_dirs(state, owner)?;
        verify_private_dir(state_fd.as_fd(), owner)?;
        let secrets = walk_owned_dirs(secrets, owner)?;
        verify_private_dir(secrets.as_fd(), owner)?;
        if require_tmpfs && !is_tmpfs(secrets.as_fd())? {
            return Err(invalid());
        }
        Ok(Self {
            state: state_fd,
            state_path: PathBuf::from(state),
            secrets,
            volume_root: volume_root.to_owned(),
            #[cfg(test)]
            volume_root_fd: None,
            owner,
        })
    }

    fn open_volume_parent(&self, volume_name: &str) -> io::Result<OwnedFd> {
        #[cfg(test)]
        if let Some(root_fd) = &self.volume_root_fd {
            let dir = open_at(
                root_fd.as_fd(),
                volume_name,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            let meta = File::from(dir.try_clone()?).metadata()?;
            if !meta.is_dir()
                || (meta.uid() != self.owner && meta.uid() != ROOT_UID)
                || meta.mode() & 0o022 != 0
            {
                return Err(invalid());
            }
            return Ok(dir);
        }
        walk_owned_dirs(&format!("{}/{volume_name}", self.volume_root), self.owner)
    }

    fn version_dir(&self) -> io::Result<OwnedFd> {
        private_subdir(
            self.state.as_fd(),
            compose::LAYOUT_VERSION,
            self.owner,
            true,
        )
    }

    fn backup_staging_dir(&self) -> io::Result<OwnedFd> {
        private_subdir(self.state.as_fd(), "backup-staging", self.owner, true)
    }
}

/// The fixed nginx paths reside in a root-owned directory. Keep its descriptor
/// across staging, validation, rename and rollback.
struct LinuxNginx(OwnedFd);

impl compose::routing::NginxController for LinuxNginx {
    fn read_active(&self) -> Result<Option<String>, compose::routing::NginxError> {
        use compose::routing::NginxError::ReadActiveFailed;
        const MAX_CONFIG: u64 = 64 * 1024;
        let fd = match open_at(
            self.0.as_fd(),
            "nginx.conf",
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        ) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(ReadActiveFailed),
        };
        let file = File::from(fd);
        let meta = file.metadata().map_err(|_| ReadActiveFailed)?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > MAX_CONFIG
        {
            return Err(ReadActiveFailed);
        }
        let mut prior = String::new();
        file.take(MAX_CONFIG + 1)
            .read_to_string(&mut prior)
            .map_err(|_| ReadActiveFailed)?;
        if prior.len() as u64 > MAX_CONFIG {
            return Err(ReadActiveFailed);
        }
        Ok(Some(prior))
    }

    fn write_staging(&mut self, config: &str) -> Result<(), compose::routing::NginxError> {
        replace_at(
            self.0.as_fd(),
            "nginx.conf.next",
            config.as_bytes(),
            0o600,
            None,
        )
        .map(|_| ())
        .map_err(|_| compose::routing::NginxError::StageWriteFailed)
    }

    fn remove_staging(&mut self) {
        let _ = unlink_file_at(self.0.as_fd(), c"nginx.conf.next");
    }

    fn run_fixed(&mut self, argv: &[&str]) -> bool {
        use compose::routing::{NGINX_BIN, nginx_reload_argv, nginx_validate_argv};
        if argv != nginx_validate_argv() && argv != nginx_reload_argv() {
            return false;
        }
        let mut runner = DockerRunner {
            program: NGINX_BIN,
            cwd: "/",
        };
        matches!(
            runner.run(&Invocation {
                argv: argv[1..].iter().map(|s| (*s).to_owned()).collect(),
                timeout: Duration::from_secs(3),
                capture: false,
            }),
            RunResult::Exited { code: 0, .. }
        )
    }

    fn activate_staging(&mut self) -> Result<(), compose::routing::NginxError> {
        rename_in_directory(self.0.as_fd(), c"nginx.conf.next", c"nginx.conf", false)
            .map_err(|_| compose::routing::NginxError::ActivateFailed)
    }

    fn restore_active(
        &mut self,
        previous: Option<&str>,
    ) -> Result<(), compose::routing::NginxError> {
        let failed = compose::routing::NginxError::RollbackFailed;
        if let Some(config) = previous {
            replace_at(self.0.as_fd(), "nginx.conf", config.as_bytes(), 0o600, None)
                .map(|_| ())
                .map_err(|_| failed)
        } else {
            unlink_file_at(self.0.as_fd(), c"nginx.conf").map_err(|_| failed)
        }
    }
}

impl ComposeStore for LinuxComposeStore {
    fn install_routes(&mut self, table: &compose::routing::RoutingTable) -> Result<(), StoreError> {
        let dir = walk_owned_dirs("/etc/arxcovo", 0).map_err(|_| StoreError)?;
        compose::routing::apply_nginx_config(table, &mut LinuxNginx(dir))
            .map(|_| ())
            .map_err(|_| StoreError)
    }

    fn load_state(&mut self) -> Result<Option<Vec<u8>>, StoreError> {
        let dir = self.version_dir().map_err(|_| StoreError)?;
        let file = match open_at(dir.as_fd(), "state.json", libc::O_RDONLY, 0) {
            Ok(fd) => File::from(fd),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError),
        };
        let metadata = file.metadata().map_err(|_| StoreError)?;
        if !metadata.is_file() || metadata.uid() != self.owner || metadata.mode() & 0o077 != 0 {
            return Err(StoreError);
        }
        let mut bytes = Vec::new();
        file.take(compose::MAX_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError)?;
        if bytes.len() > compose::MAX_STATE_BYTES {
            return Err(StoreError);
        }
        Ok(Some(bytes))
    }

    fn save_state(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let dir = self.version_dir().map_err(|_| StoreError)?;
        replace_at(dir.as_fd(), "state.json", bytes, 0o600, None)
            .map(|_| ())
            .map_err(|_| StoreError)
    }

    fn write_revision(
        &mut self,
        project: &str,
        revision: u64,
        yaml: &str,
    ) -> Result<(), StoreError> {
        let mut dir = self.version_dir().map_err(|_| StoreError)?;
        for name in ["projects", project, &format!("r{revision}")] {
            dir = private_subdir(dir.as_fd(), name, self.owner, true).map_err(|_| StoreError)?;
        }
        replace_at(dir.as_fd(), "compose.yaml", yaml.as_bytes(), 0o600, None)
            .map(|_| ())
            .map_err(|_| StoreError)
    }

    fn write_rotation(
        &mut self,
        project: &str,
        revision: u64,
        operation_id: &str,
        yaml: &str,
    ) -> Result<(), StoreError> {
        let mut dir = self.version_dir().map_err(|_| StoreError)?;
        for name in ["projects", project, &format!("r{revision}")] {
            dir = private_subdir(dir.as_fd(), name, self.owner, true).map_err(|_| StoreError)?;
        }
        replace_at(
            dir.as_fd(),
            &format!("rot-{operation_id}.yaml"),
            yaml.as_bytes(),
            0o600,
            None,
        )
        .map(|_| ())
        .map_err(|_| StoreError)
    }

    fn write_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
        bytes: &[u8],
    ) -> Result<SecretFileWitness, StoreError> {
        let dir = private_subdir(self.secrets.as_fd(), project, self.owner, true)
            .map_err(|_| StoreError)?;
        replace_at(dir.as_fd(), instance, bytes, 0o400, Some(owner)).map_err(|_| StoreError)
    }

    fn stat_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
    ) -> Option<SecretFileWitness> {
        let dir = private_subdir(self.secrets.as_fd(), project, self.owner, false).ok()?;
        let metadata = open_at(dir.as_fd(), instance, libc::O_RDONLY, 0)
            .map(File::from)
            .and_then(|file| file.metadata())
            .ok()?;
        if metadata.is_file()
            && (metadata.uid(), metadata.gid()) == owner
            && metadata.mode() & 0o7777 == 0o400
            && metadata.nlink() == 1
        {
            Some(SecretFileWitness {
                dev: metadata.dev(),
                ino: metadata.ino(),
                uid: metadata.uid(),
                gid: metadata.gid(),
            })
        } else {
            None
        }
    }

    fn compare_secret(
        &mut self,
        project: &str,
        instance: &str,
        owner: (u32, u32),
        bytes: &[u8],
    ) -> SecretMatch {
        struct Wiped(Vec<u8>);
        impl Drop for Wiped {
            fn drop(&mut self) {
                compose::wipe_bytes(&mut self.0);
            }
        }

        let dir = match private_subdir(self.secrets.as_fd(), project, self.owner, false) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return SecretMatch::Missing,
            Err(_) => return SecretMatch::Error,
        };
        let file = match open_at(dir.as_fd(), instance, libc::O_RDONLY, 0) {
            Ok(fd) => File::from(fd),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return SecretMatch::Missing,
            Err(_) => return SecretMatch::Error,
        };
        let Ok(metadata) = file.metadata() else {
            return SecretMatch::Error;
        };
        if !metadata.is_file()
            || (metadata.uid(), metadata.gid()) != owner
            || metadata.mode() & 0o7777 != 0o400
            || metadata.nlink() != 1
        {
            return SecretMatch::Mismatch;
        }
        let mut stored = Wiped(Vec::with_capacity(bytes.len().min(MAX_SECRET) + 1));
        if file
            .take(MAX_SECRET as u64 + 1)
            .read_to_end(&mut stored.0)
            .is_err()
        {
            return SecretMatch::Error;
        }
        if stored.0.as_slice() == bytes {
            SecretMatch::Match(SecretFileWitness {
                dev: metadata.dev(),
                ino: metadata.ino(),
                uid: metadata.uid(),
                gid: metadata.gid(),
            })
        } else {
            SecretMatch::Mismatch
        }
    }

    fn prepare_volume(&mut self, name: &str, owner: (u32, u32)) -> Result<(), StoreError> {
        let parent = walk_owned_dirs(&format!("{}/{name}", self.volume_root), self.owner)
            .map_err(|_| StoreError)?;
        let data = File::from(
            open_at(
                parent.as_fd(),
                "_data",
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )
            .map_err(|_| StoreError)?,
        );
        let metadata = data.metadata().map_err(|_| StoreError)?;
        if !metadata.is_dir() {
            return Err(StoreError);
        }
        if (metadata.uid(), metadata.gid()) == owner {
            return Ok(());
        }
        // Only a fresh, empty, broker-owned data root is handed over.
        let empty = fs::read_dir(format!("/proc/self/fd/{}", data.as_raw_fd()))
            .map_err(|_| StoreError)?
            .next()
            .is_none();
        if metadata.uid() != self.owner || !empty {
            return Err(StoreError);
        }
        std::os::unix::fs::fchown(&data, Some(owner.0), Some(owner.1)).map_err(|_| StoreError)?;
        data.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|_| StoreError)
    }

    fn run_sqlite_backup(
        &mut self,
        operation_id: &str,
        volume_name: &str,
        owner: (u32, u32),
        database: &str,
        max_bytes: u64,
        deadline: Duration,
    ) -> Result<StagedBackupMeta, BackupHelperError> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        verify_pinned_sqlite()?;
        if operation_id.len() != 32
            || !operation_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !is_db_basename(database)
            || max_bytes == 0
            || max_bytes > MAX_BACKUP_BYTES
            || component(volume_name).is_err()
        {
            return Err(BackupHelperError::InvalidInput);
        }
        let deadline_at = Instant::now() + deadline;

        // 1. Walk volume root fd-relative with O_NOFOLLOW and verify ownership.
        let vol_parent = self
            .open_volume_parent(volume_name)
            .map_err(|_| BackupHelperError::PathViolation)?;
        let vol_data_fd = open_at(
            vol_parent.as_fd(),
            "_data",
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                BackupHelperError::NotFound
            } else {
                BackupHelperError::PathViolation
            }
        })?;
        let vol_meta = File::from(
            vol_data_fd
                .try_clone()
                .map_err(|_| BackupHelperError::StoreFailed)?,
        )
        .metadata()
        .map_err(|_| BackupHelperError::PathViolation)?;
        if !vol_meta.is_dir() || (vol_meta.uid(), vol_meta.gid()) != owner {
            return Err(BackupHelperError::PathViolation);
        }

        // 2. Non-blocking, no-follow fstatat pre-check of DB and optional
        // WAL/SHM/journal companions before spawning the helper process.
        verify_dir_file_no_follow_fstatat(vol_data_fd.as_fd(), database, owner, true)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let companion = format!("{database}{suffix}");
            verify_dir_file_no_follow_fstatat(vol_data_fd.as_fd(), &companion, owner, false)?;
        }

        // 3. Create exclusive 0600 root-owned staging leaf under backup-staging.
        let staging_dir = self
            .backup_staging_dir()
            .map_err(|_| BackupHelperError::StoreFailed)?;
        let final_name = format!("{operation_id}.sqlite3");
        let dst_fd = open_at(
            staging_dir.as_fd(),
            &final_name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
        .map_err(|_| BackupHelperError::StoreFailed)?;
        let dst_meta = File::from(
            dst_fd
                .try_clone()
                .map_err(|_| BackupHelperError::StoreFailed)?,
        )
        .metadata()
        .map_err(|_| BackupHelperError::StoreFailed)?;
        if !dst_meta.is_file()
            || dst_meta.nlink() != 1
            || dst_meta.uid() != self.owner
            || dst_meta.mode() & 0o7777 != 0o600
        {
            unlink_staging_artifacts(staging_dir.as_fd(), &final_name);
            return Err(BackupHelperError::StoreFailed);
        }
        let dst_path = self.state_path.join("backup-staging").join(&final_name);

        let result = (|| -> Result<StagedBackupMeta, BackupHelperError> {
            let remaining_ms = deadline_at
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            if remaining_ms == 0 {
                return Err(BackupHelperError::TimedOut);
            }
            let isolate_root = self.owner == ROOT_UID;
            let cfg = LinuxBackupHelperConfig {
                database: database.to_owned(),
                dst_path: dst_path
                    .to_str()
                    .ok_or(BackupHelperError::PathViolation)?
                    .to_owned(),
                vol_path: if isolate_root {
                    None
                } else {
                    Some(format!("{}/{volume_name}/_data", self.volume_root))
                },
                max_bytes,
                deadline_ms: remaining_ms,
                uid: owner.0,
                gid: owner.1,
                isolate_root,
            };
            let cfg_bytes = serde_json::to_vec(&cfg).map_err(|_| BackupHelperError::StoreFailed)?;
            let (cfg_read, mut cfg_write) =
                io::pipe().map_err(|_| BackupHelperError::StoreFailed)?;
            let (res_read, res_write) = io::pipe().map_err(|_| BackupHelperError::StoreFailed)?;
            cfg_write
                .write_all(&cfg_bytes)
                .map_err(|_| BackupHelperError::StoreFailed)?;
            drop(cfg_write);

            // Dup descriptors above 9 with CLOEXEC so pre_exec dup2 onto fds 3..=6
            // can never collide with a source fd number.
            let vol_high = dup_above_cloexec(vol_data_fd.as_fd(), 10)
                .map_err(|_| BackupHelperError::StoreFailed)?;
            let dst_high = dup_above_cloexec(dst_fd.as_fd(), 10)
                .map_err(|_| BackupHelperError::StoreFailed)?;
            let cfg_high = dup_above_cloexec(cfg_read.as_fd(), 10)
                .map_err(|_| BackupHelperError::StoreFailed)?;
            let res_high = dup_above_cloexec(res_write.as_fd(), 10)
                .map_err(|_| BackupHelperError::StoreFailed)?;
            let vol_raw = vol_high.as_raw_fd();
            let dst_raw = dst_high.as_raw_fd();
            let cfg_raw = cfg_high.as_raw_fd();
            let res_raw = res_high.as_raw_fd();

            let exe = std::env::current_exe().map_err(|_| BackupHelperError::Unavailable)?;
            let mut cmd = Command::new(exe);
            cmd.env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(not(test))]
            {
                cmd.arg("backup-sqlite-helper");
            }
            #[cfg(test)]
            {
                cmd.env("ARX_TEST_BACKUP_HELPER", "1").args([
                    "--exact",
                    "--test-threads=1",
                    "platform::linux::compose_tests::backup_sqlite_helper_test_trampoline",
                ]);
            }
            // SAFETY: closure runs between fork and exec and uses only
            // async-signal-safe libc calls (setpgid, dup2).
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    for (src, dst) in [
                        (vol_raw, LINUX_HELPER_VOL_FD),
                        (dst_raw, LINUX_HELPER_DST_STAT_FD),
                        (cfg_raw, LINUX_HELPER_CONFIG_FD),
                        (res_raw, LINUX_HELPER_RESULT_FD),
                    ] {
                        if libc::dup2(src, dst) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }

            let mut child = cmd.spawn().map_err(|_| BackupHelperError::Unavailable)?;
            // Close parent ends of child-only fds immediately after spawn.
            drop(vol_high);
            drop(dst_high);
            drop(cfg_high);
            drop(res_high);
            drop(cfg_read);
            drop(res_write);

            // Wait for helper process with hard deadline; kill process group and reap on timeout.
            let hard_deadline = deadline_at + Duration::from_secs(2);
            let status = loop {
                if let Some(status) = child
                    .try_wait()
                    .map_err(|_| BackupHelperError::StoreFailed)?
                {
                    break Some(status);
                }
                if Instant::now() >= hard_deadline {
                    if let Ok(pgid) = libc::pid_t::try_from(child.id()) {
                        // The unreaped child leads this process group.
                        let _ = numeric_kill(-pgid);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(POLL_INTERVAL);
            };
            let Some(status) = status else {
                return Err(BackupHelperError::TimedOut);
            };

            let mut reply_bytes = Vec::new();
            let _ = res_read.take(1025).read_to_end(&mut reply_bytes);
            if let Ok(reply) = serde_json::from_slice::<LinuxBackupHelperReply>(&reply_bytes) {
                if !reply.ok {
                    let code = reply.error.as_deref().unwrap_or("backup_failed");
                    return Err(BackupHelperError::from_wire_code(code));
                }
            } else if !status.success() {
                return Err(BackupHelperError::BackupFailed);
            }
            if !status.success() {
                return Err(BackupHelperError::BackupFailed);
            }

            // 4. Normalize staged database to portable DELETE journal mode
            // (header bytes 18/19 = 1/1), flush leaf + staging directory, and
            // run PRAGMA quick_check + SHA-256 verification on the root-owned copy.
            {
                let conn = rusqlite::Connection::open_with_flags(
                    &dst_path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )
                .map_err(|_| BackupHelperError::Corrupt)?;
                conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")
                    .map_err(|_| BackupHelperError::StoreFailed)?;
            }
            for suffix in ["-wal", "-shm", "-journal"] {
                if let Ok(cname) = component(&format!("{final_name}{suffix}")) {
                    let _ = unlink_file_at(staging_dir.as_fd(), &cname);
                }
            }
            let final_file = File::from(
                open_at(staging_dir.as_fd(), &final_name, libc::O_RDWR, 0)
                    .map_err(|_| BackupHelperError::StoreFailed)?,
            );
            let final_meta = final_file
                .metadata()
                .map_err(|_| BackupHelperError::StoreFailed)?;
            if !final_meta.is_file()
                || final_meta.nlink() != 1
                || final_meta.uid() != self.owner
                || final_meta.mode() & 0o7777 != 0o600
                || (final_meta.dev(), final_meta.ino()) != (dst_meta.dev(), dst_meta.ino())
            {
                return Err(BackupHelperError::PathViolation);
            }
            final_file
                .sync_all()
                .map_err(|_| BackupHelperError::StoreFailed)?;
            drop(final_file);
            sync_directory(staging_dir.as_fd()).map_err(|_| BackupHelperError::StoreFailed)?;
            verify_portable_sqlite_file(&dst_path, max_bytes)
        })();

        drop(dst_fd);
        drop(vol_data_fd);
        if result.is_err() {
            unlink_staging_artifacts(staging_dir.as_fd(), &final_name);
        }
        result
    }

    fn read_backup_chunk(
        &mut self,
        operation_id: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, StoreError> {
        if operation_id.len() != 32
            || !operation_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || len == 0
            || len > compose_backup::BACKUP_CHUNK_BYTES
        {
            return Err(StoreError);
        }
        let dir = self.backup_staging_dir().map_err(|_| StoreError)?;
        let name = format!("{operation_id}.sqlite3");
        let mut file =
            File::from(open_at(dir.as_fd(), &name, libc::O_RDONLY, 0).map_err(|_| StoreError)?);
        let meta = file.metadata().map_err(|_| StoreError)?;
        if !meta.is_file()
            || meta.uid() != self.owner
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
        {
            return Err(StoreError);
        }
        file.seek(SeekFrom::Start(offset)).map_err(|_| StoreError)?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf).map_err(|_| StoreError)?;
        Ok(buf)
    }

    fn verify_backup_staging(
        &mut self,
        operation_id: &str,
        expected_bytes: u64,
        expected_digest: &str,
    ) -> bool {
        if operation_id.len() != 32
            || !operation_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return false;
        }
        let Ok(dir) = self.backup_staging_dir() else {
            return false;
        };
        let name = format!("{operation_id}.sqlite3");
        let Ok(fd) = open_at(dir.as_fd(), &name, libc::O_RDONLY, 0) else {
            return false;
        };
        let Ok(fd_meta) = File::from(fd).metadata() else {
            return false;
        };
        if !fd_meta.is_file()
            || fd_meta.uid() != self.owner
            || fd_meta.mode() & 0o7777 != 0o600
            || fd_meta.nlink() != 1
        {
            return false;
        }
        let plain_path = self.state_path.join("backup-staging").join(&name);
        let Ok(path_meta) = fs::symlink_metadata(&plain_path) else {
            return false;
        };
        if path_meta.file_type().is_symlink()
            || (path_meta.dev(), path_meta.ino()) != (fd_meta.dev(), fd_meta.ino())
        {
            return false;
        }
        let Ok(meta) = verify_portable_sqlite_file(&plain_path, MAX_BACKUP_BYTES) else {
            return false;
        };
        meta.total_bytes == expected_bytes && meta.digest == expected_digest
    }

    fn remove_backup_staging(&mut self, operation_id: &str) -> Result<bool, StoreError> {
        if operation_id.len() != 32
            || !operation_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StoreError);
        }
        let dir = self.backup_staging_dir().map_err(|_| StoreError)?;
        let name = format!("{operation_id}.sqlite3");
        let cname = component(&name).map_err(|_| StoreError)?;
        match unlink_file_at(dir.as_fd(), &cname) {
            Ok(()) => {
                let _ = sync_directory(dir.as_fd());
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(StoreError),
        }
    }
}

fn dup_above_cloexec(fd: BorrowedFd<'_>, min_fd: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: fd is a live descriptor and F_DUPFD_CLOEXEC returns a fresh fd >= min_fd.
    unsafe {
        let dup = libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_fd);
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(dup))
    }
}

fn unlink_staging_artifacts(dir: BorrowedFd<'_>, leaf_name: &str) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        if let Ok(cname) = component(&format!("{leaf_name}{suffix}")) {
            let _ = unlink_file_at(dir, &cname);
        }
    }
}

// Callers pass a fixed basename or one validated by component().
fn unlink_file_at(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
    // SAFETY: dir stays open and name is a live, NUL-terminated string.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// Both names are fixed basenames or have been validated by component().
fn rename_in_directory(
    dir: BorrowedFd<'_>,
    source: &CStr,
    destination: &CStr,
    no_replace: bool,
) -> io::Result<()> {
    // Zero flags give renameat semantics, including replacement.
    let flags = if no_replace {
        libc::RENAME_NOREPLACE
    } else {
        0
    };
    // SAFETY: dir stays open and both names are live, NUL-terminated strings.
    if unsafe {
        libc::renameat2(
            dir.as_raw_fd(),
            source.as_ptr(),
            dir.as_raw_fd(),
            destination.as_ptr(),
            flags,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn sync_directory(dir: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: dir stays open until fsync returns.
    if unsafe { libc::fsync(dir.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn component(name: &str) -> io::Result<std::ffi::CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(invalid());
    }
    std::ffi::CString::new(name).map_err(|_| invalid())
}

pub(super) fn open_at(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    let name = component(name)?;
    // SAFETY: dir stays open, name is NUL-terminated, and a successful openat
    // returns a fresh descriptor owned by the caller.
    unsafe {
        let fd = libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            libc::c_uint::from(mode),
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Opens an absolute path one component at a time from `/`. Every directory
/// on the way must be owned by `owner` or root and not group/other writable.
pub(super) fn walk_owned_dirs(path: &str, owner: u32) -> io::Result<OwnedFd> {
    let rest = path.strip_prefix('/').ok_or_else(invalid)?;
    let mut dir: OwnedFd = File::open("/")?.into();
    for name in rest.split('/') {
        let next = open_at(dir.as_fd(), name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let metadata = File::from(next.try_clone()?).metadata()?;
        if !metadata.is_dir()
            || (metadata.uid() != owner && metadata.uid() != ROOT_UID)
            || metadata.mode() & 0o022 != 0
        {
            return Err(invalid());
        }
        dir = next;
    }
    Ok(dir)
}

pub(super) fn verify_private_dir(dir: BorrowedFd<'_>, owner: u32) -> io::Result<()> {
    let metadata = File::from(dir.try_clone_to_owned()?).metadata()?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    Ok(())
}

/// Opens, and optionally creates, a 0700 child directory owned by `owner`.
pub(super) fn private_subdir(
    parent: BorrowedFd<'_>,
    name: &str,
    owner: u32,
    create: bool,
) -> io::Result<OwnedFd> {
    if create {
        let cname = component(name)?;
        // SAFETY: parent is a live descriptor and cname a NUL-terminated component.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), cname.as_ptr(), 0o700) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }
    let dir = open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    verify_private_dir(dir.as_fd(), owner)?;
    Ok(dir)
}

/// Replaces `name` in `dir` atomically. The temporary is created O_EXCL and
/// no-follow, receives its owner and mode on the descriptor, is written and
/// synced, then renamed. Owner-bound secret instances require an unused target
/// name. State and revision files use replacing rename. Neither follows links.
pub(super) fn replace_at(
    dir: BorrowedFd<'_>,
    name: &str,
    bytes: &[u8],
    mode: libc::mode_t,
    owner: Option<(u32, u32)>,
) -> io::Result<SecretFileWitness> {
    let target = component(name)?;
    let temporary_name = format!(".{name}.tmp");
    let temporary = component(&temporary_name)?;
    if let Err(error) = unlink_file_at(dir, &temporary)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error);
    }
    let mut file = File::from(open_at(
        dir,
        &temporary_name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        mode,
    )?);
    let written = (|| -> io::Result<SecretFileWitness> {
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
        }
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let metadata = file.metadata()?;
        Ok(SecretFileWitness {
            dev: metadata.dev(),
            ino: metadata.ino(),
            uid: metadata.uid(),
            gid: metadata.gid(),
        })
    })();
    drop(file);
    let renamed = written.and_then(|witness| {
        rename_in_directory(dir, &temporary, &target, owner.is_some())?;
        Ok(witness)
    });
    let witness = match renamed {
        Ok(witness) => witness,
        Err(error) => {
            let _ = unlink_file_at(dir, &temporary);
            return Err(error);
        }
    };
    sync_directory(dir)?;
    Ok(witness)
}

pub(super) fn is_tmpfs(dir: BorrowedFd<'_>) -> io::Result<bool> {
    Ok(filesystem_stat(dir)?.f_type == libc::TMPFS_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;
    use compose::routing::NginxController;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn directory_rename_preserves_both_files_on_no_replace_then_activates_staging() {
        let path = std::env::temp_dir().join(format!("arx-compose-rename-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let staging = path.join("nginx.conf.next");
        let active = path.join("nginx.conf");
        fs::write(&staging, b"next").unwrap();
        fs::write(&active, b"previous").unwrap();
        let mut nginx = LinuxNginx(File::open(&path).unwrap().into());

        let result = rename_in_directory(nginx.0.as_fd(), c"nginx.conf.next", c"nginx.conf", true);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&staging).unwrap(), b"next");
        assert_eq!(fs::read(&active).unwrap(), b"previous");
        nginx.activate_staging().unwrap();
        assert_eq!(fs::read(&active).unwrap(), b"next");
        assert!(!staging.exists());
        assert_eq!(
            nginx.activate_staging().unwrap_err(),
            compose::routing::NginxError::ActivateFailed,
        );
        fs::remove_dir_all(path).unwrap();
    }
}
