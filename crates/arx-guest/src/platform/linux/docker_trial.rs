use super::*;
use arx_guest::docker_trial::{self, BootMode, Health};

const MODE_FILE: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/arxcovo/compose-trial/raw";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const OPENSSL: &str = "/usr/bin/openssl";
const UNITS: [&str; 4] = [
    "containerd.service",
    "docker.socket",
    "docker.service",
    "nginx.service",
];
pub(super) fn mode() -> io::Result<Option<BootMode>> {
    let file = match File::open(MODE_FILE) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let value = bounded_read(file, 32)?;
    match value.strip_suffix('\0').unwrap_or(&value) {
        docker_trial::DETACHED => Ok(Some(BootMode::Detached)),
        docker_trial::ENDPOINT => Ok(Some(BootMode::Endpoint)),
        _ => Err(invalid()),
    }
}

#[derive(Default)]
pub(super) struct LinuxBootstrap {
    versions: Option<[String; 4]>,
}

fn health() -> io::Result<Health> {
    let absent = |path| match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Ok(_) => Ok(false),
        Err(error) => Err(error),
    };
    let private_empty = |path| {
        let dir = walk_owned_dirs(path, ROOT_UID)?;
        verify_private_dir(dir.as_fd(), ROOT_UID)?;
        let metadata = File::from(dir.try_clone()?).metadata()?;
        if metadata.gid() != 0 || metadata.mode() & 0o777 != 0o700 {
            return Err(invalid());
        }
        // Read via the held descriptor after checking every component.
        let empty = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
            .next()
            .is_none();
        Ok::<_, io::Error>((dir, empty))
    };
    let (secrets, secrets_empty) = private_empty(compose::SECRET_ROOT)?;
    let (_, backups_empty) = private_empty("/var/lib/arx-compose/backup-staging")?;
    let swaps = bounded_read(File::open("/proc/swaps")?, 4096)?;
    let mountinfo = bounded_read(File::open("/proc/self/mountinfo")?, 128 << 10)?;
    Ok(Health {
        recipe_layout: effective_uid() == ROOT_UID
            && compose_finalized()?
            && backups_empty
            && daemon_config(),
        media_and_residue_absent: absent("/dev/disk/by-label/ARXCOMPOSE")?
            && absent("/var/lib/arxcovo/compose-install")?
            && absent("/run/arx-compose-install")?
            && absent("/run/docker.sock")?,
        units_masked: UNITS.iter().all(|unit| {
            matches!(
                call(SYSTEMCTL, &["is-enabled", unit]),
                RunResult::Exited { code: 1, stdout } if stdout == b"masked\n"
            )
        }),
        units_inactive: UNITS.iter().all(|unit| {
            matches!(
                call(SYSTEMCTL, &["is-active", unit]),
                RunResult::Exited { code: 3, stdout } if stdout == b"inactive\n"
            )
        }),
        swap_disabled: swaps.lines().count() == 1 && swaps.starts_with("Filename"),
        secret_tmpfs: secrets_empty
            && is_tmpfs(secrets.as_fd())?
            && docker_trial::secret_mount_matches(&mountinfo),
    })
}

/// ADR 0087 PR 3: the recipe's Docker daemon configuration, exactly, from
/// the held `/` anchor.
fn daemon_config() -> bool {
    open_anchor(Path::new("/")).is_ok_and(|root| daemon_config_from(root.as_fd(), (ROOT_UID, 0)))
}

/// Open a directory anchor without following a final symlink.
fn open_anchor(path: &Path) -> io::Result<OwnedFd> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?
        .into())
}

/// The held root, then `etc` and `docker` opened relative to the previous held
/// descriptor without following links. Each must be a directory owned by
/// exactly `uid` with no group or other write bit. The leaf is then checked by
/// [`exact_daemon_config`]. Nothing is re-resolved by path, and any error
/// refuses.
fn daemon_config_from(root: BorrowedFd<'_>, owner: (u32, u32)) -> bool {
    config_walk(root, owner).unwrap_or(false)
}

fn config_walk(root: BorrowedFd<'_>, owner: (u32, u32)) -> io::Result<bool> {
    if !owned_dir(root, owner.0)? {
        return Ok(false);
    }
    let etc = open_at(root, "etc", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    if !owned_dir(etc.as_fd(), owner.0)? {
        return Ok(false);
    }
    let docker = open_at(etc.as_fd(), "docker", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    if !owned_dir(docker.as_fd(), owner.0)? {
        return Ok(false);
    }
    exact_daemon_config(docker.as_fd(), owner)
}

fn owned_dir(dir: BorrowedFd<'_>, uid: u32) -> io::Result<bool> {
    let meta = File::from(dir.try_clone_to_owned()?).metadata()?;
    Ok(meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0)
}

/// A regular file owned by exactly `uid:gid`, mode exactly 0644, holding
/// exactly [`docker_trial::DAEMON_JSON`], read from the held descriptor.
fn exact_daemon_config(dir: BorrowedFd<'_>, (uid, gid): (u32, u32)) -> io::Result<bool> {
    let expected = docker_trial::DAEMON_JSON;
    let file = File::from(open_at(
        dir,
        "daemon.json",
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
        0,
    )?);
    let meta = file.metadata()?;
    Ok(meta.is_file()
        && meta.uid() == uid
        && meta.gid() == gid
        && meta.mode() & 0o7777 == 0o644
        && meta.len() == expected.len() as u64
        && bounded_read(file, expected.len() as u64)? == expected)
}

fn call(program: &'static str, args: &[&str]) -> RunResult {
    if verify_engine(program).is_err() {
        return RunResult::LaunchFailed;
    }
    DockerRunner {
        program,
        cwd: compose::ENGINE_CWD,
    }
    .run(&Invocation {
        argv: args.iter().map(|arg| (*arg).to_owned()).collect(),
        timeout: Duration::from_secs(15),
        capture: true,
    })
}

fn output(program: &'static str, args: &[&str]) -> Option<String> {
    match call(program, args) {
        RunResult::Exited { code: 0, stdout } => String::from_utf8(stdout).ok(),
        _ => None,
    }
}

impl docker_trial::Bootstrap for LinuxBootstrap {
    fn health(&mut self) -> Option<[u8; 32]> {
        if !health().ok()?.ready() {
            return None;
        }
        let mut versions = Vec::new();
        for name in docker_trial::PACKAGES {
            let state = output(
                "/usr/bin/dpkg-query",
                &["-W", "-f=${Status}:${Version}\\n", name],
            )?;
            let version = state
                .strip_prefix("install ok installed:")?
                .strip_suffix('\n')?;
            if version.is_empty()
                || version.len() > 128
                || !version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".:+~-".contains(&b))
            {
                return None;
            }
            versions.push(version.to_owned());
        }
        let versions: [String; 4] = versions.try_into().ok()?;
        let digest = docker_trial::package_digest(versions.each_ref().map(String::as_str));
        self.versions = Some(versions);
        Some(digest)
    }

    fn provision(&mut self, challenge: docker_trial::Challenge) -> Option<Vec<u8>> {
        let [_, server, client, plugin] = self.versions.take()?;
        // The endpoint is an independent disposable copy. Only this copy
        // gets these unit-mask changes. nginx stays masked for origin setup.
        let units = &UNITS[..3];
        let systemctl = |verb| {
            let mut args = vec![verb];
            args.extend_from_slice(units);
            output(SYSTEMCTL, &args).is_some()
        };
        if !systemctl("unmask") || !systemctl("start") {
            return None;
        }
        let expected = format!("{} {}\n", upstream(&client), upstream(&server));
        let plugin = format!("v{}\n", upstream(&plugin));
        let ready = docker(&[
            "version",
            "--format",
            "{{.Client.Version}} {{.Server.Version}}",
        ])
        .as_deref()
            == Some(expected.as_str())
            && docker(&["compose", "version", "--short"])
                .is_some_and(|value| value == plugin || value == plugin[1..])
            && docker(&["info", "--format", "{{.DockerRootDir}}"]).as_deref()
                == Some("/var/lib/docker\n")
            && walk_owned_dirs("/var/lib/containerd", ROOT_UID).is_ok()
            && verify_local_volume();
        if !ready {
            return None;
        }
        start_origin(challenge).ok()
    }
}

// The endpoint copy uses a dedicated runtime directory. The private key
// stays in the guest and disappears with /run on shutdown.
fn start_origin(challenge: docker_trial::Challenge) -> io::Result<Vec<u8>> {
    const ROOT: &str = "/run/arx-docker-trial-origin";
    const KEY: &str = "/run/arx-docker-trial-origin/leaf.key";
    const CERT: &str = "/run/arx-docker-trial-origin/leaf.pem";
    const CONFIG: &str = "/run/arx-docker-trial-origin/nginx.conf";
    let run = walk_owned_dirs("/run", ROOT_UID)?;
    if !is_tmpfs(run.as_fd())? {
        return Err(invalid());
    }
    // SAFETY: run is a held directory and the fixed component is NUL-terminated.
    if unsafe { libc::mkdirat(run.as_raw_fd(), c"arx-docker-trial-origin".as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = private_subdir(run.as_fd(), "arx-docker-trial-origin", ROOT_UID, false)?;
    let name = challenge.origin_name();
    output(
        OPENSSL,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-days",
            "1",
            "-keyout",
            KEY,
            "-out",
            CERT,
            "-subj",
            &format!("/CN={name}"),
            "-addext",
            &format!("subjectAltName=DNS:{name}"),
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-config",
            "/dev/null",
        ],
    )
    .ok_or_else(invalid)?;
    let key = File::from(open_at(dir.as_fd(), "leaf.key", libc::O_RDONLY, 0)?);
    let key_meta = key.metadata()?;
    if !key_meta.is_file()
        || key_meta.uid() != ROOT_UID
        || key_meta.nlink() != 1
        || key_meta.mode() & 0o777 != 0o600
    {
        return Err(invalid());
    }
    let config = origin_config(challenge, ROOT, KEY, CERT);
    replace_at(dir.as_fd(), "nginx.conf", config.as_bytes(), 0o600, None)?;
    output("/usr/sbin/nginx", &["-p", ROOT, "-c", CONFIG, "-t"]).ok_or_else(invalid)?;
    // nginx detaches its master after successful setup. Use an invocation
    // without capture so its inherited stdio does not hold the runner open.
    let launch = DockerRunner {
        program: "/usr/sbin/nginx",
        cwd: compose::ENGINE_CWD,
    }
    .run(&Invocation {
        argv: ["-p", ROOT, "-c", CONFIG].map(str::to_owned).into(),
        timeout: Duration::from_secs(15),
        capture: false,
    });
    if !matches!(launch, RunResult::Exited { code: 0, .. }) {
        return Err(invalid());
    }
    match call(OPENSSL, &["x509", "-in", CERT, "-outform", "DER"]) {
        RunResult::Exited { code: 0, stdout }
            if (1..=docker_trial::MAX_ORIGIN_CERT).contains(&stdout.len()) =>
        {
            Ok(stdout)
        }
        _ => Err(invalid()),
    }
}

fn origin_config(challenge: docker_trial::Challenge, root: &str, key: &str, cert: &str) -> String {
    let name = challenge.origin_name();
    let body = challenge.origin_health();
    let path = docker_trial::ORIGIN_HEALTH_PATH;
    format!(
        "user www-data;\npid {root}/nginx.pid;\nerror_log /dev/null;\nevents {{}}\nhttp {{\n\
         access_log off;\nserver {{\nlisten 10.0.2.15:443 ssl;\nserver_name {name};\n\
         ssl_certificate {cert};\nssl_certificate_key {key};\nssl_protocols TLSv1.2 TLSv1.3;\n\
         location = {path} {{ return 200 '{body}'; }}\nlocation / {{ return 404; }}\n}}\n}}\n"
    )
}

#[cfg(test)]
#[test]
fn origin_config_serves_only_the_boot_witness_at_the_forwarded_guest_address() {
    let challenge = docker_trial::Challenge {
        generation: 42,
        nonce: [0xaa; 16],
    };
    let config = origin_config(challenge, "/run/trial", "/run/trial/key", "/run/trial/cert");
    assert!(config.contains("listen 10.0.2.15:443 ssl;"));
    assert!(config.contains(&format!(
        "location = /arx-health {{ return 200 '{}'; }}",
        challenge.origin_health()
    )));
    assert!(config.contains("location / { return 404; }"));
    assert!(config.contains("ssl_certificate_key /run/trial/key;"));
}

fn docker(args: &[&str]) -> Option<String> {
    let mut argv = vec![
        "--config",
        compose::DOCKER_CONFIG,
        "--host",
        "unix:///run/docker.sock",
    ];
    argv.extend_from_slice(args);
    output(compose::DOCKER, &argv)
}

fn verify_local_volume() -> bool {
    const NAME: &str = "arx-qualification-probe";
    const DATA: &str = "/var/lib/docker/volumes/arx-qualification-probe/_data";
    // Only a fresh copy qualifies. The collector retires the entire copy.
    docker(&["volume", "ls", "--format", "{{.Name}}"]).as_deref() == Some("")
        && docker(&["volume", "create", "--driver", "local", NAME]).as_deref()
            == Some("arx-qualification-probe\n")
        && docker(&[
            "volume",
            "inspect",
            "--format",
            "{{.Driver}} {{.Mountpoint}}",
            NAME,
        ])
        .as_deref()
            == Some("local /var/lib/docker/volumes/arx-qualification-probe/_data\n")
        && walk_owned_dirs(DATA, ROOT_UID).is_ok()
}

fn upstream(version: &str) -> &str {
    let version = version
        .split_once(':')
        .map_or(version, |(_, version)| version);
    version
        .split_once('-')
        .map_or(version, |(version, _)| version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    /// A scratch tree standing in for the guest root: `<root>/etc/docker`.
    struct Tree(PathBuf);

    impl Tree {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("arx-daemon-config-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::DirBuilder::new().mode(0o755).create(&path).unwrap();
            let root = fs::canonicalize(&path).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
            for dir in ["etc", "etc/docker"] {
                fs::DirBuilder::new()
                    .mode(0o755)
                    .create(root.join(dir))
                    .unwrap();
                fs::set_permissions(root.join(dir), fs::Permissions::from_mode(0o755)).unwrap();
            }
            Self(root)
        }

        fn file(&self) -> PathBuf {
            self.0.join("etc/docker/daemon.json")
        }

        fn chmod(&self, relative: &str, mode: u32) {
            let path = if relative.is_empty() {
                self.0.clone()
            } else {
                self.0.join(relative)
            };
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// ADR 0087 PR 3: the responder's own predicate, from the held anchor
    /// through `etc` and `docker` to the leaf, admits only the exact file.
    #[test]
    fn daemon_config_requires_the_exact_file_owner_mode_and_bytes() {
        let tree = Tree::new("leaf");
        let file = tree.file();
        let expected = docker_trial::DAEMON_JSON.as_bytes();
        assert_eq!(expected.len(), 40);
        write(&file, expected, 0o644);
        let meta = fs::metadata(&file).unwrap();
        let owner = (meta.uid(), meta.gid());
        let root = open_anchor(&tree.0).unwrap();
        let check = |owner| daemon_config_from(root.as_fd(), owner);
        assert!(check(owner), "exact file");

        assert!(!check((owner.0.wrapping_add(1), owner.1)), "other owner");
        assert!(!check((owner.0, owner.1.wrapping_add(1))), "other group");
        for mode in [0o600, 0o640, 0o664, 0o666, 0o755, 0o4644] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert!(!check(owner), "mode {mode:o}");
        }
        for bytes in [
            &b"{\"insecure-registries\":[\"10.0.2.3/32\"]}\n"[..],
            b"{\"insecure-registries\":[\"10.0.2.2/32\"]}",
            b"{\"insecure-registries\":[\"10.0.2.2/32\"]}\n\n",
            b"{\"insecure-registries\":[\"0.0.0.0/0\"]}\n",
            b"{}\n",
            b"",
        ] {
            write(&file, bytes, 0o644);
            assert!(!check(owner), "bytes {:?}", String::from_utf8_lossy(bytes));
        }

        // A link to an exact file is refused rather than followed.
        let target = tree.0.join("etc/docker/target.json");
        write(&target, expected, 0o644);
        fs::remove_file(&file).unwrap();
        symlink(&target, &file).unwrap();
        assert!(!check(owner), "symlink");
        fs::remove_file(&file).unwrap();
        assert!(!check(owner), "missing");
        fs::DirBuilder::new().mode(0o755).create(&file).unwrap();
        assert!(!check(owner), "directory");
        fs::remove_dir(&file).unwrap();

        write(&file, expected, 0o644);
        assert!(check(owner), "restored");
    }

    /// The anchor and every directory on the way are checked on held
    /// descriptors: owner, group/other write and links.
    #[test]
    fn daemon_config_refuses_an_unsafe_anchor_or_directory() {
        let tree = Tree::new("anchor");
        write(&tree.file(), docker_trial::DAEMON_JSON.as_bytes(), 0o644);
        let meta = fs::metadata(tree.file()).unwrap();
        let owner = (meta.uid(), meta.gid());
        let root = open_anchor(&tree.0).unwrap();
        let check = || daemon_config_from(root.as_fd(), owner);
        assert!(check(), "safe tree");

        // A root not owned by the required UID (0 in production).
        assert!(owned_dir(root.as_fd(), owner.0).unwrap());
        assert!(!owned_dir(root.as_fd(), owner.0.wrapping_add(1)).unwrap());
        assert!(!daemon_config_from(
            root.as_fd(),
            (owner.0.wrapping_add(1), owner.1)
        ));

        for (relative, label) in [("", "root"), ("etc", "etc"), ("etc/docker", "docker")] {
            for mode in [0o775, 0o757, 0o777, 0o1777] {
                tree.chmod(relative, mode);
                assert!(!check(), "{label} mode {mode:o}");
            }
            tree.chmod(relative, 0o755);
            assert!(check(), "{label} restored");
        }

        // A symlinked anchor is refused at open; a symlinked component is
        // refused at the descriptor-relative open.
        let link = tree.0.with_extension("link");
        let _ = fs::remove_file(&link);
        symlink(&tree.0, &link).unwrap();
        assert!(open_anchor(&link).is_err(), "anchor symlink");
        fs::remove_file(&link).unwrap();
        fs::rename(tree.0.join("etc"), tree.0.join("etc-real")).unwrap();
        symlink("etc-real", tree.0.join("etc")).unwrap();
        assert!(!check(), "etc symlink");
        fs::remove_file(tree.0.join("etc")).unwrap();
        fs::rename(tree.0.join("etc-real"), tree.0.join("etc")).unwrap();
        assert!(open_anchor(&tree.file()).is_err(), "a file is no anchor");
        assert!(check(), "restored");
    }
}
