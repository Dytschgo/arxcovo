use super::{
    Caps, IMAGE_LENGTH, IMAGE_SHA256, STDERR_PORT, STDOUT_PORT, config,
    config::Settings,
    dir::Dir,
    egress::Port,
    guest::{Command, Finished, Guest, Receipt, TAIL},
    host::{DISK_BYTES, GIB, Host, Lease, State, Status, admit, policy},
    image::verify_image,
    launcher,
    scratch::{DISK, Scratch, empty_overlay, parse_id},
    seed, tools,
    transfer::{TransferDir, parts, windows_name},
};
use crate::vm::{Capacity, HostObservation, Id};
#[cfg(unix)]
use arx_guest::simple::files;
use arx_guest::{
    ScriptOutcome, read_frame,
    simple::{
        Chunk, Digest, Get, MAX_TRANSFER_BYTES, Put, SimpleRequest, SimpleResponse, SimpleScript,
        Supervisor,
    },
    write_frame,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{PipeReader, PipeWriter, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const ID: Id = [0xab; 16];

/// What the tests need to know about the platform.
#[cfg(unix)]
pub(super) mod os {
    pub use std::os::unix::fs::PermissionsExt;
    use std::{fs, path::Path};

    pub const SERVICE: &str = "/run/arxd/arxd.sock";
    pub const STRANGER: &str = "4294967294";
    pub const QEMU: &str = "qemu";

    pub fn private(dir: &Path) {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    pub fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    pub fn share(dir: &Path) {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).unwrap();
    }

    pub fn address(root: &Path) -> String {
        root.join("s").to_str().unwrap().into()
    }

    pub fn has_egress(dir: &Path) -> bool {
        dir.join("egress.sock").exists()
    }

    pub fn sleeper() -> String {
        "#!/bin/sh\nexec /bin/sleep 1\n".into()
    }

    pub fn program(variable: &str, program: &Path, args: &str) -> String {
        format!(
            "#!/bin/sh\n{variable}=1 exec '{}' {args}\n",
            program.display()
        )
    }
}
#[cfg(windows)]
pub(super) mod os {
    use std::path::Path;

    pub const SERVICE: &str = r"\\.\pipe\arxcovo-arxd";
    pub const STRANGER: &str = "S-1-5-18";
    pub const QEMU: &str = "qemu.cmd";

    pub fn private(dir: &Path) {
        crate::dashboard::tests::set_owner_private(dir);
    }

    pub fn share(dir: &Path) {
        let done = std::process::Command::new("icacls")
            .arg(dir)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .unwrap();
        assert!(done.status.success());
    }

    pub fn address(root: &Path) -> String {
        let unique = root.file_name().unwrap().to_str().unwrap();
        format!(r"\\.\pipe\arxcovo-{}", unique.trim_start_matches('.'))
    }

    /// Only some logins may make symbolic links. A junction is a link too, and
    /// is opened and refused in the same way.
    pub fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) {
        let (target, link) = (target.as_ref(), link.as_ref());
        let there = link.parent().unwrap().join(target);
        if there.is_dir() || std::os::windows::fs::symlink_file(target, link).is_err() {
            let there = if there.is_file() {
                there.parent().unwrap()
            } else {
                &there
            };
            crate::vm::windows::fixture_junction(link.to_str().unwrap(), there.to_str().unwrap());
        }
    }

    pub fn has_egress(dir: &Path) -> bool {
        super::launcher::has_egress(dir)
    }

    pub fn sleeper() -> String {
        "@%SystemRoot%\\System32\\ping.exe -n 2 127.0.0.1 >nul\r\n".into()
    }

    pub fn program(variable: &str, program: &Path, args: &str) -> String {
        format!("@set {variable}=1\r\n@\"{}\" {args}\r\n", program.display())
    }
}
#[cfg(unix)]
use os::PermissionsExt;
use os::symlink;

pub(super) fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    os::private(dir.path());
    dir
}

/// The one spelling of an existing path that a configuration may use.
pub(super) fn real(path: &Path) -> PathBuf {
    let real = path.canonicalize().unwrap();
    let text = real.to_str().unwrap();
    text.strip_prefix(r"\\?\").unwrap_or(text).into()
}

/// The mode counts only where files have one. On Windows they inherit the
/// rights of their directory.
pub(super) fn write(path: &Path, bytes: impl AsRef<[u8]>, mode: u32) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    #[cfg(windows)]
    let _ = mode;
}

pub(super) struct Setup {
    pub root: tempfile::TempDir,
    pub value: Value,
}

impl Setup {
    pub(super) fn new() -> Self {
        let root = private_dir();
        let path = |name: &str| real(root.path()).join(name);
        fs::create_dir(path("state")).unwrap();
        os::private(&path("state"));
        for asset in [os::QEMU, "code", "vars", "image", "agent"] {
            write(&path(asset), asset, 0o700);
        }
        let value = json!({
            "state_dir": path("state"),
            "agents": [{"principal": "owner", "token_sha256": "a".repeat(64)}],
            "local": {
                "address": os::address(root.path()),
                "client_identity": crate::local::vm_supervisor_identity().unwrap(),
            },
            "simple_vm_mode": {
                "enabled": true, "qemu": path(os::QEMU), "firmware_code": path("code"),
                "firmware_vars": path("vars"), "image": path("image"),
                "guest_agent": path("agent"),
            },
        });
        Self { root, value }
    }

    pub(super) fn file(&self) -> PathBuf {
        let path = real(self.root.path()).join("config.json");
        write(&path, self.value.to_string(), 0o600);
        path
    }

    pub(super) fn state(&self) -> PathBuf {
        real(self.root.path()).join("state")
    }

    /// Switch file transfer on, with a fresh directory.
    fn with_transfer(mut self) -> Self {
        fs::create_dir(self.files()).unwrap();
        os::private(&self.files());
        self.value["simple_vm_mode"]["transfer_dir"] = json!(self.files());
        self
    }

    fn files(&self) -> PathBuf {
        self.state().with_file_name("files")
    }

    pub(super) fn refused(&self) -> String {
        format!("{:#}", config::load(&self.file()).err().expect("refused"))
    }

    pub(super) fn settings(&self) -> Settings {
        serde_json::from_value(self.value["simple_vm_mode"].clone()).unwrap()
    }
}

#[test]
fn simple_mode_needs_its_own_enabled_section() {
    // The suite may run as root in a container or elevated on a hosted
    // runner; the mode itself never does.
    assert!(config::require_ordinary_login(true).is_err());
    assert!(config::require_ordinary_login(false).is_ok());
    if config::privileged().unwrap() {
        return;
    }
    let mut setup = Setup::new();
    assert!(config::load(&setup.file()).is_ok());

    setup.value["simple_vm_mode"]["enabled"] = false.into();
    assert!(setup.refused().contains("enabled is not true"));
    setup.value["simple_vm_mode"]
        .as_object_mut()
        .unwrap()
        .remove("enabled");
    assert!(setup.refused().contains("simple_vm_mode is required"));
    setup
        .value
        .as_object_mut()
        .unwrap()
        .remove("simple_vm_mode");
    assert!(setup.refused().contains("simple_vm_mode is required"));
}

/// Neither strict nor inventory start-up reads a simple-mode file, so losing
/// the flag cannot turn it into something else.
#[test]
fn every_other_start_path_refuses_a_simple_mode_file() {
    let mut setup = Setup::new();
    assert!(crate::config::ForegroundConfig::load(&setup.file()).is_err());
    assert!(crate::config::Config::load(&setup.file()).is_err());
    setup.value["test_vms"] = json!({"enabled": true});
    assert!(crate::config::ForegroundConfig::load(&setup.file()).is_err());
    assert!(config::load(&setup.file()).is_err());
}

#[test]
fn configuration_refuses_shared_state_other_clients_and_wider_settings() {
    if config::privileged().unwrap() {
        return;
    }
    let change = |edit: &dyn Fn(&mut Setup)| {
        let mut setup = Setup::new();
        edit(&mut setup);
        setup.refused()
    };
    change(&|s| s.value["simple_vm_mode"]["max_vms"] = 5.into());
    change(&|s| s.value["listen"] = "127.0.0.1:1".into());
    change(&|s| s.value["local"]["client_identity"] = os::STRANGER.into());
    change(&|s| s.value["agents"] = json!([]));
    change(&|s| s.value["local"]["address"] = os::SERVICE.into());
    #[cfg(windows)]
    {
        let shouted = os::SERVICE.replace("arxd", "ARXD");
        let error = change(&|s| s.value["local"]["address"] = json!(shouted));
        assert!(error.contains("endpoint is reserved"), "{error}");
    }
    change(&|s| os::share(&s.state()));
    change(&|s| {
        let link = s.state().with_file_name("link");
        symlink(s.state(), &link);
        s.value["state_dir"] = json!(link);
    });
    change(&|s| s.value["simple_vm_mode"]["qemu"] = json!(s.state().join("missing")));
}

#[cfg(windows)]
#[tokio::test]
async fn a_pipe_name_in_use_is_named() {
    let setup = Setup::new();
    let endpoint: crate::local::Endpoint =
        serde_json::from_value(setup.value["local"].clone()).unwrap();
    let _first = super::bind(&endpoint).unwrap();
    let error = format!("{:#}", super::bind(&endpoint).err().expect("refused"));
    let expected = format!("local socket {} (another program", endpoint.address);
    assert!(error.contains(&expected), "{error}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_leftover_socket_is_named_and_left_in_place() {
    let setup = Setup::new();
    let endpoint: crate::local::Endpoint =
        serde_json::from_value(setup.value["local"].clone()).unwrap();
    write(Path::new(&endpoint.address), "", 0o600);
    let error = format!("{:#}", super::bind(&endpoint).err().expect("refused"));
    assert!(
        error.contains(&format!("local socket {} (a leftover", endpoint.address)),
        "{error}"
    );
    assert!(Path::new(&endpoint.address).exists());
}

#[test]
fn the_installed_services_endpoint_is_recognized_in_any_case_windows_takes() {
    let installed = Path::new(os::SERVICE);
    let shouted = os::SERVICE.replace("arxd", "ARXD");
    assert!(config::same_endpoint(installed, os::SERVICE));
    assert_eq!(
        config::same_endpoint(installed, &shouted),
        cfg!(windows),
        "{shouted}"
    );
    assert!(!config::same_endpoint(installed, &format!("{shouted}-2")));
}

#[test]
fn caps_are_enforced_in_code() {
    let ok = Caps::DEFAULT;
    assert!(ok.valid() && Caps::MIN.valid() && Caps::MAX.valid());
    assert_eq!((Caps::MIN.vcpus, Caps::MAX.vcpus), (2, 4));
    assert_eq!(Caps::MAX.memory_mib, 4096);
    assert_eq!(DISK_BYTES, 20 * GIB);
    for bad in [
        Caps { vcpus: 1, ..ok },
        Caps { vcpus: 5, ..ok },
        Caps {
            memory_mib: 4097,
            ..ok
        },
        Caps {
            memory_mib: 0,
            ..ok
        },
        Caps {
            lifetime_seconds: 0,
            ..ok
        },
        Caps {
            lifetime_seconds: Caps::MAX.lifetime_seconds + 1,
            ..ok
        },
    ] {
        assert!(!bad.valid(), "{bad:?}");
        assert!(admit(bad, plenty()).is_err(), "{bad:?}");
    }
    assert!(policy().max_guest_ram == 4 * GIB && policy().max_vcpus == 4);
}

pub(super) fn plenty() -> HostObservation {
    HostObservation {
        owner_idle: Some(true),
        logical_cpus: Some(16),
        available_ram: Some(64 * GIB),
        capacity: Some(Capacity {
            free_bytes: 500 * GIB,
            managed_bytes: 0,
        }),
    }
}

#[test]
fn the_owners_reserves_come_first() {
    assert_eq!(admit(Caps::DEFAULT, plenty()), Ok(()));
    let short = |edit: &dyn Fn(&mut HostObservation)| {
        let mut host = plenty();
        edit(&mut host);
        admit(Caps::DEFAULT, host).unwrap_err().0
    };
    assert!(short(&|h| h.available_ram = Some(18 * GIB)).contains("memory"));
    assert!(short(&|h| h.logical_cpus = Some(2)).contains("vCPU"));
    assert!(
        short(&|h| {
            h.capacity = Some(Capacity {
                free_bytes: 60 * GIB,
                managed_bytes: 0,
            });
        })
        .contains("disk")
    );
}

#[test]
fn the_vm_has_no_network_and_nothing_listens() {
    let mut settings = Setup::new().settings();
    // The name of a random directory could hold one of the words below.
    settings.firmware_code = "/assets/code".into();
    settings.firmware_vars = "/assets/vars".into();
    let arguments = |internet| -> Vec<String> {
        let caps = Caps {
            internet,
            ..Caps::MAX
        };
        launcher::arguments(&settings, Path::new("/a,b=c/image"), caps, "0a")
            .unwrap()
            .into_iter()
            .map(|arg| arg.into_string().unwrap())
            .collect()
    };
    let args = arguments(false);
    assert!(!args.iter().any(|arg| arg.contains("egress")));
    // Internet access adds one virtio port.
    let backend = if cfg!(windows) {
        "pipe,path=arxcovo-simple-0a-egress,id=egress"
    } else {
        "socket,path=egress.sock,server=off,id=egress"
    };
    let mut online = arguments(true);
    let at = online.iter().position(|arg| arg == backend).unwrap();
    assert_eq!(
        online.drain(at - 1..at + 3).collect::<Vec<_>>(),
        [
            "-chardev",
            backend,
            "-device",
            "virtserialport,bus=ports.0,chardev=egress,name=org.arxcovo.simple.egress.0"
        ]
    );
    // On Windows its console also takes the bytes that wake QEMU.
    if cfg!(windows) {
        let console = online.iter_mut().find(|arg| arg.starts_with("stdio,"));
        let console = console.unwrap();
        assert_eq!(console, "stdio,id=console,signal=off,mux=on");
        console.truncate(console.len() - ",mux=on".len());
    }
    assert_eq!(online, args);
    let value = |name: &str| {
        let at = args.iter().position(|arg| arg == name).unwrap();
        args[at + 1].as_str()
    };
    assert_eq!(value("-nic"), "none");
    assert_eq!(value("-display"), "none");
    assert_eq!((value("-smp"), value("-m")), ("4", "4096M"));
    #[cfg(unix)]
    {
        assert_eq!(value("-run-with"), "exit-with-parent=on");
        assert!(value("-sandbox").starts_with("on,"));
        assert!(value("-machine").contains("accel=kvm"));
    }
    #[cfg(windows)]
    {
        assert!(value("-machine").contains("accel=whpx"));
        for port in ["agent", "stdout", "stderr"] {
            let pipe = format!("pipe,path=arxcovo-simple-0a-{port},id={port}");
            assert!(args.contains(&pipe), "{args:?}");
        }
        assert!(!args.iter().any(|arg| arg.starts_with("socket")));
    }
    for arg in &args {
        for word in [
            "netdev",
            "net-pci",
            "user,",
            "hostfwd",
            "tcp:",
            "udp:",
            "vnc",
            "server=on",
            "-qmp",
            "-monitor",
            "virtfs",
            "9p",
            "vfio",
            "usb-host",
        ] {
            assert!(!arg.contains(word), "{arg}");
        }
    }
    // A comma in an owner path stays data, and the image is read-only.
    let base: Value = args
        .iter()
        .filter_map(|arg| serde_json::from_str::<Value>(arg).ok())
        .find(|node| node["node-name"] == "base")
        .unwrap();
    assert_eq!(base["file"]["filename"], "/a,b=c/image");
    assert_eq!(
        (&base["read-only"], &base["file"]["read-only"]),
        (&json!(true), &json!(true))
    );
}

#[test]
fn the_image_is_the_pinned_one() {
    assert_eq!((IMAGE_SHA256.len(), IMAGE_LENGTH), (64, 607_870_464));
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(verify_image(&b"abc"[..], 3, digest).is_ok());
    assert!(verify_image(&b"abd"[..], 3, digest).is_err());
    assert!(verify_image(&b"ab"[..], 3, digest).is_err());
    assert!(verify_image(&b"abcd"[..], 3, digest).is_err());
    let setup = Setup::new();
    assert!(Host::open(&setup.state(), setup.settings()).is_err());
}

#[test]
fn the_overlay_is_a_plain_empty_image_without_a_backing_name() {
    let image = empty_overlay(DISK_BYTES);
    assert_eq!(image.len(), 4 * 65_536);
    let word = |at: usize| u64::from_be_bytes(image[at..at + 8].try_into().unwrap());
    assert_eq!(&image[..8], b"QFI\xfb\0\0\0\x03");
    assert_eq!((word(8), word(24)), (0, DISK_BYTES));
    // 40 L1 entries of 512 MiB cover 20 GiB.
    assert_eq!(image[36..40], 40_u32.to_be_bytes());
    assert_eq!((word(40), word(48)), (3 * 65_536, 65_536));
    assert_eq!(word(65_536), 2 * 65_536);
    assert_eq!(image[2 * 65_536..][..10], [0, 1, 0, 1, 0, 1, 0, 1, 0, 0]);
    assert!(image[3 * 65_536..].iter().all(|byte| *byte == 0));
}

#[test]
fn the_seed_creates_no_login() {
    let image = seed::render(ID, b"agent-bytes", false).unwrap();
    let text = String::from_utf8_lossy(&image);
    for expected in [
        "users: []",
        "ssh_pwauth: false",
        "disable_root: true",
        "agent-bytes",
        STDOUT_PORT,
        STDERR_PORT,
        "/etc/systemd/system/arx-guest-simple.service",
        "ExecStart=/usr/local/bin/arx-guest serve-simple-virtio",
        "Delegate=pids",
        "DelegateSubgroup=arx-supervisor",
        "User=root",
        "FailureAction=poweroff-force",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    assert!(!text.contains("serve-virtio") && !text.contains("/arx-guest.service"));
    assert!(!text.contains("ssh_authorized_keys") && !text.contains("passwd"));
    assert!(!text.contains("egress") && !text.to_lowercase().contains("proxy"));
    assert!(seed::render(ID, &vec![0; 33 * 1024 * 1024], false).is_err());
}

#[test]
fn only_a_vm_with_internet_is_told_about_the_proxy() {
    let image = seed::render(ID, b"agent-bytes", true).unwrap();
    let text = String::from_utf8_lossy(&image);
    for expected in [
        " /dev/virtio-ports/org.arxcovo.simple.stderr.0 /dev/virtio-ports/org.arxcovo.simple.egress.0\n",
        "  - path: /etc/apt/apt.conf.d/99arxcovo-proxy
    content: |
      Acquire::http::Proxy \"http://127.0.0.1:3128\";
      Acquire::https::Proxy \"http://127.0.0.1:3128\";
",
        "  - path: /etc/profile.d/arxcovo-proxy.sh
    content: |
      export http_proxy=http://127.0.0.1:3128
      export https_proxy=http://127.0.0.1:3128
      export HTTP_PROXY=http://127.0.0.1:3128
      export HTTPS_PROXY=http://127.0.0.1:3128
      export no_proxy=localhost,127.0.0.1
",
        "  - path: /etc/environment
    append: true
    content: |
      http_proxy=http://127.0.0.1:3128
",
        "      no_proxy=localhost,127.0.0.1
runcmd:
",
        "users: []",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    // Everything else is the same as without internet.
    let plain = seed::render(ID, b"agent-bytes", false).unwrap();
    let plain = String::from_utf8_lossy(&plain);
    let user_data = |text: &str| {
        let from = text.find("#cloud-config").unwrap();
        text[from..].trim_end_matches('\0').to_owned()
    };
    let (online, plain) = (user_data(&text), user_data(&plain));
    let mut kept = online.lines().peekable();
    for line in plain.lines() {
        let line = line.trim_end();
        assert!(kept.any(|kept| kept.starts_with(line)), "{line}");
    }
}

#[test]
fn ids_are_never_paths() {
    assert_eq!(parse_id(&"ab".repeat(16)), Some(ID));
    for bad in [
        "",
        "..",
        "../../../../../../../etc/passwd01",
        "/etc",
        "ABABABABABABABABABABABABABABABAB",
        "abababababababababababababababa",
        "ababababababababababababababab/.",
    ] {
        assert_eq!(parse_id(bad), None, "{bad}");
    }
}

fn open_scratch(state: &Path) -> anyhow::Result<Scratch> {
    Scratch::open(&Dir::open(&real(state))?, state)
}

fn scratch() -> (tempfile::TempDir, Scratch, PathBuf) {
    let state = private_dir();
    let scratch = open_scratch(state.path()).unwrap();
    let vms = state.path().join("vms");
    (state, scratch, vms)
}

#[test]
fn removal_takes_exactly_its_own_directory() {
    let (state, scratch, vms) = scratch();
    write(&state.path().join("neighbour"), "keep", 0o600);
    let other = scratch.create([1; 16]).unwrap();
    let dir = scratch.create(ID).unwrap();
    write(&dir.join(DISK), "disk", 0o600);
    #[cfg(unix)]
    write(&dir.join(super::scratch::EGRESS), "", 0o600);
    assert_eq!(scratch.leftovers().unwrap().len(), 2);
    scratch.remove(ID).unwrap();
    assert!(!dir.exists() && other.join("record.json").exists());
    assert!(state.path().join("neighbour").exists() && vms.exists());
    // Repeating it, or removing what never existed, touches nothing.
    scratch.remove(ID).unwrap();
    assert!(other.exists());
}

#[test]
fn removal_refuses_links_and_leaves_their_targets() {
    let (state, scratch, vms) = scratch();
    let precious = state.path().join("precious");
    fs::create_dir(&precious).unwrap();
    os::private(&precious);
    // Even a target that looks exactly like a VM directory.
    let name = hex::encode(ID);
    let record = json!({"created_by": "arxcovo-simple-vm", "id": name}).to_string();
    write(&precious.join("record.json"), &record, 0o600);
    write(&precious.join(DISK), "precious", 0o600);
    symlink(&precious, vms.join(&name));
    assert!(scratch.remove(ID).is_err());
    assert_eq!(fs::read_to_string(precious.join(DISK)).unwrap(), "precious");
    // A directory link is removed like a directory on Windows.
    #[cfg(unix)]
    fs::remove_file(vms.join(&name)).unwrap();
    #[cfg(windows)]
    fs::remove_dir(vms.join(&name)).unwrap();

    let dir = scratch.create(ID).unwrap();
    symlink(precious.join(DISK), dir.join(DISK));
    assert!(scratch.remove(ID).is_err());
    assert!(dir.join("record.json").exists());
    assert_eq!(fs::read_to_string(precious.join(DISK)).unwrap(), "precious");

    // `vms` itself may not be a link either.
    let state = private_dir();
    symlink(&precious, state.path().join("vms"));
    assert!(open_scratch(state.path()).is_err());
}

#[test]
fn removal_refuses_what_this_mode_did_not_record() {
    let (_state, scratch, vms) = scratch();
    let dir = scratch.create(ID).unwrap();
    write(&dir.join(DISK), "disk", 0o600);
    write(&dir.join("notes.txt"), "mine", 0o600);
    assert!(scratch.remove(ID).is_err());
    // Nothing was deleted before the refusal.
    assert!(dir.join(DISK).exists() && dir.join("notes.txt").exists());
    fs::remove_file(dir.join("notes.txt")).unwrap();

    for record in [
        "",
        "{}",
        r#"{"created_by":"someone","id":"abababababababababababababababab"}"#,
        r#"{"created_by":"arxcovo-simple-vm","id":"00000000000000000000000000000000"}"#,
    ] {
        write(&dir.join("record.json"), record, 0o600);
        assert!(scratch.remove(ID).is_err(), "{record}");
    }
    fs::remove_file(dir.join("record.json")).unwrap();
    assert!(scratch.remove(ID).is_err());
    assert!(dir.join(DISK).exists());

    write(&vms.join("stranger"), "", 0o600);
    assert!(scratch.leftovers().is_err());
}

#[cfg(unix)]
fn hold(held: &fs::File) {
    let lock = libc::flock {
        l_type: i16::try_from(libc::F_RDLCK).unwrap(),
        l_whence: i16::try_from(libc::SEEK_SET).unwrap(),
        l_start: 100,
        l_len: 1,
        l_pid: 0,
    };
    // SAFETY: the descriptor is live and the lock structure is initialized.
    let taken = unsafe {
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(held),
            libc::F_OFD_SETLK,
            &raw const lock,
        )
    };
    assert_eq!(taken, 0);
}

#[test]
fn a_disk_still_locked_by_a_machine_is_in_use() {
    let (_state, scratch, _) = scratch();
    let dir = scratch.create(ID).unwrap();
    assert!(!scratch.in_use(ID).unwrap());
    write(&dir.join(DISK), "disk", 0o600);
    assert!(!scratch.in_use(ID).unwrap());
    // On Windows an open handle is enough.
    let held = fs::File::open(dir.join(DISK)).unwrap();
    // QEMU takes open-file-description locks, which conflict with the probe
    // even inside one process.
    #[cfg(unix)]
    hold(&held);
    assert!(scratch.in_use(ID).unwrap());
    drop(held);
    assert!(!scratch.in_use(ID).unwrap());
}

#[test]
fn a_vm_has_taken_what_its_disk_takes_on_the_host() {
    let (_state, scratch, _) = scratch();
    let dir = scratch.create(ID).unwrap();
    assert_eq!(scratch.materialized(ID), 0);
    let mut disk = fs::File::create(dir.join(DISK)).unwrap();
    let mib = vec![7; 1024 * 1024];
    for written in [1, 5] {
        disk.write_all(&mib.repeat(written)).unwrap();
        disk.sync_all().unwrap();
        // Also while a machine still has it open. A file system may set aside
        // some more for a file that grows.
        let taken = scratch.materialized(ID) / mib.len() as u64;
        assert!((written as u64..=16).contains(&taken), "{taken} MiB");
    }
}

/// A host whose "QEMU" runs for a moment and exits without attaching.
fn fake_host() -> (Setup, Arc<Host>) {
    let setup = Setup::new();
    write(&setup.root.path().join(os::QEMU), os::sleeper(), 0o700);
    let host = Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())).unwrap();
    (setup, host)
}

fn ended(host: &Host) -> Status {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = host.status(Duration::from_secs(1)).unwrap();
        if matches!(status.state, State::Removed(_) | State::CleanupFailed(_)) {
            return status;
        }
        assert!(Instant::now() < deadline, "{status:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn one_vm_at_a_time_and_a_failed_start_leaves_nothing() {
    let (setup, host) = fake_host();
    let vms = setup.state().join("vms");
    let first = host.create(Caps::DEFAULT, None).unwrap();
    assert_eq!(first.state, State::Starting);
    assert!(
        host.create(Caps::DEFAULT, None)
            .unwrap_err()
            .0
            .contains("one VM")
    );
    assert!(
        host.run(first.id, command("id", 5), Duration::ZERO)
            .unwrap_err()
            .0
            .contains("not running")
    );
    // Another ID never reaches the current VM.
    assert!(host.delete(ID).is_err());
    assert!(matches!(ended(&host).state, State::Removed(_)));
    assert_eq!(fs::read_dir(&vms).unwrap().count(), 0);

    // The place is free again, and shutdown empties it and closes the door.
    host.create(Caps::DEFAULT, None).unwrap();
    host.shutdown().unwrap();
    assert_eq!(fs::read_dir(&vms).unwrap().count(), 0);
    assert!(host.create(Caps::DEFAULT, None).is_err());
}

#[test]
fn a_start_clears_leftovers_and_takes_the_state_directory_alone() {
    let (setup, host) = fake_host();
    let again = || Host::take(&setup.state(), setup.settings(), |_| Ok(plenty()));
    assert!(again().is_err());
    drop(host);
    let scratch = open_scratch(&setup.state()).unwrap();
    let dir = scratch.create(ID).unwrap();
    write(&dir.join(DISK), "disk", 0o600);
    // A process that another test is starting right now holds a copy of the
    // lock until it runs its own program.
    let deadline = Instant::now() + Duration::from_secs(10);
    while let Err(error) = again() {
        assert!(Instant::now() < deadline, "{error:#}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!dir.exists());
}

#[test]
fn tools_reach_only_simple_mode_vms() {
    let (_setup, host) = fake_host();
    let call =
        |name: &str, args: Value| tools::call(&host, name, args.as_object().unwrap().clone());
    assert_eq!(call(tools::STATUS, json!({})).unwrap()["state"], "none");
    for (name, args) in [
        ("vm_delete", json!({"vm_id": "ab".repeat(16)})),
        ("static_vm_delete", json!({"vm_id": "ab".repeat(16)})),
        (tools::DELETE, json!({"vm_id": "ab".repeat(16)})),
        (tools::DELETE, json!({"vm_id": "../../../etc"})),
        (tools::DELETE, json!({})),
        (tools::CREATE, json!({"memory_mib": 8192})),
        (tools::CREATE, json!({"vcpus": 64})),
        (tools::CREATE, json!({"network": true})),
        (tools::CREATE, json!({"internet": "yes"})),
        (
            tools::RUN,
            json!({"vm_id": "ab".repeat(16), "script": "id"}),
        ),
        (
            tools::RUN_STATUS,
            json!({"vm_id": "ab".repeat(16), "run_id": "ab".repeat(8)}),
        ),
    ] {
        assert!(call(name, args.clone()).is_err(), "{name} {args}");
    }
    assert_eq!(call(tools::STATUS, json!({})).unwrap()["state"], "none");
}

fn command(script: &str, timeout_s: u32) -> Command {
    Command {
        script: script.into(),
        timeout_s,
        as_root: false,
    }
}

/// The guest side of the three ports, with a few fixed scripts and files.
/// Other transfers use this machine's own files.
struct FakeGuest<W> {
    stdout: W,
    stderr: W,
    /// Windows has no files that look like a guest's, so there they are here.
    #[cfg(windows)]
    files: std::collections::HashMap<String, Vec<u8>>,
}

impl<W: Write> Supervisor for FakeGuest<W> {
    fn run(&mut self, request: SimpleScript<'_>) -> std::io::Result<ScriptOutcome> {
        let Self { stdout, stderr, .. } = self;
        match request.script {
            "flood" => {
                stdout.write_all(&vec![b'x'; 3 * TAIL])?;
                stdout.write_all(b"end")?;
            }
            "slow" => {
                stdout.write_all(b"before\n")?;
                std::thread::sleep(Duration::from_secs(2));
                stdout.write_all(b"after\n")?;
            }
            "hang" => {
                stdout.write_all(b"before\n")?;
                std::thread::sleep(Duration::from_mins(10));
            }
            "lost" => return Err(std::io::ErrorKind::TimedOut.into()),
            script => {
                write!(stdout, "{script} {} {}", request.timeout_s, request.as_root)?;
                stderr.write_all(b"\x1b[31merr\xff\r\n")?;
            }
        }
        Ok(ScriptOutcome::Exited { exit_code: 7 })
    }

    fn put(&mut self, put: &Put, content: &mut dyn Read) -> Result<(), String> {
        if put.path == "/denied" {
            return Err("Permission denied\x1b[31m".into());
        }
        #[cfg(unix)]
        return files::receive(put, content);
        #[cfg(windows)]
        {
            let mut bytes = Vec::new();
            content.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            // The SHA-256 follows the file.
            let sum = bytes.split_off(usize::try_from(put.size).unwrap());
            assert_eq!(hex::encode(sum), ok_sha(&bytes));
            self.files.insert(put.path.clone(), bytes);
            Ok(())
        }
    }

    fn get(&mut self, get: &Get, content: &mut dyn Write) -> Result<(), String> {
        match get.path.as_str() {
            "/hang" => {
                content.write_all(b"before").unwrap();
                std::thread::sleep(Duration::from_mins(10));
            }
            "/endless" => while content.write_all(&[0; 16 * 1024]).is_ok() {},
            #[cfg(unix)]
            _ => return files::send(get, content),
            #[cfg(windows)]
            path => {
                let file = self.files.get(path).ok_or("No such file or directory")?;
                content.write_all(file).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

fn fake_agent<W: Write>(agent: (impl Read + Send + 'static, impl Write), stdout: W, stderr: W) {
    let mut guest = FakeGuest {
        stdout,
        stderr,
        #[cfg(windows)]
        files: std::collections::HashMap::default(),
    };
    let _ = arx_guest::simple::serve(agent.0, agent.1, &mut guest);
}

/// Both ends of a connection, each a reader and a writer.
fn connection() -> [(PipeReader, PipeWriter); 2] {
    let (left, to_left) = std::io::pipe().unwrap();
    let (right, to_right) = std::io::pipe().unwrap();
    [(left, to_right), (right, to_left)]
}

#[test]
fn a_script_returns_its_own_bounded_output() {
    fn run(guest: &mut Guest, script: &str) -> anyhow::Result<Finished> {
        guest.begin();
        guest.run(&command(script, 5))
    }
    let [(reader, writer), b] = connection();
    let [(out, out_end), (err, err_end)] = [(); 2].map(|()| std::io::pipe().unwrap());
    let agent = std::thread::spawn(move || fake_agent(b, out_end, err_end));
    let mut guest = Guest::connect(reader, writer, out, err);
    guest
        .ready(Instant::now() + Duration::from_secs(20))
        .unwrap();

    let first = run(&mut guest, "hello").unwrap();
    assert_eq!(
        (first.exit_code, first.stdout.text.as_str()),
        (Some(7), "hello 5 false")
    );
    // Nothing a terminal would act on, and nothing left from before.
    assert_eq!(first.stderr.text, "\u{fffd}[31merr\u{fffd}\n");
    let flood = run(&mut guest, "flood").unwrap();
    assert!(flood.stdout.truncated && flood.stdout.text.ends_with("xend"));
    assert_eq!(flood.stdout.text.len(), TAIL);
    assert_eq!(
        (flood.stderr.text.as_str(), flood.stderr.truncated),
        ("", false)
    );
    let last = run(&mut guest, "again").unwrap();
    assert_eq!(
        (last.stdout.text.as_str(), last.stdout.truncated),
        ("again 5 false", false)
    );

    // The agent ends, and the connection with it.
    assert!(run(&mut guest, "lost").is_err());
    assert!(run(&mut guest, "gone").is_err());
    agent.join().unwrap();
}

/// The guest's proxy, with its address left in the VM's disk.
fn fake_proxy(port: impl Port) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    fs::write(DISK, listener.local_addr().unwrap().to_string()).unwrap();
    let reader = port.share().unwrap();
    std::thread::spawn(move || arx_guest::simple::egress::forward(&listener, reader, port));
}

/// A guest that shuts down as soon as QEMU's monitor is told so.
#[cfg(windows)]
fn power_button() {
    let mut typed = Vec::new();
    for byte in std::io::stdin().lock().bytes().map_while(Result::ok) {
        typed.push(byte);
        if typed.ends_with(b"\x01csystem_powerdown\n") {
            std::process::exit(0);
        }
    }
}

const FAKE_QEMU: &str = "ARX_TEST_FAKE_QEMU";

/// Not a test of its own: the "QEMU" of [`running_host`] is this test binary,
/// started again in the VM's directory with only this test selected.
#[test]
fn fake_qemu_process() {
    if std::env::var_os(FAKE_QEMU).is_none() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let [agent, stdout, stderr] =
            super::scratch::SOCKETS.map(|name| UnixStream::connect(name).unwrap());
        if let Ok(port) = UnixStream::connect(super::scratch::EGRESS) {
            fake_proxy(port);
        }
        if let Ok(port) = UnixStream::connect(super::scratch::INGRESS) {
            let reader = port.try_clone().unwrap();
            std::thread::spawn(move || arx_guest::simple::ingress::serve(reader, port));
        }
        fake_agent((agent.try_clone().unwrap(), agent), stdout, stderr);
    }
    #[cfg(windows)]
    {
        let record: Value = serde_json::from_slice(&fs::read("record.json").unwrap()).unwrap();
        let ([agent, stdout, stderr], [egress, ingress]) =
            launcher::serve_ports(record["id"].as_str().unwrap());
        std::thread::spawn(power_button);
        if let Some(port) = egress {
            fake_proxy(port);
        }
        if let Some(port) = ingress {
            let reader = port.share().unwrap();
            std::thread::spawn(move || arx_guest::simple::ingress::serve(reader, port));
        }
        fake_agent((agent.share().unwrap(), agent), stdout, stderr);
    }
}

/// A host whose VM runs, with an agent but without a real machine.
fn running_host() -> (Setup, Arc<Host>, String) {
    running(Setup::new())
}

fn running(setup: Setup) -> (Setup, Arc<Host>, String) {
    running_with(setup, Caps::DEFAULT)
}

/// Put this test binary in the place of QEMU.
pub(super) fn with_fake_qemu(setup: &Setup) {
    let test = std::env::current_exe().unwrap();
    write(
        &setup.root.path().join(os::QEMU),
        os::program(
            FAKE_QEMU,
            &test,
            "--exact vm::simple::tests::fake_qemu_process --nocapture",
        ),
        0o700,
    );
}

fn running_with(setup: Setup, caps: Caps) -> (Setup, Arc<Host>, String) {
    with_fake_qemu(&setup);
    let host = Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())).unwrap();
    let id = host.create(caps, None).unwrap().id;
    let status = host.status(Duration::from_secs(30)).unwrap();
    assert_eq!(status.state, State::Running, "{status:?}");
    (setup, host, hex::encode(id))
}

pub(super) fn call(host: &Arc<Host>, name: &str, args: &Value) -> Result<Value, String> {
    tools::call(host, name, args.as_object().unwrap().clone()).map_err(|refused| refused.0)
}

#[test]
fn a_short_command_needs_one_call() {
    let (_setup, host, vm) = running_host();
    let run = |args: Value| {
        let mut all = json!({"vm_id": vm});
        all.as_object_mut()
            .unwrap()
            .extend(args.as_object().unwrap().clone());
        call(&host, tools::RUN, &all)
    };
    let done = run(json!({"script": "id"})).unwrap();
    assert_eq!(
        (&done["status"], &done["exit_code"]),
        (&json!("exited"), &json!(7))
    );
    // The defaults: 60 seconds, and never root unless asked.
    assert_eq!(done["stdout"]["text"], "id 60 false");
    assert_eq!(done["run_id"].as_str().unwrap().len(), 16);
    let root = run(json!({"script": "id", "as_root": true, "timeout_seconds": 1800})).unwrap();
    assert_eq!(root["stdout"]["text"], "id 1800 true");

    for bad in [
        json!({"script": ""}),
        json!({"script": "a\0b"}),
        json!({"script": "x".repeat(4097)}),
        json!({"script": "id", "timeout_seconds": 0}),
        json!({"script": "id", "timeout_seconds": 1801}),
        json!({"script": "id", "as_root": "yes"}),
        json!({"script": "id", "user": "root"}),
    ] {
        assert!(run(bad.clone()).is_err(), "{bad}");
    }
    assert!(run(json!({"script": "x".repeat(4096)})).is_ok());
    host.shutdown().unwrap();
}

#[test]
fn a_long_command_is_polled_until_its_result() {
    let (_setup, host, vm) = running_host();
    let run = |script: &str| {
        let args =
            json!({"vm_id": vm, "script": script, "timeout_seconds": 300, "wait_seconds": 1});
        call(&host, tools::RUN, &args)
    };
    let poll = |run_id: &Value, wait: u64| {
        let args = json!({"vm_id": vm, "run_id": run_id, "wait_seconds": wait});
        call(&host, tools::RUN_STATUS, &args)
    };
    let started = run("slow").unwrap();
    assert_eq!(started["status"], "running");
    assert_eq!(started["stdout"]["text"], "before\n");
    assert!(started["elapsed_seconds"].is_u64() && started.get("exit_code").is_none());
    let id = &started["run_id"];

    let busy = run("id").unwrap_err();
    assert!(busy.contains(id.as_str().unwrap()), "{busy}");
    assert_eq!(poll(id, 0).unwrap()["status"], "running");

    let done = poll(id, 30).unwrap();
    assert_eq!(
        (&done["status"], &done["exit_code"], &done["run_id"]),
        (&json!("exited"), &json!(7), id)
    );
    assert_eq!(done["stdout"]["text"], "before\nafter\n");
    // Kept until the next command, and only then replaced.
    assert_eq!(poll(id, 0).unwrap(), done);
    let next = run("id").unwrap();
    assert_eq!(next["status"], "exited");
    assert!(poll(id, 0).unwrap_err().contains("no such run_id"));
    assert_eq!(poll(&next["run_id"], 0).unwrap(), next);
    host.shutdown().unwrap();
}

#[test]
fn a_running_command_never_delays_the_vms_end() {
    type End = fn(&Host, Id);
    let delete: End = |host, id| host.delete(id).unwrap();
    let shutdown: End = |host, _| host.shutdown().unwrap();
    for end in [delete, shutdown] {
        let (setup, host, vm) = running_host();
        let args =
            json!({"vm_id": vm, "script": "hang", "timeout_seconds": 1800, "wait_seconds": 0});
        let run_id = call(&host, tools::RUN, &args).unwrap()["run_id"].clone();
        let args = json!({"vm_id": vm, "run_id": run_id, "wait_seconds": 60});
        let (polled, asked) = (host.clone(), args.clone());
        let waiter = std::thread::spawn(move || call(&polled, tools::RUN_STATUS, &asked));
        std::thread::sleep(Duration::from_millis(200));

        let started = Instant::now();
        end(&host, parse_id(&vm).unwrap());
        assert_eq!(fs::read_dir(setup.state().join("vms")).unwrap().count(), 0);
        // The caller who was waiting learns why, long before its own limit.
        let lost = waiter.join().unwrap().unwrap_err();
        assert!(
            lost.contains("deleted") || lost.contains("stopped"),
            "{lost}"
        );
        assert!(started.elapsed() < Duration::from_secs(20));
        assert!(call(&host, tools::RUN_STATUS, &args).is_err());
    }
}

#[test]
fn a_lost_agent_ends_the_command_and_the_vm() {
    let (setup, host, vm) = running_host();
    let args = json!({"vm_id": vm, "script": "lost", "timeout_seconds": 1800});
    let started = Instant::now();
    let lost = call(&host, tools::RUN, &args).unwrap_err();
    assert!(lost.contains("being removed"), "{lost}");
    let end = ended(&host);
    assert!(matches!(end.state, State::Removed(_)) && end.log.is_some());
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(fs::read_dir(setup.state().join("vms")).unwrap().count(), 0);
}

fn extend(host: &Arc<Host>, vm: &str, seconds: u32) -> Result<Value, String> {
    let args = json!({"vm_id": vm, "lifetime_seconds": seconds});
    call(host, tools::EXTEND, &args)
}

fn expires_in(status: &Value) -> u64 {
    status["expires_in_seconds"].as_u64().unwrap()
}

const EXPIRED: &str = "lifetime limit reached";

#[test]
fn an_extension_counts_from_creation_and_never_shortens() {
    let (_setup, host, vm) = running_host();
    let status = || call(&host, tools::STATUS, &json!({})).unwrap();
    assert_eq!(status()["lifetime_seconds"], 3600);
    assert!((3500..=3600).contains(&expires_in(&status())));

    // Ten minutes later on both clocks, so a total is not an addition.
    host.edit_lease(|lease| {
        lease.wall -= Duration::from_mins(10);
        lease.monotonic -= Duration::from_mins(10);
    });
    for _ in 0..3 {
        let extended = extend(&host, &vm, 7200).unwrap();
        assert_eq!(
            (
                &extended["vm_id"],
                &extended["state"],
                &extended["lifetime_seconds"]
            ),
            (&json!(vm), &json!("running"), &json!(7200))
        );
        assert!((6500..=6600).contains(&expires_in(&extended)), "{extended}");
    }

    for bad in [
        json!({"vm_id": vm}),
        json!({"lifetime_seconds": 7300}),
        json!({"vm_id": vm, "lifetime_seconds": 0}),
        json!({"vm_id": vm, "lifetime_seconds": 59}),
        json!({"vm_id": vm, "lifetime_seconds": -7300}),
        json!({"vm_id": vm, "lifetime_seconds": 7300.5}),
        json!({"vm_id": vm, "lifetime_seconds": "7300"}),
        json!({"vm_id": vm, "lifetime_seconds": null}),
        json!({"vm_id": vm, "lifetime_seconds": 14_401}),
        json!({"vm_id": vm, "lifetime_seconds": u64::MAX}),
        json!({"vm_id": vm, "lifetime_seconds": 7300, "force": true}),
        json!({"vm_id": "../state", "lifetime_seconds": 7300}),
        json!({"vm_id": "ab".repeat(16), "lifetime_seconds": 7300}),
    ] {
        assert!(call(&host, tools::EXTEND, &bad).is_err(), "{bad}");
    }
    for shorter in [60, 7199] {
        let refused = extend(&host, &vm, shorter).unwrap_err();
        assert!(refused.contains("7200 seconds already"), "{refused}");
    }
    assert_eq!(status()["lifetime_seconds"], 7200);

    // The limit holds for the total, however often it is asked for.
    for _ in 0..3 {
        let most = extend(&host, &vm, 14_400).unwrap();
        assert!((13_700..=13_800).contains(&expires_in(&most)), "{most}");
        assert!(extend(&host, &vm, 14_401).is_err());
    }
    host.shutdown().unwrap();
    assert!(extend(&host, &vm, 14_400).is_err());
}

#[test]
fn an_extended_vm_outlives_its_first_limit_and_ends_at_the_new_one() {
    let edits: [fn(&mut Lease, Duration); 2] = [
        |lease, by| lease.wall -= by,
        |lease, by| lease.monotonic -= by,
    ];
    for one_clock in edits {
        let (setup, host, vm) = running_host();
        extend(&host, &vm, 7200).unwrap();
        host.edit_lease(|lease| {
            for edit in edits {
                edit(lease, Duration::from_mins(65));
            }
        });
        // Several looks at the clock later.
        std::thread::sleep(Duration::from_millis(500));
        let args = json!({"vm_id": vm, "script": "id"});
        assert_eq!(call(&host, tools::RUN, &args).unwrap()["status"], "exited");

        // The reply goes by the clock that ends the VM first.
        host.edit_lease(|lease| one_clock(lease, Duration::from_mins(20)));
        let status = call(&host, tools::STATUS, &json!({})).unwrap();
        assert!((2000..=2100).contains(&expires_in(&status)), "{status}");
        let again = extend(&host, &vm, 7200).unwrap();
        assert!((2000..=2100).contains(&expires_in(&again)), "{again}");

        host.edit_lease(|lease| one_clock(lease, Duration::from_mins(35)));
        // At once, so mostly before the VM's own thread has noticed.
        let refused = extend(&host, &vm, 14_400).unwrap_err();
        assert!(!refused.contains(setup.root.path().to_str().unwrap()));
        // Setting the clock back does not bring the VM back.
        host.edit_lease(|lease| {
            lease.wall += Duration::from_hours(1);
            lease.monotonic += Duration::from_hours(1);
        });
        assert_eq!(ended(&host).state, State::Removed(EXPIRED.into()));
        assert!(names(&setup.state().join("vms")).is_empty());
        let refused = extend(&host, &vm, 14_400).unwrap_err();
        assert_eq!(refused, "the VM is not running (removed)");
    }
}

/// A clock that is set back gives no more time than the other one has left.
#[test]
fn a_clock_set_back_does_not_prolong_the_lease() {
    let (_setup, host, vm) = running_host();
    host.edit_lease(|lease| lease.wall += Duration::from_hours(10));
    let extended = extend(&host, &vm, 7200).unwrap();
    assert!((7100..=7200).contains(&expires_in(&extended)), "{extended}");
    host.edit_lease(|lease| lease.monotonic = Instant::now());
    assert_eq!(ended(&host).state, State::Removed(EXPIRED.into()));
}

#[test]
fn an_extension_leaves_files_commands_and_transfers_alone() {
    let (setup, host, vm, guest) = with_files();
    let files = setup.files();
    write(&files.join("in"), "kept", 0o600);
    // The guest of the fake is this machine, except on Windows.
    let there = if cfg!(windows) {
        "/there".to_owned()
    } else {
        guest.path().join("there").to_str().unwrap().to_owned()
    };
    let args = json!({"vm_id": vm, "host_path": "in", "guest_path": there});
    call(&host, tools::COPY_IN, &args).unwrap();
    let record = setup.state().join("vms").join(&vm).join("record.json");
    let before = fs::read(&record).unwrap();

    let args = json!({"vm_id": vm, "script": "slow", "wait_seconds": 0});
    let run_id = call(&host, tools::RUN, &args).unwrap()["run_id"].clone();
    extend(&host, &vm, 7200).unwrap();
    let args = json!({"vm_id": vm, "run_id": run_id, "wait_seconds": 30});
    let done = call(&host, tools::RUN_STATUS, &args).unwrap();
    assert_eq!(
        (&done["status"], &done["stdout"]["text"]),
        (&json!("exited"), &json!("before\nafter\n"))
    );
    let args = json!({"vm_id": vm, "host_path": "out", "guest_path": there});
    call(&host, tools::COPY_OUT, &args).unwrap();
    assert_eq!(fs::read(files.join("out")).unwrap(), b"kept");
    assert_eq!(fs::read(&record).unwrap(), before);

    let (other, asked) = (host.clone(), vm.clone());
    let transfer = std::thread::spawn(move || {
        let args = json!({"vm_id": asked, "host_path": "new/x", "guest_path": "/hang"});
        call(&other, tools::COPY_OUT, &args)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !names(&files).contains(&"new".to_owned()) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(extend(&host, &vm, 14_400).unwrap()["state"], "running");
    assert!(!transfer.is_finished());
    // Nor does the longer lease keep the VM from being deleted.
    call(&host, tools::DELETE, &json!({"vm_id": vm})).unwrap();
    assert!(transfer.join().unwrap().is_err());
    assert!(names(&setup.state().join("vms")).is_empty());
}

#[test]
fn an_extension_that_races_with_the_end_never_undoes_it() {
    type End = fn(&Host, Id);
    let delete: End = |host, id| host.delete(id).unwrap();
    let expire: End = |host, _| host.edit_lease(|lease| lease.monotonic = Instant::now());
    for (end, reason) in [(delete, "deleted on request"), (expire, EXPIRED)] {
        let (setup, host, vm) = running_host();
        let extenders: Vec<_> = (0..4)
            .map(|first| {
                let (host, vm) = (host.clone(), vm.clone());
                std::thread::spawn(move || {
                    let started = Instant::now();
                    let mut longest = 0;
                    // Each thread asks for other totals, some of them too short.
                    let totals = (3601 + first..14_400).step_by(4);
                    for seconds in totals.chain(std::iter::repeat(14_400)) {
                        assert!(started.elapsed() < Duration::from_secs(20));
                        match extend(&host, &vm, seconds) {
                            Ok(status) => {
                                let total = status["lifetime_seconds"].as_u64().unwrap();
                                assert_eq!(total, u64::from(seconds));
                                assert!(total >= longest && expires_in(&status) <= total);
                                longest = total;
                            }
                            Err(refused) if refused.contains("cannot be shortened") => {}
                            Err(_) => break,
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    // Once it is over, it stays over.
                    extend(&host, &vm, 14_400).is_err()
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        end(&host, parse_id(&vm).unwrap());
        for extender in extenders {
            assert!(extender.join().unwrap());
        }
        assert_eq!(ended(&host).state, State::Removed(reason.into()));
        assert!(names(&setup.state().join("vms")).is_empty());
    }
}

#[test]
fn a_vm_that_starts_can_be_extended_and_its_successor_starts_afresh() {
    let (_setup, host) = fake_host();
    let create = || call(&host, tools::CREATE, &json!({"lifetime_seconds": 60})).unwrap();
    let first = create();
    let vm = first["vm_id"].as_str().unwrap();
    assert_eq!(
        (&first["state"], expires_in(&first) <= 60),
        (&json!("starting"), true)
    );
    let extended = extend(&host, vm, 600).unwrap();
    assert_eq!(extended["lifetime_seconds"], 600);
    // Its QEMU ends by itself, whatever is left of the lease.
    assert!(matches!(ended(&host).state, State::Removed(_)));
    assert!(extend(&host, vm, 1200).is_err());
    assert_eq!(create()["lifetime_seconds"], 60);
    assert_eq!(
        extend(&host, vm, 1200).unwrap_err(),
        "no such simple-mode VM"
    );
    host.shutdown().unwrap();
}

#[test]
fn internet_is_off_unless_asked_for() {
    let (setup, host, vm) = running_host();
    let status = call(&host, tools::STATUS, &json!({})).unwrap();
    assert_eq!(status["internet"], false);
    let dir = setup.state().join("vms").join(&vm);
    assert!(dir.join(DISK).exists() && !os::has_egress(&dir));
    host.shutdown().unwrap();

    let (setup, host) = fake_host();
    let delete = |created: &Value| {
        let id = json!({"vm_id": created["vm_id"]});
        call(&host, tools::DELETE, &id).unwrap();
    };
    let online = call(&host, tools::CREATE, &json!({"internet": true})).unwrap();
    assert_eq!(online["internet"], true);
    delete(&online);
    let vms = setup.state().join("vms");
    assert_eq!(fs::read_dir(vms).unwrap().count(), 0);
    for args in [json!({}), json!({"internet": false})] {
        let created = call(&host, tools::CREATE, &args).unwrap();
        assert_eq!(created["internet"], false, "{args}");
        delete(&created);
    }
}

/// Through the real policy, but only to destinations it refuses, so that no
/// test leaves this machine.
#[test]
fn a_vm_with_internet_has_a_proxy_until_it_ends() {
    use std::net::TcpStream;
    type End = fn(&Host, Id);
    let delete: End = |host, id| host.delete(id).unwrap();
    let shutdown: End = |host, _| host.shutdown().unwrap();
    for end in [delete, shutdown] {
        let caps = Caps {
            internet: true,
            ..Caps::DEFAULT
        };
        let (setup, host, vm) = running_with(Setup::new(), caps);
        let status = call(&host, tools::STATUS, &json!({})).unwrap();
        assert_eq!(status["internet"], true);
        let dir = setup.state().join("vms").join(&vm);
        assert!(os::has_egress(&dir));
        let proxy = fs::read_to_string(dir.join(DISK)).unwrap();
        let connect = || {
            let client = TcpStream::connect(&proxy).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            client
        };
        let mut refused = connect();
        refused
            .write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        let mut reply = String::new();
        refused.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");

        // Commands do not wait for connections.
        let mut open: Vec<_> = (0..10).map(|_| connect()).collect();
        for client in &mut open {
            client.write_all(b"GET http://exa").unwrap();
        }
        let args = json!({"vm_id": vm, "script": "hello"});
        assert_eq!(call(&host, tools::RUN, &args).unwrap()["exit_code"], 7);

        let started = Instant::now();
        end(&host, parse_id(&vm).unwrap());
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(fs::read_dir(setup.state().join("vms")).unwrap().count(), 0);
        // Nobody waits for the proxy, but it ends at once too.
        while os::has_egress(&dir) {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
        for mut client in open {
            assert_eq!(client.read(&mut [0]).unwrap_or(0), 0);
        }
    }
}

#[test]
fn a_transfer_directory_is_private_and_apart_from_everything_else() {
    if config::privileged().unwrap() {
        return;
    }
    let setup = Setup::new().with_transfer();
    let loaded = config::load(&setup.file()).unwrap();
    assert_eq!(loaded.settings.transfer_dir, Some(setup.files()));
    // Without the key, everything else still loads.
    let loaded = config::load(&Setup::new().file()).unwrap();
    assert_eq!(loaded.settings.transfer_dir, None);

    let refused = |edit: &dyn Fn(&mut Setup) -> PathBuf, reason: &str| {
        let mut setup = Setup::new().with_transfer();
        let dir = edit(&mut setup);
        setup.value["simple_vm_mode"]["transfer_dir"] = json!(dir);
        let error = setup.refused();
        assert!(error.contains(reason), "{error}");
    };
    let private = |path: PathBuf| {
        fs::create_dir(&path).unwrap();
        os::private(&path);
        path
    };
    refused(&|s| s.state(), "overlaps state_dir");
    refused(&|s| private(s.state().join("in")), "overlaps state_dir");
    refused(
        &|s| s.state().parent().unwrap().to_owned(),
        "overlaps state_dir",
    );
    refused(
        &|s| {
            let state = private(s.files().join("state"));
            s.value["state_dir"] = json!(state);
            s.files()
        },
        "overlaps state_dir",
    );
    refused(&|_| "/".into(), "transfer_dir");
    refused(&|_| "files".into(), "transfer_dir refused");
    refused(&|s| s.files().join("../files"), "transfer_dir refused");
    refused(&|s| s.files().join("missing"), "transfer_dir refused");
    refused(
        &|s| {
            let link = s.files().with_file_name("link");
            symlink(s.files(), &link);
            link
        },
        "transfer_dir refused",
    );
    refused(
        &|s| {
            write(&s.files().join("plain"), "", 0o600);
            s.files().join("plain")
        },
        "transfer_dir refused",
    );
    refused(
        &|s| {
            os::share(&s.files());
            s.files()
        },
        "transfer_dir refused",
    );
    // Names that differ only in case are the same directory there.
    #[cfg(windows)]
    refused(
        &|s| s.state().to_str().unwrap().to_uppercase().into(),
        "overlaps state_dir",
    );
    // An agent could otherwise replace the program that arxd starts.
    refused(
        &|s| {
            write(&s.files().join("qemu"), "", 0o700);
            s.value["simple_vm_mode"]["qemu"] = json!(s.files().join("qemu"));
            s.files()
        },
        "which arxd uses",
    );
}

fn transfer_dir() -> (tempfile::TempDir, TransferDir) {
    let root = private_dir();
    let dir = root.path().join("files");
    fs::create_dir(&dir).unwrap();
    os::private(&dir);
    write(&root.path().join("outside"), "outside", 0o600);
    let transfer = TransferDir::open(&real(&dir)).unwrap();
    (root, transfer)
}

pub(super) fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn host_paths_never_leave_the_transfer_directory() {
    let (root, transfer) = transfer_dir();
    let dir = root.path().join("files");
    let absolute = root.path().join("outside").to_str().unwrap().to_owned();
    for bad in [
        "",
        "/",
        ".",
        "..",
        "../outside",
        "a/../../outside",
        "a/..",
        "./a",
        "a//b",
        "a/",
        "a\\b",
        "a\0b",
        "a\nb",
        &"a/".repeat(600),
        &absolute,
    ] {
        assert!(parts(bad).is_err(), "{bad:?}");
        assert!(transfer.source(bad).is_err(), "{bad:?}");
        assert!(transfer.destination(bad, true).is_err(), "{bad:?}");
    }
    assert!(names(&dir).is_empty());

    symlink(root.path().join("outside"), dir.join("file"));
    symlink(root.path(), dir.join("dir"));
    symlink("nowhere", dir.join("dangling"));
    for link in ["file", "dir", "dangling", "dir/outside", "dir/new"] {
        assert!(transfer.source(link).is_err(), "{link}");
        for overwrite in [false, true] {
            let Err(refused) = transfer.destination(link, overwrite) else {
                panic!("{link}");
            };
            assert!(!refused.0.contains(root.path().to_str().unwrap()));
        }
    }
    assert_eq!(fs::read(root.path().join("outside")).unwrap(), b"outside");
    assert_eq!(names(root.path()), ["files", "outside"]);
    assert_eq!(names(&dir), ["dangling", "dir", "file"]);

    // A link in place of the directory itself is no way in either.
    symlink(&dir, root.path().join("link"));
    assert!(TransferDir::open(&real(root.path()).join("link")).is_err());
}

#[test]
fn only_regular_host_files_within_the_limit_go_in() {
    let (root, transfer) = transfer_dir();
    let dir = root.path().join("files");
    fs::create_dir(dir.join("sub")).unwrap();
    write(&dir.join("sub/f"), "four", 0o600);
    assert_eq!(transfer.source("sub/f").unwrap().1, 4);
    #[cfg(unix)]
    let _socket = std::os::unix::net::UnixListener::bind(dir.join("socket")).unwrap();
    #[cfg(unix)]
    assert!(
        std::process::Command::new("mkfifo")
            .arg(dir.join("fifo"))
            .status()
            .unwrap()
            .success()
    );
    for bad in ["sub", "socket", "fifo", "missing", "sub/f/x"] {
        assert!(transfer.source(bad).is_err(), "{bad}");
    }
    let large = fs::File::create(dir.join("large")).unwrap();
    large.set_len(MAX_TRANSFER_BYTES).unwrap();
    assert_eq!(transfer.source("large").unwrap().1, MAX_TRANSFER_BYTES);
    large.set_len(MAX_TRANSFER_BYTES + 1).unwrap();
    let refused = transfer.source("large").unwrap_err();
    assert!(refused.0.contains("larger than 64 MiB"), "{refused:?}");
}

#[test]
fn a_destination_appears_whole_or_not_at_all() {
    let (root, transfer) = transfer_dir();
    let dir = root.path().join("files");
    let begin = |path: &str, overwrite| {
        let destination = transfer.destination(path, overwrite)?;
        (&destination.file).write_all(b"new").unwrap();
        Ok::<_, super::host::Refused>(destination)
    };
    // Given up: neither the file nor the directories made for it stay.
    fs::create_dir(dir.join("kept")).unwrap();
    drop(begin("kept/a/b/f", false).unwrap());
    assert!(names(&dir.join("kept")).is_empty());

    begin("kept/a/b/f", false).unwrap().place().unwrap();
    assert_eq!(names(&dir.join("kept/a/b")), ["f"]);
    #[cfg(unix)]
    {
        let mode = |path: PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            (mode(dir.join("kept/a")), mode(dir.join("kept/a/b/f"))),
            (0o700, 0o600)
        );
    }
    #[cfg(windows)]
    for made in ["kept/a", "kept/a/b/f"] {
        crate::security::private(&dir.join(made)).unwrap();
    }

    write(&dir.join("old"), "old", 0o600);
    assert!(
        begin("old", false)
            .err()
            .unwrap()
            .0
            .contains("already exists")
    );
    begin("old", true).unwrap().place().unwrap();
    assert_eq!(fs::read(dir.join("old")).unwrap(), b"new");

    // What appears during the transfer is judged again at its end.
    let late = begin("late", false).unwrap();
    write(&dir.join("late"), "mine", 0o600);
    assert!(late.place().is_err());
    assert_eq!(fs::read(dir.join("late")).unwrap(), b"mine");
    let late = begin("later", true).unwrap();
    symlink(root.path().join("outside"), dir.join("later"));
    assert!(late.place().is_err());
    assert_eq!(fs::read(root.path().join("outside")).unwrap(), b"outside");

    // Neither a directory nor a link is replaced, even on request.
    for name in ["kept", "later"] {
        for overwrite in [false, true] {
            assert!(begin(name, overwrite).is_err(), "{name}");
        }
    }
    assert_eq!(names(&dir), ["kept", "late", "later", "old"]);
}

fn ok_sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The guest side of the fake is this machine, below a directory of its own.
fn with_files() -> (Setup, Arc<Host>, String, tempfile::TempDir) {
    let (setup, host, vm) = running(Setup::new().with_transfer());
    (setup, host, vm, private_dir())
}

/// The same through Windows pipes and handles, with a guest that keeps its
/// files in memory.
#[cfg(windows)]
#[test]
fn files_cross_the_windows_host() {
    let (setup, host, vm, _guest) = with_files();
    let files = setup.files();
    let bytes: Vec<u8> = (0..500_000_u32).flat_map(u32::to_le_bytes).collect();
    write(&files.join("in.bin"), &bytes, 0o600);
    write(&files.join("short"), "short", 0o600);
    symlink(setup.state(), files.join("link"));
    let copy = |tool: &str, host_path: &str, guest_path: &str, more: Value| {
        let mut args = json!({"vm_id": vm, "host_path": host_path, "guest_path": guest_path});
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        call(&host, tool, &args)
    };
    let none = || json!({});
    let sent = copy(tools::COPY_IN, "in.bin", "/there", none()).unwrap();
    assert_eq!(
        sent,
        json!({"bytes": bytes.len(), "sha256": ok_sha(&bytes), "guest_path": "/there"})
    );
    let back = "out/sub/back.bin";
    let got = copy(tools::COPY_OUT, back, "/there", none()).unwrap();
    assert_eq!(
        got,
        json!({"bytes": bytes.len(), "sha256": ok_sha(&bytes), "host_path": back})
    );
    assert!(fs::read(files.join(back)).unwrap() == bytes);

    copy(tools::COPY_IN, "short", "/there", none()).unwrap();
    let refused = copy(tools::COPY_OUT, back, "/there", none()).unwrap_err();
    assert!(refused.contains("already exists"), "{refused}");
    assert!(fs::read(files.join(back)).unwrap() == bytes);
    copy(tools::COPY_OUT, back, "/there", json!({"overwrite": true})).unwrap();
    assert_eq!(fs::read(files.join(back)).unwrap(), b"short");

    for tool in [tools::COPY_IN, tools::COPY_OUT] {
        for (path, reason) in [
            ("../state/lock", "plain relative path"),
            ("C:/x", "Windows file names"),
            ("in.bin:stream", "Windows file names"),
            ("nul", "Windows file names"),
            ("link", ""),
            ("link/lock", "symbolic link"),
        ] {
            let refused = copy(tool, path, "/there", json!({})).unwrap_err();
            assert!(refused.contains(reason), "{path}: {refused}");
            assert!(!refused.contains(setup.root.path().to_str().unwrap()));
        }
    }
    let none_there = copy(tools::COPY_OUT, "new/x", "/missing", none()).unwrap_err();
    assert!(none_there.contains("No such file"), "{none_there}");
    // Nothing was left behind, and the connection still works.
    assert_eq!(names(&files), ["in.bin", "link", "out", "short"]);
    assert_eq!(names(&files.join("out/sub")), ["back.bin"]);
    let args = json!({"vm_id": vm, "script": "id"});
    assert_eq!(call(&host, tools::RUN, &args).unwrap()["status"], "exited");
    host.shutdown().unwrap();
}

#[test]
fn windows_device_names_and_streams_are_no_file_names() {
    for bad in [
        "C:", "a:b", "nul", "NUL.txt", "con", "Aux .log", "com1", "LPT9.x", "COM²", "a.", "a ",
        "a*", "a?", "<a", "a|b", "\"", "conin$",
    ] {
        assert!(!windows_name(bad), "{bad}");
        assert!(cfg!(unix) || parts(bad).is_err(), "{bad}");
    }
    for good in ["a", "null", "com", "com10", "a.nul", "é (1).txt", ".hidden"] {
        assert!(windows_name(good), "{good}");
        assert!(parts(good).is_ok(), "{good}");
    }
}

#[cfg(unix)]
#[test]
fn a_file_goes_in_and_comes_back_out() {
    let (setup, host, vm, guest) = with_files();
    let files = setup.files();
    let bytes: Vec<u8> = (0..500_000_u32).flat_map(u32::to_le_bytes).collect();
    write(&files.join("in.bin"), &bytes, 0o600);
    let there = guest.path().join("there").to_str().unwrap().to_owned();
    let args = json!({"vm_id": vm, "host_path": "in.bin", "guest_path": there, "mode": 0o755});
    assert_eq!(
        call(&host, tools::COPY_IN, &args).unwrap(),
        json!({"bytes": bytes.len(), "sha256": ok_sha(&bytes), "guest_path": there})
    );
    assert!(fs::read(&there).unwrap() == bytes);
    assert_eq!(
        fs::metadata(&there).unwrap().permissions().mode() & 0o777,
        0o755
    );

    let mut args = json!({"vm_id": vm, "guest_path": there, "host_path": "out/sub/back.bin"});
    let expected =
        json!({"bytes": bytes.len(), "sha256": ok_sha(&bytes), "host_path": "out/sub/back.bin"});
    assert_eq!(call(&host, tools::COPY_OUT, &args).unwrap(), expected);
    assert!(fs::read(files.join("out/sub/back.bin")).unwrap() == bytes);

    fs::write(&there, "short").unwrap();
    let refused = call(&host, tools::COPY_OUT, &args).unwrap_err();
    assert!(refused.contains("already exists"), "{refused}");
    assert!(fs::read(files.join("out/sub/back.bin")).unwrap() == bytes);
    args["overwrite"] = true.into();
    call(&host, tools::COPY_OUT, &args).unwrap();
    assert_eq!(fs::read(files.join("out/sub/back.bin")).unwrap(), b"short");
    assert_eq!(names(&files.join("out/sub")), ["back.bin"]);
    host.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn a_refused_transfer_leaves_the_vm_running() {
    let (setup, host, vm, guest) = with_files();
    let files = setup.files();
    write(&files.join("f"), "file", 0o600);
    write(&setup.state().with_file_name("outside"), "secret", 0o600);
    symlink(setup.state().with_file_name("outside"), files.join("link"));
    let large = fs::File::create(files.join("large")).unwrap();
    large.set_len(MAX_TRANSFER_BYTES + 1).unwrap();
    let large = fs::File::create(guest.path().join("large")).unwrap();
    large.set_len(MAX_TRANSFER_BYTES + 1).unwrap();
    let at = |name: &str| guest.path().join(name).to_str().unwrap().to_owned();
    let copy = |tool: &str, host_path: &str, guest_path: &str, more: Value| {
        let mut args = json!({"vm_id": vm, "host_path": host_path, "guest_path": guest_path});
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let refused = call(&host, tool, &args).unwrap_err();
        // No reply names a directory of the host.
        assert!(!refused.contains(setup.root.path().to_str().unwrap()));
        refused
    };
    let none = || json!({});
    for (host_path, guest_path, more, reason) in [
        ("../outside", at("x"), none(), "plain relative path"),
        ("/etc/passwd", at("x"), none(), "plain relative path"),
        ("link", at("x"), none(), "symbolic link"),
        ("missing", at("x"), none(), "does not exist"),
        ("large", at("x"), none(), "larger than 64 MiB"),
        ("f", "x".into(), none(), "absolute path"),
        ("f", "/tmp/../x".into(), none(), "absolute path"),
        ("f", at("x"), json!({"mode": 0o1000}), "mode"),
        ("f", at("x"), json!({"mode": -1}), "invalid arguments"),
        ("f", at("x"), json!({"owner": "me"}), "invalid arguments"),
        ("f", at("no/such/x"), none(), "guest refused: cannot create"),
        // What the guest says is text for a terminal and nothing more.
        ("f", "/denied".into(), none(), "Permission denied\u{fffd}["),
    ] {
        let refused = copy(tools::COPY_IN, host_path, &guest_path, more);
        assert!(refused.contains(reason), "{host_path}: {refused}");
    }
    for (host_path, guest_path, reason) in [
        ("../out", at("large"), "plain relative path"),
        ("link", at("large"), "not a regular file"),
        ("link/x", at("large"), "symbolic link"),
        ("out/large", at("large"), "larger than the limit"),
        ("out/dir", at(""), "absolute path"),
        ("out/dir", guest.path().to_str().unwrap().into(), "regular"),
        ("out/zero", "/dev/zero".into(), "not a regular file"),
        ("out/none", at("missing"), "No such file"),
    ] {
        let overwrite = json!({"overwrite": true});
        let refused = copy(tools::COPY_OUT, host_path, &guest_path, overwrite);
        assert!(refused.contains(reason), "{host_path}: {refused}");
    }
    // Nothing was left on either side, and the connection still works.
    assert_eq!(names(&files), ["f", "large", "link"]);
    assert_eq!(names(guest.path()), ["large"]);
    let args = json!({"vm_id": vm, "script": "id"});
    assert_eq!(call(&host, tools::RUN, &args).unwrap()["status"], "exited");
    host.shutdown().unwrap();
}

#[test]
fn transfers_need_the_setting_and_free_disk() {
    let ask = |host: &Arc<Host>, vm: &str, tool: &str| {
        let args = json!({"vm_id": vm, "host_path": "f", "guest_path": "/dev/null"});
        call(host, tool, &args).unwrap_err()
    };
    let (_setup, host, vm) = running_host();
    for tool in [tools::COPY_IN, tools::COPY_OUT] {
        assert_eq!(
            ask(&host, &vm, tool),
            "file transfer is not enabled in server configuration"
        );
    }
    host.shutdown().unwrap();

    let setup = Setup::new().with_transfer();
    let floor = policy().free_floor;
    assert_eq!(floor, 50 * GIB);
    // `create` sees enough disk and the transfer directory does not.
    let host = Host::take(&setup.state(), setup.settings(), |dir| {
        let mut host = plenty();
        if dir.path().ends_with("files") {
            host.capacity = Some(Capacity {
                free_bytes: 50 * GIB + MAX_TRANSFER_BYTES,
                managed_bytes: 0,
            });
        }
        Ok(host)
    })
    .unwrap();
    let error = host.destination("a/f", false).err().unwrap().0;
    assert!(error.contains("not enough free disk"), "{error}");
    assert!(names(&setup.files()).is_empty());
}

#[test]
fn commands_and_transfers_exclude_each_other() {
    let (setup, host, vm, _guest) = with_files();
    write(&setup.files().join("f"), "file", 0o600);
    let copy = |tool: &str, guest_path: &str| {
        let args = json!({"vm_id": vm, "host_path": "f", "guest_path": guest_path});
        call(&host, tool, &args)
    };
    let args = json!({"vm_id": vm, "script": "slow", "wait_seconds": 0});
    let started = call(&host, tools::RUN, &args).unwrap();
    let run_id = started["run_id"].as_str().unwrap();
    for tool in [tools::COPY_IN, tools::COPY_OUT] {
        let busy = copy(tool, "/x").unwrap_err();
        assert!(busy.contains(run_id), "{busy}");
    }
    let args = json!({"vm_id": vm, "run_id": run_id, "wait_seconds": 30});
    let done = call(&host, tools::RUN_STATUS, &args).unwrap();
    assert_eq!(done["status"], "exited");

    // And the other way round; the finished command's record stays readable.
    let (other, asked) = (host.clone(), vm.clone());
    let transfer = std::thread::spawn(move || {
        let args = json!({"vm_id": asked, "host_path": "new/out", "guest_path": "/hang"});
        call(&other, tools::COPY_OUT, &args)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while names(&setup.files()) != ["f", "new"] {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let script = json!({"vm_id": vm, "script": "id"});
    for busy in [
        call(&host, tools::RUN, &script).unwrap_err(),
        copy(tools::COPY_IN, "/x").unwrap_err(),
    ] {
        assert!(busy.contains("transfer is still running"), "{busy}");
    }
    assert_eq!(call(&host, tools::RUN_STATUS, &args).unwrap(), done);

    // Deleting the VM does not wait for it, and its host file is gone by then.
    let started = Instant::now();
    host.delete(parse_id(&vm).unwrap()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(names(&setup.files()), ["f"]);
    let lost = transfer.join().unwrap().unwrap_err();
    assert!(lost.contains("deleted on request"), "{lost}");
}

#[test]
fn stopping_arxd_ends_a_transfer() {
    let (setup, host, vm, _guest) = with_files();
    let other = host.clone();
    let transfer = std::thread::spawn(move || {
        let args = json!({"vm_id": vm, "host_path": "out", "guest_path": "/hang"});
        call(&other, tools::COPY_OUT, &args)
    });
    std::thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    host.shutdown().unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(names(&setup.files()).is_empty());
    assert!(transfer.join().unwrap().is_err());
}

#[test]
fn a_guest_that_exceeds_the_limit_loses_its_vm() {
    let (setup, host, vm, _guest) = with_files();
    let args = json!({"vm_id": vm, "host_path": "out", "guest_path": "/endless"});
    let lost = call(&host, tools::COPY_OUT, &args).unwrap_err();
    assert!(lost.contains("more than the limit"), "{lost}");
    assert!(matches!(ended(&host).state, State::Removed(_)));
    assert!(names(&setup.files()).is_empty());
}

/// A guest agent that answers one transfer with fixed frames.
fn scripted(replies: impl FnOnce(u32) -> Vec<SimpleResponse> + Send + 'static) -> Guest {
    let [host, (mut requests, mut agent)] = connection();
    std::thread::spawn(move || {
        let id = loop {
            match read_frame(&mut requests).unwrap().unwrap() {
                SimpleRequest::SimpleGet(get) => break get.id,
                SimpleRequest::SimplePutFinish { id, .. } => break id,
                _ => {}
            }
        };
        for reply in replies(id) {
            write_frame(&mut agent, &reply).unwrap();
        }
    });
    let quiet = std::io::empty;
    Guest::connect(host.0, host.1, quiet(), quiet())
}

/// A file on a full disk.
struct Full;
impl Write for Full {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::StorageFull.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_host_checks_size_and_digest_itself() {
    let digest = |bytes: &[u8]| Digest(Sha256::digest(bytes).into());
    let get = || Get {
        id: 0,
        path: "/f".into(),
        max_bytes: MAX_TRANSFER_BYTES,
        as_root: false,
    };
    let answer = move |bytes: u64, sha256: Digest| {
        scripted(move |id| {
            vec![
                SimpleResponse::SimpleGetChunk {
                    id,
                    data: Chunk(b"data".into()),
                },
                SimpleResponse::SimpleTransferDone { id, bytes, sha256 },
            ]
        })
    };
    let mut sink = Vec::new();
    let receipt = answer(4, digest(b"data")).get(get(), &mut sink).unwrap();
    assert_eq!(
        receipt,
        Ok(Receipt {
            bytes: 4,
            sha256: digest(b"data")
        })
    );
    assert_eq!(sink, b"data");
    for (bytes, sha256) in [(4, digest(b"date")), (5, digest(b"data"))] {
        let refused = answer(bytes, sha256).get(get(), std::io::sink()).unwrap();
        assert!(refused.unwrap_err().contains("different"));
    }
    // A full disk ends the exchange in order.
    let refused = answer(4, digest(b"data")).get(get(), Full).unwrap();
    assert!(refused.unwrap_err().contains("cannot write the host file"));

    let put = |size| Put {
        id: 0,
        path: "/f".into(),
        size,
        mode: 0o644,
        as_root: false,
    };
    let claims = |bytes, sha256| {
        scripted(move |id| vec![SimpleResponse::SimpleTransferDone { id, bytes, sha256 }])
    };
    let sent = claims(4, digest(b"data")).put(put(4), &b"data"[..]);
    assert!(sent.unwrap().is_ok());
    assert!(claims(4, digest(b"no")).put(put(4), &b"data"[..]).is_err());
    assert!(
        claims(3, digest(b"data"))
            .put(put(4), &b"data"[..])
            .is_err()
    );

    // A host file that shrinks or grows is given up in order.
    for size in [3, 5] {
        let mut guest = scripted(|id| {
            let reason = "gave up".into();
            vec![SimpleResponse::SimpleTransferError { id, reason }]
        });
        let refused = guest.put(put(size), &b"data"[..]).unwrap().unwrap_err();
        assert!(refused.contains("changed while it was read"), "{refused}");
    }
}
