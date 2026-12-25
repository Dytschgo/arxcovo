use super::{
    Caps, IMAGE_LENGTH, IMAGE_SHA256, STDERR_PORT, STDOUT_PORT, config,
    config::Settings,
    guest::{Command, Finished, Guest, Receipt, TAIL},
    host::{DISK_BYTES, GIB, Host, State, Status, admit, policy, verify_image},
    launcher,
    scratch::{DISK, Scratch, empty_overlay, parse_id},
    seed, tools,
    transfer::{TransferDir, parts},
};
use crate::vm::{Capacity, HostObservation, Id};
use arx_guest::{
    ScriptOutcome, read_frame,
    simple::{
        Chunk, Digest, Get, MAX_TRANSFER_BYTES, Put, SimpleRequest, SimpleResponse, SimpleScript,
        Supervisor, files,
    },
    write_frame,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const ID: Id = [0xab; 16];

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn write(path: &Path, bytes: impl AsRef<[u8]>, mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct Setup {
    root: tempfile::TempDir,
    value: Value,
}

impl Setup {
    fn new() -> Self {
        let root = private_dir();
        let path = |name: &str| root.path().canonicalize().unwrap().join(name);
        fs::create_dir(path("state")).unwrap();
        fs::set_permissions(path("state"), fs::Permissions::from_mode(0o700)).unwrap();
        for asset in ["qemu", "code", "vars", "image", "agent"] {
            write(&path(asset), asset, 0o700);
        }
        let value = json!({
            "state_dir": path("state"),
            "agents": [{"principal": "owner", "token_sha256": "a".repeat(64)}],
            "local": {
                "address": path("s"),
                "client_identity": crate::unix_ffi::effective_uid().to_string(),
            },
            "simple_vm_mode": {
                "enabled": true, "qemu": path("qemu"), "firmware_code": path("code"),
                "firmware_vars": path("vars"), "image": path("image"),
                "guest_agent": path("agent"),
            },
        });
        Self { root, value }
    }

    fn file(&self) -> PathBuf {
        let path = self.root.path().canonicalize().unwrap().join("config.json");
        write(&path, self.value.to_string(), 0o600);
        path
    }

    fn state(&self) -> PathBuf {
        self.root.path().canonicalize().unwrap().join("state")
    }

    /// Switch file transfer on, with a fresh directory.
    fn with_transfer(mut self) -> Self {
        fs::create_dir(self.files()).unwrap();
        fs::set_permissions(self.files(), fs::Permissions::from_mode(0o700)).unwrap();
        self.value["simple_vm_mode"]["transfer_dir"] = json!(self.files());
        self
    }

    fn files(&self) -> PathBuf {
        self.state().with_file_name("files")
    }

    fn refused(&self) -> String {
        format!("{:#}", config::load(&self.file()).err().expect("refused"))
    }

    fn settings(&self) -> Settings {
        serde_json::from_value(self.value["simple_vm_mode"].clone()).unwrap()
    }
}

#[test]
fn simple_mode_needs_its_own_enabled_section() {
    // The suite may run as root in a container; the mode itself never does.
    assert!(config::require_ordinary_login(0).is_err());
    assert!(config::require_ordinary_login(1000).is_ok());
    if crate::unix_ffi::effective_uid() == 0 {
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
    if crate::unix_ffi::effective_uid() == 0 {
        return;
    }
    let change = |edit: &dyn Fn(&mut Setup)| {
        let mut setup = Setup::new();
        edit(&mut setup);
        setup.refused()
    };
    change(&|s| s.value["simple_vm_mode"]["max_vms"] = 5.into());
    change(&|s| s.value["listen"] = "127.0.0.1:1".into());
    change(&|s| s.value["local"]["client_identity"] = "4294967294".into());
    change(&|s| s.value["agents"] = json!([]));
    change(&|s| s.value["local"]["address"] = "/run/arxd/arxd.sock".into());
    change(&|s| {
        fs::set_permissions(s.state(), fs::Permissions::from_mode(0o750)).unwrap();
    });
    change(&|s| {
        let link = s.state().with_file_name("link");
        symlink(s.state(), &link).unwrap();
        s.value["state_dir"] = json!(link);
    });
    change(&|s| s.value["simple_vm_mode"]["qemu"] = json!(s.state().join("missing")));
}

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

fn plenty() -> HostObservation {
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
    settings.image = "/a,b=c/image".into();
    let args: Vec<String> = launcher::arguments(&settings, Caps::MAX)
        .unwrap()
        .into_iter()
        .map(|arg| arg.into_string().unwrap())
        .collect();
    let value = |name: &str| {
        let at = args.iter().position(|arg| arg == name).unwrap();
        args[at + 1].as_str()
    };
    assert_eq!(value("-nic"), "none");
    assert_eq!(value("-display"), "none");
    assert_eq!((value("-smp"), value("-m")), ("4", "4096M"));
    assert_eq!(value("-run-with"), "exit-with-parent=on");
    assert!(value("-sandbox").starts_with("on,"));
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
    let image = seed::render(ID, b"agent-bytes").unwrap();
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
    assert!(seed::render(ID, &vec![0; 33 * 1024 * 1024]).is_err());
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

fn scratch() -> (tempfile::TempDir, Scratch, PathBuf) {
    let state = private_dir();
    let scratch = Scratch::open(state.path()).unwrap();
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
    fs::set_permissions(&precious, fs::Permissions::from_mode(0o700)).unwrap();
    // Even a target that looks exactly like a VM directory.
    let name = hex::encode(ID);
    let record = json!({"created_by": "arxcovo-simple-vm", "id": name}).to_string();
    write(&precious.join("record.json"), &record, 0o600);
    write(&precious.join(DISK), "precious", 0o600);
    symlink(&precious, vms.join(&name)).unwrap();
    assert!(scratch.remove(ID).is_err());
    assert_eq!(fs::read_to_string(precious.join(DISK)).unwrap(), "precious");
    fs::remove_file(vms.join(&name)).unwrap();

    let dir = scratch.create(ID).unwrap();
    symlink(precious.join(DISK), dir.join(DISK)).unwrap();
    assert!(scratch.remove(ID).is_err());
    assert!(dir.join("record.json").exists());
    assert_eq!(fs::read_to_string(precious.join(DISK)).unwrap(), "precious");

    // `vms` itself may not be a link either.
    let state = private_dir();
    symlink(&precious, state.path().join("vms")).unwrap();
    assert!(Scratch::open(state.path()).is_err());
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

#[test]
fn a_disk_still_locked_by_a_machine_is_in_use() {
    let (_state, scratch, _) = scratch();
    let dir = scratch.create(ID).unwrap();
    assert!(!scratch.in_use(ID).unwrap());
    write(&dir.join(DISK), "disk", 0o600);
    assert!(!scratch.in_use(ID).unwrap());
    // QEMU takes open-file-description locks, which conflict with the probe
    // even inside one process.
    let held = fs::File::open(dir.join(DISK)).unwrap();
    let lock = libc::flock {
        l_type: libc::F_RDLCK as i16,
        l_whence: libc::SEEK_SET as i16,
        l_start: 100,
        l_len: 1,
        l_pid: 0,
    };
    // SAFETY: the descriptor is live and the lock structure is initialized.
    let taken = unsafe {
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&held),
            libc::F_OFD_SETLK,
            &raw const lock,
        )
    };
    assert_eq!(taken, 0);
    assert!(scratch.in_use(ID).unwrap());
    drop(held);
    assert!(!scratch.in_use(ID).unwrap());
}

/// A host whose "QEMU" runs for a moment and exits without attaching.
fn fake_host() -> (Setup, Arc<Host>) {
    let setup = Setup::new();
    write(
        &setup.root.path().join("qemu"),
        "#!/bin/sh\nexec /bin/sleep 1\n",
        0o700,
    );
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
    let first = host.create(Caps::DEFAULT).unwrap();
    assert_eq!(first.state, State::Starting);
    assert!(host.create(Caps::DEFAULT).unwrap_err().0.contains("one VM"));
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
    host.create(Caps::DEFAULT).unwrap();
    host.shutdown().unwrap();
    assert_eq!(fs::read_dir(&vms).unwrap().count(), 0);
    assert!(host.create(Caps::DEFAULT).is_err());
}

#[test]
fn a_start_clears_leftovers_and_takes_the_state_directory_alone() {
    let (setup, host) = fake_host();
    let again = || Host::take(&setup.state(), setup.settings(), |_| Ok(plenty()));
    assert!(again().is_err());
    drop(host);
    let scratch = Scratch::open(&setup.state()).unwrap();
    let dir = scratch.create(ID).unwrap();
    write(&dir.join(DISK), "disk", 0o600);
    again().unwrap();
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
struct FakeGuest {
    stdout: UnixStream,
    stderr: UnixStream,
}

impl Supervisor for FakeGuest {
    fn run(&mut self, request: SimpleScript<'_>) -> std::io::Result<ScriptOutcome> {
        let Self { stdout, stderr } = self;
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
                std::thread::sleep(Duration::from_secs(600));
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
        files::receive(put, content)
    }

    fn get(&mut self, get: &Get, content: &mut dyn Write) -> Result<(), String> {
        match get.path.as_str() {
            "/hang" => {
                content.write_all(b"before").unwrap();
                std::thread::sleep(Duration::from_secs(600));
            }
            "/endless" => while content.write_all(&[0; 16 * 1024]).is_ok() {},
            _ => return files::send(get, content),
        }
        Ok(())
    }
}

fn fake_agent(agent: UnixStream, stdout: UnixStream, stderr: UnixStream) {
    let mut guest = FakeGuest { stdout, stderr };
    let _ = arx_guest::simple::serve(agent.try_clone().unwrap(), agent, &mut guest);
}

#[test]
fn a_script_returns_its_own_bounded_output() {
    fn run(guest: &mut Guest, script: &str) -> anyhow::Result<Finished> {
        guest.begin();
        guest.run(&command(script, 5))
    }
    let [(a, b), (out, out_end), (err, err_end)] = [(); 3].map(|()| UnixStream::pair().unwrap());
    let agent = std::thread::spawn(move || fake_agent(b, out_end, err_end));
    let mut guest = Guest::connect(a.try_clone().unwrap(), a.try_clone().unwrap(), out, err);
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

    a.shutdown(std::net::Shutdown::Both).unwrap();
    assert!(run(&mut guest, "gone").is_err());
    agent.join().unwrap();
}

const FAKE_QEMU: &str = "ARX_TEST_FAKE_QEMU";

/// Not a test of its own: the "QEMU" of [`running_host`] is this test binary,
/// started again in the VM's directory with only this test selected.
#[test]
fn fake_qemu_process() {
    if std::env::var_os(FAKE_QEMU).is_none() {
        return;
    }
    let [agent, stdout, stderr] =
        crate::vm::simple::scratch::SOCKETS.map(|name| UnixStream::connect(name).unwrap());
    fake_agent(agent, stdout, stderr);
}

/// A host whose VM runs, with an agent but without a real machine.
fn running_host() -> (Setup, Arc<Host>, String) {
    running(Setup::new())
}

fn running(setup: Setup) -> (Setup, Arc<Host>, String) {
    let test = std::env::current_exe().unwrap();
    write(
        &setup.root.path().join("qemu"),
        format!(
            "#!/bin/sh\n{FAKE_QEMU}=1 exec '{}' --exact vm::simple::tests::fake_qemu_process --nocapture\n",
            test.display()
        ),
        0o700,
    );
    let host = Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())).unwrap();
    let id = host.create(Caps::DEFAULT).unwrap().id;
    let status = host.status(Duration::from_secs(30)).unwrap();
    assert_eq!(status.state, State::Running, "{status:?}");
    (setup, host, hex::encode(id))
}

fn call(host: &Arc<Host>, name: &str, args: &Value) -> Result<Value, String> {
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

#[test]
fn a_transfer_directory_is_private_and_apart_from_everything_else() {
    if crate::unix_ffi::effective_uid() == 0 {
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
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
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
            symlink(s.files(), &link).unwrap();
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
            fs::set_permissions(s.files(), fs::Permissions::from_mode(0o750)).unwrap();
            s.files()
        },
        "transfer_dir refused",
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
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    write(&root.path().join("outside"), "outside", 0o600);
    let transfer = TransferDir::open(&dir).unwrap();
    (root, transfer)
}

fn names(dir: &Path) -> Vec<String> {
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

    symlink(root.path().join("outside"), dir.join("file")).unwrap();
    symlink(root.path(), dir.join("dir")).unwrap();
    symlink("nowhere", dir.join("dangling")).unwrap();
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
    symlink(&dir, root.path().join("link")).unwrap();
    assert!(TransferDir::open(&root.path().join("link")).is_err());
}

#[test]
fn only_regular_host_files_within_the_limit_go_in() {
    let (root, transfer) = transfer_dir();
    let dir = root.path().join("files");
    fs::create_dir(dir.join("sub")).unwrap();
    write(&dir.join("sub/f"), "four", 0o600);
    assert_eq!(transfer.source("sub/f").unwrap().1, 4);
    let _socket = std::os::unix::net::UnixListener::bind(dir.join("socket")).unwrap();
    let fifo = std::process::Command::new("mkfifo")
        .arg(dir.join("fifo"))
        .status()
        .unwrap();
    assert!(fifo.success());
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
    let mode = |path: PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        (mode(dir.join("kept/a")), mode(dir.join("kept/a/b/f"))),
        (0o700, 0o600)
    );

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
    symlink(root.path().join("outside"), dir.join("later")).unwrap();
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

#[test]
fn a_refused_transfer_leaves_the_vm_running() {
    let (setup, host, vm, guest) = with_files();
    let files = setup.files();
    write(&files.join("f"), "file", 0o600);
    write(&setup.state().with_file_name("outside"), "secret", 0o600);
    symlink(setup.state().with_file_name("outside"), files.join("link")).unwrap();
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
        let here = fs::read_link(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&dir)
        ))?;
        if here.ends_with("files") {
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
    let (host, mut agent) = UnixStream::pair().unwrap();
    std::thread::spawn(move || {
        let id = loop {
            match read_frame(&mut agent).unwrap().unwrap() {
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
    Guest::connect(host.try_clone().unwrap(), host, quiet(), quiet())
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
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let refused = answer(4, digest(b"data")).get(get(), full).unwrap();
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
