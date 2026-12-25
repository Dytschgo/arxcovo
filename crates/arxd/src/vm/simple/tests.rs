use super::{
    Caps, IMAGE_LENGTH, IMAGE_SHA256, STDERR_PORT, STDOUT_PORT, config,
    config::Settings,
    guest::{Guest, TAIL, max_script, valid_request},
    host::{DISK_BYTES, GIB, Host, State, Status, admit, policy, verify_image},
    launcher,
    scratch::{DISK, Scratch, empty_overlay, parse_id},
    seed, tools,
};
use crate::vm::{Capacity, HostObservation, Id};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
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
    ] {
        assert!(text.contains(expected), "{expected}");
    }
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
        host.run(first.id, "id", 5)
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
    ] {
        assert!(call(name, args.clone()).is_err(), "{name} {args}");
    }
    assert_eq!(call(tools::STATUS, json!({})).unwrap()["state"], "none");
}

#[test]
fn script_requests_are_bounded() {
    assert!(valid_request(&"x".repeat(max_script()), 120));
    assert!(!valid_request(&"x".repeat(max_script() + 1), 1));
    assert!(!valid_request("", 1) && !valid_request("a\0b", 1));
    assert!(!valid_request("id", 0) && !valid_request("id", 121));
}

struct FakeAgent {
    stdout: UnixStream,
    stderr: UnixStream,
}

impl arx_guest::ScriptExecutor for FakeAgent {
    fn script_execution(&self) -> arx_guest::ScriptExecution {
        arx_guest::ScriptExecution::Available
    }

    fn run_script(&mut self, script: &str, _: u32) -> arx_guest::ScriptOutcome {
        let (redirect, script) = script.split_once('\n').unwrap();
        assert_eq!(
            redirect,
            format!("exec >/dev/virtio-ports/{STDOUT_PORT} 2>/dev/virtio-ports/{STDERR_PORT}")
        );
        if script == "flood" {
            self.stdout.write_all(&vec![b'x'; 3 * TAIL]).unwrap();
            self.stdout.write_all(b"end").unwrap();
        } else {
            self.stdout.write_all(script.as_bytes()).unwrap();
            self.stderr.write_all(b"\x1b[31merr\xff\r\n").unwrap();
        }
        arx_guest::ScriptOutcome::Exited { exit_code: 7 }
    }
}

#[test]
fn a_script_returns_its_own_bounded_output() {
    let [(a, b), (out, out_end), (err, err_end)] = [(); 3].map(|()| UnixStream::pair().unwrap());
    let agent = std::thread::spawn(move || {
        let mut fake = FakeAgent {
            stdout: out_end,
            stderr: err_end,
        };
        let _ = arx_guest::serve(b.try_clone().unwrap(), b, &mut fake);
    });
    let mut guest = Guest::connect(a.try_clone().unwrap(), a.try_clone().unwrap(), out, err);
    guest
        .ready(Instant::now() + Duration::from_secs(20))
        .unwrap();

    let first = guest.run("hello", 5).unwrap();
    assert_eq!(
        (first.exit_code, first.stdout.text.as_str()),
        (Some(7), "hello")
    );
    // Nothing a terminal would act on, and nothing left from before.
    assert_eq!(first.stderr.text, "\u{fffd}[31merr\u{fffd}\n");
    let flood = guest.run("flood", 5).unwrap();
    assert!(flood.stdout.truncated && flood.stdout.text.ends_with("xend"));
    assert_eq!(flood.stdout.text.len(), TAIL);
    assert_eq!(
        (flood.stderr.text.as_str(), flood.stderr.truncated),
        ("", false)
    );
    let last = guest.run("again", 5).unwrap();
    assert_eq!(
        (last.stdout.text.as_str(), last.stdout.truncated),
        ("again", false)
    );

    a.shutdown(std::net::Shutdown::Both).unwrap();
    assert!(guest.run("gone", 5).is_err());
    agent.join().unwrap();
}
