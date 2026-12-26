//! The static VM: what its configuration may say and what its seed does. The
//! rest is about its files, which nothing deletes, about sharing the
//! host with a throwaway VM, and about its inbound connections.
use super::{
    config::{self, StaticVmConfig},
    seed,
    tests::Setup,
};
use serde_json::{Value, json};

fn parsed(value: Value) -> Result<StaticVmConfig, String> {
    let config: StaticVmConfig =
        serde_json::from_value(value).map_err(|error| error.to_string())?;
    config::check_static_vm(Some(&config), false).map_err(|error| error.to_string())?;
    Ok(config)
}

fn on_windows(value: &Value) -> Result<(), String> {
    let config: StaticVmConfig = serde_json::from_value(value.clone()).unwrap();
    config::check_static_vm(Some(&config), true).map_err(|error| error.to_string())
}

#[test]
fn a_static_vm_needs_a_name_and_has_defaults() {
    let config = parsed(json!({"name": "apps"})).unwrap();
    assert_eq!(
        (config.vcpus, config.memory_mib, config.disk_gib),
        (4, 4096, 40)
    );
    assert!(!config.internet && config.auto_start && config.forwards.is_empty());

    let longest = "a".repeat(32);
    for name in ["a", "0", "my-apps-2", &longest] {
        assert!(parsed(json!({"name": name})).is_ok(), "{name}");
    }
    let long = "a".repeat(33);
    for name in [
        "", ".", "..", "-a", "a-", "-", "a/b", "/a", "a.b", "A", "a_b", "a b", "\u{e9}", "a\0",
        "a\n", &long,
    ] {
        let refused = parsed(json!({"name": name})).unwrap_err();
        assert!(refused.contains("static_vm.name"), "{name:?}: {refused}");
    }
    assert!(parsed(json!({})).is_err());
    assert!(parsed(json!({"name": "a", "lifetime_seconds": 60})).is_err());
}

#[test]
fn a_static_vm_stays_within_its_bounds() {
    for (key, least, most) in [
        ("vcpus", 2, 8),
        ("memory_mib", 1024, 8192),
        ("disk_gib", 20, 100),
    ] {
        for (value, ok) in [
            (least, true),
            (most, true),
            (least - 1, false),
            (most + 1, false),
        ] {
            let mut config = json!({"name": "apps"});
            config[key] = value.into();
            assert_eq!(parsed(config).is_ok(), ok, "{key} {value}");
        }
    }
}

#[test]
fn only_private_addresses_can_be_listened_on() {
    let forward = |listen: &str, port: u32| {
        let forwards = json!([{"listen": listen, "guest_port": port}]);
        parsed(json!({"name": "apps", "forwards": forwards}))
    };
    for listen in [
        "127.0.0.1:8080",
        "[::1]:8080",
        "10.0.0.1:1",
        "172.16.0.1:80",
        "172.31.255.254:80",
        "192.168.1.5:8080",
        "100.64.0.1:8080",
        "100.127.255.254:65535",
        "[fc00::1]:8080",
        "[fd7a:115c:a1e0::1]:443",
    ] {
        let config = forward(listen, 80).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(config.forwards[0].listen.to_string(), listen);
    }
    for listen in [
        "0.0.0.0:8080",
        "[::]:8080",
        "1.1.1.1:8080",
        "100.63.255.255:80",
        "100.128.0.0:80",
        "172.15.0.1:80",
        "172.32.0.1:80",
        "192.169.0.1:80",
        "169.254.1.1:80",
        "224.0.0.1:80",
        "255.255.255.255:80",
        "[2606:4700::1111]:80",
        "[fe80::1]:80",
        "[ff02::1]:80",
        "[::ffff:127.0.0.1]:80",
        "[::ffff:0.0.0.0]:80",
    ] {
        let refused = forward(listen, 80).unwrap_err();
        assert!(refused.contains("not a loopback"), "{listen}: {refused}");
    }
    for (listen, port) in [("127.0.0.1:0", 80), ("127.0.0.1:80", 0)] {
        let refused = forward(listen, port).unwrap_err();
        assert!(refused.contains("must not be 0"), "{listen}: {refused}");
    }
    // Neither a name, which could change, nor an address without a port.
    for (listen, port) in [
        ("localhost:80", 80),
        ("127.0.0.1", 80),
        ("*:80", 80),
        ("", 80),
        ("127.0.0.1:80", 65_536),
    ] {
        assert!(forward(listen, port).is_err(), "{listen}");
    }
}

#[test]
fn forwards_are_few_and_each_address_is_listed_once() {
    let all = |listens: &[String]| {
        let forwards: Vec<_> = listens
            .iter()
            .map(|listen| json!({"listen": listen, "guest_port": 80}))
            .collect();
        parsed(json!({"name": "apps", "forwards": forwards}))
    };
    let mut many: Vec<_> = (1..=16).map(|port| format!("127.0.0.1:{port}")).collect();
    assert!(all(&many).is_ok());
    many.push("127.0.0.1:17".into());
    assert!(all(&many).unwrap_err().contains("more than 16"));
    // One port of the VM may be offered on several addresses.
    assert!(all(&["127.0.0.1:80".into(), "100.64.0.1:80".into()]).is_ok());
    for again in [
        ["127.0.0.1:80", "127.0.0.1:80"],
        ["[fc00::1]:80", "[fc00::1%3]:80"],
    ] {
        let refused = all(&again.map(str::to_owned)).unwrap_err();
        assert!(refused.contains("listed twice"), "{refused}");
    }
}

#[test]
fn a_health_check_is_a_plain_path_on_a_forwarded_port() {
    let with = |check: Value| {
        let forwards = json!([
            {"listen": "127.0.0.1:8080", "guest_port": 80},
            {"listen": "127.0.0.1:8081", "guest_port": 3000},
        ]);
        parsed(json!({"name": "apps", "forwards": forwards, "health_check": check}))
    };
    let on = |path: &str| with(json!({"guest_port": 3000, "path": path}));
    let longest = format!("/{}", "a".repeat(255));
    for path in [
        "/",
        "/healthz",
        "/api/v1/health/",
        "/-/ready",
        "/a..b/.c",
        "/_~",
        &longest,
    ] {
        let check = on(path).unwrap().health_check.unwrap();
        assert_eq!((check.guest_port, check.path.as_str()), (3000, path));
    }
    let long = format!("{longest}a");
    for path in [
        "",
        "healthz",
        "http://127.0.0.1/",
        "//example.com/",
        "/a//b",
        "/a//",
        "/http://a",
        "/a?b",
        "/a#b",
        "/a b",
        " /a",
        "/a\t",
        "/a\r\nX: y",
        "/a\0",
        "/a\\b",
        "/%61",
        "/%0d%0a",
        "/%",
        "/.",
        "/..",
        "/a/../b",
        "/a/./b",
        "/a:80",
        "/user@host",
        "/\u{e9}",
        "*",
        &long,
    ] {
        let refused = on(path).unwrap_err();
        assert!(refused.contains("health_check.path"), "{path:?}: {refused}");
    }
    for port in [0, 8080, 81] {
        let refused = with(json!({"guest_port": port, "path": "/"})).unwrap_err();
        assert!(refused.contains("health_check.guest_port"), "{refused}");
    }
    for check in [
        json!({}),
        json!({"guest_port": 80}),
        json!({"path": "/"}),
        json!({"guest_port": 65_536, "path": "/"}),
        json!({"guest_port": "80", "path": "/"}),
        json!({"guest_port": 80, "path": "/", "host": "a"}),
        json!({"guest_port": 80, "path": "/", "method": "POST"}),
        json!("http://127.0.0.1:80/"),
    ] {
        assert!(with(check.clone()).is_err(), "{check}");
    }
    assert!(with(Value::Null).unwrap().health_check.is_none());
    // Without forwards there is no way to ask.
    let alone = json!({"name": "apps", "health_check": {"guest_port": 80, "path": "/"}});
    assert!(parsed(alone).unwrap_err().contains("health_check"));
}

/// Everything else there is as on Linux, whichever platform this runs on.
#[test]
fn windows_listens_only_on_loopback_and_on_no_system_port() {
    let forward = |listen: &str| {
        let forwards = json!([{"listen": listen, "guest_port": 80}]);
        on_windows(&json!({"name": "apps", "forwards": forwards}))
    };
    for listen in ["127.0.0.1:1024", "127.0.0.1:8080", "127.0.0.1:65535"] {
        assert_eq!(forward(listen), Ok(()), "{listen}");
    }
    for listen in [
        "127.0.0.1:1",
        "127.0.0.1:80",
        "127.0.0.1:1023",
        "127.0.0.2:8080",
        "[::1]:8080",
        "10.0.0.1:8080",
        "172.16.0.1:8080",
        "192.168.1.5:8080",
        "100.64.0.1:8080",
        "[fd7a:115c:a1e0::1]:8080",
    ] {
        let refused = forward(listen).unwrap_err();
        assert!(refused.contains("on Windows it must be"), "{refused}");
    }
    for listen in ["0.0.0.0:8080", "[::]:8080", "1.1.1.1:8080", "127.0.0.1:0"] {
        assert!(forward(listen).is_err(), "{listen}");
    }
}

#[test]
fn a_static_vm_on_windows_is_not_named_after_a_device() {
    for name in ["apps", "console", "com10", "com-1", "nul-1"] {
        assert_eq!(on_windows(&json!({"name": name})), Ok(()), "{name}");
    }
    for name in ["con", "nul", "aux", "prn", "com1", "lpt9"] {
        assert!(parsed(json!({"name": name})).is_ok(), "{name}");
        let refused = on_windows(&json!({"name": name})).unwrap_err();
        assert!(refused.contains("Windows device"), "{refused}");
    }
}

#[test]
fn a_configuration_with_a_static_vm_is_checked_and_loaded() {
    for windows in [false, true] {
        assert!(config::check_static_vm(None, windows).is_ok());
    }
    if config::privileged().unwrap() {
        return;
    }
    let mut setup = Setup::new();
    let loaded = config::load(&setup.file()).unwrap();
    assert!(loaded.settings.static_vm.is_none());
    setup.value["simple_vm_mode"]["static_vm"] = json!({"name": "apps"});
    let loaded = config::load(&setup.file()).unwrap();
    assert_eq!(loaded.settings.static_vm.unwrap().name, "apps");
    setup.value["simple_vm_mode"]["static_vm"]["name"] = "../x".into();
    assert!(setup.refused().contains("static_vm.name"));
    let forwards = json!([{"listen": "0.0.0.0:8080", "guest_port": 80}]);
    setup.value["simple_vm_mode"]["static_vm"] = json!({"name": "apps", "forwards": forwards});
    assert!(setup.refused().contains("not a loopback"));
}

fn seed(internet: bool, ingress: bool) -> String {
    let image = seed::render_static([0xab; 16], b"agent-bytes", internet, ingress).unwrap();
    String::from_utf8_lossy(&image).into_owned()
}

#[test]
fn every_boot_of_the_static_vm_renews_the_agent_and_its_unit() {
    let text = seed(false, false);
    let id = "ab".repeat(16);
    for expected in [
        &format!("instance-id: {id}\n"),
        "bootcmd:\n  - - sh\n",
        "install -m 0755 /run/arx-seed/arx-guest /usr/local/bin/arx-guest.new &&",
        "systemctl enable arx-guest-simple.service\n",
        "systemctl start --no-block arx-guest-simple.service\n",
        "WantedBy=multi-user.target\n",
        "      SuccessAction=poweroff\n",
        "      FailureAction=poweroff\n",
        // Whatever renews the agent comes first, but need not succeed.
        "      After=systemd-udevd.service cloud-init.service cloud-init-network.service\n",
        // Less than the host waits.
        "      [Manager]\n      DefaultTimeoutStopSec=15\n",
        "      EOF\n",
        "users: []",
        "ssh_pwauth: false",
        "disable_root: true",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    assert!(!text.contains("Requires=") && !text.contains("BindsTo="));
    // cloud-init does these only on the first boot.
    assert!(!text.contains("runcmd") && !text.contains("write_files"));
    // An orderly end, and never a way to log in.
    assert!(!text.contains("poweroff-force") && !text.contains("ssh_authorized_keys"));
    // Without internet, only the removal of what an earlier start may have set.
    assert!(!text.contains("put /etc/apt") && !text.contains("simple.ingress"));
    assert!(text.contains("rm -f /etc/apt/apt.conf.d/99arxcovo-proxy "));
}

#[test]
fn the_static_vms_seed_waits_for_its_ports_and_tells_docker_about_the_proxy() {
    let egress = " /dev/virtio-ports/org.arxcovo.simple.egress.0";
    let ingress = " /dev/virtio-ports/org.arxcovo.simple.ingress.0";
    for (internet, inbound) in [(false, false), (false, true), (true, false), (true, true)] {
        let text = seed(internet, inbound);
        let wait = text
            .lines()
            .find(|line| line.contains("udevadm wait"))
            .unwrap();
        assert!(wait.contains(" /dev/virtio-ports/org.arxcovo.simple.stderr.0"));
        assert_eq!(
            (wait.contains(egress), wait.contains(ingress)),
            (internet, inbound)
        );
        let docker = "      put /etc/systemd/system/docker.service.d/arxcovo-proxy.conf <<'EOF'
      [Service]
      Environment=\"HTTP_PROXY=http://127.0.0.1:3128\"
      Environment=\"HTTPS_PROXY=http://127.0.0.1:3128\"
      Environment=\"NO_PROXY=localhost,127.0.0.1\"
      EOF
";
        assert_eq!(text.contains(docker), internet);
        assert_eq!(text.contains("Acquire::https::Proxy"), internet);
    }
}

/// Run the part of the seed that writes to `/etc` on `root` instead, after
/// `before`. Only a boot that has nothing in its way must succeed throughout.
#[cfg(unix)]
fn boot(root: &std::path::Path, internet: bool, before: Option<&str>) {
    let text = seed(internet, false);
    let script: String = text
        .lines()
        .map(str::trim_start)
        .skip_while(|line| *line != "put() {")
        .take_while(|line| !line.starts_with("systemctl"))
        .map(|line| {
            line.replace("/run/", &format!("{}/", root.display()))
                .replace("/etc/", &format!("{}/etc/", root.display()))
                + "\n"
        })
        .collect();
    let script = format!("{}\n{script}", before.unwrap_or("set -e"));
    let status = std::process::Command::new("sh")
        .args(["-c", &script])
        .status()
        .unwrap();
    assert!(status.success() || before.is_some(), "{script}");
}

#[cfg(unix)]
#[test]
fn a_boot_changes_only_what_is_different_and_whole_files_at_once() {
    use std::{fs, os::unix::fs::MetadataExt};
    let dir = tempfile::tempdir().unwrap();
    let etc = dir.path().join("etc");
    for name in ["apt/apt.conf.d", "profile.d", "systemd/system"] {
        fs::create_dir_all(etc.join(name)).unwrap();
    }
    let own = "PATH=\"/usr/bin\"\nhttp_proxy=http://10.0.0.1:1\nno_proxy=localhost,127x0.0.1\n";
    let environment = etc.join("environment");
    fs::write(&environment, own).unwrap();
    let boot = |internet| {
        boot(dir.path(), internet, None);
        fs::read_to_string(&environment).unwrap()
    };
    let files = [
        "environment",
        "apt/apt.conf.d/99arxcovo-proxy",
        "profile.d/arxcovo-proxy.sh",
        "systemd/system/docker.service.d/arxcovo-proxy.conf",
        "systemd/system/arx-guest-simple.service",
        "systemd/system.conf.d/arxcovo.conf",
    ];
    let inodes = || files.map(|name| fs::metadata(etc.join(name)).ok().map(|file| file.ino()));

    let once = boot(true);
    assert!(once.starts_with(own) && once.contains("\nHTTPS_PROXY=http://127.0.0.1:3128\n"));
    let before = inodes();
    assert!(before.iter().all(Option::is_some));
    assert_eq!(boot(true), once);
    assert_eq!(inodes(), before);
    // What a boot that was cut short has left behind is in nobody's way.
    fs::write(etc.join("environment.new"), "half").unwrap();
    assert_eq!(boot(false), own);
    let now = inodes();
    assert_eq!(now[1..4], [None; 3]);
    // The unit waits for the proxy's port only if there is one.
    assert!(now[4] != before[4] && now[5] == before[5]);
    assert!(!etc.join("environment.new").exists());
    assert_eq!(boot(true), once);
    fs::write(&environment, "A=1").unwrap();
    assert!(boot(true).starts_with("A=1\nhttp_proxy="));
    fs::remove_file(&environment).unwrap();
    assert!(boot(true).starts_with("http_proxy="));
}

#[cfg(unix)]
#[test]
fn a_boot_that_cannot_write_leaves_the_files_of_the_last_one() {
    use std::fs;
    const UNIT: &str = "systemd/system/arx-guest-simple.service";
    const KEPT: [&str; 3] = ["environment", UNIT, "systemd/system.conf.d/arxcovo.conf"];
    let dir = tempfile::tempdir().unwrap();
    let etc = dir.path().join("etc");
    for name in ["apt/apt.conf.d", "profile.d", "systemd/system"] {
        fs::create_dir_all(etc.join(name)).unwrap();
    }
    fs::write(etc.join("environment"), "PATH=\"/usr/bin\"\n").unwrap();
    let read = || KEPT.map(|name| fs::read_to_string(etc.join(name)).unwrap());
    for internet in [true, false] {
        for failure in [
            // As with a full disk: the file is there, but takes nothing.
            "trap '' XFSZ; ulimit -f 0",
            "cat() { return 1; }",
            "cat() { head -c 9; return 1; }",
            "sync() { return 1; }",
            "mv() { return 1; }",
            "sed() { return 1; }",
            "sed() { echo half; return 1; }",
        ] {
            boot(dir.path(), internet, None);
            let before = read();
            // The other setting, so there is something to write.
            boot(dir.path(), !internet, Some(failure));
            let after = read();
            assert_eq!(after[0], before[0], "{failure}");
            assert_eq!(after[2], before[2], "{failure}");
            // `sed` has no part in the unit.
            assert_eq!(after[1] == before[1], !failure.starts_with("sed"));
            for name in KEPT {
                assert!(!etc.join(format!("{name}.new")).exists(), "{failure}");
            }
        }
    }
}

mod host {
    use super::super::{
        Caps, IMAGE_SHA256,
        dir::Dir,
        home::Home,
        host::{Claim, GIB, Host, State, admit, without},
        image_tests::{pin, qcow2, take},
        launcher,
        scratch::{DISK, RECORD},
        tests::{Setup, call, names, os, plenty, real, with_fake_qemu, write},
        tools,
    };
    use crate::vm::{Capacity, HostObservation};
    use serde_json::{Value, json};
    use std::{
        fs,
        io::{Read, Seek, SeekFrom, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        path::PathBuf,
        sync::{Arc, Mutex, mpsc},
        time::{Duration, Instant},
    };

    const SOON: Duration = Duration::from_secs(30);

    fn free() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    fn setup(more: &Value) -> Setup {
        let mut setup = Setup::new();
        let mut config = json!({"name": "apps", "disk_gib": 20});
        let all = config.as_object_mut().unwrap();
        all.extend(more.as_object().unwrap().clone());
        setup.value["simple_vm_mode"]["static_vm"] = config;
        with_fake_qemu(&setup);
        setup
    }

    fn home(setup: &Setup) -> PathBuf {
        setup.state().join("static/apps")
    }

    /// As a start of `arxd`. A process that another test is starting right now
    /// can hold a copy of the last one's lock for a moment.
    fn open(setup: &Setup, observe: fn(&Dir) -> anyhow::Result<HostObservation>) -> Arc<Host> {
        let deadline = Instant::now() + SOON;
        loop {
            match Host::take(&setup.state(), setup.settings(), observe) {
                Ok(host) => return host,
                Err(error) if Instant::now() > deadline => panic!("{error:#}"),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    fn started(setup: &Setup) -> (Arc<Host>, String) {
        let host = open(setup, |_| Ok(plenty()));
        host.auto_start();
        let status = status(&host, 30);
        assert_eq!(status["state"], "running", "{status}");
        let id = status["vm_id"].as_str().unwrap().to_owned();
        (host, id)
    }

    fn status(host: &Arc<Host>, wait: u64) -> Value {
        call(host, tools::STATIC_STATUS, &json!({"wait_seconds": wait})).unwrap()
    }

    fn run(host: &Arc<Host>, vm: &str) -> Result<Value, String> {
        call(host, tools::RUN, &json!({"vm_id": vm, "script": "id"}))
    }

    #[test]
    fn without_a_configuration_there_is_no_trace_of_a_static_vm() {
        let setup = Setup::new();
        let host = open(&setup, |_| Ok(plenty()));
        host.auto_start();
        assert_eq!(status(&host, 60), json!({"configured": false}));
        for tool in [
            tools::STATIC_START,
            tools::STATIC_STOP,
            tools::STATIC_HEALTH,
        ] {
            let refused = call(&host, tool, &json!({})).unwrap_err();
            assert_eq!(refused, "no static VM is configured");
        }
        host.shutdown().unwrap();
        assert_eq!(names(&setup.state()), ["lock", "vms"]);
    }

    #[test]
    fn a_static_vm_starts_by_itself_and_no_tool_deletes_it() {
        let listen = free();
        let setup = setup(&json!({"forwards": [{"listen": listen, "guest_port": 80}]}));
        let (host, vm) = started(&setup);
        assert_eq!(
            status(&host, 0),
            json!({
                "configured": true, "name": "apps", "vm_id": vm, "persistent": true,
                "state": "running", "vcpus": 4, "memory_mib": 4096, "disk_gib": 20,
                "internet": false,
                "forwards": [{"guest_port": 80, "listen_port": listen.port()}],
            })
        );
        assert_eq!(run(&host, &vm).unwrap()["exit_code"], 7);
        // It is not the throwaway VM.
        assert_eq!(
            call(&host, tools::STATUS, &json!({})).unwrap()["state"],
            "none"
        );

        let delete = || call(&host, tools::DELETE, &json!({"vm_id": vm})).unwrap_err();
        assert_eq!(delete(), "static VMs cannot be deleted by agents");
        let extend = || {
            let args = json!({"vm_id": vm, "lifetime_seconds": 14_400});
            call(&host, tools::EXTEND, &args).unwrap_err()
        };
        assert_eq!(extend(), "the static VM has no lifetime to extend");
        assert_eq!(status(&host, 0)["state"], "running");
        for args in [json!({"vm_id": vm}), json!({"delete": true})] {
            assert!(call(&host, tools::STATIC_STOP, &args).is_err(), "{args}");
        }
        // Starting what runs changes nothing.
        let again = call(&host, tools::STATIC_START, &json!({})).unwrap();
        assert_eq!(again, status(&host, 0));

        for _ in 0..2 {
            let stopped = call(&host, tools::STATIC_STOP, &json!({})).unwrap();
            assert_eq!(
                (&stopped["state"], &stopped["reason"], &stopped["vm_id"]),
                (&json!("stopped"), &json!("stopped on request"), &json!(vm))
            );
        }
        assert_eq!(delete(), "static VMs cannot be deleted by agents");
        assert_eq!(extend(), "the static VM has no lifetime to extend");
        assert_eq!(status(&host, 0)["state"], "stopped");
        assert!(run(&host, &vm).unwrap_err().contains("(stopped)"));
        assert!(home(&setup).join(DISK).exists() && home(&setup).join(RECORD).exists());
        host.shutdown().unwrap();
    }

    #[test]
    fn disk_variables_and_identity_outlive_every_stop_and_start() {
        let mut setup = setup(&json!({"auto_start": false}));
        let host = open(&setup, |_| Ok(plenty()));
        host.auto_start();
        assert_eq!(status(&host, 0)["state"], "stopped");
        // The first start makes the disk.
        assert_eq!(names(&home(&setup)), [RECORD]);
        let start = json!({"wait_seconds": 30});
        let first = call(&host, tools::STATIC_START, &start).unwrap();
        assert_eq!(first["state"], "running");
        let vm = first["vm_id"].clone();

        // What the guest writes, as far as this program can tell.
        let write_at = |name: &str, text: &[u8]| {
            let file = fs::File::options()
                .write(true)
                .open(home(&setup).join(name));
            let mut file = file.unwrap();
            file.seek(SeekFrom::Start(1000)).unwrap();
            file.write_all(text).unwrap();
        };
        write_at(DISK, b"precious");
        write_at("vars.fd", b"variables");
        let kept = [DISK, "vars.fd", RECORD].map(|name| fs::read(home(&setup).join(name)).unwrap());
        let unchanged = |setup: &Setup| {
            let now =
                [DISK, "vars.fd", RECORD].map(|name| fs::read(home(setup).join(name)).unwrap());
            assert!(now == kept);
        };
        call(&host, tools::STATIC_STOP, &json!({})).unwrap();
        unchanged(&setup);
        // Also when it is stopped before it has booted.
        call(&host, tools::STATIC_START, &json!({"wait_seconds": 0})).unwrap();
        let stopped = call(&host, tools::STATIC_STOP, &json!({})).unwrap();
        assert_eq!(stopped["reason"], "stopped on request");
        unchanged(&setup);
        let again = call(&host, tools::STATIC_START, &start).unwrap();
        assert_eq!((&again["state"], &again["vm_id"]), (&json!("running"), &vm));
        host.shutdown().unwrap();
        assert!(call(&host, tools::STATIC_START, &start).is_err());
        unchanged(&setup);
        drop(host);

        // A killed arxd leaves sockets, and an interrupted start a copy.
        #[cfg(unix)]
        for name in super::super::scratch::SOCKETS
            .into_iter()
            .chain(["egress.sock", "ingress.sock"])
        {
            let _ = fs::remove_file(home(&setup).join(name));
            drop(std::os::unix::net::UnixListener::bind(home(&setup).join(name)).unwrap());
        }
        write(&home(&setup).join("seed.iso.new"), "half", 0o600);
        write(&home(&setup).join("notes"), "the owner's", 0o600);
        // A new size counts only for a new disk.
        setup.value["simple_vm_mode"]["static_vm"]["disk_gib"] = 50.into();
        setup.value["simple_vm_mode"]["static_vm"]["auto_start"] = true.into();
        let (host, id) = started(&setup);
        assert_eq!((json!(id), &status(&host, 0)["disk_gib"]), (vm, &json!(20)));
        unchanged(&setup);
        let left = names(&home(&setup));
        assert!(
            !left
                .iter()
                .any(|name| name == "ingress.sock" || name.contains(".new"))
        );
        assert!(left.contains(&"notes".to_owned()));
        host.shutdown().unwrap();
        unchanged(&setup);
    }

    fn image_in_record(setup: &Setup) -> Value {
        let record = fs::read(home(setup).join(RECORD)).unwrap();
        serde_json::from_slice::<Value>(&record).unwrap()["image_sha256"].clone()
    }

    #[test]
    fn a_static_vm_stays_with_the_image_its_disk_was_made_from() {
        let mut setup = setup(&json!({"image": "t3os"}));
        let first = pin(&mut setup, "t3os", &qcow2(20 * GIB));
        let (host, vm) = started(&setup);
        assert_eq!(status(&host, 0)["image"], "t3os");
        assert_eq!(image_in_record(&setup), json!(first));
        host.shutdown().unwrap();
        drop(host);
        let disk = fs::read(home(&setup).join(DISK)).unwrap();

        // Another release of the image, another image, and the default one.
        let refused = |setup: &Setup| {
            let host = open(setup, |_| Ok(plenty()));
            host.auto_start();
            let now = status(&host, 0);
            assert_eq!(
                (&now["state"], &now["vm_id"]),
                (&json!("stopped"), &json!(vm))
            );
            let reason = "the static VM's disk belongs to another image or another release of it";
            assert_eq!(now["reason"], format!("not started: {reason}"));
            let error = call(&host, tools::STATIC_START, &json!({})).unwrap_err();
            assert_eq!(error, reason);
            host.shutdown().unwrap();
            assert_eq!(image_in_record(setup), json!(first));
            assert!(fs::read(home(setup).join(DISK)).unwrap() == disk);
        };
        let second = pin(&mut setup, "t3os", &qcow2(10 * GIB));
        assert_ne!(first, second);
        refused(&setup);
        pin(&mut setup, "t3os", &qcow2(20 * GIB));
        pin(&mut setup, "other", &qcow2(10 * GIB));
        setup.value["simple_vm_mode"]["static_vm"]["image"] = "other".into();
        refused(&setup);
        setup.value["simple_vm_mode"]["static_vm"]["image"] = Value::Null;
        refused(&setup);

        // Only the digest counts, and the VM is the same one again.
        setup.value["simple_vm_mode"]["static_vm"]["image"] = "renamed".into();
        pin(&mut setup, "renamed", &qcow2(20 * GIB));
        let (host, id) = started(&setup);
        assert_eq!(
            (id, &status(&host, 0)["image"]),
            (vm.clone(), &json!("renamed"))
        );
        host.shutdown().unwrap();
    }

    #[test]
    fn a_static_vm_has_room_for_its_whole_image() {
        let mut setup = setup(&json!({"image": "t3os", "auto_start": false}));
        let small = pin(&mut setup, "t3os", &qcow2(20 * GIB));
        drop(open(&setup, |_| Ok(plenty())));
        assert_eq!(image_in_record(&setup), json!(small));
        // Without a disk the owner can still choose another image.
        let big = pin(&mut setup, "t3os", &qcow2(64 * GIB));
        let refused = take(&setup).err().unwrap();
        assert!(
            refused.contains("image t3os needs a disk of 64 GiB, and this VM's has 20 GiB"),
            "{refused}"
        );
        assert_eq!(names(&home(&setup)), [RECORD]);
        setup.value["simple_vm_mode"]["static_vm"]["disk_gib"] = 64.into();
        let host = open(&setup, |_| Ok(plenty()));
        let start = json!({"wait_seconds": 30});
        let running = call(&host, tools::STATIC_START, &start).unwrap();
        assert_eq!(
            (&running["state"], &running["disk_gib"]),
            (&json!("running"), &json!(64))
        );
        assert_eq!(image_in_record(&setup), json!(big));
        // Too large for a throwaway VM, which has a smaller disk.
        let refused = call(&host, tools::CREATE, &json!({"image": "t3os"})).unwrap_err();
        assert!(refused.contains("needs a disk of 64 GiB"), "{refused}");
        host.shutdown().unwrap();
    }

    #[test]
    fn a_directory_that_is_not_as_it_was_made_is_left_alone() {
        let state = tempfile::tempdir().unwrap();
        os::private(state.path());
        let state = real(state.path());
        let open = || Home::open(&Dir::open(&state)?, &state, "apps", IMAGE_SHA256);
        let prepare = || open()?.prepare(b"seed", b"vars", 20 * GIB);
        let dir = prepare().unwrap();
        let record = fs::read_to_string(dir.join(RECORD)).unwrap();
        assert_eq!(open().unwrap().disk_bytes().unwrap(), Some(20 * GIB));

        // A disk is only the difference to one image.
        let mut other: Value = serde_json::from_str(&record).unwrap();
        other["image_sha256"] = "0".repeat(64).into();
        write(&dir.join(RECORD), other.to_string(), 0o600);
        let refused = prepare().unwrap_err().to_string();
        assert!(refused.contains("another release"), "{refused}");
        for (key, value) in [("name", "other"), ("kind", "simple"), ("id", "../x")] {
            let mut other: Value = serde_json::from_str(&record).unwrap();
            other[key] = value.into();
            write(&dir.join(RECORD), other.to_string(), 0o600);
            assert!(open().is_err(), "{key}");
        }
        // Without its record a disk gets no new identity.
        fs::remove_file(dir.join(RECORD)).unwrap();
        assert!(open().is_err() && !dir.join(RECORD).exists());
        write(&dir.join(RECORD), &record, 0o600);

        // No link is followed, neither for a file nor for the directory.
        let disk = fs::read(dir.join(DISK)).unwrap();
        fs::rename(dir.join(DISK), dir.join("moved")).unwrap();
        os::symlink("moved", dir.join(DISK));
        assert!(prepare().is_err());
        // Without the right to make file links, that was a junction.
        fs::remove_file(dir.join(DISK))
            .or_else(|_| fs::remove_dir(dir.join(DISK)))
            .unwrap();
        fs::rename(dir.join("moved"), dir.join(DISK)).unwrap();
        #[cfg(unix)]
        {
            write(&dir.join("agent.sock"), "not a socket", 0o600);
            assert!(prepare().is_err() && dir.join("agent.sock").exists());
            fs::remove_file(dir.join("agent.sock")).unwrap();
        }
        prepare().unwrap();
        assert!(fs::read(dir.join(DISK)).unwrap() == disk);
        fs::rename(&dir, state.join("elsewhere")).unwrap();
        os::symlink("../elsewhere", &dir);
        assert!(open().is_err());
        assert!(fs::read(state.join("elsewhere").join(DISK)).unwrap() == disk);
    }

    #[test]
    fn a_throwaway_vm_comes_and_goes_beside_the_static_one() {
        let setup = setup(&json!({}));
        let (host, vm) = started(&setup);
        for _ in 0..2 {
            let other = call(&host, tools::CREATE, &json!({})).unwrap()["vm_id"].clone();
            let other = other.as_str().unwrap().to_owned();
            assert_ne!(other, vm);
            let now = call(&host, tools::STATUS, &json!({"wait_seconds": 30})).unwrap();
            assert_eq!(
                (&now["state"], &now["vm_id"]),
                (&json!("running"), &json!(other))
            );
            // Still one throwaway VM at a time.
            assert!(call(&host, tools::CREATE, &json!({})).is_err());
            for vm in [&vm, &other] {
                assert_eq!(run(&host, vm).unwrap()["exit_code"], 7);
            }
            call(&host, tools::DELETE, &json!({"vm_id": other})).unwrap();
            assert_eq!(status(&host, 0)["state"], "running");
            assert_eq!(run(&host, &vm).unwrap()["exit_code"], 7);
            assert!(names(&setup.state().join("vms")).is_empty());
        }
        // Stopping the static one leaves the other alone as well.
        let other = call(&host, tools::CREATE, &json!({})).unwrap()["vm_id"].clone();
        call(&host, tools::STATUS, &json!({"wait_seconds": 30})).unwrap();
        call(&host, tools::STATIC_STOP, &json!({})).unwrap();
        assert!(run(&host, other.as_str().unwrap()).is_ok());
        call(&host, tools::STATIC_START, &json!({"wait_seconds": 30})).unwrap();
        // And arxd's end ends both, but deletes only one.
        host.shutdown().unwrap();
        assert!(names(&setup.state().join("vms")).is_empty());
        assert_eq!(status(&host, 0)["reason"], "arxd stopped");
        assert!(home(&setup).join(DISK).exists());
    }

    fn host_with(cpus: u32, ram: u64, disk: u64) -> HostObservation {
        HostObservation {
            owner_idle: Some(true),
            logical_cpus: Some(cpus),
            available_ram: Some(ram),
            capacity: Some(Capacity {
                free_bytes: disk,
                managed_bytes: 0,
            }),
        }
    }

    #[test]
    fn a_new_vm_leaves_room_for_what_the_other_may_still_take() {
        let claim = Claim {
            vcpus: 4,
            ram: 4 * GIB + GIB / 2,
            disk: 40 * GIB,
        };
        let caps = Caps {
            vcpus: 4,
            ..Caps::DEFAULT
        };
        let check = |cpus, ram, disk| admit(caps, without(host_with(cpus, ram, disk), claim));
        // 16 GiB for the owner, 4.5 for the other VM and 2.5 for this one. The
        // disks add up to 60 GiB and a little on top of the 50 GiB floor.
        let (ram, disk) = (23 * GIB, 111 * GIB);
        assert_eq!(check(16, ram, disk), Ok(()));
        for (refused, reason) in [
            (check(15, ram, disk), "vCPU"),
            (check(16, ram - 1, disk), "memory"),
            (check(16, ram, 110 * GIB), "disk"),
            (check(0, 0, 0), "vCPU"),
        ] {
            let refused = refused.unwrap_err().0;
            assert!(refused.contains(reason), "{refused}");
        }
        // Alone it would fit.
        assert_eq!(admit(caps, host_with(8, 19 * GIB, 71 * GIB)), Ok(()));
    }

    /// The same through the tools, whichever VM is there first.
    #[test]
    fn neither_vm_starts_at_the_cost_of_the_owners_reserves() {
        type Observe = fn(&Dir) -> anyhow::Result<HostObservation>;
        // Each is enough for one of the two, but not for both.
        let hosts: [(Observe, &str); 3] = [
            (|_| Ok(host_with(10, 64 * GIB, 500 * GIB)), "vCPU"),
            (|_| Ok(host_with(32, 22 * GIB, 500 * GIB)), "memory"),
            (|_| Ok(host_with(32, 64 * GIB, 85 * GIB)), "disk"),
        ];
        for (observe, reason) in hosts {
            let setup = setup(&json!({"auto_start": false}));
            let host = open(&setup, observe);
            let start = json!({"wait_seconds": 30});
            let running = call(&host, tools::STATIC_START, &start).unwrap();
            assert_eq!(running["state"], "running");
            let refused = call(&host, tools::CREATE, &json!({})).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
            assert_eq!(status(&host, 0)["state"], "running");

            call(&host, tools::STATIC_STOP, &json!({})).unwrap();
            let other = call(&host, tools::CREATE, &json!({})).unwrap()["vm_id"].clone();
            let refused = call(&host, tools::STATIC_START, &start).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
            let now = status(&host, 0);
            assert_eq!(now["state"], "stopped");
            assert!(now["reason"].as_str().unwrap().contains(reason), "{now}");

            call(&host, tools::DELETE, &json!({"vm_id": other})).unwrap();
            let running = call(&host, tools::STATIC_START, &start).unwrap();
            assert_eq!(running["state"], "running");
            host.shutdown().unwrap();
        }
    }

    /// A web server in the "VM", which shares this machine's loopback.
    fn web() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                std::thread::spawn(move || {
                    let mut client = client.unwrap();
                    let mut head = Vec::new();
                    let mut byte = [0];
                    while !head.ends_with(b"\r\n\r\n") {
                        if client.read(&mut byte).unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let body = "x".repeat(300_000);
                    let _ = write!(
                        client,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        port
    }

    fn connect(address: SocketAddr) -> TcpStream {
        let client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(SOON)).unwrap();
        client
    }

    fn get(address: SocketAddr) -> String {
        let mut client = connect(address);
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        reply
    }

    #[test]
    fn clients_reach_the_vm_while_it_runs_and_only_then() {
        let (first, second, dead) = (free(), free(), free());
        let port = web();
        let setup = setup(&json!({"forwards": [
            {"listen": first, "guest_port": port},
            {"listen": second, "guest_port": port},
            {"listen": dead, "guest_port": free().port()},
        ]}));
        let (host, _) = started(&setup);
        for _ in 0..2 {
            let clients: Vec<_> = (0..40)
                .map(|at| {
                    let address = if at % 2 == 0 { first } else { second };
                    std::thread::spawn(move || get(address))
                })
                .collect();
            for client in clients {
                let reply = client.join().unwrap();
                assert!(reply.starts_with("HTTP/1.1 200 OK\r\n") && reply.len() > 300_000);
            }
            // Nobody serves that port in the VM.
            assert_eq!(connect(dead).read(&mut [0]).unwrap_or(0), 0);

            // A stop waits for no client, whether it is idle or stuck.
            let mut idle = connect(first);
            let mut stuck = connect(second);
            stuck.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            stuck.read_exact(&mut [0; 10]).unwrap();
            let since = Instant::now();
            call(&host, tools::STATIC_STOP, &json!({})).unwrap();
            assert_eq!(idle.read(&mut [0]).unwrap_or(0), 0);
            assert!(since.elapsed() < Duration::from_secs(10));
            for address in [first, second, dead] {
                assert!(TcpStream::connect(address).is_err());
                drop(TcpListener::bind(address).unwrap());
            }
            call(&host, tools::STATIC_START, &json!({"wait_seconds": 30})).unwrap();
        }
        // The machine's own end closes them as well.
        host.shutdown().unwrap();
        assert!(TcpStream::connect(first).is_err());
    }

    /// A service in the "VM" that never ends a connection by itself without an
    /// answer.
    struct Service {
        port: u16,
        /// Without one, clients wait.
        answer: Arc<Mutex<Option<String>>>,
        requests: mpsc::Receiver<String>,
    }

    impl Service {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let answer = Arc::new(Mutex::new(None::<String>));
            let (sender, requests) = mpsc::channel();
            let answers = answer.clone();
            std::thread::spawn(move || {
                for client in listener.incoming() {
                    let (answers, sender) = (answers.clone(), sender.clone());
                    std::thread::spawn(move || {
                        let mut client = client.unwrap();
                        let mut head = Vec::new();
                        let mut byte = [0];
                        while !head.ends_with(b"\r\n\r\n") {
                            if client.read(&mut byte).unwrap_or(0) == 0 {
                                return;
                            }
                            head.push(byte[0]);
                        }
                        let answer = answers.lock().unwrap().clone();
                        let _ = sender.send(String::from_utf8(head).unwrap());
                        if let Some(answer) = answer {
                            let _ = client.write_all(answer.as_bytes());
                        } else {
                            let _ = client.read(&mut byte);
                        }
                    });
                }
            });
            Self {
                port,
                answer,
                requests,
            }
        }

        fn answers(&self, answer: Option<&str>) {
            *self.answer.lock().unwrap() = answer.map(str::to_owned);
        }

        fn config(&self, listen: SocketAddr) -> Value {
            json!({
                "forwards": [{"listen": listen, "guest_port": self.port}],
                "health_check": {"guest_port": self.port, "path": "/healthz"},
            })
        }
    }

    /// The host connects to the VM only a moment after it has started.
    fn health(host: &Arc<Host>) -> Result<Value, String> {
        let deadline = Instant::now() + SOON;
        loop {
            match call(host, tools::STATIC_HEALTH, &json!({})) {
                Err(error) if error.contains("not reachable yet") => {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(20));
                }
                result => return result,
            }
        }
    }

    #[test]
    fn a_health_check_asks_once_and_returns_only_the_verdict_and_code() {
        let service = Service::new();
        let listen = free();
        let setup = setup(&service.config(listen));
        let (host, vm) = started(&setup);
        let long = format!("HTTP/1.1 200 {}\r\n\r\n", "x".repeat(1024));
        let elsewhere = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/other\r\n\r\n",
            service.port
        );
        for (answer, status, code) in [
            ("HTTP/1.1 200 OK\r\n\r\nsecret", "healthy", Some(200)),
            ("HTTP/1.0 204 \r\n\r\n", "healthy", Some(204)),
            (&elsewhere, "unhealthy", Some(302)),
            ("HTTP/1.1 404 secret\r\n\r\n", "unhealthy", Some(404)),
            (
                "HTTP/1.1 503 secret\r\n\r\nHTTP/1.1 200 OK\r\n",
                "unhealthy",
                Some(503),
            ),
            ("secret\r\nHTTP/1.1 200 OK\r\n\r\n", "unhealthy", None),
            ("HTTP/1.1 200 OK", "unhealthy", None),
            (&long, "unhealthy", None),
            ("", "unhealthy", None),
        ] {
            service.answers(Some(answer));
            assert_eq!(
                health(&host),
                Ok(json!({"status": status, "http_status":code})),
                "{answer}"
            );
            let request = service.requests.recv_timeout(SOON).unwrap();
            assert!(
                request.starts_with("GET /healthz HTTP/1.1\r\n"),
                "{request}"
            );
        }
        // No caller can say what is asked.
        for args in [
            json!({"path": "/other"}),
            json!({"url": "http://127.0.0.1/"}),
            json!({"guest_port": 80}),
            json!({"wait_seconds": 1}),
        ] {
            let refused = call(&host, tools::STATIC_HEALTH, &args).unwrap_err();
            assert_eq!(refused, "invalid arguments");
        }
        assert!(service.requests.try_recv().is_err());
        // Nothing that was found has any consequence.
        assert_eq!(status(&host, 0)["state"], "running");
        assert_eq!(run(&host, &vm).unwrap()["exit_code"], 7);
        service.answers(Some("HTTP/1.1 500 for a client\r\n\r\n"));
        assert!(get(listen).contains("for a client"));
        host.shutdown().unwrap();
    }

    #[test]
    fn a_health_check_that_hangs_ends_and_is_in_nobodys_way() {
        let service = Service::new();
        let (listen, other) = (free(), free());
        let mut config = service.config(listen);
        let forward = json!({"listen": other, "guest_port": web()});
        config["forwards"].as_array_mut().unwrap().push(forward);
        let setup = setup(&config);
        let (host, vm) = started(&setup);
        let since = Instant::now();
        let checking = host.clone();
        let check = std::thread::spawn(move || health(&checking));
        service.requests.recv_timeout(SOON).unwrap();
        let busy = health(&host).unwrap_err();
        assert!(busy.contains("another health check"), "{busy}");
        assert!(get(other).starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(run(&host, &vm).unwrap()["exit_code"], 7);
        assert_eq!(
            check.join().unwrap(),
            Ok(json!({"status":"unhealthy","http_status":null}))
        );
        assert!((5..15).contains(&since.elapsed().as_secs()));
        assert_eq!(status(&host, 0)["state"], "running");
        // Only the first of the two reached the service.
        assert!(service.requests.try_recv().is_err());
        service.answers(Some("HTTP/1.1 200 OK\r\n\r\n"));
        assert_eq!(
            health(&host),
            Ok(json!({"status":"healthy","http_status":200}))
        );
        host.shutdown().unwrap();
    }

    #[test]
    fn a_health_check_never_speaks_for_another_run_of_the_vm() {
        let service = Service::new();
        let setup = setup(&service.config(free()));
        let (host, _) = started(&setup);
        for _ in 0..2 {
            service.answers(None);
            let checking = host.clone();
            let check = std::thread::spawn(move || health(&checking));
            service.requests.recv_timeout(SOON).unwrap();
            let since = Instant::now();
            call(&host, tools::STATIC_STOP, &json!({})).unwrap();
            let unknown = check.join().unwrap().unwrap_err();
            assert!(
                unknown.contains("stopped during") || unknown.contains("is unknown"),
                "{unknown}"
            );
            assert!(since.elapsed() < SOON);
            assert_eq!(health(&host).unwrap_err(), "the static VM is not running");

            service.answers(Some("HTTP/1.1 200 OK\r\n\r\n"));
            call(&host, tools::STATIC_START, &json!({"wait_seconds": 30})).unwrap();
            assert_eq!(
                health(&host),
                Ok(json!({"status":"healthy","http_status":200}))
            );
            service.requests.recv_timeout(SOON).unwrap();
        }
        host.shutdown().unwrap();
        assert_eq!(health(&host).unwrap_err(), "the static VM is not running");
    }

    #[test]
    fn without_its_own_configuration_there_is_no_health_check() {
        let service = Service::new();
        let forwards = json!([{"listen": free(), "guest_port": service.port}]);
        let setup = setup(&json!({"forwards": forwards}));
        let (host, _) = started(&setup);
        let refused = health(&host).unwrap_err();
        assert_eq!(refused, "no health check is configured for the static VM");
        assert!(service.requests.try_recv().is_err());
        host.shutdown().unwrap();
    }

    #[test]
    fn an_address_that_is_taken_is_a_reason_without_the_address() {
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = taken.local_addr().unwrap();
        let setup = setup(&json!({"forwards": [{"listen": listen, "guest_port": 80}]}));
        let host = open(&setup, |_| Ok(plenty()));
        host.auto_start();
        let failed = status(&host, 30);
        assert_eq!(failed["state"], "stopped");
        let reason = failed["reason"].as_str().unwrap();
        assert!(reason.contains("listen address"), "{reason}");
        assert!(!failed.to_string().contains("127.0.0.1"), "{failed}");
        drop(taken);
        let now = call(&host, tools::STATIC_START, &json!({"wait_seconds": 30})).unwrap();
        assert_eq!(now["state"], "running");
        host.shutdown().unwrap();
    }

    #[test]
    fn a_running_command_or_a_lost_agent_stops_the_vm_and_keeps_it() {
        let setup = setup(&json!({}));
        let (host, vm) = started(&setup);
        let script = |script: &str, wait: u64| json!({"vm_id": vm, "script": script, "timeout_seconds": 1800, "wait_seconds": wait});
        let run_id = call(&host, tools::RUN, &script("slow", 0)).unwrap()["run_id"].clone();
        let poller = host.clone();
        let args = json!({"vm_id": vm, "run_id": run_id, "wait_seconds": 60});
        let waiter = std::thread::spawn(move || call(&poller, tools::RUN_STATUS, &args));
        std::thread::sleep(Duration::from_millis(200));
        call(&host, tools::STATIC_STOP, &json!({})).unwrap();
        let lost = waiter.join().unwrap().unwrap_err();
        assert!(lost.contains("being stopped: stopped on request"), "{lost}");

        let start = json!({"wait_seconds": 30});
        call(&host, tools::STATIC_START, &start).unwrap();
        let lost = call(&host, tools::RUN, &script("lost", 60)).unwrap_err();
        assert!(lost.contains("being stopped"), "{lost}");
        let deadline = Instant::now() + SOON;
        while status(&host, 0)["state"] != "stopped" {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(status(&host, 0)["console"].is_string());
        assert!(home(&setup).join(DISK).exists());
        // Nothing of it is in the way of the next start.
        let again = call(&host, tools::STATIC_START, &start).unwrap();
        assert_eq!(again["state"], "running");
        host.shutdown().unwrap();
    }

    #[test]
    fn inbound_connections_take_one_more_port_and_no_network() {
        let settings = Setup::new().settings();
        let arguments = |internet, ingress| -> Vec<String> {
            let caps = Caps {
                internet,
                ingress,
                kept: true,
                ..Caps::MAX
            };
            launcher::arguments(&settings, &settings.image, caps, "0a")
                .unwrap()
                .into_iter()
                .map(|arg| arg.into_string().unwrap())
                .collect()
        };
        for internet in [false, true] {
            let plain = arguments(internet, false);
            assert!(!plain.iter().any(|arg| arg.contains("ingress")));
            let mut inbound = arguments(internet, true);
            let backend = if cfg!(windows) {
                "pipe,path=arxcovo-simple-0a-ingress,id=ingress"
            } else {
                "socket,path=ingress.sock,server=off,id=ingress"
            };
            let at = inbound.iter().position(|arg| arg == backend).unwrap();
            let port =
                "virtserialport,bus=ports.0,chardev=ingress,name=org.arxcovo.simple.ingress.0";
            assert_eq!(
                inbound.drain(at - 1..at + 3).collect::<Vec<_>>(),
                ["-chardev", backend, "-device", port]
            );
            assert_eq!(inbound, plain);
            let nic = plain.iter().position(|arg| arg == "-nic").unwrap();
            assert_eq!(plain[nic + 1], "none");
        }
    }

    /// A monitor can do anything to its VM, so only `arxd` reaches it, and no
    /// throwaway VM has one.
    #[test]
    fn only_the_static_vm_on_windows_has_a_power_button() {
        let settings = Setup::new().settings();
        let arguments = |kept| {
            let caps = Caps { kept, ..Caps::MAX };
            launcher::arguments(&settings, &settings.image, caps, "0a").unwrap()
        };
        let (throwaway, mut kept) = (arguments(false), arguments(true));
        assert!(!throwaway.iter().any(|arg| arg == "-mon"));
        if cfg!(windows) {
            let button = kept.split_off(kept.len() - 2);
            assert_eq!(button, ["-mon", "chardev=console,mode=readline"]);
            let console = kept
                .iter_mut()
                .find(|arg| *arg == "stdio,id=console,signal=off,mux=on");
            *console.unwrap() = "stdio,id=console,signal=off".into();
        }
        assert_eq!(kept, throwaway);
    }

    /// `Host::status` shows only the throwaway VM, so a static one can never
    /// be taken for it.
    #[test]
    fn the_static_vm_ends_only_as_stopped() {
        let setup = setup(&json!({}));
        let (host, _) = started(&setup);
        assert!(host.status(Duration::ZERO).is_none());
        host.shutdown().unwrap();
        let last = host.static_status(Duration::ZERO).unwrap().status;
        assert_eq!(last.state, State::Stopped("arxd stopped".into()));
    }
}
