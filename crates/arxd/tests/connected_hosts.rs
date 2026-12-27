//! Two private installations of the shipping binary. Control them through the
//! authenticated CLI and scheduler, with real child processes and TLS loopback.
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_arxd");

fn exe(root: &Path) -> PathBuf {
    root.join(if cfg!(windows) { "arxd.exe" } else { "arxd" })
}

fn host(root: &Path, cmd: &str) -> Command {
    let mut command = Command::new(exe(root));
    command.args(["host", cmd, "--dir"]).arg(root);
    command
}

fn ok(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn query(root: &Path, command: &str, args: &[&str], success: bool) -> Value {
    let out = host(root, command).args(args).output().unwrap();
    assert_eq!(
        out.status.success(),
        success,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn install(dir: &Path) -> Output {
    Command::new(BIN)
        .args(["host", "install", "--dir"])
        .arg(dir)
        .output()
        .unwrap()
}

fn privileged() -> bool {
    #[cfg(windows)]
    // SAFETY: only queries the effective token of this test process.
    return unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 };
    #[cfg(unix)]
    return rustix::process::geteuid().is_root();
}

fn private(path: &Path, contents: &Value) {
    let mut file = fs::File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        file.mode(0o600);
    }
    let mut file = file.create_new(true).write(true).open(path).unwrap();
    file.write_all(contents.to_string().as_bytes()).unwrap();
}

struct Server(Child);

impl Server {
    fn start(root: &Path) -> Self {
        let mut server = Self(
            host(root, "serve")
                .arg("--until-eof")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "host exited before ready"
            );
            if host(root, "list").output().unwrap().status.success() {
                return server;
            }
            assert!(Instant::now() < until, "host never became ready");
            thread::sleep(Duration::from_millis(40));
        }
    }

    fn stop(&mut self) {
        drop(self.0.stdin.take());
        let until = Instant::now() + Duration::from_secs(20);
        while self.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < until, "host did not shut down");
            thread::sleep(Duration::from_millis(40));
        }
        assert!(self.0.wait().unwrap().success());
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        if self.0.try_wait().is_ok_and(|status| status.is_none()) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[test]
fn hosted_task() {
    let Ok(action) = std::env::var("ARX_HOST_INTEGRATION_ROLE") else {
        return;
    };
    if action == "test" {
        fs::File::create_new("built").unwrap();
    } else if action == "serve" {
        thread::sleep(Duration::from_mins(1));
    } else {
        panic!("a job outside the allowlist ran");
    }
}

fn configure_worker(worker: &Path, cwd: &Path) {
    let address = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let program = std::env::current_exe().unwrap();
    #[cfg(unix)]
    let program = program.canonicalize().unwrap();
    let recipe = |role: &str| {
        json!({"program":program,"cwd":cwd,"args":["--exact","hosted_task"],
        "env":{"ARX_HOST_INTEGRATION_ROLE":role}})
    };
    let settings = worker.join("host.json");
    fs::write(
        &settings,
        json!({"version":1,"listen":address,
        "builds":{"ci":recipe("test"),"hidden":recipe("hidden")},
        "services":{"app":recipe("serve")},
        "share":{"desk":{"builds":["ci"],"services":["app"]}}})
        .to_string(),
    )
    .unwrap();
    ok(host(worker, "check").output().unwrap());
}

#[test]
fn install_pair_manage_build_revoke() {
    let base = std::env::temp_dir();
    #[cfg(unix)]
    let base = base.canonicalize().unwrap();
    let temp = tempfile::tempdir_in(base).unwrap();
    let worker = temp.path().join("w");
    let desk = temp.path().join("d");
    let first = install(&worker);
    if privileged() {
        assert!(!first.status.success());
        assert!(String::from_utf8_lossy(&first.stderr).contains("non-elevated"));
        assert!(!worker.exists());
        return;
    }
    ok(first);
    ok(install(&desk));
    assert!(!install(&desk).status.success());
    configure_worker(&worker, temp.path());
    let mut worker_process = Server::start(&worker);
    let mut controller = Server::start(&desk);
    let invitation = worker.join("invite.json");
    ok(host(&worker, "invite")
        .args(["--name", "desk", "--file"])
        .arg(&invitation)
        .output()
        .unwrap());
    ok(host(&desk, "connect")
        .args(["--name", "worker", "--file"])
        .arg(&invitation)
        .output()
        .unwrap());
    let repeat = host(&desk, "connect")
        .args(["--name", "again", "--file"])
        .arg(&invitation)
        .output()
        .unwrap();
    assert!(!repeat.status.success());
    assert_eq!(
        query(&desk, "list", &[], true)["targets"],
        json!(["local", "worker"])
    );
    let status = query(&desk, "status", &["worker"], true);
    assert_eq!(status["builds"], json!(["ci"]));
    assert_eq!(status["services"], json!(["app"]));
    assert_eq!(
        query(&desk, "build", &["worker", "hidden", "5"], false)["kind"],
        "refused"
    );
    for (action, state) in [
        ("status", "stopped"),
        ("start", "running"),
        ("restart", "running"),
        ("stop", "stopped"),
    ] {
        assert_eq!(
            query(&desk, "service", &["worker", "app", action], true)["state"],
            state
        );
    }
    let plan = desk.join("pipeline.json");
    private(
        &plan,
        &json!({"version":1,"targets":[{"name":"native","client_config":desk.join("client.json"),
        "runs_on":{"connected_host":"worker"}}],"jobs":[{"name":"check","targets":["native"],"run":{"build":"ci"}}]}),
    );
    let result = ok(Command::new(exe(&desk))
        .args(["ci", "run", "--config"])
        .arg(&plan)
        .output()
        .unwrap());
    let result: Value = serde_json::from_slice(&result).unwrap();
    assert_eq!(result["jobs"][0]["outcome"], "succeeded");
    assert!(temp.path().join("built").is_file());
    let log = query(&worker, "activity", &[], true);
    assert_eq!(log["recent"][0]["role"], "received");
    assert_eq!(log["recent"][0]["result"], "succeeded");
    assert!(!log.to_string().contains("hosted_task"));
    ok(host(&worker, "revoke")
        .args(["--name", "desk"])
        .output()
        .unwrap());
    assert_eq!(
        query(&desk, "status", &["worker"], false)["kind"],
        "unknown"
    );
    ok(host(&desk, "forget")
        .args(["--name", "worker"])
        .output()
        .unwrap());
    assert_eq!(query(&desk, "list", &[], true)["targets"], json!(["local"]));
    controller.stop();
    worker_process.stop();
}
