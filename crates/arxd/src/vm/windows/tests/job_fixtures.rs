use std::os::windows::io::AsHandle;

const FIXTURE: &str = "vm::windows::tests::fixture_child";
const SLEEPER: &str = "vm::windows::tests::fixture_sleeper";
const SUPERVISOR: &str = "vm::windows::tests::fixture_supervisor";
const NONCE: &str = "ARX_VM_SUPERVISOR_NONCE";
const UNSUPPORTED: &str =
    "VM Job fixture unsupported: outer runner Job rejected creation-time assignment";

/// A disposable NTFS directory under its final long spelling, so neither
/// an 8.3 TEMP alias nor a junctioned TEMP ancestor decides a result.
pub(super) fn fixture_root() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let canonical = std::fs::canonicalize(dir.path()).unwrap();
    let text = canonical.to_str().unwrap();
    let text = text.strip_prefix(r"\\?\").unwrap_or(text).to_owned();
    (dir, text)
}

pub(super) fn fixture_stdio() -> (Stdio, Stdio) {
    let mut descriptor = null_mut();
    // Test-only descriptor gives the current creator/owner and SYSTEM access.
    succeeded(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide("D:P(D;;GA;;;NU)(A;;GA;;;OW)(A;;GA;;;SY)").as_ptr(),
            1,
            &raw mut descriptor,
            null_mut(),
        )
    })
    .unwrap();
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let result = Stdio::private(&attrs);
    // The pipe endpoints have been created and the descriptor is no longer borrowed.
    unsafe { LocalFree(descriptor) };
    result.unwrap()
}

fn fixture_environment(probe: usize) -> Vec<u16> {
    let mut env = launch_environment(
        &LocalPath::parse("D:/fixture").unwrap(),
        &LocalPath::parse("D:/fixture").unwrap(),
    )
    .unwrap();
    let mut marker = wide(format!("ARX_VM_JOB_FIXTURE={probe}"));
    marker.append(&mut env);
    marker
}

pub(super) fn fixture_launch(probe: usize) -> Option<(Child, Stdio)> {
    fixture_spawn(FIXTURE, probe)
}

pub(in crate::vm::windows) fn fixture_sleeper_launch() -> Option<(Child, Stdio)> {
    fixture_spawn(SLEEPER, 0)
}

fn fixture_spawn(fixture: &str, probe: usize) -> Option<(Child, Stdio)> {
    let (child_io, parent_io) = fixture_stdio();
    let job = Job::new(256 * 1024 * 1024, None).unwrap();
    let image = std::env::current_exe().unwrap();
    let args = ["--exact", fixture, "--ignored", "--nocapture"].map(str::to_owned);
    let launch = Launch::Fixture {
        image: &image,
        args: &args,
    };
    let cwd = image.parent().unwrap();
    let environment = fixture_environment(probe);
    match spawn(&launch, cwd, &environment, job, child_io) {
        Ok(child) => {
            child.verify_live().unwrap();
            Some((child, parent_io))
        }
        Err((
            SpawnError {
                stage: SpawnStage::Create,
                error,
                ..
            },
            _,
        )) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED.cast_signed()) => {
            classify_job_refusal(&image, &args, cwd, &environment);
            None
        }
        Err((SpawnError { stage, error, .. }, _)) => {
            panic!("fixture launch failed at {stage:?}: {error}")
        }
    }
}

/// Only an outer runner Job that refuses the creation-time Job-list
/// attribute is an unsupported case. The control repeats the identical
/// creation without that one attribute; any other denial is a failure.
fn classify_job_refusal(image: &Path, args: &[String], cwd: &Path, environment: &[u16]) {
    let mut outer = 0;
    // Query only the current process's own Job membership.
    succeeded(unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &raw mut outer) }).unwrap();
    assert_ne!(outer, 0, "access denied without an outer runner Job");
    let (child_io, _parent_io) = fixture_stdio();
    let control = Launch::Fixture { image, args };
    let (process, _thread, _desktop) = create_suspended(
        &control,
        cwd,
        environment,
        &Assignment::ControlWithoutJob,
        &child_io,
    )
    .unwrap_or_else(|failure| panic!("access denied is not specific to the Job list: {failure:?}"));
    // The suspended control never runs an instruction; discard it.
    crate::win32::terminate_process(process.as_handle(), 1).unwrap();
    assert!(wait(&process, 2000).unwrap());
    skip_unsupported("vm-job-fixture");
}

/// A local skip stays visible on stdout and stderr. Hosted CI, which sets
/// `CI=true`, must take the supported path, so a skip there fails.
fn skip_unsupported(context: &str) {
    let line = format!("SKIP {context}: {UNSUPPORTED}");
    println!("{line}");
    eprintln!("{line}");
    assert!(
        std::env::var_os("CI").is_none_or(|value| value != "true"),
        "{line}; CI=true requires the supported Job path"
    );
}

#[test]
#[ignore = "child-only fixture; spawned with a Job and explicit stdio"]
fn fixture_child() {
    let probe: usize = std::env::var("ARX_VM_JOB_FIXTURE")
        .unwrap()
        .parse()
        .unwrap();
    if probe != 0 {
        // Report an inheritance failure via the actual parent-owned event.
        unsafe { SetEvent(probe as HANDLE) };
    }
    std::io::stdout().write_all(b"ARX_JOB_READY\n").unwrap();
    std::io::stdout().flush().unwrap();
    std::io::stderr().write_all(b"ARX_JOB_STDERR\n").unwrap();
    let mut marker = [0];
    std::io::stdin().read_exact(&mut marker).unwrap();
    assert_eq!(marker, [42]);
}

#[test]
#[ignore = "child-only listener fixture; spawned with a Job and explicit stdio"]
fn fixture_listener() {
    let port = std::env::var("ARX_VM_JOB_FIXTURE")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    std::io::stdout().write_all(b"ARX_JOB_READY\n").unwrap();
    // Emit two binary port bytes after the readiness marker.
    std::io::stdout()
        .write_all(&listener.local_addr().unwrap().port().to_le_bytes())
        .unwrap();
    std::io::stdout().flush().unwrap();
    let mut exit = [0];
    std::io::stdin().read_exact(&mut exit).unwrap();
    assert_eq!(exit, [42]);
    drop(listener);
}

async fn ready(reader: &mut PipeOutput) {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut observed = Vec::new();
        while observed.len() < 4096 {
            observed.push(reader.read_u8().await.unwrap());
            if observed.ends_with(b"ARX_JOB_READY\n") || observed.ends_with(b"ARX_JOB_READY\r\n") {
                return;
            }
        }
        panic!("fixture readiness marker absent");
    })
    .await
    .unwrap();
}

#[test]
#[ignore = "grandchild-only fixture for the supervisor-loss test"]
fn fixture_sleeper() {
    if std::env::var_os("ARX_VM_JOB_FIXTURE").is_none() {
        return;
    }
    std::io::stdout().write_all(b"ARX_JOB_READY\n").unwrap();
    std::io::stdout().flush().unwrap();
    // Outlives every bounded observer wait unless its Job reaps it.
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
#[ignore = "disposable parent fixture for the supervisor-loss test"]
fn fixture_supervisor() {
    let Ok(nonce) = std::env::var(NONCE) else {
        return;
    };
    assert!(nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let mut out = std::io::stdout();
    let Some((mut child, stdio)) = fixture_spawn(SLEEPER, 0) else {
        writeln!(out, "ARX_SUPERVISOR_UNSUPPORTED {nonce}").unwrap();
        out.flush().unwrap();
        return;
    };
    child.resume().unwrap();
    let mut pipe = File::from(stdio.output);
    let mut seen = Vec::new();
    let mut bytes = [0; 512];
    while !seen.windows(13).any(|window| window == b"ARX_JOB_READY") {
        let count = pipe.read(&mut bytes).unwrap();
        assert!(count > 0 && seen.len() < 4096, "sleeper readiness absent");
        seen.extend_from_slice(&bytes[..count]);
    }
    let pid = child.verify_live().unwrap();
    writeln!(out, "ARX_SUPERVISOR {pid} {nonce}").unwrap();
    out.flush().unwrap();
    // The observer terminates this process. Only this process holds the Job.
    std::thread::sleep(Duration::from_secs(30));
    child.job.terminate().unwrap();
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
