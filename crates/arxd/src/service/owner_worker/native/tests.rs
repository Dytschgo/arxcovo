//! Native Windows tests of the owner worker launcher. Everything here runs as
//! the unprivileged test user: no service, SCM registration or elevation. The
//! real session-0 to user-session launch through `WTSQueryUserToken` needs
//! `LocalSystem` and stays **unverified on real hardware** until PR 7; these
//! tests run the same launcher with the current process's own token in its
//! own session instead.
use super::super::{
    Broker, Child, Heartbeat, PIPE_PREFIX, Platform, Refusal, Session, Shutdown, Timing, ToService,
    check_session_token, read_frame, write_frame,
};
use super::*;
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Security::{TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE};

const CHILD: &str = "service::owner_worker::native::tests::worker_child";

/// Runs this test binary's `worker_child` with the pipe, the nonce (or a
/// substitute) and the server PID the child must verify.
pub(crate) struct Harness {
    pub(crate) exe: PathBuf,
    server_pid: u32,
    nonce: Option<String>,
    exit_gate: Option<PathBuf>,
}
impl Harness {
    pub(crate) fn line(&self, name: &PipeName, nonce: &Nonce) -> io::Result<Vec<u16>> {
        let mut args = vec![
            "--exact".into(),
            CHILD.into(),
            "--ignored".into(),
            "--nocapture".into(),
            "--test-threads=1".into(),
            name.as_str().into(),
            self.nonce.clone().unwrap_or_else(|| nonce.to_hex()),
            self.server_pid.to_string(),
        ];
        if let Some(gate) = &self.exit_gate {
            args.push(gate.to_string_lossy().into_owned());
        }
        command_line(&self.exe, &args)
    }
}

/// The worker half, started by the launcher under test. Ignored in normal
/// runs; without the launcher's arguments it returns at once.
#[test]
#[ignore = "child process of the owner worker launcher tests"]
fn worker_child() {
    let args: Vec<String> = std::env::args().collect();
    let Some(at) = args.iter().position(|a| a.starts_with(PIPE_PREFIX)) else {
        return;
    };
    let name = PipeName::parse(&args[at]).unwrap();
    let nonce = Nonce::parse(&args[at + 1]).unwrap();
    let server: u32 = args[at + 2].parse().unwrap();
    if let Some(gate) = args.get(at + 3).map(PathBuf::from) {
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(25);
            while std::time::Instant::now() < deadline {
                if gate.is_file() {
                    std::process::exit(5);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
    }
    std::process::exit(run_worker(&name, &nonce, || Some(server)));
}

/// The current process's own primary token, which it may assign to a child.
fn current_primary_token() -> io::Result<OwnedHandle> {
    crate::win32::current_process_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY)
}
fn me() -> (String, TokenFacts) {
    let token = current_primary_token().unwrap();
    let facts = token_facts(&token).unwrap();
    (crate::local::current_identity().unwrap(), facts)
}
fn harness(nonce: Option<String>, server_pid: u32) -> NativePlatform {
    NativePlatform::new(
        crate::local::current_identity().unwrap(),
        Command::Harness(Harness {
            exe: std::env::current_exe().unwrap(),
            server_pid,
            nonce,
            exit_gate: None,
        }),
    )
}

/// The real launcher, pipe and checks, with the current token standing in for
/// the `WTSQueryUserToken` result of the current session.
struct SameSession {
    native: NativePlatform,
    session: u32,
    impostor: bool,
    held: Mutex<Option<NamedPipeClient>>,
}
impl Platform for SameSession {
    type Token = OwnedHandle;
    type Child = NativeChild;
    type Pipe = ServerPipe;
    fn sessions(&self) -> io::Result<(Vec<Session>, u32)> {
        Ok((
            vec![Session {
                id: self.session,
                active: true,
            }],
            self.session,
        ))
    }
    fn session_token(&self, session: u32) -> io::Result<(OwnedHandle, TokenFacts)> {
        assert_eq!(session, self.session);
        let token = current_primary_token()?;
        let facts = token_facts(&token)?;
        Ok((token, facts))
    }
    fn profile_loaded(&self, owner: &str) -> bool {
        self.native.profile_loaded(owner)
    }
    fn create_pipe(&self, name: &PipeName, logon: &str) -> io::Result<Option<ServerPipe>> {
        let pipe = self.native.create_pipe(name, logon)?;
        if self.impostor {
            // Same user, same logon: it passes the DACL and races the worker.
            *self.held.lock().unwrap() = Some(open_client(name.as_str())?);
        }
        Ok(pipe)
    }
    fn create(
        &self,
        token: OwnedHandle,
        name: &PipeName,
        nonce: &Nonce,
    ) -> io::Result<NativeChild> {
        self.native.create(token, name, nonce)
    }
    fn connect(
        &self,
        pipe: &mut ServerPipe,
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        self.native.connect(pipe)
    }
}

#[test]
fn token_facts_read_the_current_process_token() {
    let (sid, facts) = me();
    assert_eq!(facts.user, sid);
    assert_eq!(facts.level, TokenLevel::Primary);
    assert!(facts.logon.starts_with("S-1-5-5-"), "a logon SID");
    assert_ne!(facts.authentication, 0);
    assert!(matches!(facts.integrity_rid, 0x2000 | 0x3000 | 0x4000));
    assert!(!facts.confined);
}

#[test]
fn sessions_enumerate_but_session_tokens_need_local_system() {
    let (sid, facts) = me();
    let (list, _) = sessions().unwrap();
    assert!(
        list.iter().any(|s| s.id == facts.session),
        "own session listed"
    );
    if sid != "S-1-5-18" {
        let platform = harness(None, 0);
        assert!(
            platform.session_token(facts.session).is_err(),
            "WTSQueryUserToken needs SeTcbPrivilege"
        );
    }
}

#[test]
fn pipe_descriptor_grants_the_logon_sid_data_rights_only() {
    let sddl = pipe_sddl("S-1-5-18", "S-1-5-5-0-1234").unwrap();
    assert_eq!(
        sddl,
        "O:S-1-5-18D:P(D;;GA;;;NU)(A;;GA;;;S-1-5-18)(A;;0x12019b;;;S-1-5-5-0-1234)S:(ML;;NW;;;ME)"
    );
    assert_eq!(CLIENT_RIGHTS & 0x4, 0, "no FILE_CREATE_PIPE_INSTANCE");
    assert!(pipe_sddl("S-1-5-18", "S-1-5-5-0-1)(A;;GA;;;WD").is_err());
    assert!(pipe_sddl("WD", "S-1-5-5-0-1").is_err());
}

#[test]
fn command_line_quotes_every_argument() {
    let line = command_line(
        Path::new(r"C:\Program Files\Arxcovo\arxd.exe"),
        &["owner-worker".into(), r"a b\".into()],
    )
    .unwrap();
    assert_eq!(
        String::from_utf16(&line[..line.len() - 1]).unwrap(),
        r#""C:\Program Files\Arxcovo\arxd.exe" "owner-worker" "a b\\""#
    );
    assert!(command_line(Path::new("x"), &["a\"b".into()]).is_err());
}

#[tokio::test]
async fn pipe_is_the_only_instance_and_reports_kernel_peer_facts() {
    let (sid, facts) = me();
    let platform = harness(None, 0);
    let name = PipeName::random().unwrap();
    let mut server = platform
        .create_pipe(&name, &facts.logon)
        .unwrap()
        .expect("created");
    assert!(
        platform.create_pipe(&name, &facts.logon).unwrap().is_none(),
        "a second instance is refused"
    );
    // A squatted name is never joined.
    let squatted = PipeName::random().unwrap();
    let _squatter = ServerOptions::new().create(squatted.as_str()).unwrap();
    assert!(
        platform
            .create_pipe(&squatted, &facts.logon)
            .unwrap()
            .is_none()
    );
    // The remote form of the same pipe is rejected.
    let remote = name.as_str().replacen(r"\\.\", r"\\localhost\", 1);
    assert!(open_client(&remote).is_err(), "remote clients are rejected");

    let mut client = open_client(name.as_str()).unwrap();
    platform.connect(&mut server).await.unwrap();
    assert_eq!(
        server.client().unwrap(),
        (std::process::id(), facts.session)
    );
    assert!(open_client(name.as_str()).is_err(), "one client only");
    write_frame(&mut client, &ToService::Pong { seq: 1 })
        .await
        .unwrap();
    let _: ToService = read_frame(&mut server).await.unwrap();
    // The client chose identification-level SQOS: the server can only query.
    let client_facts = server.client_token().unwrap();
    assert_eq!(client_facts.level, TokenLevel::Identification);
    assert_eq!(client_facts.user, sid);
    assert_eq!(client_facts.logon, facts.logon);
    assert_eq!(client_facts.authentication, facts.authentication);
    assert_eq!(client_facts.session, facts.session);
}

#[tokio::test]
async fn launched_worker_is_the_pipe_peer_and_dies_when_its_job_handle_closes() {
    let cleanup_job = kill_on_close_job().unwrap();
    let (_, facts) = me();
    let platform = harness(None, std::process::id());
    let name = PipeName::random().unwrap();
    let nonce = Nonce::random().unwrap();
    let mut server = platform.create_pipe(&name, &facts.logon).unwrap().unwrap();
    let mut child = platform
        .create(current_primary_token().unwrap(), &name, &nonce)
        .unwrap();
    // A regression must not leave a suspended non-member behind.
    if !child.contained() {
        child.release();
        panic!("the created worker is outside its Job");
    }
    if let Err(error) = child.resume() {
        let released = child.release();
        panic!("worker resume failed: {error}; cleanup confirmed exit: {released}");
    }
    tokio::time::timeout(Duration::from_secs(30), platform.connect(&mut server))
        .await
        .expect("the worker connects")
        .unwrap();
    assert_eq!(
        server.client().unwrap().0,
        child.pid(),
        "kernel PID binding"
    );
    let hello: ToService = tokio::time::timeout(Duration::from_secs(30), read_frame(&mut server))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        hello,
        ToService::Hello {
            nonce: nonce.to_hex()
        }
    );
    let live = crate::vm::windows::wait_on_process_for_test(&child.process, 0);
    if !matches!(live, Ok(false)) {
        let released = child.release();
        panic!(
            "expected a live worker before closing its Job, got {live:?}; cleanup confirmed exit: {released}"
        );
    }

    // Keep the connected pipe and process handle open. The unanswered worker
    // waits for 30 s. The empty Job is only for release on the failure path.
    drop(std::mem::replace(&mut child.job, cleanup_job));
    let exit = crate::vm::windows::wait_on_process_for_test(&child.process, RELEASE_WAIT_MS);
    if !matches!(exit, Ok(true)) {
        eprintln!(
            "closing the Job alone did not signal the worker within {RELEASE_WAIT_MS} ms: {exit:?}"
        );
        let released = child.release();
        panic!("expected worker exit from Job closure; forced cleanup confirmed exit: {released}");
    }
    drop(server);
}

/// The creation boundary: `create` returns as soon as `CreateProcessAsUserW`
/// succeeded, with the initial thread still suspended, and the process is
/// already a member of its Job. The old order (create, then
/// `AssignProcessToJobObject` before resume) fails this: the suspended
/// process is outside the Job when creation returns.
#[test]
fn creation_places_the_suspended_worker_in_its_job_before_any_instruction() {
    let platform = harness(None, 0);
    let name = PipeName::random().unwrap();
    let nonce = Nonce::random().unwrap();
    let mut child = platform
        .create(current_primary_token().unwrap(), &name, &nonce)
        .unwrap();
    let suspended = child.thread.is_some();
    let contained = child.contained();
    // A never-resumed child is released and its exit confirmed, as on a
    // membership or resume failure (released first, so no assertion below
    // can leave it behind).
    assert!(child.release());
    assert!(suspended, "never resumed");
    assert!(
        contained,
        "IsProcessInJob on the suspended process right after creation"
    );
    // The Job is passed as the one creation attribute.
    let job = kill_on_close_job().unwrap();
    let attributes = job_attributes(&job).unwrap();
    assert_eq!(attributes.values().len(), 1);
    assert_eq!(&*attributes.values()[0], &[job.as_raw_handle() as usize]);
}

#[test]
fn an_attribute_value_size_beyond_its_words_is_refused() {
    let job = PROC_THREAD_ATTRIBUTE_JOB_LIST as usize;
    let mut attributes = Attributes::new(1).unwrap();
    assert!(attributes.insert_words(job, &[0], 0).is_err());
    assert!(
        attributes
            .insert_words(job, &[0], size_of::<usize>() + 1)
            .is_err()
    );
    assert!(attributes.values().is_empty(), "nothing retained or listed");
}

/// No code path of the launcher, or the shared helpers it uses, assigns a
/// process to a Job after creation.
#[test]
fn no_launcher_path_assigns_the_job_after_creation() {
    let assign = ["Assign", "ProcessToJobObject"].concat();
    for (file, source) in [
        ("native.rs", include_str!("../native.rs")),
        ("win32.rs", include_str!("../../../win32.rs")),
    ] {
        assert!(!source.contains(&assign), "{file} assigns after creation");
    }
    let native = include_str!("../native.rs");
    for required in [
        "PROC_THREAD_ATTRIBUTE_JOB_LIST",
        "EXTENDED_STARTUPINFO_PRESENT",
        "CREATE_SUSPENDED",
    ] {
        assert!(native.contains(required), "{required}");
    }
}

async fn e2e(platform: SameSession, owner: &str) -> Result<(), Refusal> {
    let timing = Timing {
        connect: Duration::from_secs(30),
        hello: Duration::from_secs(30),
        ..Timing::default()
    };
    let (mut broker, _) = Broker::new(Arc::new(platform), owner.into(), timing);
    let mut worker = broker.launch().await?;
    assert_eq!(
        broker.ping(&mut worker, 1, &Shutdown::default()).await?,
        Heartbeat::Answered
    );
    assert_eq!(
        broker.shutdown(worker, None).await,
        Some(super::super::vm::Teardown::Clean),
        "the worker acknowledged shutdown with no VM hosted"
    );
    Ok(())
}

/// The full launcher and both identity checks across a real process boundary.
/// It needs the owner policy to accept the current token (Medium, not
/// elevated), as on the owner's PC; elevated CI runners skip it.
#[tokio::test]
async fn same_session_launch_verifies_the_worker_and_each_refusal() {
    let (owner, facts) = me();
    if let Err(reason) = check_session_token(&facts, &owner, facts.session) {
        eprintln!(
            "SKIPPED same-session launch: the current token fails the owner policy ({})",
            reason.as_str()
        );
        return;
    }
    let same = |nonce, server_pid, impostor| SameSession {
        native: harness(nonce, server_pid),
        session: facts.session,
        impostor,
        held: Mutex::new(None),
    };
    let pid = std::process::id();
    assert_eq!(e2e(same(None, pid, false), &owner).await, Ok(()));
    assert_eq!(
        e2e(same(Some("ab".repeat(32)), pid, false), &owner).await,
        Err(Refusal::NonceMismatch)
    );
    assert_eq!(
        e2e(same(None, pid, true), &owner).await,
        Err(Refusal::WrongPeer),
        "a same-user process that connects first is refused"
    );
    // The worker refuses a server that is not the expected PID: no hello.
    assert_eq!(
        e2e(same(None, pid.wrapping_add(4), false), &owner).await,
        Err(Refusal::Protocol)
    );
    // A group-shaped owner SID never matches TokenUser: nothing launches.
    let group = "S-1-12-1-1555555555-1666666666-1777777777-1888888888";
    assert_eq!(
        e2e(same(None, pid, false), group).await,
        Err(Refusal::OwnerSessionAbsent)
    );
}

const ACTIVE_COMMAND: &str = "service::owner_worker::native::tests::active_command_child";
const ACTIVE_GRANDCHILD: &str = "service::owner_worker::native::tests::active_command_grandchild";

/// The active command: it starts a grandchild in its own process tree, then
/// publishes both PIDs, newline-terminated, and waits.
#[test]
#[ignore = "child command of the same-session owner dispatch test"]
fn active_command_child() {
    let mut grandchild = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", ACTIVE_GRANDCHILD, "--ignored"])
        .spawn()
        .unwrap();
    let pids = format!("{} {}\n", std::process::id(), grandchild.id());
    std::fs::write("owner-command-started", pids).unwrap();
    std::thread::sleep(Duration::from_secs(30));
    let _ = grandchild.wait();
}

#[test]
#[ignore = "grandchild of the same-session owner dispatch test"]
fn active_command_grandchild() {
    std::thread::sleep(Duration::from_secs(30));
}

/// Each PID's process start time, sampled while the process is alive, so a
/// reused PID is never mistaken for the original process.
fn started(pids: &[u32]) -> Vec<(sysinfo::Pid, u64)> {
    let pids: Vec<sysinfo::Pid> = pids
        .iter()
        .map(|&pid| sysinfo::Pid::from_u32(pid))
        .collect();
    let mut system = sysinfo::System::new();
    system.refresh_processes(sysinfo::ProcessesToUpdate::Some(&pids), true);
    pids.into_iter()
        .map(|pid| {
            (
                pid,
                system
                    .process(pid)
                    .expect("live command process")
                    .start_time(),
            )
        })
        .collect()
}
fn any_alive(processes: &[(sysinfo::Pid, u64)]) -> bool {
    let pids: Vec<sysinfo::Pid> = processes.iter().map(|(pid, _)| *pid).collect();
    let mut system = sysinfo::System::new();
    system.refresh_processes(sysinfo::ProcessesToUpdate::Some(&pids), true);
    processes.iter().any(|(pid, start)| {
        system
            .process(*pid)
            .is_some_and(|process| process.start_time() == *start)
    })
}

#[tokio::test]
async fn same_session_worker_exit_revokes_an_active_native_command() {
    use super::super::{Drain, Operation, Settings, Supervisor, WorkerState};
    use crate::{development::Request, service::Shutdown};
    let (owner, facts) = me();
    if let Err(reason) = check_session_token(&facts, &owner, facts.session) {
        eprintln!(
            "SKIPPED same-session dispatch: current token fails owner policy ({})",
            reason.as_str()
        );
        return;
    }

    let (_dir, options) = crate::development::fixture_settings("");
    let marker = options.workspace.join("owner-command-started");
    let exit_gate = options.workspace.join("fixture-worker-exit");
    let settings = Settings {
        workspace: options.workspace,
        environment: options.environment,
        limits: options.limits,
        vm_config: None,
    };
    let mut native = harness(None, std::process::id());
    if let Command::Harness(harness) = &mut native.command {
        harness.exit_gate = Some(exit_gate.clone());
    }
    let platform = SameSession {
        native,
        session: facts.session,
        impostor: false,
        held: Mutex::new(None),
    };
    let (mut broker, mut state) = Broker::new(Arc::new(platform), owner, Timing::default());
    broker.arm_for_test();
    let supervisor = Supervisor::spawn(broker, state.clone());
    tokio::time::timeout(
        Duration::from_secs(10),
        state.wait_for(|state| matches!(state, WorkerState::Ready { .. })),
    )
    .await
    .unwrap()
    .unwrap();
    let lease = supervisor.client().capability().unwrap();
    let command = |args: &[&str]| {
        Operation::Run(Request {
            tool: "cargo".into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            cwd: String::new(),
            timeout_s: 45,
            output_bytes: 4096,
        })
    };
    let probe = lease
        .execute(
            settings.clone(),
            command(&["--list", "--exact", ACTIVE_COMMAND]),
            Shutdown::default(),
        )
        .await
        .unwrap()
        .unwrap();
    let (value, outcome, _) = probe.into_result(None);
    assert_eq!(outcome, crate::store::Outcome::Succeeded);
    assert_eq!(value["matches_current_user"], true);
    assert!(value["stdout"].as_str().unwrap().contains(ACTIVE_COMMAND));

    let active = command(&["--exact", ACTIVE_COMMAND, "--ignored", "--nocapture"]);
    let lease_for_command = lease.clone();
    let request = tokio::spawn(async move {
        lease_for_command
            .execute(settings, active, Shutdown::default())
            .await
    });
    let mut request = request;
    let tree = command_tree(&marker, &mut request).await;
    std::fs::write(exit_gate, b"exit").unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .unwrap()
            .unwrap(),
        Err(Refusal::WorkerExited)
    );
    assert_eq!(lease.check(), Err(Refusal::WorkerExited));
    assert_eq!(supervisor.drain(Duration::from_secs(3)).await, Drain::Clean);
    // The running command's own process tree ended with the worker's Job.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while any_alive(&tree) {
        assert!(
            std::time::Instant::now() < deadline,
            "the active command's processes outlived the revoked worker"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait for the active command to publish its own and its grandchild's PIDs
/// while it still runs, and sample both start times while they are live.
async fn command_tree<T: std::fmt::Debug>(
    marker: &std::path::Path,
    request: &mut tokio::task::JoinHandle<T>,
) -> Vec<(sysinfo::Pid, u64)> {
    tokio::select! {
        () = async {
            while !std::fs::read_to_string(marker).is_ok_and(|text| text.ends_with('\n')) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        } => {}
        ended = &mut *request => panic!("the active command ended early: {ended:?}"),
        () = tokio::time::sleep(Duration::from_secs(10)) => panic!("the active command never started"),
    }
    assert!(
        !request.is_finished(),
        "the native child was active before stop"
    );
    let pids: Vec<u32> = std::fs::read_to_string(marker)
        .unwrap()
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(pids.len(), 2, "the command and its grandchild");
    started(&pids)
}
